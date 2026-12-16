"""FastAPI dependency injection helpers for identity, DB brokers, and services."""
import hmac
import logging
from typing import cast

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.exc import SQLAlchemyError

from backend.app.audit.service import AuditService
from backend.app.auth.identity import AuthenticatedSubject, IdentityResolutionService
from backend.app.auth.oidc import JWTValidator
from backend.app.auth.session import CSRF_HEADER_NAME, SESSION_COOKIE_NAME, AuthSessionStore
from backend.app.authorization.engine import AuthorizationService
from backend.app.conversations.service import ConversationService
from backend.app.core.exceptions import AuthenticationError, AuthorizationDeniedError
from backend.app.core.logging import CORRELATION_ID_CTX
from backend.app.core.settings import AppSettings
from backend.app.database.session import (
    AdminDatabaseBroker,
    IngestorDatabaseBroker,
    RuntimeDatabaseBroker,
)
from backend.app.embeddings.provider import EmbeddingProvider
from backend.app.generation.service import SecureRAGGenerationService
from backend.app.ingestion.service import SecureIngestionService
from backend.app.policies.service import PolicyAdminService
from backend.app.retrieval.hybrid_service import HybridRetrievalService
from backend.app.retrieval.strict_retriever import StrictVectorRetriever

logger = logging.getLogger("securerag.api.deps")
_BEARER_SCHEME = HTTPBearer(auto_error=False)


def get_app_settings(request: Request) -> AppSettings:
    return cast(AppSettings, request.app.state.settings)


def get_correlation_id(request: Request) -> str:
    return getattr(request.state, "correlation_id", "") or CORRELATION_ID_CTX.get() or ""


def get_runtime_broker(request: Request) -> RuntimeDatabaseBroker:
    return cast(RuntimeDatabaseBroker, request.app.state.runtime_broker)


def get_admin_broker(request: Request) -> AdminDatabaseBroker:
    return cast(AdminDatabaseBroker, request.app.state.admin_broker)


def get_authz_service(request: Request) -> AuthorizationService:
    return cast(AuthorizationService, request.app.state.authz_service)


def get_audit_service(request: Request) -> AuditService:
    return cast(AuditService, request.app.state.audit_service)


def get_policy_admin_service(request: Request) -> PolicyAdminService:
    return cast(PolicyAdminService, request.app.state.policy_admin_service)


def get_ingestor_broker(request: Request) -> IngestorDatabaseBroker:
    return cast(IngestorDatabaseBroker, request.app.state.ingestor_broker)


def get_ingestion_service(request: Request) -> SecureIngestionService:
    return cast(SecureIngestionService, request.app.state.ingestion_service)


def get_embedding_provider(request: Request) -> EmbeddingProvider:
    return cast(EmbeddingProvider, request.app.state.embedding_provider)


def get_strict_retriever(request: Request) -> StrictVectorRetriever:
    return cast(StrictVectorRetriever, request.app.state.strict_retriever)


def get_hybrid_retrieval_service(request: Request) -> HybridRetrievalService:
    return cast(HybridRetrievalService, request.app.state.hybrid_retrieval_service)


def get_generation_service(request: Request) -> SecureRAGGenerationService:
    return cast(SecureRAGGenerationService, request.app.state.generation_service)


def get_conversation_service(request: Request) -> ConversationService:
    return cast(ConversationService, request.app.state.conversation_service)


def get_current_subject(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_BEARER_SCHEME),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> AuthenticatedSubject:
    """Validate Bearer JWT or HttpOnly BFF session cookie (+ CSRF on writes), resolve DB subject, and audit."""
    token_str: str | None = None
    auth_via_cookie = False
    if credentials is not None and credentials.credentials and credentials.scheme.lower() == "bearer":
        token_str = credentials.credentials
    else:
        sid = request.cookies.get(SESSION_COOKIE_NAME)
        store = cast(AuthSessionStore | None, getattr(request.app.state, "auth_session_store", None))
        rec = store.get_session(sid) if store is not None else None
        if rec is not None:
            if request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
                csrf_hdr = request.headers.get(CSRF_HEADER_NAME, "")
                if not hmac.compare_digest(csrf_hdr, rec.csrf_token):
                    _safe_audit(
                        audit_service,
                        tenant_id=rec.tenant_id,
                        user_id=rec.user_id,
                        action="auth:csrf",
                        resource_type="session",
                        resource_id=rec.user_id,
                        decision="deny",
                        reason_code="CSRF_VALIDATION_FAILED",
                        correlation_id=correlation_id,
                    )
                    raise AuthorizationDeniedError("CSRF validation failed", "CSRF_VALIDATION_FAILED")
            token_str = rec.access_token
            auth_via_cookie = True

    if not token_str:
        _safe_audit(
            audit_service,
            tenant_id="unknown",
            user_id="anonymous",
            action="auth:login",
            resource_type="session",
            resource_id="bearer",
            decision="deny",
            reason_code="MISSING_BEARER_TOKEN",
            correlation_id=correlation_id,
        )
        raise AuthenticationError("Authentication required", "MISSING_BEARER_TOKEN")

    validator = cast(JWTValidator, request.app.state.jwt_validator)
    identity_service = cast(IdentityResolutionService, request.app.state.identity_service)

    try:
        claims = validator.validate_access_token(token_str)
    except AuthenticationError as exc:
        _safe_audit(
            audit_service,
            tenant_id="unknown",
            user_id="anonymous",
            action="auth:login",
            resource_type="token",
            resource_id="oidc",
            decision="deny",
            reason_code=exc.error_code,
            correlation_id=correlation_id,
        )
        raise

    try:
        subject = identity_service.resolve_subject(claims)
    except (AuthenticationError, AuthorizationDeniedError) as exc:
        _safe_audit(
            audit_service,
            tenant_id=claims.tenant_claim or "unknown",
            user_id=claims.sub or "unknown",
            action="auth:login",
            resource_type="identity",
            resource_id=claims.sub or "unknown",
            decision="deny",
            reason_code=exc.error_code,
            correlation_id=correlation_id,
        )
        raise

    request.state.subject = subject
    _safe_audit(
        audit_service,
        tenant_id=subject.tenant_id,
        user_id=subject.user_id,
        action="auth:login",
        resource_type="session",
        resource_id=subject.user_id,
        decision="allow",
        reason_code="OIDC_COOKIE_VALIDATED" if auth_via_cookie else "OIDC_TOKEN_VALIDATED",
        correlation_id=correlation_id,
        details={"issuer": claims.iss, "roles_count": len(subject.roles)},
    )
    return subject


def _safe_audit(
    audit_service: AuditService,
    *,
    tenant_id: str,
    user_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    decision: str,
    reason_code: str,
    correlation_id: str,
    details: dict[str, object] | None = None,
) -> None:
    try:
        audit_service.record_event(
            tenant_id=tenant_id,
            user_id=user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            decision=decision,
            reason_code=reason_code,
            correlation_id=correlation_id,
            details=details,
        )
    except (SQLAlchemyError, RuntimeError, OSError) as exc:
        # Never mask an auth failure or leak secrets if audit DB is temporarily unreachable.
        logger.warning("Audit event persistence skipped: %s", type(exc).__name__)
