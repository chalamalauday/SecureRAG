"""Phase 8A Keycloak OIDC PKCE BFF authentication, session lifecycle, and dev-only demo login routes."""
from __future__ import annotations

import hmac
import json
import logging
from typing import Any, cast
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from backend.app.api.deps import (
    get_app_settings,
    get_audit_service,
    get_correlation_id,
)
from backend.app.audit.service import AuditService
from backend.app.auth.session import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    AuthSessionRecord,
    AuthSessionStore,
    is_safe_redirect_path,
)
from backend.app.core.exceptions import (
    AuthenticationError,
    AuthorizationDeniedError,
    BadRequestError,
    ResourceNotFoundError,
)
from backend.app.core.settings import AppSettings
from backend.app.database.config import DEFAULT_DEMO_CREDS_PATH

logger = logging.getLogger("securerag.api.auth")
router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

# Curated synthetic demo accounts for development demonstration (§18).
# Passwords and tokens are NEVER stored here or sent to the frontend.
DEMO_PROFILES_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "user_id": "aster-hr-employee",
        "label": "Aster HR Employee",
        "tenant_id": "aster",
        "department_id": "hr",
        "roles": ["employee"],
        "description": "General Aster employee with access to standard HR policies only.",
    },
    {
        "user_id": "aster-hr-manager",
        "label": "Aster HR Manager",
        "tenant_id": "aster",
        "department_id": "hr",
        "roles": ["employee", "manager", "hr_manager"],
        "description": "HR Manager authorized for restricted HR compensation and employee records.",
    },
    {
        "user_id": "aster-engineering-engineer",
        "label": "Aster Engineering Engineer",
        "tenant_id": "aster",
        "department_id": "engineering",
        "roles": ["employee", "engineer"],
        "description": "Engineering contributor with access to engineering & project-apollo docs.",
    },
    {
        "user_id": "aster-executive-exec",
        "label": "Aster Executive",
        "tenant_id": "aster",
        "department_id": "executive",
        "roles": ["employee", "manager", "executive"],
        "description": "Executive leadership with clearance 4 across approved strategic documents.",
    },
    {
        "user_id": "aster-engineering-manager",
        "label": "Aster Engineering Manager",
        "tenant_id": "aster",
        "department_id": "engineering",
        "roles": ["employee", "manager"],
        "description": "Engineering manager with clearance 3 across engineering & project-apollo/orion docs.",
    },
    {
        "user_id": "aster-tenant-admin",
        "label": "Aster Tenant Administrator & Ingestor",
        "tenant_id": "aster",
        "department_id": "it_admin",
        "roles": ["tenant_admin"],
        "description": "Tenant-scoped admin for users, roles, policies, ingestion, documents, and audit logs.",
    },
    {
        "user_id": "birch-hr-employee",
        "label": "Birch HR Employee (Cross-Tenant)",
        "tenant_id": "birch",
        "department_id": "hr",
        "roles": ["employee"],
        "description": "Separate tenant employee strictly isolated from all Aster documents and chats.",
    },
)


class DemoLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(..., min_length=1, max_length=128)


def _session_store(request: Request) -> AuthSessionStore:
    return cast(AuthSessionStore, request.app.state.auth_session_store)


def _oidc_endpoints(request: Request, settings: AppSettings) -> dict[str, Any]:
    oidc_client = request.app.state.oidc_client
    doc = oidc_client.discover()
    return {
        "authorization_endpoint": doc.get(
            "authorization_endpoint", f"{settings.oidc_issuer_url}/protocol/openid-connect/auth"
        ),
        "token_endpoint": doc.get(
            "token_endpoint", f"{settings.oidc_issuer_url}/protocol/openid-connect/token"
        ),
        "end_session_endpoint": doc.get(
            "end_session_endpoint", f"{settings.oidc_issuer_url}/protocol/openid-connect/logout"
        ),
    }


def _set_session_cookies(response: Response, rec: AuthSessionRecord, settings: AppSettings) -> None:
    is_secure = settings.backend_public_url.startswith("https://")
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=rec.session_id,
        httponly=True,
        samesite="lax",
        secure=is_secure,
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=rec.csrf_token,
        httponly=False,
        samesite="lax",
        secure=is_secure,
        path="/",
    )


def _clear_session_cookies(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")


def _establish_session_from_tokens(
    request: Request,
    token_payload: dict[str, Any],
    *,
    client_id: str,
    audit_service: AuditService,
    correlation_id: str,
) -> tuple[AuthSessionRecord, Any]:
    access_token = str(token_payload.get("access_token") or "")
    if not access_token:
        raise AuthenticationError("Identity provider did not return an access token", "OIDC_NO_ACCESS_TOKEN")

    validator = request.app.state.jwt_validator
    identity_service = request.app.state.identity_service
    claims = validator.validate_access_token(access_token)
    subject = identity_service.resolve_subject(claims)

    rec = _session_store(request).create_session(
        access_token=access_token,
        refresh_token=token_payload.get("refresh_token"),
        id_token=token_payload.get("id_token"),
        user_id=subject.user_id,
        tenant_id=subject.tenant_id,
        expires_at=claims.exp,
        client_id=client_id,
    )
    audit_service.record_event(
        tenant_id=subject.tenant_id,
        user_id=subject.user_id,
        action="auth:session_established",
        resource_type="session",
        resource_id=subject.user_id,
        decision="allow",
        reason_code="OIDC_SESSION_CREATED",
        correlation_id=correlation_id,
        details={"issuer": claims.iss},
    )
    return rec, subject


@router.get("/config")
def get_auth_config(settings: AppSettings = Depends(get_app_settings)) -> dict[str, Any]:
    return {
        "auth_mode": "oidc_pkce_bff",
        "oidc_issuer_url": settings.oidc_issuer_url,
        "client_id": settings.oidc_client_id,
        "demo_enabled": settings.enable_demo_auth,
    }


@router.get("/login")
def oidc_login(
    request: Request,
    redirect_to: str = Query(default="/"),
    settings: AppSettings = Depends(get_app_settings),
) -> RedirectResponse:
    endpoints = _oidc_endpoints(request, settings)
    safe_redirect = is_safe_redirect_path(redirect_to)
    pending, challenge = _session_store(request).create_pkce_state(redirect_to=safe_redirect)
    callback_uri = f"{settings.backend_public_url}/api/v1/auth/callback"
    params = {
        "response_type": "code",
        "client_id": settings.oidc_client_id,
        "redirect_uri": callback_uri,
        "scope": "openid profile email",
        "state": pending.state,
        "nonce": pending.nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return RedirectResponse(url=f"{endpoints['authorization_endpoint']}?{urlencode(params)}", status_code=302)


@router.get("/callback")
def oidc_callback(
    request: Request,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    settings: AppSettings = Depends(get_app_settings),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> RedirectResponse:
    if error:
        return RedirectResponse(url=f"{settings.frontend_base_url}/login?error={error}", status_code=302)
    if not code or not state:
        raise BadRequestError("Missing OIDC authorization code or state", "OIDC_CALLBACK_INVALID")

    pending = _session_store(request).pop_pkce_state(state)
    if pending is None:
        raise AuthenticationError("Expired or invalid OIDC state", "OIDC_STATE_INVALID")

    endpoints = _oidc_endpoints(request, settings)
    callback_uri = f"{settings.backend_public_url}/api/v1/auth/callback"
    http_client: httpx.Client = request.app.state.oidc_client._client
    resp = http_client.post(
        endpoints["token_endpoint"],
        data={
            "grant_type": "authorization_code",
            "client_id": settings.oidc_client_id,
            "code": code,
            "redirect_uri": callback_uri,
            "code_verifier": pending.code_verifier,
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if resp.status_code != 200:
        raise AuthenticationError("OIDC code exchange failed", "OIDC_TOKEN_EXCHANGE_FAILED")

    rec, _ = _establish_session_from_tokens(
        request,
        resp.json(),
        client_id=settings.oidc_client_id,
        audit_service=audit_service,
        correlation_id=correlation_id,
    )
    redirect_resp = RedirectResponse(url=f"{settings.frontend_base_url}{pending.redirect_to}", status_code=302)
    _set_session_cookies(redirect_resp, rec, settings)
    return redirect_resp


@router.post("/refresh")
def refresh_session(
    request: Request,
    response: Response,
    settings: AppSettings = Depends(get_app_settings),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    rec = _session_store(request).get_session(sid)
    if rec is None or not rec.refresh_token:
        _clear_session_cookies(response)
        raise AuthenticationError("Session cannot be refreshed; please sign in again", "SESSION_EXPIRED")

    csrf_header = request.headers.get(CSRF_HEADER_NAME, "")
    if not hmac.compare_digest(csrf_header, rec.csrf_token):
        raise AuthorizationDeniedError("CSRF validation failed", "CSRF_VALIDATION_FAILED")

    endpoints = _oidc_endpoints(request, settings)
    http_client: httpx.Client = request.app.state.oidc_client._client
    token_resp = http_client.post(
        endpoints["token_endpoint"],
        data={
            "grant_type": "refresh_token",
            "client_id": rec.client_id,
            "refresh_token": rec.refresh_token,
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if token_resp.status_code != 200:
        _session_store(request).delete_session(sid)
        _clear_session_cookies(response)
        raise AuthenticationError("Session refresh rejected by identity provider", "OIDC_REFRESH_FAILED")

    payload = token_resp.json()
    new_access = str(payload.get("access_token") or "")
    claims = request.app.state.jwt_validator.validate_access_token(new_access)
    subject = request.app.state.identity_service.resolve_subject(claims)
    updated = _session_store(request).update_session_tokens(
        rec.session_id,
        access_token=new_access,
        refresh_token=payload.get("refresh_token"),
        id_token=payload.get("id_token"),
        expires_at=claims.exp,
    )
    assert updated is not None
    _set_session_cookies(response, updated, settings)
    audit_service.record_event(
        tenant_id=subject.tenant_id,
        user_id=subject.user_id,
        action="auth:refresh",
        resource_type="session",
        resource_id=subject.user_id,
        decision="allow",
        reason_code="SESSION_REFRESHED",
        correlation_id=correlation_id,
    )
    return {"authenticated": True, "expires_at": updated.expires_at}


@router.post("/logout")
def logout_session(
    request: Request,
    response: Response,
    settings: AppSettings = Depends(get_app_settings),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    rec = _session_store(request).get_session(sid)
    if rec is not None:
        csrf_header = request.headers.get(CSRF_HEADER_NAME, "")
        if csrf_header and not hmac.compare_digest(csrf_header, rec.csrf_token):
            raise AuthorizationDeniedError("CSRF validation failed", "CSRF_VALIDATION_FAILED")
        _session_store(request).delete_session(sid)
        audit_service.record_event(
            tenant_id=rec.tenant_id,
            user_id=rec.user_id,
            action="auth:logout",
            resource_type="session",
            resource_id=rec.user_id,
            decision="allow",
            reason_code="SESSION_LOGGED_OUT",
            correlation_id=correlation_id,
        )

    _clear_session_cookies(response)
    logout_url: str | None = None
    if rec is not None and rec.id_token:
        try:
            endpoints = _oidc_endpoints(request, settings)
            params = {
                "id_token_hint": rec.id_token,
                "post_logout_redirect_uri": f"{settings.frontend_base_url}/login",
            }
            logout_url = f"{endpoints['end_session_endpoint']}?{urlencode(params)}"
        except (httpx.HTTPError, KeyError, RuntimeError, ValueError) as exc:
            logger.debug("OIDC end_session discovery unavailable during logout: %s", type(exc).__name__)
            logout_url = None
    return {"logged_out": True, "logout_url": logout_url}


@router.get("/session")
def get_auth_session(
    request: Request,
    response: Response,
) -> dict[str, Any]:
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    rec = _session_store(request).get_session(sid)
    if rec is None:
        return {"authenticated": False, "user": None, "expires_at": None, "csrf_token": None}

    try:
        claims = request.app.state.jwt_validator.validate_access_token(rec.access_token)
        subject = request.app.state.identity_service.resolve_subject(claims)
    except (AuthenticationError, AuthorizationDeniedError):
        _session_store(request).delete_session(sid)
        _clear_session_cookies(response)
        return {"authenticated": False, "user": None, "expires_at": None, "csrf_token": None}

    return {
        "authenticated": True,
        "expires_at": rec.expires_at,
        "csrf_token": rec.csrf_token,
        "user": {
            "user_id": subject.user_id,
            "tenant_id": subject.tenant_id,
            "department_id": subject.department_id,
            "clearance": subject.clearance,
            "active": subject.active,
            "roles": sorted(subject.roles),
            "projects": sorted(subject.projects),
            "oidc_sub": subject.oidc_sub,
        },
    }


@router.get("/demo-profiles")
def list_demo_profiles(settings: AppSettings = Depends(get_app_settings)) -> dict[str, Any]:
    if not settings.enable_demo_auth:
        raise ResourceNotFoundError("Not found")
    return {"profiles": list(DEMO_PROFILES_CATALOG)}


@router.post("/demo-login")
def demo_login(
    payload: DemoLoginRequest,
    request: Request,
    response: Response,
    settings: AppSettings = Depends(get_app_settings),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    """Development-only synthetic profile sign-in exchanging real Keycloak tokens server-side.

    Strictly disabled when APP_ENV != 'development' or ENABLE_DEMO_AUTH != 'true'.
    Never trusts client roles and never exposes passwords or tokens to browser JS.
    """
    if not settings.enable_demo_auth:
        raise ResourceNotFoundError("Not found")

    allowed_ids = {p["user_id"] for p in DEMO_PROFILES_CATALOG}
    if payload.user_id not in allowed_ids:
        raise BadRequestError("Unsupported synthetic demo profile", "INVALID_DEMO_PROFILE")

    if not DEFAULT_DEMO_CREDS_PATH.exists():
        raise AuthenticationError("Demo credentials store not initialized", "DEMO_CREDS_MISSING")
    creds = json.loads(DEFAULT_DEMO_CREDS_PATH.read_text(encoding="utf-8"))
    kc_pw = creds.get(payload.user_id, {}).get("keycloak_password")
    if not kc_pw:
        raise AuthenticationError("Keycloak demo password not configured for profile", "DEMO_KEYCLOAK_MISSING")

    endpoints = _oidc_endpoints(request, settings)
    http_client: httpx.Client = request.app.state.oidc_client._client
    token_resp = http_client.post(
        endpoints["token_endpoint"],
        data={
            "grant_type": "password",
            "client_id": settings.oidc_demo_client_id,
            "username": payload.user_id,
            "password": kc_pw,
            "scope": "openid profile email",
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if token_resp.status_code != 200:
        raise AuthenticationError("Keycloak demo sign-in failed", "DEMO_OIDC_FAILED")

    rec, subject = _establish_session_from_tokens(
        request,
        token_resp.json(),
        client_id=settings.oidc_demo_client_id,
        audit_service=audit_service,
        correlation_id=correlation_id,
    )
    _set_session_cookies(response, rec, settings)
    return {
        "authenticated": True,
        "expires_at": rec.expires_at,
        "csrf_token": rec.csrf_token,
        "user": {
            "user_id": subject.user_id,
            "tenant_id": subject.tenant_id,
            "department_id": subject.department_id,
            "clearance": subject.clearance,
            "active": subject.active,
            "roles": sorted(subject.roles),
            "projects": sorted(subject.projects),
            "oidc_sub": subject.oidc_sub,
        },
    }
