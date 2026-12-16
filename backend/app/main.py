"""FastAPI application entrypoint for SecureRAG Phase 3 (OIDC + Authz + RLS)."""
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.router import api_router
from backend.app.audit.service import AuditService
from backend.app.auth.identity import IdentityResolutionService
from backend.app.auth.oidc import JWTValidator, OIDCProviderClient
from backend.app.auth.session import AuthSessionStore
from backend.app.authorization.engine import AuthorizationService
from backend.app.conversations.service import ConversationService
from backend.app.core.exceptions import register_exception_handlers
from backend.app.core.logging import CORRELATION_ID_CTX, configure_logging
from backend.app.core.security_middleware import (
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiterMiddleware,
)
from backend.app.core.settings import AppSettings
from backend.app.database.session import (
    AdminDatabaseBroker,
    IngestorDatabaseBroker,
    RuntimeDatabaseBroker,
)
from backend.app.embeddings.provider import (
    EmbeddingConfig,
    EmbeddingProvider,
    SentenceTransformerEmbeddingProvider,
)
from backend.app.embeddings.service import EmbeddingIndexingService
from backend.app.generation.answer_generator import GroundedAnswerGenerator
from backend.app.generation.citation_validator import CitationValidator
from backend.app.generation.context_builder import PermissionAwareContextBuilder
from backend.app.generation.prompt_builder import PromptBuilder
from backend.app.generation.service import SecureRAGGenerationService
from backend.app.ingestion.service import SecureIngestionService
from backend.app.llm.provider import LLMConfig, LLMProvider, OllamaLLMProvider
from backend.app.policies.service import PolicyAdminService
from backend.app.retrieval.fusion import ReciprocalRankFusion
from backend.app.retrieval.hybrid_service import HybridRetrievalService
from backend.app.retrieval.reranker import CrossEncoderConfig, CrossEncoderReranker
from backend.app.retrieval.strict_lexical import StrictLexicalRetriever
from backend.app.retrieval.strict_retriever import StrictVectorRetriever


def create_app(
    settings: AppSettings | None = None,
    *,
    oidc_client: OIDCProviderClient | None = None,
    embedding_provider: EmbeddingProvider | None = None,
    cross_encoder_reranker: CrossEncoderReranker | None = None,
    llm_provider: LLMProvider | None = None,
) -> FastAPI:
    """Build configured FastAPI instance cleanly isolated from Phase 2B pgvector."""
    resolved_settings = settings or AppSettings.load()
    logger = configure_logging(resolved_settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        target_db = resolved_settings.target_db
        runtime_broker = RuntimeDatabaseBroker(resolved_settings.database, database=target_db)
        admin_broker = AdminDatabaseBroker(resolved_settings.database, database=target_db)
        ingestor_broker = IngestorDatabaseBroker(resolved_settings.database, database=target_db)
        provider_client = oidc_client or OIDCProviderClient(
            resolved_settings.oidc_issuer_url,
            cache_ttl_seconds=resolved_settings.oidc_jwks_cache_ttl_seconds,
        )
        jwt_validator = JWTValidator(resolved_settings, provider_client)
        identity_service = IdentityResolutionService(admin_broker)
        authz_service = AuthorizationService(admin_broker)
        audit_service = AuditService(admin_broker)
        policy_admin_service = PolicyAdminService(admin_broker, authz_service, audit_service)
        ingestion_service = SecureIngestionService(
            admin_broker=admin_broker,
            ingestor_broker=ingestor_broker,
            runtime_broker=runtime_broker,
            authz_service=authz_service,
            audit_service=audit_service,
        )
        resolved_emb_provider = embedding_provider or SentenceTransformerEmbeddingProvider(
            EmbeddingConfig(
                model_name=resolved_settings.embedding_model_name,
                model_revision=resolved_settings.embedding_model_revision,
                expected_dimensions=resolved_settings.embedding_dimensions,
                batch_size=resolved_settings.embedding_batch_size,
                local_files_only=resolved_settings.embedding_local_files_only,
                external_provider_authorized=resolved_settings.embedding_external_authorized,
            )
        )
        embedding_indexing_service = EmbeddingIndexingService(
            db_settings=resolved_settings.database,
            database=target_db,
            ingestor_broker=ingestor_broker,
            provider=resolved_emb_provider,
        )
        strict_retriever = StrictVectorRetriever(
            runtime_broker=runtime_broker,
            authz_service=authz_service,
            embedding_provider=resolved_emb_provider,
        )
        strict_lexical_retriever = StrictLexicalRetriever(
            runtime_broker=runtime_broker,
            authz_service=authz_service,
        )
        resolved_reranker = cross_encoder_reranker or CrossEncoderReranker(
            CrossEncoderConfig(
                model_name=resolved_settings.reranker_model_name,
                model_revision=resolved_settings.reranker_model_revision,
                batch_size=resolved_settings.reranker_batch_size,
                local_files_only=resolved_settings.reranker_local_files_only,
                external_provider_authorized=resolved_settings.embedding_external_authorized,
            )
        )
        hybrid_retrieval_service = HybridRetrievalService(
            dense_retriever=strict_retriever,
            lexical_retriever=strict_lexical_retriever,
            authz_service=authz_service,
            fusion=ReciprocalRankFusion(k=60),
            reranker=resolved_reranker,
        )
        resolved_llm_provider = llm_provider or OllamaLLMProvider(
            LLMConfig(
                model_name=resolved_settings.llm_model_name,
                model_digest=resolved_settings.llm_model_digest,
                base_url=resolved_settings.llm_base_url,
                context_window_tokens=resolved_settings.llm_context_window,
                max_output_tokens=resolved_settings.llm_max_output_tokens,
                temperature=resolved_settings.llm_temperature,
                timeout_seconds=resolved_settings.llm_timeout_seconds,
                external_provider_authorized=resolved_settings.llm_external_authorized,
            )
        )
        context_builder = PermissionAwareContextBuilder(
            authz_service=authz_service,
            runtime_broker=runtime_broker,
            token_counter=resolved_llm_provider.count_tokens,
            max_context_tokens=resolved_settings.llm_context_window,
            reserved_output_tokens=resolved_settings.llm_max_output_tokens,
        )
        generation_service = SecureRAGGenerationService(
            hybrid_service=hybrid_retrieval_service,
            authz_service=authz_service,
            context_builder=context_builder,
            prompt_builder=PromptBuilder(),
            answer_generator=GroundedAnswerGenerator(resolved_llm_provider),
            citation_validator=CitationValidator(authz_service),
            identity_service=identity_service,
            runtime_broker=runtime_broker,
        )
        conversation_service = ConversationService(
            runtime_broker=runtime_broker,
            authz_service=authz_service,
            audit_service=audit_service,
            generation_service=generation_service,
            max_history_turns=resolved_settings.conversation_max_history_turns,
            max_history_tokens=resolved_settings.conversation_max_history_tokens,
        )
        auth_session_store = AuthSessionStore()

        app.state.settings = resolved_settings
        app.state.runtime_broker = runtime_broker
        app.state.admin_broker = admin_broker
        app.state.ingestor_broker = ingestor_broker
        app.state.oidc_client = provider_client
        app.state.jwt_validator = jwt_validator
        app.state.identity_service = identity_service
        app.state.authz_service = authz_service
        app.state.audit_service = audit_service
        app.state.policy_admin_service = policy_admin_service
        app.state.ingestion_service = ingestion_service
        app.state.embedding_provider = resolved_emb_provider
        app.state.embedding_indexing_service = embedding_indexing_service
        app.state.strict_retriever = strict_retriever
        app.state.strict_lexical_retriever = strict_lexical_retriever
        app.state.hybrid_retrieval_service = hybrid_retrieval_service
        app.state.llm_provider = resolved_llm_provider
        app.state.generation_service = generation_service
        app.state.conversation_service = conversation_service
        app.state.auth_session_store = auth_session_store

        logger.info("SecureRAG API started", extra={"app_env": resolved_settings.app_env})
        try:
            yield
        finally:
            if oidc_client is None:
                provider_client.close()
            if llm_provider is None and hasattr(resolved_llm_provider, "close"):
                resolved_llm_provider.close()
            runtime_broker.dispose()
            admin_broker.dispose()
            ingestor_broker.dispose()
            logger.info("SecureRAG API stopped")

    app = FastAPI(
        title="SecureRAG API",
        version="0.8.0-phase8",
        description="Permission-Aware Retrieval-Augmented Generation API (OIDC PKCE, RBAC/ABAC/ACL, Forced RLS, Grounded Generation & Conversations)",
        lifespan=lifespan,
    )

    app.add_middleware(
        SlidingWindowRateLimiterMiddleware,
        enabled=resolved_settings.rate_limit_enabled,
    )
    app.add_middleware(RequestSizeLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)

    if resolved_settings.cors_allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=resolved_settings.cors_allowed_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-Correlation-ID", "X-CSRF-Token"],
        )

    @app.middleware("http")
    async def correlation_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        corr_id = request.headers.get("X-Correlation-ID") or str(uuid.uuid4())
        request.state.correlation_id = corr_id
        token = CORRELATION_ID_CTX.set(corr_id)
        try:
            response = await call_next(request)
            response.headers["X-Correlation-ID"] = corr_id
            logger.info(
                "HTTP request handled",
                extra={"method": request.method, "path": request.url.path, "status_code": response.status_code},
            )
            return response
        finally:
            CORRELATION_ID_CTX.reset(token)

    register_exception_handlers(app)
    app.include_router(api_router)
    return app


app = create_app()
