"""Application settings for the SecureRAG FastAPI service."""
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

from backend.app.database.config import (
    DatabaseSettings,
    _safe_exists,
    load_database_settings,
    resolve_env_path,
)


@dataclass(frozen=True)
class AppSettings:
    """Immutable Phase 3 FastAPI + OIDC + PostgreSQL settings."""

    app_env: str = "development"
    log_level: str = "INFO"
    oidc_issuer_url: str = "http://127.0.0.1:8080/realms/securerag"
    oidc_audience: str = "securerag-api"
    oidc_client_id: str = "securerag-dashboard"
    oidc_demo_client_id: str = "securerag-demo"
    oidc_allowed_algorithms: tuple[str, ...] = ("RS256", "ES256")
    oidc_jwks_cache_ttl_seconds: int = 300
    oidc_clock_leeway_seconds: int = 10
    frontend_base_url: str = "http://127.0.0.1:5173"
    backend_public_url: str = "http://127.0.0.1:8000"
    enable_demo_auth: bool = True
    rate_limit_enabled: bool = True
    conversation_max_history_turns: int = 6
    conversation_max_history_tokens: int = 800
    cors_allowed_origins: tuple[str, ...] = ("http://127.0.0.1:5173", "http://localhost:5173")
    embedding_model_name: str = "BAAI/bge-small-en-v1.5"
    embedding_model_revision: str = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"
    embedding_dimensions: int = 384
    embedding_batch_size: int = 32
    embedding_local_files_only: bool = False
    embedding_external_authorized: bool = False
    reranker_model_name: str = "cross-encoder/ms-marco-MiniLM-L-6-v2"
    reranker_model_revision: str = "233902d25c440f23af6f7d6e94d2946bac0bee0a"
    reranker_batch_size: int = 16
    reranker_local_files_only: bool = True
    llm_model_name: str = "qwen2.5:3b"
    llm_model_digest: str = ""
    llm_base_url: str = "http://127.0.0.1:11434"
    llm_context_window: int = 4096
    llm_max_output_tokens: int = 384
    llm_temperature: float = 0.0
    llm_timeout_seconds: float = 120.0
    llm_external_authorized: bool = False
    database: DatabaseSettings = field(default_factory=DatabaseSettings)
    target_db: str | None = None

    @classmethod
    def load(
        cls,
        env_path: Path | None = None,
        environ: Mapping[str, str] | None = None,
        target_db: str | None = None,
    ) -> "AppSettings":
        env_map = environ if environ is not None else os.environ
        resolved = env_path if env_path is not None else resolve_env_path(env_map)
        file_vals: dict[str, str] = {}
        if _safe_exists(resolved):
            raw = dotenv_values(resolved)
            file_vals = {k: str(v) for k, v in raw.items() if v is not None}

        def get_val(key: str, default: str) -> str:
            if key in env_map and env_map[key] != "":
                return str(env_map[key])
            return file_vals.get(key, default)

        algs = tuple(
            a.strip()
            for a in get_val("OIDC_ALLOWED_ALGORITHMS", "RS256,ES256").split(",")
            if a.strip()
        )
        origins = tuple(
            o.strip()
            for o in get_val(
                "CORS_ALLOWED_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173"
            ).split(",")
            if o.strip()
        )
        db_settings = load_database_settings(env_path=resolved, environ=env_map)
        return cls(
            app_env=get_val("APP_ENV", "development"),
            log_level=get_val("APP_LOG_LEVEL", "INFO"),
            oidc_issuer_url=get_val(
                "OIDC_ISSUER_URL", "http://127.0.0.1:8080/realms/securerag"
            ).rstrip("/"),
            oidc_audience=get_val("OIDC_AUDIENCE", "securerag-api"),
            oidc_client_id=get_val("OIDC_CLIENT_ID", "securerag-dashboard"),
            oidc_demo_client_id=get_val("OIDC_DEMO_CLIENT_ID", "securerag-demo"),
            oidc_allowed_algorithms=algs or ("RS256", "ES256"),
            oidc_jwks_cache_ttl_seconds=int(get_val("OIDC_JWKS_CACHE_TTL_SECONDS", "300")),
            oidc_clock_leeway_seconds=int(get_val("OIDC_CLOCK_LEEWAY_SECONDS", "10")),
            frontend_base_url=get_val("FRONTEND_BASE_URL", "http://127.0.0.1:5173").rstrip("/"),
            backend_public_url=get_val("BACKEND_PUBLIC_URL", "http://127.0.0.1:8000").rstrip("/"),
            enable_demo_auth=(
                get_val("APP_ENV", "development") == "development"
                and get_val("ENABLE_DEMO_AUTH", "true").lower() == "true"
            ),
            rate_limit_enabled=get_val("RATE_LIMIT_ENABLED", "true").lower() == "true",
            conversation_max_history_turns=int(get_val("CONVERSATION_MAX_HISTORY_TURNS", "6")),
            conversation_max_history_tokens=int(get_val("CONVERSATION_MAX_HISTORY_TOKENS", "800")),
            cors_allowed_origins=origins,
            embedding_model_name=get_val("EMBEDDING_MODEL_NAME", "BAAI/bge-small-en-v1.5"),
            embedding_model_revision=get_val("EMBEDDING_MODEL_REVISION", "main"),
            embedding_dimensions=int(get_val("EMBEDDING_DIMENSIONS", "384")),
            embedding_batch_size=int(get_val("EMBEDDING_BATCH_SIZE", "32")),
            embedding_local_files_only=get_val("EMBEDDING_LOCAL_FILES_ONLY", "false").lower() == "true",
            embedding_external_authorized=get_val("EMBEDDING_EXTERNAL_AUTHORIZED", "false").lower() == "true",
            reranker_model_name=get_val("RERANKER_MODEL_NAME", "cross-encoder/ms-marco-MiniLM-L-6-v2"),
            reranker_model_revision=get_val("RERANKER_MODEL_REVISION", "233902d25c440f23af6f7d6e94d2946bac0bee0a"),
            reranker_batch_size=int(get_val("RERANKER_BATCH_SIZE", "16")),
            reranker_local_files_only=get_val("RERANKER_LOCAL_FILES_ONLY", "true").lower() == "true",
            llm_model_name=get_val("LLM_MODEL_NAME", "qwen2.5:3b"),
            llm_model_digest=get_val("LLM_MODEL_DIGEST", ""),
            llm_base_url=get_val("LLM_BASE_URL", "http://127.0.0.1:11434"),
            llm_context_window=int(get_val("LLM_CONTEXT_WINDOW", "4096")),
            llm_max_output_tokens=int(get_val("LLM_MAX_OUTPUT_TOKENS", "384")),
            llm_temperature=float(get_val("LLM_TEMPERATURE", "0.0")),
            llm_timeout_seconds=float(get_val("LLM_TIMEOUT_SECONDS", "120.0")),
            llm_external_authorized=get_val("LLM_EXTERNAL_AUTHORIZED", "false").lower() == "true",
            database=db_settings,
            target_db=target_db or db_settings.db_name,
        )
