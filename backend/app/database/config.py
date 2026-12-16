"""Database configuration loader for native PostgreSQL connectivity."""
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

from backend.app.core.config import REPO_ROOT


def _safe_exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False


def resolve_env_path(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve .env path, preferring explicit SECURERAG_ENV_FILE or non-OneDrive LocalAppData."""
    env_map = environ if environ is not None else os.environ
    explicit = env_map.get("SECURERAG_ENV_FILE")
    if explicit:
        return Path(explicit)
    local_app = env_map.get("LOCALAPPDATA")
    if local_app:
        candidate = Path(local_app) / "SecureRag" / ".env"
        if _safe_exists(candidate):
            return candidate
    return REPO_ROOT / ".env"


def resolve_demo_creds_path(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve local synthetic reader credentials path outside OneDrive when possible."""
    env_map = environ if environ is not None else os.environ
    explicit = env_map.get("SECURERAG_DEMO_CREDS_FILE")
    if explicit:
        return Path(explicit)
    local_app = env_map.get("LOCALAPPDATA")
    if local_app:
        app_dir = Path(local_app) / "SecureRag"
        if _safe_exists(app_dir / ".demo-credentials.json") or _safe_exists(app_dir / ".env"):
            return app_dir / ".demo-credentials.json"
    return REPO_ROOT / ".demo-credentials.json"


DEFAULT_ENV_PATH = resolve_env_path()
DEFAULT_DEMO_CREDS_PATH = resolve_demo_creds_path()


@dataclass(frozen=True)
class DatabaseSettings:
    """Strongly typed PostgreSQL connection settings (never logs secrets)."""

    host: str = "127.0.0.1"
    port: int = 5432
    db_name: str = "securerag"
    test_db_name: str = "securerag_test"
    admin_user: str = "postgres"
    admin_password: str = field(default="", repr=False)
    migrator_user: str = "rag_migrator"
    migrator_password: str = field(default="", repr=False)
    ingestor_user: str = "rag_ingestor"
    ingestor_password: str = field(default="", repr=False)
    runtime_user: str = "rag_runtime"
    runtime_password: str = field(default="", repr=False)
    policy_admin_user: str = "rag_admin"
    policy_admin_password: str = field(default="", repr=False)
    context_secret: str = field(default="", repr=False)

    def dsn(self, role: str = "runtime", database: str | None = None) -> str:
        """Build a psycopg / SQLAlchemy connection URI for the requested role."""
        target_db = database or self.db_name
        user, password = self.credentials_for(role)
        if not password:
            raise ValueError(f"Missing password in environment/.env for database role '{role}'")
        from urllib.parse import quote_plus

        return (
            f"postgresql+psycopg://{quote_plus(user)}:{quote_plus(password)}"
            f"@{self.host}:{self.port}/{target_db}"
        )

    def psycopg_kwargs(self, role: str = "runtime", database: str | None = None) -> dict[str, Any]:
        """Return safe keyword arguments for direct psycopg.connect calls."""
        target_db = database or self.db_name
        user, password = self.credentials_for(role)
        if not password:
            raise ValueError(f"Missing password in environment/.env for database role '{role}'")
        return {
            "host": self.host,
            "port": self.port,
            "dbname": target_db,
            "user": user,
            "password": password,
            "connect_timeout": 5,
        }

    def credentials_for(self, role: str) -> tuple[str, str]:
        mapping = {
            "admin": (self.admin_user, self.admin_password),
            "migrator": (self.migrator_user, self.migrator_password),
            "ingestor": (self.ingestor_user, self.ingestor_password),
            "runtime": (self.runtime_user, self.runtime_password),
            "policy_admin": (self.policy_admin_user, self.policy_admin_password),
        }
        if role not in mapping:
            raise ValueError(f"Unknown database role profile: {role}")
        return mapping[role]


def load_database_settings(
    env_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> DatabaseSettings:
    """Load database settings from .env and process environment overrides."""
    env_map = environ if environ is not None else os.environ
    resolved_path = env_path if env_path is not None else resolve_env_path(env_map)
    file_vals: dict[str, str] = {}
    if resolved_path.exists():
        raw = dotenv_values(resolved_path)
        file_vals = {k: str(v) for k, v in raw.items() if v is not None}

    def get_val(key: str, default: str = "") -> str:
        if key in env_map and env_map[key] != "":
            return str(env_map[key])
        return file_vals.get(key, default)

    return DatabaseSettings(
        host=get_val("POSTGRES_HOST", "127.0.0.1"),
        port=int(get_val("POSTGRES_PORT", "5432")),
        db_name=get_val("POSTGRES_DB", "securerag"),
        test_db_name=get_val("POSTGRES_TEST_DB", "securerag_test"),
        admin_user=get_val("POSTGRES_ADMIN_USER", "postgres"),
        admin_password=get_val("POSTGRES_ADMIN_PASSWORD", ""),
        migrator_user=get_val("POSTGRES_MIGRATOR_USER", "rag_migrator"),
        migrator_password=get_val("POSTGRES_MIGRATOR_PASSWORD", ""),
        ingestor_user=get_val("POSTGRES_INGESTOR_USER", "rag_ingestor"),
        ingestor_password=get_val("POSTGRES_INGESTOR_PASSWORD", ""),
        runtime_user=get_val("POSTGRES_RUNTIME_USER", "rag_runtime"),
        runtime_password=get_val("POSTGRES_RUNTIME_PASSWORD", ""),
        policy_admin_user=get_val("POSTGRES_POLICY_ADMIN_USER", "rag_admin"),
        policy_admin_password=get_val("POSTGRES_POLICY_ADMIN_PASSWORD", ""),
        context_secret=get_val("SECURERAG_DB_CONTEXT_SECRET", ""),
    )
