"""SQLAlchemy 2.x pooled session management with cryptographically verified DB identity."""
import hashlib
import hmac
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.database.config import DatabaseSettings, load_database_settings


def sign_trusted_context(
    tenant_id: str,
    user_id: str,
    context_secret: str,
    issued_at: datetime | None = None,
    nonce: str | None = None,
) -> tuple[str, str, str]:
    """Create (issued_at_iso, nonce, hex_hmac_signature) for rag.set_trusted_context."""
    if not context_secret:
        raise ValueError("SECURERAG_DB_CONTEXT_SECRET is required to sign trusted DB context")
    ts = (issued_at or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    ts_iso = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce_val = nonce or secrets.token_hex(16)
    payload = f"{tenant_id}|{user_id}|{ts_iso}|{nonce_val}".encode()
    sig = hmac.new(context_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return ts_iso, nonce_val, sig


def sign_ingestor_context(
    tenant_id: str,
    context_secret: str,
    issued_at: datetime | None = None,
    nonce: str | None = None,
) -> tuple[str, str, str]:
    """Create (issued_at_iso, nonce, hex_hmac_signature) for rag.set_ingestor_tenant_context."""
    if not context_secret:
        raise ValueError("SECURERAG_DB_CONTEXT_SECRET is required to sign ingestor tenant context")
    ts = (issued_at or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    ts_iso = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce_val = nonce or secrets.token_hex(16)
    payload = f"ingestor|{tenant_id}|{ts_iso}|{nonce_val}".encode()
    sig = hmac.new(context_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return ts_iso, nonce_val, sig


def create_runtime_engine(
    settings: DatabaseSettings | None = None,
    database: str | None = None,
    pool_size: int = 5,
    max_overflow: int = 5,
) -> Engine:
    """Create a SQLAlchemy engine for `rag_runtime` with strict pool reset hygiene."""
    cfg = settings or load_database_settings()
    engine = create_engine(
        cfg.dsn(role="runtime", database=database),
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_pre_ping=True,
        pool_reset_on_return="rollback",
    )

    @event.listens_for(engine, "checkin")
    def _reset_session_on_checkin(dbapi_connection: Any, _connection_record: Any) -> None:
        # Ensure pooled connections never carry residual session/transaction state
        # and leave psycopg3 in IDLE state (never INTRANS).
        if dbapi_connection is None or getattr(dbapi_connection, "closed", False):
            return
        dbapi_connection.rollback()
        with dbapi_connection.cursor() as cur:
            cur.execute("RESET ALL")
        dbapi_connection.commit()

    return engine


class RuntimeDatabaseBroker:
    """Issues transaction-scoped SQLAlchemy sessions bound to verified user identity."""

    def __init__(self, settings: DatabaseSettings | None = None, database: str | None = None) -> None:
        self.settings = settings or load_database_settings()
        self.engine = create_runtime_engine(self.settings, database=database)
        self._session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

    @contextmanager
    def session_for_user(self, tenant_id: str, user_id: str) -> Iterator[Session]:
        """Open a transaction-scoped session with cryptographically verified identity context."""
        ts_iso, nonce, sig = sign_trusted_context(
            tenant_id=tenant_id,
            user_id=user_id,
            context_secret=self.settings.context_secret,
        )
        with self._session_factory() as session, session.begin():
            session.execute(
                text(
                    "SELECT rag.set_trusted_context("
                    ":tenant_id, :user_id, CAST(:issued_at AS timestamptz), :nonce, :sig)"
                ),
                {
                    "tenant_id": tenant_id,
                    "user_id": user_id,
                    "issued_at": ts_iso,
                    "nonce": nonce,
                    "sig": sig,
                },
            )
            yield session

    @contextmanager
    def unauthenticated_session(self) -> Iterator[Session]:
        """Open a `rag_runtime` session WITHOUT trusted context (for default-deny tests)."""
        with self._session_factory() as session, session.begin():
            yield session

    def dispose(self) -> None:
        self.engine.dispose()


class AdminDatabaseBroker:
    """Issues transactions for the separated `rag_admin` role (identity resolution & policy admin).

    Never grants superuser, BYPASSRLS, or access to document_chunks / rag_internal.
    """

    def __init__(self, settings: DatabaseSettings | None = None, database: str | None = None) -> None:
        self.settings = settings or load_database_settings()
        self.engine = create_engine(
            self.settings.dsn(role="policy_admin", database=database),
            pool_size=3,
            max_overflow=3,
            pool_pre_ping=True,
            pool_reset_on_return="rollback",
        )
        self._session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

    @contextmanager
    def session(self) -> Iterator[Session]:
        with self._session_factory() as session, session.begin():
            yield session

    def dispose(self) -> None:
        self.engine.dispose()


class IngestorDatabaseBroker:
    """Issues transactions strictly under `rag_ingestor` with HMAC-sealed tenant isolation."""

    def __init__(self, settings: DatabaseSettings | None = None, database: str | None = None) -> None:
        self.settings = settings or load_database_settings()
        self.engine = create_engine(
            self.settings.dsn(role="ingestor", database=database),
            pool_size=3,
            max_overflow=3,
            pool_pre_ping=True,
            pool_reset_on_return="rollback",
        )

        @event.listens_for(self.engine, "checkin")
        def _reset_ingestor_on_checkin(dbapi_connection: Any, _connection_record: Any) -> None:
            if dbapi_connection is None or getattr(dbapi_connection, "closed", False):
                return
            dbapi_connection.rollback()
            with dbapi_connection.cursor() as cur:
                cur.execute("RESET ALL")
            dbapi_connection.commit()

        self._session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

    @contextmanager
    def session_for_tenant(self, tenant_id: str) -> Iterator[Session]:
        """Open a transaction-scoped rag_ingestor session sealed to a single verified tenant."""
        ts_iso, nonce, sig = sign_ingestor_context(
            tenant_id=tenant_id,
            context_secret=self.settings.context_secret,
        )
        with self._session_factory() as session, session.begin():
            session.execute(
                text(
                    "SELECT rag.set_ingestor_tenant_context("
                    ":tenant_id, CAST(:issued_at AS timestamptz), :nonce, :sig)"
                ),
                {
                    "tenant_id": tenant_id,
                    "issued_at": ts_iso,
                    "nonce": nonce,
                    "sig": sig,
                },
            )
            yield session

    @contextmanager
    def unauthenticated_session(self) -> Iterator[Session]:
        """Open a `rag_ingestor` session WITHOUT tenant context (must fail closed under RLS)."""
        with self._session_factory() as session, session.begin():
            yield session

    @contextmanager
    def session(self) -> Iterator[Session]:
        with self._session_factory() as session, session.begin():
            yield session

    def dispose(self) -> None:
        self.engine.dispose()
