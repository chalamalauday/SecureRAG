"""Native Windows PostgreSQL 19 bootstrap, role setup, and key initialization.

Never prints credentials or secrets. Never deletes existing databases.
"""
import argparse
import getpass
import os
import re
import secrets
from pathlib import Path

import psycopg
from psycopg import sql

from backend.app.database.config import (
    DEFAULT_ENV_PATH,
    DatabaseSettings,
    load_database_settings,
    resolve_env_path,
)

CORE_ROLES = ("rag_owner", "rag_migrator", "rag_ingestor", "rag_runtime", "rag_reader", "rag_admin")


def exclusive_write(path: Path, content: str) -> None:
    """Create a secret file exclusively; refuse to overwrite existing secrets."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def init_env(env_path: Path = DEFAULT_ENV_PATH, admin_password: str = "") -> Path:
    """Generate .env with strong random role passwords and HMAC context secret."""
    lines = [
        "APP_ENV=development",
        "APP_LOG_LEVEL=INFO",
        "POSTGRES_HOST=127.0.0.1",
        "POSTGRES_PORT=5432",
        "POSTGRES_DB=securerag",
        "POSTGRES_TEST_DB=securerag_test",
        "POSTGRES_ADMIN_USER=postgres",
        f"POSTGRES_ADMIN_PASSWORD={admin_password}",
        "POSTGRES_MIGRATOR_USER=rag_migrator",
        f"POSTGRES_MIGRATOR_PASSWORD={secrets.token_urlsafe(32)}",
        "POSTGRES_INGESTOR_USER=rag_ingestor",
        f"POSTGRES_INGESTOR_PASSWORD={secrets.token_urlsafe(32)}",
        "POSTGRES_RUNTIME_USER=rag_runtime",
        f"POSTGRES_RUNTIME_PASSWORD={secrets.token_urlsafe(32)}",
        "POSTGRES_POLICY_ADMIN_USER=rag_admin",
        f"POSTGRES_POLICY_ADMIN_PASSWORD={secrets.token_urlsafe(32)}",
        f"SECURERAG_DB_CONTEXT_SECRET={secrets.token_hex(32)}",
        "SECURERAG_DATASET_SEED=20261209",
        "SECURERAG_REFERENCE_TIME=2026-12-09T00:00:00Z",
    ]
    exclusive_write(env_path, "\n".join(lines) + "\n")
    print(f"Created {env_path.name} with generated role credentials. Keep it private.")
    return env_path


def login_name(user_id: str) -> str:
    """Convert synthetic user ID into a validated PostgreSQL role identifier."""
    if not re.fullmatch(r"[a-z0-9-]+", user_id):
        raise ValueError("unexpected synthetic identity")
    result = "rag_user_" + user_id.replace("-", "_")
    if len(result) > 63:
        raise ValueError("login identifier too long")
    return result


def _admin_connect(settings: DatabaseSettings, dbname: str = "postgres") -> psycopg.Connection:
    password = settings.admin_password or os.environ.get("PGPASSWORD", "")
    if not password:
        password = getpass.getpass(f"Enter PostgreSQL password for {settings.admin_user}: ")
    return psycopg.connect(
        host=settings.host,
        port=settings.port,
        dbname=dbname,
        user=settings.admin_user,
        password=password,
        connect_timeout=5,
    )


def _ensure_role(cur: psycopg.Cursor, role_name: str, *, can_login: bool, inherit: bool, password: str | None = None) -> None:
    cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role_name,))
    exists = cur.fetchone() is not None
    login_kw = sql.SQL("LOGIN") if can_login else sql.SQL("NOLOGIN")
    inherit_kw = sql.SQL("INHERIT") if inherit else sql.SQL("NOINHERIT")
    if not exists:
        if can_login:
            if not password:
                raise ValueError(f"Password required to create login role {role_name}")
            cur.execute(
                sql.SQL(
                    "CREATE ROLE {} {} {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD {}"
                ).format(sql.Identifier(role_name), login_kw, inherit_kw, sql.Literal(password))
            )
        else:
            cur.execute(
                sql.SQL(
                    "CREATE ROLE {} {} {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
                ).format(sql.Identifier(role_name), login_kw, inherit_kw)
            )
    elif can_login and password:
        cur.execute(
            sql.SQL("ALTER ROLE {} WITH PASSWORD {}").format(
                sql.Identifier(role_name), sql.Literal(password)
            )
        )


def _ensure_database(conn: psycopg.Connection, target_db: str) -> None:
    conn.autocommit = True
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (target_db,))
        if cur.fetchone() is None:
            cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(target_db)))
            print(f"Created database '{target_db}'.")
        else:
            print(f"Database '{target_db}' already exists; preserving.")


def bootstrap_databases(settings: DatabaseSettings, targets: tuple[str, ...]) -> None:
    """Create separated roles, databases, and loopback-ready permissions idempotently."""
    with _admin_connect(settings, dbname="postgres") as conn:
        with conn.cursor() as cur:
            _ensure_role(cur, "rag_owner", can_login=False, inherit=False)
            _ensure_role(cur, "rag_reader", can_login=False, inherit=False)
            _ensure_role(
                cur,
                settings.migrator_user,
                can_login=True,
                inherit=True,
                password=settings.migrator_password,
            )
            _ensure_role(
                cur,
                settings.ingestor_user,
                can_login=True,
                inherit=False,
                password=settings.ingestor_password,
            )
            _ensure_role(
                cur,
                settings.runtime_user,
                can_login=True,
                inherit=False,
                password=settings.runtime_password,
            )
            cur.execute(
                sql.SQL("GRANT rag_owner TO {}").format(sql.Identifier(settings.migrator_user))
            )
        conn.commit()
        for target_db in targets:
            _ensure_database(conn, target_db)

    for target_db in targets:
        with _admin_connect(settings, dbname=target_db) as db_conn:
            with db_conn.cursor() as cur:
                cur.execute(sql.SQL("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
                cur.execute(
                    sql.SQL("REVOKE CONNECT, TEMPORARY ON DATABASE {} FROM PUBLIC").format(
                        sql.Identifier(target_db)
                    )
                )
                for login_role in (
                    settings.migrator_user,
                    settings.ingestor_user,
                    settings.runtime_user,
                    "rag_reader",
                ):
                    cur.execute(
                        sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                            sql.Identifier(target_db), sql.Identifier(login_role)
                        )
                    )
                cur.execute(
                    sql.SQL("CREATE SCHEMA IF NOT EXISTS rag AUTHORIZATION rag_owner")
                )
                cur.execute(
                    sql.SQL("CREATE SCHEMA IF NOT EXISTS rag_internal AUTHORIZATION rag_owner")
                )
                cur.execute(
                    sql.SQL(
                        "REVOKE ALL ON SCHEMA rag_internal FROM PUBLIC, rag_migrator, rag_ingestor, rag_runtime, rag_reader"
                    )
                )
            db_conn.commit()
    print("Bootstrapped roles and databases:", ", ".join(targets))


def sync_context_keys(settings: DatabaseSettings, target_db: str) -> None:
    """Initialize app_signing_key (from .env) and DB-only db_seal_key in rag_internal.context_keys."""
    if not settings.context_secret:
        raise ValueError("SECURERAG_DB_CONTEXT_SECRET is missing from environment/.env")
    with _admin_connect(settings, dbname=target_db) as conn:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL ROLE rag_owner")
            cur.execute(
                """
                INSERT INTO rag_internal.context_keys (key_name, key_value)
                VALUES ('app_signing_key', convert_to(%s, 'UTF8'))
                ON CONFLICT (key_name) DO UPDATE
                SET key_value = EXCLUDED.key_value, updated_at = now()
                """,
                (settings.context_secret,),
            )
            db_only_seal_key = secrets.token_bytes(32)
            cur.execute(
                """
                INSERT INTO rag_internal.context_keys (key_name, key_value)
                VALUES ('db_seal_key', %s)
                ON CONFLICT (key_name) DO NOTHING
                """,
                (db_only_seal_key,),
            )
        conn.commit()
    print(f"Synchronized context verification keys in '{target_db}'.")


def install_pgvector_extension(settings: DatabaseSettings, targets: tuple[str, ...]) -> None:
    """Install pgvector extension as admin without granting superuser to migrator or runtime."""
    for target_db in targets:
        with _admin_connect(settings, dbname=target_db) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM pg_available_extensions WHERE name = 'vector'")
                if cur.fetchone() is None:
                    raise RuntimeError(
                        "PostgreSQL does not recognize the 'vector' extension. "
                        "Compile and install official pgvector into C:\\Program Files\\PostgreSQL\\19 first."
                    )
                cur.execute("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public")
                cur.execute("GRANT USAGE ON TYPE public.vector TO rag_owner, rag_ingestor, rag_runtime, rag_reader")
            conn.commit()
        print(f"Verified pgvector extension in '{target_db}'.")


def ensure_env_policy_admin_secret(env_path: Path | None = None) -> DatabaseSettings:
    """Append POSTGRES_POLICY_ADMIN_USER/PASSWORD to existing .env if missing (never overwrites)."""
    target_env = env_path or resolve_env_path()
    if target_env.exists():
        content = target_env.read_text(encoding="utf-8")
        additions: list[str] = []
        if "POSTGRES_POLICY_ADMIN_USER=" not in content:
            additions.append("POSTGRES_POLICY_ADMIN_USER=rag_admin")
        if "POSTGRES_POLICY_ADMIN_PASSWORD=" not in content:
            additions.append(f"POSTGRES_POLICY_ADMIN_PASSWORD={secrets.token_urlsafe(32)}")
        if additions:
            prefix = "" if content.endswith("\n") or content == "" else "\n"
            target_env.write_text(content + prefix + "\n".join(additions) + "\n", encoding="utf-8")
    return load_database_settings(env_path=target_env)


def ensure_policy_admin_role(settings: DatabaseSettings, targets: tuple[str, ...]) -> None:
    """Create and grant least-privilege policy/identity administration role `rag_admin`."""
    if not settings.policy_admin_password:
        raise ValueError("POSTGRES_POLICY_ADMIN_PASSWORD is required for rag_admin role")
    with _admin_connect(settings, dbname="postgres") as conn:
        with conn.cursor() as cur:
            _ensure_role(
                cur,
                settings.policy_admin_user,
                can_login=True,
                inherit=False,
                password=settings.policy_admin_password,
            )
        conn.commit()

    for target_db in targets:
        with _admin_connect(settings, dbname=target_db) as db_conn:
            with db_conn.cursor() as cur:
                cur.execute(
                    sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                        sql.Identifier(target_db), sql.Identifier(settings.policy_admin_user)
                    )
                )
                cur.execute("SET LOCAL ROLE rag_owner")
                cur.execute(
                    sql.SQL("GRANT USAGE ON SCHEMA rag TO {}").format(
                        sql.Identifier(settings.policy_admin_user)
                    )
                )
                cur.execute("SELECT to_regclass('rag.documents') IS NOT NULL")
                reg_row = cur.fetchone()
                if not reg_row or not reg_row[0]:
                    db_conn.commit()
                    continue
                cur.execute(
                    sql.SQL(
                        "REVOKE ALL ON rag.documents, rag.document_versions, rag.document_sections, "
                        "rag.document_chunks, rag.conversations, rag.messages FROM {}"
                    ).format(sql.Identifier(settings.policy_admin_user))
                )
                cur.execute(
                    sql.SQL("GRANT SELECT ON rag.tenants, rag.departments, rag.permissions TO {}").format(
                        sql.Identifier(settings.policy_admin_user)
                    )
                )
                cur.execute(
                    sql.SQL(
                        "GRANT SELECT, INSERT, UPDATE ON rag.users, rag.roles, rag.user_roles, "
                        "rag.user_attributes, rag.policies, rag.policy_versions, "
                        "rag.policy_role_grants, rag.policy_user_grants TO {}"
                    ).format(sql.Identifier(settings.policy_admin_user))
                )
                cur.execute(
                    sql.SQL(
                        "GRANT DELETE ON rag.user_roles, rag.user_attributes, "
                        "rag.policy_role_grants, rag.policy_user_grants TO {}"
                    ).format(sql.Identifier(settings.policy_admin_user))
                )
                cur.execute(
                    sql.SQL("GRANT SELECT, INSERT ON rag.audit_logs TO {}").format(
                        sql.Identifier(settings.policy_admin_user)
                    )
                )
                cur.execute(
                    """
                    DO $$
                    BEGIN
                        IF NOT EXISTS (
                            SELECT 1 FROM pg_policies
                            WHERE schemaname = 'rag' AND tablename = 'audit_logs'
                              AND policyname = 'audit_logs_policy_admin_rls'
                        ) THEN
                            CREATE POLICY audit_logs_policy_admin_rls ON rag.audit_logs
                                FOR ALL TO rag_admin
                                USING (true) WITH CHECK (true);
                        END IF;
                    END;
                    $$;
                    """
                )
            db_conn.commit()
    print(f"Configured policy admin role '{settings.policy_admin_user}' on: {', '.join(targets)}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Native PostgreSQL 19 setup for SecureRAG")
    parser.add_argument(
        "action",
        choices=("init-env", "bootstrap-db", "sync-keys", "install-pgvector", "ensure-policy-admin"),
    )
    parser.add_argument("--include-test-db", action="store_true")
    parser.add_argument("--target-db", default=None)
    args = parser.parse_args()

    if args.action == "init-env":
        init_env()
        return

    settings = ensure_env_policy_admin_secret() if args.action == "ensure-policy-admin" else load_database_settings()
    targets = (args.target_db,) if args.target_db else (
        (settings.db_name, settings.test_db_name) if args.include_test_db else (settings.db_name,)
    )
    if args.action == "bootstrap-db":
        bootstrap_databases(settings, targets)
        if settings.policy_admin_password:
            ensure_policy_admin_role(settings, targets)
    elif args.action == "sync-keys":
        sync_context_keys(settings, args.target_db or settings.db_name)
    elif args.action == "install-pgvector":
        install_pgvector_extension(settings, targets)
    elif args.action == "ensure-policy-admin":
        ensure_policy_admin_role(settings, targets)


if __name__ == "__main__":
    main()
