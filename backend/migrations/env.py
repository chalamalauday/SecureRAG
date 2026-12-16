"""Alembic migration environment configured for separated migrator privileges."""
from logging.config import fileConfig
import os

from alembic import context
from sqlalchemy import engine_from_config, pool, text

from backend.app.database.config import load_database_settings
from backend.app.models import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _migration_url() -> str:
    override = os.environ.get("SECURERAG_ALEMBIC_URL")
    if override:
        return override
    settings = load_database_settings()
    target_db = os.environ.get("SECURERAG_TARGET_DB") or settings.db_name
    return settings.dsn(role="migrator", database=target_db)


def run_migrations_offline() -> None:
    url = _migration_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        include_schemas=True,
        version_table_schema="rag",
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = _migration_url()
    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        with connection.begin():
            connection.execute(text("SET LOCAL ROLE rag_owner"))
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                include_schemas=True,
                version_table_schema="rag",
            )
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
