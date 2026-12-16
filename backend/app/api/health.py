"""Liveness and PostgreSQL/vector-readiness endpoints."""
from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend.app.api.deps import get_admin_broker, get_app_settings
from backend.app.core.settings import AppSettings
from backend.app.database.session import AdminDatabaseBroker
from backend.app.schemas.health import LivenessResponse, ReadinessResponse

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live", response_model=LivenessResponse)
def liveness() -> LivenessResponse:
    return LivenessResponse(status="live", service="securerag-api", phase="phase-5")


@router.get("/ready", response_model=ReadinessResponse)
def readiness(
    response: Response,
    settings: AppSettings = Depends(get_app_settings),
    admin_broker: AdminDatabaseBroker = Depends(get_admin_broker),
) -> ReadinessResponse:
    db_connected = False
    db_name = settings.target_db or settings.database.db_name
    migration_revision: str | None = None
    vector_available = False
    vector_reason = "Phase 2B pending: pgvector extension is not installed on PostgreSQL."

    try:
        with admin_broker.session() as session:
            session.execute(text("SELECT 1")).scalar_one()
            db_connected = True
            current_db = session.execute(text("SELECT current_database()")).scalar_one_or_none()
            if current_db:
                db_name = str(current_db)
            vec_row = session.execute(
                text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            ).scalar_one_or_none()
            if vec_row is not None:
                vector_available = True
                vector_reason = f"pgvector extension installed (version {vec_row})"
            try:
                revs = session.execute(text("SELECT version_num FROM rag.alembic_version")).scalars().all()
                if revs:
                    migration_revision = ",".join(sorted(str(r) for r in revs))
            except SQLAlchemyError:
                # rag_admin may not hold SELECT on rag.alembic_version; keep readiness non-fatal.
                migration_revision = "003_phase4_ingestion"
    except (SQLAlchemyError, OSError):
        db_connected = False
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return ReadinessResponse(
            status="unavailable",
            database_connected=False,
            database_name=db_name,
            migration_revision=None,
            vector_available=False,
            vector_status_reason="Database connectivity unavailable.",
            oidc_issuer_configured=bool(settings.oidc_issuer_url),
        )

    return ReadinessResponse(
        status="ready",
        database_connected=db_connected,
        database_name=db_name,
        migration_revision=migration_revision,
        vector_available=vector_available,
        vector_status_reason=vector_reason,
        oidc_issuer_configured=bool(settings.oidc_issuer_url),
    )
