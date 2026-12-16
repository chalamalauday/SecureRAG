"""Phase 4 FastAPI routes for secure document upload, re-ingestion, and ingestion job tracking."""
import json
from typing import Any

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile, status
from fastapi.responses import JSONResponse

from backend.app.api.deps import get_correlation_id, get_current_subject, get_ingestion_service
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.chunking.models import ChunkingConfig
from backend.app.core.exceptions import BadRequestError
from backend.app.ingestion.security_boundary import TrustedIngestionMetadata
from backend.app.ingestion.service import SecureIngestionService
from backend.app.schemas.ingestion import (
    DocumentUploadResponse,
    IngestionJobListResponse,
    IngestionJobResponse,
    ReingestRequest,
)

router = APIRouter(prefix="/api/v1", tags=["ingestion"])


def _parse_json_mapping(raw: str | None, field_name: str) -> dict[str, str]:
    if not raw or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BadRequestError(f"Invalid JSON in {field_name}", "INVALID_METADATA_JSON") from exc
    if not isinstance(parsed, dict):
        raise BadRequestError(f"{field_name} must be a JSON object", "INVALID_METADATA_JSON")
    return {str(k): str(v) for k, v in parsed.items()}


@router.post(
    "/documents/upload",
    response_model=DocumentUploadResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_document(
    file: UploadFile = File(...),
    document_id: str = Form(...),
    department_id: str = Form(...),
    document_type: str = Form(default="policy"),
    source_policy_id: str = Form(...),
    section_policies_json: str | None = Form(default=None),
    span_policies_json: str | None = Form(default=None),
    max_chunk_tokens: int = Form(default=512, ge=32, le=2048),
    target_chunk_tokens: int = Form(default=384, ge=16, le=2048),
    min_chunk_tokens: int = Form(default=64, ge=8, le=1024),
    overlap_tokens: int = Form(default=64, ge=0, le=256),
    subject: AuthenticatedSubject = Depends(get_current_subject),
    ingestion_service: SecureIngestionService = Depends(get_ingestion_service),
    correlation_id: str = Depends(get_correlation_id),
) -> Any:
    payload = await file.read()
    section_policies = _parse_json_mapping(section_policies_json, "section_policies_json")
    span_policies = _parse_json_mapping(span_policies_json, "span_policies_json")
    try:
        chunk_cfg = ChunkingConfig(
            target_chunk_tokens=target_chunk_tokens,
            max_chunk_tokens=max_chunk_tokens,
            min_chunk_tokens=min_chunk_tokens,
            overlap_tokens=overlap_tokens,
        )
    except ValueError as exc:
        raise BadRequestError(str(exc), "INVALID_CHUNKING_CONFIG") from exc

    metadata = TrustedIngestionMetadata(
        tenant_id=subject.tenant_id,
        document_id=document_id,
        department_id=department_id,
        document_type=document_type,
        source_policy_id=source_policy_id,
        section_policies=section_policies,
        span_policies=span_policies,
    )
    result = ingestion_service.ingest_upload(
        subject,
        filename=file.filename or "upload.bin",
        content_type=file.content_type,
        payload=payload,
        metadata=metadata,
        chunk_config=chunk_cfg,
        correlation_id=correlation_id,
    )
    if result["status"] in {"failed", "quarantined"}:
        code = status.HTTP_422_UNPROCESSABLE_ENTITY if result["status"] == "quarantined" else status.HTTP_400_BAD_REQUEST
        return JSONResponse(status_code=code, content=DocumentUploadResponse(**result).model_dump())
    return DocumentUploadResponse(**result)


@router.post(
    "/documents/{document_id}/reingest",
    response_model=DocumentUploadResponse,
)
def reingest_document(
    document_id: str,
    payload: ReingestRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    ingestion_service: SecureIngestionService = Depends(get_ingestion_service),
    correlation_id: str = Depends(get_correlation_id),
) -> Any:
    try:
        chunk_cfg = ChunkingConfig(
            target_chunk_tokens=payload.target_chunk_tokens,
            max_chunk_tokens=payload.max_chunk_tokens,
            min_chunk_tokens=payload.min_chunk_tokens,
            overlap_tokens=payload.overlap_tokens,
        )
    except ValueError as exc:
        raise BadRequestError(str(exc), "INVALID_CHUNKING_CONFIG") from exc

    result = ingestion_service.reingest_document(
        subject,
        document_id=document_id,
        chunk_config=chunk_cfg,
        correlation_id=correlation_id,
    )
    if result["status"] in {"failed", "quarantined"}:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=DocumentUploadResponse(**result).model_dump(),
        )
    return DocumentUploadResponse(**result)


@router.get("/ingestion/jobs", response_model=IngestionJobListResponse)
def list_ingestion_jobs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    subject: AuthenticatedSubject = Depends(get_current_subject),
    ingestion_service: SecureIngestionService = Depends(get_ingestion_service),
    correlation_id: str = Depends(get_correlation_id),
) -> IngestionJobListResponse:
    rows = ingestion_service.list_jobs(
        subject, limit=limit, offset=offset, correlation_id=correlation_id
    )
    return IngestionJobListResponse(
        items=[IngestionJobResponse(**row) for row in rows],
        limit=limit,
        offset=offset,
    )


@router.get("/ingestion/jobs/{job_id}", response_model=IngestionJobResponse)
def get_ingestion_job(
    job_id: str,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    ingestion_service: SecureIngestionService = Depends(get_ingestion_service),
    correlation_id: str = Depends(get_correlation_id),
) -> IngestionJobResponse:
    row = ingestion_service.get_job(subject, job_id, correlation_id=correlation_id)
    return IngestionJobResponse(**row)
