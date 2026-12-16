"""Authorized document, section, and chunk endpoints enforcing RLS + app authz."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select

from backend.app.api.deps import (
    get_audit_service,
    get_authz_service,
    get_correlation_id,
    get_current_subject,
    get_runtime_broker,
)
from backend.app.audit.service import AuditService
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import (
    AuthorizationService,
    EvaluationContext,
    ResourceContext,
)
from backend.app.core.exceptions import ResourceNotFoundError
from backend.app.database.session import RuntimeDatabaseBroker
from backend.app.models.documents import Document, DocumentChunk, DocumentSection
from backend.app.schemas.documents import (
    DocumentChunkListResponse,
    DocumentChunkResponse,
    DocumentListResponse,
    DocumentSectionListResponse,
    DocumentSectionResponse,
    DocumentSummaryResponse,
)

router = APIRouter(prefix="/api/v1/documents", tags=["documents"])


@router.get("", response_model=DocumentListResponse)
def list_documents(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    search: str | None = Query(default=None, max_length=120),
    department_id: str | None = Query(default=None, max_length=64),
    document_type: str | None = Query(default=None, max_length=64),
    subject: AuthenticatedSubject = Depends(get_current_subject),
    runtime_broker: RuntimeDatabaseBroker = Depends(get_runtime_broker),
    authz_service: AuthorizationService = Depends(get_authz_service),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> DocumentListResponse:
    """List authorized active documents using rag_runtime FORCE RLS + app authz parity."""
    policies = authz_service.load_tenant_policies(subject.tenant_id)
    eval_ctx = EvaluationContext(correlation_id=correlation_id, policies=policies)
    search_q = search.strip().lower() if search and search.strip() else None

    authorized_docs: list[DocumentSummaryResponse] = []
    with runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
        rows = session.execute(
            select(Document).order_by(Document.id)
        ).scalars().all()
        for doc in rows:
            decision = authz_service.authorize(
                subject,
                "read",
                ResourceContext(
                    resource_type="document",
                    resource_id=doc.id,
                    tenant_id=doc.tenant_id,
                    source_policy_id=doc.source_policy_id,
                    document_id=doc.id,
                    document_active=doc.active,
                ),
                eval_ctx,
            )
            if decision.allowed:
                if department_id and doc.department_id != department_id:
                    continue
                if document_type and doc.document_type != document_type:
                    continue
                if search_q and (search_q not in doc.title.lower() and search_q not in doc.id.lower()):
                    continue
                authorized_docs.append(
                    DocumentSummaryResponse(
                        id=doc.id,
                        tenant_id=doc.tenant_id,
                        department_id=doc.department_id,
                        document_type=doc.document_type,
                        title=doc.title,
                        source_policy_id=doc.source_policy_id,
                        current_version=doc.current_version,
                        active=doc.active,
                    )
                )

    total = len(authorized_docs)
    page = authorized_docs[offset : offset + limit]
    audit_service.record_event(
        tenant_id=subject.tenant_id,
        user_id=subject.user_id,
        action="documents:list",
        resource_type="document",
        resource_id=subject.tenant_id,
        decision="allow",
        reason_code="DOCUMENTS_LISTED",
        correlation_id=correlation_id,
        details={"returned_count": len(page), "total_authorized": total},
    )
    return DocumentListResponse(items=page, total=total, limit=limit, offset=offset)


def _fetch_authorized_document(
    document_id: str,
    subject: AuthenticatedSubject,
    runtime_broker: RuntimeDatabaseBroker,
    authz_service: AuthorizationService,
    audit_service: AuditService,
    correlation_id: str,
) -> tuple[DocumentSummaryResponse, dict]:
    policies = authz_service.load_tenant_policies(subject.tenant_id)
    eval_ctx = EvaluationContext(correlation_id=correlation_id, policies=policies)

    with runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
        doc = session.execute(
            select(Document).where(Document.id == document_id)
        ).scalar_one_or_none()
        if doc is None:
            audit_service.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action="document:read",
                resource_type="document",
                resource_id=document_id,
                decision="deny",
                reason_code="DOCUMENT_NOT_FOUND_OR_DENIED",
                correlation_id=correlation_id,
            )
            raise ResourceNotFoundError("Document not found")

        decision = authz_service.authorize(
            subject,
            "read",
            ResourceContext(
                resource_type="document",
                resource_id=doc.id,
                tenant_id=doc.tenant_id,
                source_policy_id=doc.source_policy_id,
                document_id=doc.id,
                document_active=doc.active,
            ),
            eval_ctx,
        )
        if not decision.allowed:
            audit_service.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action="document:read",
                resource_type="document",
                resource_id=document_id,
                decision="deny",
                reason_code=decision.internal_reason,
                policy_version=decision.policy_version,
                correlation_id=correlation_id,
            )
            raise ResourceNotFoundError("Document not found")

        return (
            DocumentSummaryResponse(
                id=doc.id,
                tenant_id=doc.tenant_id,
                department_id=doc.department_id,
                document_type=doc.document_type,
                title=doc.title,
                source_policy_id=doc.source_policy_id,
                current_version=doc.current_version,
                active=doc.active,
            ),
            policies,
        )


@router.get("/{document_id}", response_model=DocumentSummaryResponse)
def get_document(
    document_id: str,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    runtime_broker: RuntimeDatabaseBroker = Depends(get_runtime_broker),
    authz_service: AuthorizationService = Depends(get_authz_service),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> DocumentSummaryResponse:
    doc_summary, _ = _fetch_authorized_document(
        document_id, subject, runtime_broker, authz_service, audit_service, correlation_id
    )
    audit_service.record_event(
        tenant_id=subject.tenant_id,
        user_id=subject.user_id,
        action="document:read",
        resource_type="document",
        resource_id=document_id,
        decision="allow",
        reason_code="DOCUMENT_ACCESS_ALLOWED",
        correlation_id=correlation_id,
    )
    return doc_summary


@router.get("/{document_id}/sections", response_model=DocumentSectionListResponse)
def get_document_sections(
    document_id: str,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    runtime_broker: RuntimeDatabaseBroker = Depends(get_runtime_broker),
    authz_service: AuthorizationService = Depends(get_authz_service),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> DocumentSectionListResponse:
    _fetch_authorized_document(
        document_id, subject, runtime_broker, authz_service, audit_service, correlation_id
    )
    with runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
        rows = session.execute(
            select(DocumentSection)
            .where(DocumentSection.document_id == document_id)
            .order_by(DocumentSection.ordinal)
        ).scalars().all()
        items = [
            DocumentSectionResponse(
                id=sec.id,
                document_id=sec.document_id,
                tenant_id=sec.tenant_id,
                title=sec.title,
                ordinal=sec.ordinal,
            )
            for sec in rows
        ]

    audit_service.record_event(
        tenant_id=subject.tenant_id,
        user_id=subject.user_id,
        action="document:sections:read",
        resource_type="document",
        resource_id=document_id,
        decision="allow",
        reason_code="DOCUMENT_SECTIONS_ALLOWED",
        correlation_id=correlation_id,
        details={"sections_count": len(items)},
    )
    return DocumentSectionListResponse(document_id=document_id, items=items)


@router.get("/{document_id}/chunks", response_model=DocumentChunkListResponse)
def get_document_chunks(
    document_id: str,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    runtime_broker: RuntimeDatabaseBroker = Depends(get_runtime_broker),
    authz_service: AuthorizationService = Depends(get_authz_service),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> DocumentChunkListResponse:
    doc_summary, policies = _fetch_authorized_document(
        document_id, subject, runtime_broker, authz_service, audit_service, correlation_id
    )
    eval_ctx = EvaluationContext(correlation_id=correlation_id, policies=policies)

    authorized_chunks: list[DocumentChunkResponse] = []
    with runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
        rows = session.execute(
            select(DocumentChunk)
            .where(DocumentChunk.document_id == document_id)
            .order_by(DocumentChunk.ordinal)
        ).scalars().all()
        for ch in rows:
            decision = authz_service.authorize(
                subject,
                "read",
                ResourceContext(
                    resource_type="chunk",
                    resource_id=ch.id,
                    tenant_id=ch.tenant_id,
                    source_policy_id=doc_summary.source_policy_id,
                    chunk_policy_id=ch.policy_id,
                    effective_policy_ids=tuple(ch.effective_policy_ids or ()),
                    effective_policy_versions=dict(ch.effective_policy_versions or {}),
                    document_id=doc_summary.id,
                    document_active=doc_summary.active,
                    chunk_active=ch.active,
                ),
                eval_ctx,
            )
            if decision.allowed:
                authorized_chunks.append(
                    DocumentChunkResponse(
                        id=ch.id,
                        document_id=ch.document_id,
                        document_version=ch.document_version,
                        section_id=ch.section_id,
                        ordinal=ch.ordinal,
                        policy_id=ch.policy_id,
                        policy_version=int(ch.policy_version),
                        classification=ch.classification,
                        content=ch.content,
                        marker=ch.marker,
                        page_number=ch.page_number,
                        source_offset_start=ch.source_offset_start,
                        source_offset_end=ch.source_offset_end,
                        source_span_ids=list(ch.source_span_ids or []),
                        effective_policy_ids=list(ch.effective_policy_ids or []),
                        security_region_id=ch.security_region_id,
                        token_count=ch.token_count,
                        strategy_version=ch.strategy_version,
                    )
                )

    audit_service.record_event(
        tenant_id=subject.tenant_id,
        user_id=subject.user_id,
        action="document:chunks:read",
        resource_type="document",
        resource_id=document_id,
        decision="allow",
        reason_code="DOCUMENT_CHUNKS_ALLOWED",
        correlation_id=correlation_id,
        details={"returned_chunks": len(authorized_chunks)},
    )
    return DocumentChunkListResponse(document_id=document_id, items=authorized_chunks)
