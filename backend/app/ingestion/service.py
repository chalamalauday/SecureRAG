"""Transactional Phase 4 secure document ingestion orchestration service."""
import re
import uuid
from typing import Any

from sqlalchemy import desc, func, select, text, update

from backend.app.audit.service import AuditService
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import (
    AuthorizationService,
    EvaluationContext,
    ResourceContext,
)
from backend.app.chunking.models import ChunkingConfig, GeneratedChunk, SemanticSplitterInterface
from backend.app.chunking.permission_aware import PermissionAwareSemanticChunker
from backend.app.core.exceptions import (
    AuthorizationDeniedError,
    BadRequestError,
    ResourceNotFoundError,
)
from backend.app.database.session import (
    AdminDatabaseBroker,
    IngestorDatabaseBroker,
    RuntimeDatabaseBroker,
)
from backend.app.ingestion.models import (
    IngestionQuarantineError,
    IngestionValidationError,
    ParsedBlock,
    ParsedDocument,
)
from backend.app.ingestion.parsers import parse_document
from backend.app.ingestion.security_boundary import (
    SecurityBoundaryDetector,
    TrustedIngestionMetadata,
)
from backend.app.ingestion.validator import UploadValidationConfig, ValidatedUpload, validate_upload
from backend.app.models.documents import (
    Document,
    DocumentChunk,
    DocumentSection,
    DocumentVersion,
    IngestionJob,
)
from backend.app.models.identity import Department

_DOC_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,95}$")


class SecureIngestionService:
    """Orchestrates fail-closed validation, parsing, boundary detection, chunking, and rag_ingestor writes."""

    def __init__(
        self,
        *,
        admin_broker: AdminDatabaseBroker,
        ingestor_broker: IngestorDatabaseBroker,
        runtime_broker: RuntimeDatabaseBroker,
        authz_service: AuthorizationService,
        audit_service: AuditService,
        validation_config: UploadValidationConfig | None = None,
        splitter: SemanticSplitterInterface | None = None,
        cache_invalidators: list[Any] | None = None,
    ) -> None:
        self._admin_broker = admin_broker
        self._ingestor_broker = ingestor_broker
        self._runtime_broker = runtime_broker
        self._authz = authz_service
        self._audit = audit_service
        self._validation_config = validation_config or UploadValidationConfig()
        self._boundary_detector = SecurityBoundaryDetector()
        self._splitter = splitter
        self._cache_invalidators = list(cache_invalidators or [])
        if (
            splitter is not None
            and callable(getattr(splitter, "invalidate_cache", None))
            and splitter not in self._cache_invalidators
        ):
            self._cache_invalidators.append(splitter)

    def _invalidate_doc_caches(self, tenant_id: str, document_id: str) -> None:
        for target in self._cache_invalidators:
            inv = getattr(target, "invalidate_cache", None)
            if callable(inv):
                inv(tenant_id=tenant_id, document_id=document_id)

    def ingest_upload(
        self,
        subject: AuthenticatedSubject,
        *,
        filename: str,
        content_type: str | None,
        payload: bytes,
        metadata: TrustedIngestionMetadata,
        chunk_config: ChunkingConfig | None = None,
        correlation_id: str = "",
    ) -> dict[str, Any]:
        """Execute full Phase 4 ingestion pipeline with strict fail-closed error & quarantine handling."""
        decision = self._authz.authorize(
            subject,
            "documents:ingest",
            ResourceContext(
                resource_type="document",
                resource_id=metadata.document_id,
                tenant_id=subject.tenant_id,
                source_policy_id=metadata.source_policy_id,
            ),
            EvaluationContext(correlation_id=correlation_id),
        )
        if not decision.allowed:
            self._audit.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action="documents:ingest",
                resource_type="document",
                resource_id=metadata.document_id,
                decision="deny",
                reason_code=decision.internal_reason,
                correlation_id=correlation_id,
            )
            raise AuthorizationDeniedError()

        if metadata.tenant_id != subject.tenant_id:
            raise AuthorizationDeniedError("Cross-tenant ingestion prohibited")
        if not _DOC_ID_RE.fullmatch(metadata.document_id):
            raise BadRequestError("Invalid document_id format", "INVALID_DOCUMENT_ID")

        cfg = chunk_config or ChunkingConfig()
        job_id = uuid.uuid4()

        # Pre-compute preliminary file info & record initial 'uploaded' job before validation.
        import hashlib
        import os
        raw_sha = hashlib.sha256(payload).hexdigest()
        raw_ext = os.path.splitext(filename or "")[1].lower() or ".bin"
        safe_display_name = re.sub(r"[^A-Za-z0-9._-]", "_", (filename or "upload").split("/")[-1].split("\\")[-1])[:128] or "upload"
        self._create_job(
            job_id=job_id,
            tenant_id=subject.tenant_id,
            submitted_by=subject.user_id,
            document_id=metadata.document_id,
            filename=safe_display_name,
            content_type=(content_type or "application/octet-stream").split(";")[0].strip().lower(),
            file_extension=raw_ext,
            file_size_bytes=len(payload),
            file_sha256=raw_sha,
            status="uploaded",
        )

        try:
            self._transition_job(subject.tenant_id, job_id, "validating")
            validated: ValidatedUpload = validate_upload(filename, content_type, payload, self._validation_config)
            meta_sha = metadata.metadata_sha256()

            # Duplicate content detection strictly requires matching tenant, document_id, file SHA-256,
            # AND canonical permission metadata hash (different policy metadata triggers a new version).
            dup_version = self._find_duplicate_version(
                subject.tenant_id, metadata.document_id, validated.file_sha256, meta_sha
            )
            if dup_version is not None:
                self._transition_job(
                    subject.tenant_id,
                    job_id,
                    "ready",
                    document_version=dup_version,
                    details={"duplicate_detected": True, "metadata_sha256": meta_sha},
                )
                self._audit.record_event(
                    tenant_id=subject.tenant_id,
                    user_id=subject.user_id,
                    action="documents:ingest",
                    resource_type="document",
                    resource_id=metadata.document_id,
                    decision="allow",
                    reason_code="DUPLICATE_INGESTION_SKIPPED",
                    correlation_id=correlation_id,
                    details={"job_id": str(job_id), "document_version": dup_version},
                )
                return {
                    "job_id": str(job_id),
                    "tenant_id": subject.tenant_id,
                    "document_id": metadata.document_id,
                    "document_version": dup_version,
                    "status": "ready",
                    "duplicate_detected": True,
                    "chunk_count": 0,
                    "security_region_count": 0,
                    "quarantine_reason": None,
                    "error_code": None,
                }

            self._transition_job(subject.tenant_id, job_id, "parsing")
            parsed = parse_document(
                validated.file_extension,
                validated.payload,
                title_hint=metadata.document_id,
                config=self._validation_config,
            )

            self._transition_job(subject.tenant_id, job_id, "resolving_permissions")
            self._ensure_department_exists(subject.tenant_id, metadata.department_id)
            policies = self._authz.load_tenant_policies(subject.tenant_id)
            regions = self._boundary_detector.resolve_and_partition(
                parsed, metadata, policies, uploader=subject
            )

            self._transition_job(subject.tenant_id, job_id, "chunking")
            self._invalidate_doc_caches(subject.tenant_id, metadata.document_id)
            doc_version = self._next_document_version(subject.tenant_id, metadata.document_id)
            chunker = PermissionAwareSemanticChunker(config=cfg, splitter=self._splitter)
            chunks = chunker.chunk_regions(regions, document_version=doc_version)

            self._transition_job(subject.tenant_id, job_id, "validating_chunks")
            if not chunks:
                raise IngestionQuarantineError("EMPTY_CHUNK_OUTPUT", "Chunker produced zero valid chunks")

            self._transition_job(subject.tenant_id, job_id, "persisting")
            doc_version = self._persist_atomic(
                subject=subject,
                validated=validated,
                parsed=parsed,
                metadata=metadata,
                metadata_sha256=meta_sha,
                doc_version=doc_version,
                regions=regions,
                chunks=chunks,
            )

            self._transition_job(
                subject.tenant_id,
                job_id,
                "ready",
                document_version=doc_version,
                chunk_count=len(chunks),
                security_region_count=len(regions),
                details={"parser": parsed.parser_name, "strategy_version": cfg.strategy_version},
            )
            self._audit.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action="documents:ingest",
                resource_type="document",
                resource_id=metadata.document_id,
                decision="allow",
                reason_code="INGESTION_READY",
                correlation_id=correlation_id,
                details={
                    "job_id": str(job_id),
                    "document_version": doc_version,
                    "chunk_count": len(chunks),
                    "security_region_count": len(regions),
                },
            )
            return {
                "job_id": str(job_id),
                "tenant_id": subject.tenant_id,
                "document_id": metadata.document_id,
                "document_version": doc_version,
                "status": "ready",
                "duplicate_detected": False,
                "chunk_count": len(chunks),
                "security_region_count": len(regions),
                "quarantine_reason": None,
                "error_code": None,
            }

        except IngestionValidationError as exc:
            self._transition_job(
                subject.tenant_id,
                job_id,
                "failed",
                error_code=exc.error_code,
                safe_error_message=exc.message,
            )
            self._audit.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action="documents:ingest",
                resource_type="document",
                resource_id=metadata.document_id,
                decision="deny",
                reason_code=exc.error_code,
                correlation_id=correlation_id,
                details={"job_id": str(job_id)},
            )
            return {
                "job_id": str(job_id),
                "tenant_id": subject.tenant_id,
                "document_id": metadata.document_id,
                "document_version": None,
                "status": "failed",
                "duplicate_detected": False,
                "chunk_count": 0,
                "security_region_count": 0,
                "quarantine_reason": None,
                "error_code": exc.error_code,
            }
        except IngestionQuarantineError as exc:
            self._transition_job(
                subject.tenant_id,
                job_id,
                "quarantined",
                quarantine_reason=exc.reason_code,
                safe_error_message=exc.message,
            )
            self._audit.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action="documents:ingest",
                resource_type="document",
                resource_id=metadata.document_id,
                decision="deny",
                reason_code=f"QUARANTINED:{exc.reason_code}",
                correlation_id=correlation_id,
                details={"job_id": str(job_id)},
            )
            return {
                "job_id": str(job_id),
                "tenant_id": subject.tenant_id,
                "document_id": metadata.document_id,
                "document_version": None,
                "status": "quarantined",
                "duplicate_detected": False,
                "chunk_count": 0,
                "security_region_count": 0,
                "quarantine_reason": exc.reason_code,
                "error_code": exc.reason_code,
            }
        except Exception:
            self._transition_job(
                subject.tenant_id,
                job_id,
                "failed",
                error_code="INGESTION_PERSISTENCE_FAILED",
                safe_error_message="Internal ingestion persistence failed and was rolled back.",
            )
            self._audit.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action="documents:ingest",
                resource_type="document",
                resource_id=metadata.document_id,
                decision="deny",
                reason_code="INGESTION_PERSISTENCE_FAILED",
                correlation_id=correlation_id,
                details={"job_id": str(job_id)},
            )
            raise

    def reingest_document(
        self,
        subject: AuthenticatedSubject,
        *,
        document_id: str,
        chunk_config: ChunkingConfig,
        correlation_id: str = "",
    ) -> dict[str, Any]:
        """Re-chunk an existing tenant document with current trusted policies & bump its version."""
        decision = self._authz.authorize(
            subject,
            "documents:reingest",
            ResourceContext(resource_type="document", resource_id=document_id, tenant_id=subject.tenant_id),
            EvaluationContext(correlation_id=correlation_id),
        )
        if not decision.allowed:
            self._audit.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action="documents:reingest",
                resource_type="document",
                resource_id=document_id,
                decision="deny",
                reason_code=decision.internal_reason,
                correlation_id=correlation_id,
            )
            raise AuthorizationDeniedError()

        with self._ingestor_broker.session_for_tenant(subject.tenant_id) as session:
            doc = session.execute(
                select(Document).where(Document.tenant_id == subject.tenant_id, Document.id == document_id)
            ).scalar_one_or_none()
            if doc is None:
                raise ResourceNotFoundError("Document not found")
            prev_ver = int(doc.current_version)
            ver_row = session.execute(
                select(DocumentVersion).where(
                    DocumentVersion.tenant_id == subject.tenant_id,
                    DocumentVersion.document_id == document_id,
                    DocumentVersion.version == prev_ver,
                )
            ).scalar_one_or_none()
            sec_rows = session.execute(
                select(DocumentSection)
                .where(DocumentSection.tenant_id == subject.tenant_id, DocumentSection.document_id == document_id)
                .order_by(DocumentSection.ordinal)
            ).scalars().all()
            old_chunks = session.execute(
                select(DocumentChunk)
                .where(
                    DocumentChunk.tenant_id == subject.tenant_id,
                    DocumentChunk.document_id == document_id,
                    DocumentChunk.document_version == prev_ver,
                    DocumentChunk.active.is_(True),
                )
                .order_by(DocumentChunk.ordinal)
            ).scalars().all()
            if not old_chunks:
                raise IngestionValidationError("NO_ACTIVE_CHUNKS", "Document has no active chunks to re-ingest")

            sec_map = {s.id: s for s in sec_rows}
            blocks: list[ParsedBlock] = []
            span_policies: dict[str, str] = {}
            offset = 0
            for idx, ch in enumerate(old_chunks, start=1):
                sec = sec_map.get(ch.section_id)
                blk_id = f"blk_{idx:04d}"
                start = ch.source_offset_start if ch.source_offset_start is not None else offset
                end = ch.source_offset_end if ch.source_offset_end is not None else start + len(ch.content)
                offset = end + 1
                blocks.append(
                    ParsedBlock(
                        block_id=blk_id,
                        block_type="paragraph",
                        text=ch.content,
                        section_title=sec.title if sec else "Section",
                        section_ordinal=sec.ordinal if sec else 1,
                        heading_level=None,
                        offset_start=start,
                        offset_end=end,
                        page_number=ch.page_number,
                    )
                )
                span_policies[blk_id] = ch.policy_id

            doc_title = doc.title
            source_policy_id = doc.source_policy_id
            dept_id = doc.department_id
            doc_type = doc.document_type
            file_sha = ver_row.content_sha256 if ver_row else ("0" * 64)

        parsed = ParsedDocument(
            title=doc_title,
            file_format="reingest",
            blocks=tuple(blocks),
            raw_text_sha256=file_sha,
            parser_name="ReingestSnapshot",
            parser_version="1.0",
        )
        metadata = TrustedIngestionMetadata(
            tenant_id=subject.tenant_id,
            document_id=document_id,
            department_id=dept_id,
            document_type=doc_type,
            source_policy_id=source_policy_id,
            span_policies=span_policies,
            require_untrusted_hints_mapped=False,
        )

        job_id = uuid.uuid4()
        self._create_job(
            job_id=job_id,
            tenant_id=subject.tenant_id,
            submitted_by=subject.user_id,
            document_id=document_id,
            filename=f"{document_id}_reingest",
            content_type="application/octet-stream",
            file_extension=".reingest",
            file_size_bytes=sum(len(b.text.encode("utf-8")) for b in blocks),
            file_sha256=file_sha,
            status="resolving_permissions",
        )
        try:
            policies = self._authz.load_tenant_policies(subject.tenant_id)
            regions = self._boundary_detector.resolve_and_partition(
                parsed, metadata, policies, uploader=subject
            )
            self._transition_job(subject.tenant_id, job_id, "chunking")
            self._invalidate_doc_caches(subject.tenant_id, document_id)
            new_ver = prev_ver + 1
            chunks = PermissionAwareSemanticChunker(config=chunk_config, splitter=self._splitter).chunk_regions(
                regions, document_version=new_ver
            )
            self._transition_job(subject.tenant_id, job_id, "persisting")
            synthetic_upload = ValidatedUpload(
                safe_filename=f"{document_id}_reingest",
                file_extension=".reingest",
                content_type="application/octet-stream",
                file_size_bytes=sum(len(b.text.encode("utf-8")) for b in blocks),
                file_sha256=file_sha,
                payload=b"",
            )
            new_ver = self._persist_atomic(
                subject=subject,
                validated=synthetic_upload,
                parsed=parsed,
                metadata=metadata,
                metadata_sha256=metadata.metadata_sha256(),
                doc_version=new_ver,
                regions=regions,
                chunks=chunks,
                title_override=doc_title,
            )
            self._transition_job(
                subject.tenant_id,
                job_id,
                "ready",
                document_version=new_ver,
                chunk_count=len(chunks),
                security_region_count=len(regions),
                details={"reingested_from_version": prev_ver},
            )
            self._audit.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action="documents:reingest",
                resource_type="document",
                resource_id=document_id,
                decision="allow",
                reason_code="REINGESTION_READY",
                correlation_id=correlation_id,
                details={"job_id": str(job_id), "new_version": new_ver, "chunk_count": len(chunks)},
            )
            return {
                "job_id": str(job_id),
                "tenant_id": subject.tenant_id,
                "document_id": document_id,
                "document_version": new_ver,
                "status": "ready",
                "duplicate_detected": False,
                "chunk_count": len(chunks),
                "security_region_count": len(regions),
                "quarantine_reason": None,
                "error_code": None,
            }
        except IngestionQuarantineError as exc:
            self._transition_job(
                subject.tenant_id,
                job_id,
                "quarantined",
                quarantine_reason=exc.reason_code,
                safe_error_message=exc.message,
            )
            return {
                "job_id": str(job_id),
                "tenant_id": subject.tenant_id,
                "document_id": document_id,
                "document_version": None,
                "status": "quarantined",
                "duplicate_detected": False,
                "chunk_count": 0,
                "security_region_count": 0,
                "quarantine_reason": exc.reason_code,
                "error_code": exc.reason_code,
            }
        except Exception:
            self._transition_job(
                subject.tenant_id,
                job_id,
                "failed",
                error_code="REINGESTION_FAILED",
                safe_error_message="Re-ingestion persistence failed and was rolled back.",
            )
            raise

    def list_jobs(
        self,
        subject: AuthenticatedSubject,
        *,
        limit: int = 50,
        offset: int = 0,
        correlation_id: str = "",
    ) -> list[dict[str, Any]]:
        decision = self._authz.authorize(
            subject,
            "ingestion:jobs:read",
            ResourceContext(resource_type="ingestion_job", resource_id=subject.tenant_id, tenant_id=subject.tenant_id),
            EvaluationContext(correlation_id=correlation_id),
        )
        if not decision.allowed:
            raise AuthorizationDeniedError()

        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            rows = session.execute(
                select(IngestionJob)
                .where(IngestionJob.tenant_id == subject.tenant_id)
                .order_by(desc(IngestionJob.created_at))
                .limit(limit)
                .offset(offset)
            ).scalars().all()
            return [self._serialize_job(row) for row in rows]

    def get_job(
        self,
        subject: AuthenticatedSubject,
        job_id: str,
        *,
        correlation_id: str = "",
    ) -> dict[str, Any]:
        decision = self._authz.authorize(
            subject,
            "ingestion:jobs:read",
            ResourceContext(resource_type="ingestion_job", resource_id=job_id, tenant_id=subject.tenant_id),
            EvaluationContext(correlation_id=correlation_id),
        )
        if not decision.allowed:
            raise AuthorizationDeniedError()
        try:
            parsed_uuid = uuid.UUID(job_id)
        except ValueError as exc:
            raise ResourceNotFoundError("Ingestion job not found") from exc

        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            row = session.execute(
                select(IngestionJob).where(
                    IngestionJob.tenant_id == subject.tenant_id,
                    IngestionJob.id == parsed_uuid,
                )
            ).scalar_one_or_none()
            if row is None:
                raise ResourceNotFoundError("Ingestion job not found")
            return self._serialize_job(row)

    @staticmethod
    def _serialize_job(row: IngestionJob) -> dict[str, Any]:
        return {
            "id": str(row.id),
            "tenant_id": row.tenant_id,
            "submitted_by": row.submitted_by,
            "document_id": row.document_id,
            "document_version": row.document_version,
            "filename": row.filename,
            "content_type": row.content_type,
            "file_extension": row.file_extension,
            "file_size_bytes": int(row.file_size_bytes),
            "file_sha256": row.file_sha256,
            "status": row.status,
            "strategy": row.strategy,
            "error_code": row.error_code,
            "safe_error_message": row.safe_error_message,
            "quarantine_reason": row.quarantine_reason,
            "chunk_count": int(row.chunk_count),
            "security_region_count": int(row.security_region_count),
            "details": dict(row.details or {}),
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        }

    def _create_job(
        self,
        *,
        job_id: uuid.UUID,
        tenant_id: str,
        submitted_by: str,
        document_id: str,
        filename: str,
        content_type: str,
        file_extension: str,
        file_size_bytes: int,
        file_sha256: str,
        status: str,
    ) -> None:
        with self._ingestor_broker.session_for_tenant(tenant_id) as session:
            session.add(
                IngestionJob(
                    id=job_id,
                    tenant_id=tenant_id,
                    submitted_by=submitted_by,
                    document_id=document_id,
                    filename=filename,
                    content_type=content_type,
                    file_extension=file_extension,
                    file_size_bytes=file_size_bytes,
                    file_sha256=file_sha256,
                    status=status,
                    strategy="permission_aware",
                )
            )

    def _transition_job(
        self,
        tenant_id: str,
        job_id: uuid.UUID,
        status: str,
        *,
        document_version: int | None = None,
        error_code: str | None = None,
        safe_error_message: str | None = None,
        quarantine_reason: str | None = None,
        chunk_count: int | None = None,
        security_region_count: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        values: dict[str, Any] = {"status": status}
        if document_version is not None:
            values["document_version"] = document_version
        if error_code is not None:
            values["error_code"] = error_code
        if safe_error_message is not None:
            values["safe_error_message"] = safe_error_message[:256]
        if quarantine_reason is not None:
            values["quarantine_reason"] = quarantine_reason
        if chunk_count is not None:
            values["chunk_count"] = chunk_count
        if security_region_count is not None:
            values["security_region_count"] = security_region_count
        if details is not None:
            values["details"] = details
        with self._ingestor_broker.session_for_tenant(tenant_id) as session:
            session.execute(
                update(IngestionJob)
                .where(IngestionJob.tenant_id == tenant_id, IngestionJob.id == job_id)
                .values(**values)
            )

    def _find_duplicate_version(
        self, tenant_id: str, document_id: str, file_sha256: str, metadata_sha256: str
    ) -> int | None:
        with self._ingestor_broker.session_for_tenant(tenant_id) as session:
            row = session.execute(
                select(DocumentVersion.version)
                .join(
                    Document,
                    (Document.tenant_id == DocumentVersion.tenant_id)
                    & (Document.id == DocumentVersion.document_id)
                    & (Document.current_version == DocumentVersion.version),
                )
                .where(
                    DocumentVersion.tenant_id == tenant_id,
                    DocumentVersion.document_id == document_id,
                    DocumentVersion.content_sha256 == file_sha256,
                    DocumentVersion.metadata_sha256 == metadata_sha256,
                    Document.active.is_(True),
                )
            ).scalar_one_or_none()
            return int(row) if row is not None else None

    def _next_document_version(self, tenant_id: str, document_id: str) -> int:
        with self._ingestor_broker.session_for_tenant(tenant_id) as session:
            existing = session.execute(
                select(Document.current_version).where(
                    Document.tenant_id == tenant_id,
                    Document.id == document_id,
                )
            ).scalar_one_or_none()
            return int(existing) + 1 if existing is not None else 1

    def _ensure_department_exists(self, tenant_id: str, department_id: str) -> None:
        with self._ingestor_broker.session_for_tenant(tenant_id) as session:
            dept = session.execute(
                select(Department).where(
                    Department.tenant_id == tenant_id,
                    Department.id == department_id,
                )
            ).scalar_one_or_none()
            if dept is None:
                raise IngestionQuarantineError(
                    "INVALID_DEPARTMENT",
                    f"Department '{department_id}' does not exist in tenant",
                )

    def _persist_atomic(
        self,
        *,
        subject: AuthenticatedSubject,
        validated: ValidatedUpload,
        parsed: ParsedDocument,
        metadata: TrustedIngestionMetadata,
        metadata_sha256: str,
        doc_version: int,
        regions: list,
        chunks: list[GeneratedChunk],
        title_override: str | None = None,
    ) -> int:
        """Persist document, version, sections, and validated chunks in a single atomic transaction."""
        title = title_override or parsed.title or metadata.document_id
        # Re-verify current trusted policy versions before committing (blocks stale policy races).
        current_policies = self._authz.load_tenant_policies(subject.tenant_id)
        for ch in chunks:
            for pid, resolved_ver in ch.effective_policy_versions.items():
                live_pol = current_policies.get(pid)
                if live_pol is None or not bool(live_pol.get("active", False)):
                    raise IngestionQuarantineError(
                        "POLICY_CHANGED_DURING_INGESTION",
                        f"Policy '{pid}' became missing or inactive during ingestion",
                    )
                if int(live_pol.get("version", 0)) != int(resolved_ver):
                    raise IngestionQuarantineError(
                        "POLICY_CHANGED_DURING_INGESTION",
                        f"Policy '{pid}' version changed mid-ingestion ({resolved_ver} -> {live_pol.get('version')})",
                    )

        with self._ingestor_broker.session_for_tenant(subject.tenant_id) as session:
            doc = session.execute(
                select(Document)
                .where(
                    Document.tenant_id == subject.tenant_id,
                    Document.id == metadata.document_id,
                )
                .with_for_update()
            ).scalar_one_or_none()
            effective_ver = doc_version
            if doc is None:
                doc = Document(
                    tenant_id=subject.tenant_id,
                    id=metadata.document_id,
                    department_id=metadata.department_id,
                    document_type=metadata.document_type,
                    title=title,
                    source_policy_id=metadata.source_policy_id,
                    current_version=effective_ver,
                    active=True,
                )
                session.add(doc)
                session.flush()
            else:
                if "tenant_admin" not in subject.roles and (
                    doc.source_policy_id != metadata.source_policy_id
                    or doc.department_id != metadata.department_id
                ):
                    raise IngestionQuarantineError(
                        "UNAUTHORIZED_POLICY_SCOPE",
                        "Non-admin uploader cannot change existing document policy or department",
                    )
                effective_ver = max(doc_version, int(doc.current_version) + 1)
                doc.department_id = metadata.department_id
                doc.document_type = metadata.document_type
                doc.title = title
                doc.source_policy_id = metadata.source_policy_id
                doc.current_version = effective_ver
                doc.active = True
                # Invalidate previous active versions' chunks cleanly before inserting new version.
                session.execute(
                    update(DocumentChunk)
                    .where(
                        DocumentChunk.tenant_id == subject.tenant_id,
                        DocumentChunk.document_id == metadata.document_id,
                        DocumentChunk.document_version < effective_ver,
                        DocumentChunk.active.is_(True),
                    )
                    .values(active=False)
                )

            session.add(
                DocumentVersion(
                    tenant_id=subject.tenant_id,
                    document_id=metadata.document_id,
                    version=effective_ver,
                    source_uri=validated.safe_filename,
                    content_sha256=validated.file_sha256,
                    metadata_sha256=metadata_sha256,
                    created_by=subject.user_id,
                )
            )
            session.flush()

            seen_sections: set[str] = set()
            for reg in regions:
                if reg.section_id in seen_sections:
                    continue
                seen_sections.add(reg.section_id)
                sec_row = session.get(DocumentSection, (subject.tenant_id, metadata.document_id, reg.section_id))
                if sec_row is None:
                    session.add(
                        DocumentSection(
                            tenant_id=subject.tenant_id,
                            document_id=metadata.document_id,
                            id=reg.section_id,
                            title=reg.section_title,
                            ordinal=reg.section_ordinal,
                        )
                    )
                else:
                    sec_row.title = reg.section_title
                    sec_row.ordinal = reg.section_ordinal
            session.flush()

            for ch in chunks:
                ch_id = ch.chunk_id if effective_ver == ch.document_version else ch.chunk_id.replace(
                    f"__v{ch.document_version}__", f"__v{effective_ver}__", 1
                )
                session.add(
                    DocumentChunk(
                        tenant_id=ch.tenant_id,
                        id=ch_id,
                        document_id=ch.document_id,
                        document_version=effective_ver,
                        section_id=ch.section_id,
                        ordinal=ch.ordinal,
                        policy_id=ch.primary_policy_id,
                        policy_version=ch.primary_policy_version,
                        classification=ch.classification,
                        content=ch.text,
                        content_sha256=ch.content_sha256,
                        marker=ch.classification,
                        source_offset_start=ch.offset_start,
                        source_offset_end=ch.offset_end,
                        page_number=ch.page_number,
                        source_span_ids=list(ch.source_span_ids),
                        effective_policy_ids=list(ch.effective_policy_ids),
                        effective_policy_versions=dict(ch.effective_policy_versions),
                        security_region_id=ch.security_region_id,
                        token_count=ch.token_count,
                        strategy_version=ch.strategy_version,
                        active=True,
                    )
                )
            return effective_ver

    def _require_doc_admin(
        self,
        subject: AuthenticatedSubject,
        action: str,
        resource_id: str,
        correlation_id: str,
    ) -> None:
        decision = self._authz.authorize(
            subject,
            action,
            ResourceContext(
                resource_type="tenant_documents",
                resource_id=resource_id,
                tenant_id=subject.tenant_id,
            ),
            EvaluationContext(correlation_id=correlation_id),
        )
        if not decision.allowed:
            self._audit.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action=action,
                resource_type="tenant_documents",
                resource_id=resource_id,
                decision="deny",
                reason_code=decision.internal_reason,
                correlation_id=correlation_id,
            )
            raise AuthorizationDeniedError()

    def list_tenant_documents_admin(
        self, subject: AuthenticatedSubject, correlation_id: str
    ) -> list[dict[str, Any]]:
        """List tenant document metadata strictly for authorized tenant_admin users."""
        self._require_doc_admin(subject, "admin:documents:read", subject.tenant_id, correlation_id)
        with self._ingestor_broker.session_for_tenant(subject.tenant_id) as session:
            docs = (
                session.execute(
                    select(Document)
                    .where(Document.tenant_id == subject.tenant_id)
                    .order_by(Document.id)
                )
                .scalars()
                .all()
            )
            return [
                {
                    "id": d.id,
                    "tenant_id": d.tenant_id,
                    "department_id": d.department_id,
                    "document_type": d.document_type,
                    "title": d.title,
                    "source_policy_id": d.source_policy_id,
                    "current_version": int(d.current_version),
                    "active": bool(d.active),
                    "created_at": d.created_at.isoformat() if d.created_at else None,
                    "updated_at": d.updated_at.isoformat() if d.updated_at else None,
                }
                for d in docs
            ]

    def update_document_admin(
        self,
        subject: AuthenticatedSubject,
        document_id: str,
        *,
        source_policy_id: str | None = None,
        department_id: str | None = None,
        active: bool | None = None,
        title: str | None = None,
        correlation_id: str = "",
    ) -> dict[str, Any]:
        """Reclassify, toggle active status, or update metadata of a tenant document."""
        self._require_doc_admin(subject, "admin:documents:write", document_id, correlation_id)
        policies = self._authz.load_tenant_policies(subject.tenant_id)
        if source_policy_id is not None:
            pol = policies.get(source_policy_id)
            if pol is None or not bool(pol.get("active", False)):
                raise BadRequestError(
                    f"Target source_policy_id '{source_policy_id}' is missing or inactive",
                    "INVALID_SOURCE_POLICY",
                )

        with self._ingestor_broker.session_for_tenant(subject.tenant_id) as session:
            doc = session.execute(
                select(Document).where(
                    Document.tenant_id == subject.tenant_id,
                    Document.id == document_id,
                )
            ).scalar_one_or_none()
            if doc is None:
                raise ResourceNotFoundError("Document not found")

            old_source_policy = doc.source_policy_id
            if department_id is not None:
                dept = session.execute(
                    select(Department).where(
                        Department.tenant_id == subject.tenant_id,
                        Department.id == department_id,
                    )
                ).scalar_one_or_none()
                if dept is None:
                    raise BadRequestError("Department does not exist in tenant")
                doc.department_id = department_id
            if title is not None:
                doc.title = title.strip()[:256] or doc.title
            if source_policy_id is not None:
                doc.source_policy_id = source_policy_id
                # Propagate new source policy conjunction cleanly across active chunks
                new_pol_ver = int(policies[source_policy_id]["version"])
                chunks = (
                    session.execute(
                        select(DocumentChunk).where(
                            DocumentChunk.tenant_id == subject.tenant_id,
                            DocumentChunk.document_id == document_id,
                            DocumentChunk.document_version == doc.current_version,
                        )
                    )
                    .scalars()
                    .all()
                )
                for ch in chunks:
                    eff_ids = [pid for pid in (ch.effective_policy_ids or []) if pid != old_source_policy]
                    if source_policy_id not in eff_ids:
                        eff_ids.insert(0, source_policy_id)
                    eff_vers = {k: int(v) for k, v in (ch.effective_policy_versions or {}).items() if k in eff_ids}
                    eff_vers[source_policy_id] = new_pol_ver
                    if ch.policy_id == old_source_policy:
                        ch.policy_id = source_policy_id
                        ch.policy_version = new_pol_ver
                    ch.effective_policy_ids = eff_ids
                    ch.effective_policy_versions = eff_vers

            if active is not None:
                doc.active = bool(active)
                session.execute(
                    update(DocumentChunk)
                    .where(
                        DocumentChunk.tenant_id == subject.tenant_id,
                        DocumentChunk.document_id == document_id,
                        DocumentChunk.document_version == doc.current_version,
                    )
                    .values(active=bool(active))
                )
                if not active:
                    self._invalidate_doc_embeddings(session, subject.tenant_id, document_id)

            session.flush()
            res = {
                "id": doc.id,
                "tenant_id": doc.tenant_id,
                "department_id": doc.department_id,
                "document_type": doc.document_type,
                "title": doc.title,
                "source_policy_id": doc.source_policy_id,
                "current_version": int(doc.current_version),
                "active": bool(doc.active),
                "created_at": doc.created_at.isoformat() if doc.created_at else None,
                "updated_at": doc.updated_at.isoformat() if doc.updated_at else None,
            }

        self._invalidate_doc_caches(subject.tenant_id, document_id)
        self._audit.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="admin:documents:write",
            resource_type="document",
            resource_id=document_id,
            decision="allow",
            reason_code="DOCUMENT_UPDATED_ADMIN",
            correlation_id=correlation_id,
            details={"source_policy_id": res["source_policy_id"], "active": res["active"]},
        )
        return res

    def deactivate_document_admin(
        self, subject: AuthenticatedSubject, document_id: str, correlation_id: str
    ) -> dict[str, Any]:
        return self.update_document_admin(
            subject, document_id, active=False, correlation_id=correlation_id
        )

    def _invalidate_doc_embeddings(self, session: Any, tenant_id: str, document_id: str) -> None:
        has_tbl = session.execute(text("SELECT to_regclass('rag.chunk_embeddings') IS NOT NULL")).scalar_one()
        if has_tbl:
            session.execute(
                text(
                    "UPDATE rag.chunk_embeddings SET is_valid = false, invalidated_at = now() "
                    "WHERE tenant_id = :tid AND document_id = :did AND is_valid = true"
                ),
                {"tid": tenant_id, "did": document_id},
            )

    def get_tenant_document_metrics(
        self, subject: AuthenticatedSubject, correlation_id: str
    ) -> dict[str, int]:
        self._require_doc_admin(subject, "admin:documents:read", subject.tenant_id, correlation_id)
        with self._ingestor_broker.session_for_tenant(subject.tenant_id) as session:
            total_docs = int(
                session.execute(
                    select(func.count(Document.id)).where(Document.tenant_id == subject.tenant_id)
                ).scalar_one()
                or 0
            )
            active_docs = int(
                session.execute(
                    select(func.count(Document.id)).where(
                        Document.tenant_id == subject.tenant_id, Document.active.is_(True)
                    )
                ).scalar_one()
                or 0
            )
            jobs_cnt = int(
                session.execute(
                    select(func.count(IngestionJob.id)).where(IngestionJob.tenant_id == subject.tenant_id)
                ).scalar_one()
                or 0
            )
            quarantined_cnt = int(
                session.execute(
                    select(func.count(IngestionJob.id)).where(
                        IngestionJob.tenant_id == subject.tenant_id,
                        IngestionJob.status.in_(["quarantined", "failed"]),
                    )
                ).scalar_one()
                or 0
            )
        return {
            "total_documents_count": total_docs,
            "active_documents_count": active_docs,
            "ingestion_jobs_count": jobs_cnt,
            "quarantined_jobs_count": quarantined_cnt,
        }
