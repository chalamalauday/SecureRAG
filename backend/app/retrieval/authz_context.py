"""Shared trusted authorization snapshot context across Phase 6 hybrid retrieval stages."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import (
    AuthorizationService,
    EvaluationContext,
    ResourceContext,
)


@dataclass
class SharedAuthorizationContext:
    """Single consistent server-side authorization snapshot shared across dense, lexical, fusion, and rerank stages."""

    subject: AuthenticatedSubject
    tenant_id: str
    correlation_id: str
    authz_service: AuthorizationService
    policies_snapshot: dict[str, dict[str, Any]]
    snapshot_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    total_revalidation_denials: int = 0

    @classmethod
    def create(
        cls,
        subject: AuthenticatedSubject,
        authz_service: AuthorizationService,
        *,
        correlation_id: str = "",
        policies_override: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> SharedAuthorizationContext:
        if not subject or not subject.user_id or not subject.tenant_id:
            raise PermissionError("Cannot construct SharedAuthorizationContext without verified subject")
        if policies_override is not None:
            loaded = {str(k): dict(v) for k, v in policies_override.items()}
        else:
            loaded = authz_service.load_tenant_policies(subject.tenant_id)
        return cls(
            subject=subject,
            tenant_id=subject.tenant_id,
            correlation_id=correlation_id,
            authz_service=authz_service,
            policies_snapshot=loaded,
        )

    def refresh(self) -> None:
        """Refresh committed policies from PostgreSQL between pipeline stages."""
        if self.authz_service._admin_broker is not None:
            self.policies_snapshot = self.authz_service.load_tenant_policies(self.tenant_id)
            self.snapshot_at = datetime.now(UTC).isoformat()

    def build_eval_context(self, *, evaluated_at: str | None = None) -> EvaluationContext:
        return EvaluationContext(
            correlation_id=self.correlation_id,
            evaluated_at=evaluated_at,
            policies=self.policies_snapshot,
        )

    def revalidate_candidates(
        self,
        candidates: Sequence[Any],
        *,
        refresh_from_db: bool = True,
        evaluated_at: str | None = None,
    ) -> tuple[list[Any], int]:
        """Re-check chunk and source authorization prior to fusion, reranking, or release."""
        if not candidates:
            return [], 0
        if refresh_from_db:
            self.refresh()
        eval_ctx = self.build_eval_context(evaluated_at=evaluated_at)
        kept: list[Any] = []
        denials = 0
        for item in candidates:
            if getattr(item, "tenant_id", None) != self.tenant_id:
                denials += 1
                continue
            decision = self.authz_service.authorize(
                self.subject,
                "read",
                ResourceContext(
                    resource_type="chunk",
                    resource_id=str(item.chunk_id),
                    tenant_id=str(item.tenant_id),
                    source_policy_id=getattr(item, "source_policy_id", None),
                    chunk_policy_id=getattr(item, "chunk_policy_id", None),
                    effective_policy_ids=tuple(getattr(item, "effective_policy_ids", ()) or ()),
                    effective_policy_versions=dict(getattr(item, "effective_policy_versions", {}) or {}),
                    document_id=str(item.document_id),
                    document_active=bool(getattr(item, "document_active", True)),
                    chunk_active=bool(getattr(item, "chunk_active", True)),
                ),
                eval_ctx,
            )
            if decision.allowed:
                kept.append(item)
            else:
                denials += 1
        self.total_revalidation_denials += denials
        return kept, denials
