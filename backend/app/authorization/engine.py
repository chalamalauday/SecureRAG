"""Centralized application authorization engine reusing Phase 1/2A policy semantics."""
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.reference_evaluator import evaluate_policy, evaluate_span_access
from backend.app.database.session import AdminDatabaseBroker
from backend.app.models.authorization import Policy, PolicyRoleGrant, PolicyUserGrant


@dataclass(frozen=True)
class ResourceContext:
    """Target resource metadata evaluated by AuthorizationService."""

    resource_type: str
    resource_id: str
    tenant_id: str
    owner_id: str | None = None
    source_policy_id: str | None = None
    chunk_policy_id: str | None = None
    effective_policy_ids: tuple[str, ...] | list[str] | Any = ()
    effective_policy_versions: Mapping[str, Any] | Any | None = None
    document_id: str | None = None
    document_active: bool = True
    chunk_active: bool = True


@dataclass(frozen=True)
class EvaluationContext:
    """Trusted server-side evaluation context (never accepts client timestamps)."""

    correlation_id: str = ""
    evaluated_at: str | None = None
    policies: Mapping[str, Mapping[str, Any]] | None = None


@dataclass(frozen=True)
class AuthzDecision:
    """Structured authorization decision returned by `authorize(...)`."""

    allowed: bool
    internal_reason: str
    policy_id: str | None
    policy_version: int | None
    action: str
    resource_id: str
    evaluated_at: str
    correlation_id: str


ADMIN_ACTIONS = frozenset(
    {
        "admin:users:read",
        "admin:users:write",
        "admin:roles:read",
        "admin:roles:assign",
        "admin:attributes:write",
        "admin:policies:read",
        "admin:policies:write",
        "admin:policies:revoke",
        "admin:documents:read",
        "admin:documents:write",
        "admin:audit:read",
    }
)

INGESTION_ACTIONS = frozenset(
    {
        "documents:ingest",
        "documents:reingest",
        "ingestion:jobs:read",
    }
)

INGESTION_ALLOWED_ROLES = frozenset({"tenant_admin", "ingestor"})


class AuthorizationService:
    """Single centralized `authorize(subject, action, resource, context)` engine."""

    def __init__(self, admin_broker: AdminDatabaseBroker | None = None) -> None:
        self._admin_broker = admin_broker

    def load_tenant_policies(self, tenant_id: str) -> dict[str, dict[str, Any]]:
        """Load authoritative tenant policies and allow/deny grants from PostgreSQL."""
        if self._admin_broker is None:
            return {}
        with self._admin_broker.session() as session:
            policies = session.execute(
                select(Policy).where(Policy.tenant_id == tenant_id)
            ).scalars().all()
            role_grants = session.execute(
                select(PolicyRoleGrant).where(PolicyRoleGrant.tenant_id == tenant_id)
            ).scalars().all()
            user_grants = session.execute(
                select(PolicyUserGrant).where(PolicyUserGrant.tenant_id == tenant_id)
            ).scalars().all()

            by_id: dict[str, dict[str, Any]] = {}
            for p in policies:
                by_id[p.id] = {
                    "id": p.id,
                    "tenant_id": p.tenant_id,
                    "description": p.description,
                    "classification": p.classification,
                    "department": p.department_id,
                    "allowed_departments": p.allowed_departments,
                    "required_project": p.required_project,
                    "min_clearance": p.min_clearance,
                    "allowed_actions": p.allowed_actions or ["read"],
                    "valid_from": p.valid_from.isoformat() if p.valid_from else None,
                    "valid_until": p.valid_until.isoformat() if p.valid_until else None,
                    "active": p.active,
                    "version": int(p.version),
                    "roles": [],
                    "denied_roles": [],
                    "users": [],
                    "denied_users": [],
                }
            for rg in role_grants:
                target = by_id.get(rg.policy_id)
                if target is not None:
                    key = "roles" if rg.effect == "allow" else "denied_roles"
                    target[key].append(rg.role_name)
            for ug in user_grants:
                target = by_id.get(ug.policy_id)
                if target is not None:
                    key = "users" if ug.effect == "allow" else "denied_users"
                    target[key].append(ug.user_id)
            return by_id

    @staticmethod
    def _subject_dict(subject: AuthenticatedSubject) -> dict[str, Any]:
        return {
            "id": subject.user_id,
            "tenant_id": subject.tenant_id,
            "department": subject.department_id,
            "clearance": subject.clearance,
            "active": subject.active,
            "roles": list(subject.roles),
            "projects": list(subject.projects),
        }

    def authorize(
        self,
        subject: AuthenticatedSubject | None,
        action: str,
        resource: ResourceContext,
        context: EvaluationContext | None = None,
    ) -> AuthzDecision:
        """Evaluate authorization decision under fail-closed RBAC/ABAC/ACL rules."""
        ctx = context or EvaluationContext()
        eval_ts = ctx.evaluated_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        corr_id = ctx.correlation_id or str(uuid.uuid4())

        if subject is None or not subject.active:
            return AuthzDecision(
                allowed=False,
                internal_reason="SUBJECT_INACTIVE_OR_MISSING",
                policy_id=None,
                policy_version=None,
                action=action,
                resource_id=resource.resource_id,
                evaluated_at=eval_ts,
                correlation_id=corr_id,
            )

        if subject.tenant_id != resource.tenant_id:
            return AuthzDecision(
                allowed=False,
                internal_reason="CROSS_TENANT_ACCESS_DENIED",
                policy_id=None,
                policy_version=None,
                action=action,
                resource_id=resource.resource_id,
                evaluated_at=eval_ts,
                correlation_id=corr_id,
            )

        # Scoped tenant administration actions.
        if action in ADMIN_ACTIONS:
            if "tenant_admin" not in subject.roles:
                return AuthzDecision(
                    allowed=False,
                    internal_reason="ADMIN_ROLE_REQUIRED",
                    policy_id=None,
                    policy_version=None,
                    action=action,
                    resource_id=resource.resource_id,
                    evaluated_at=eval_ts,
                    correlation_id=corr_id,
                )
            return AuthzDecision(
                allowed=True,
                internal_reason="ADMIN_TENANT_SCOPED_ALLOW",
                policy_id="tenant-admin-scope",
                policy_version=1,
                action=action,
                resource_id=resource.resource_id,
                evaluated_at=eval_ts,
                correlation_id=corr_id,
            )

        # Scoped ingestion operations: granting upload permission NEVER grants document read permission.
        if action in INGESTION_ACTIONS:
            if not (subject.roles & INGESTION_ALLOWED_ROLES):
                return AuthzDecision(
                    allowed=False,
                    internal_reason="INGESTION_ROLE_REQUIRED",
                    policy_id=None,
                    policy_version=None,
                    action=action,
                    resource_id=resource.resource_id,
                    evaluated_at=eval_ts,
                    correlation_id=corr_id,
                )
            return AuthzDecision(
                allowed=True,
                internal_reason="INGESTION_TENANT_SCOPED_ALLOW",
                policy_id="tenant-ingestion-scope",
                policy_version=1,
                action=action,
                resource_id=resource.resource_id,
                evaluated_at=eval_ts,
                correlation_id=corr_id,
            )

        # Resource ownership check (e.g., conversations).
        if resource.resource_type == "conversation":
            allowed = resource.owner_id == subject.user_id
            return AuthzDecision(
                allowed=allowed,
                internal_reason="OWNER_ALLOW" if allowed else "NOT_RESOURCE_OWNER",
                policy_id=None,
                policy_version=None,
                action=action,
                resource_id=resource.resource_id,
                evaluated_at=eval_ts,
                correlation_id=corr_id,
            )

        policies = (
            ctx.policies
            if ctx.policies is not None
            else self.load_tenant_policies(subject.tenant_id)
        )
        subj_map = self._subject_dict(subject)

        if resource.resource_type in {"document", "section"}:
            if not resource.document_active:
                return AuthzDecision(
                    allowed=False,
                    internal_reason="DOCUMENT_MISSING_OR_INACTIVE",
                    policy_id=resource.source_policy_id,
                    policy_version=None,
                    action=action,
                    resource_id=resource.resource_id,
                    evaluated_at=eval_ts,
                    correlation_id=corr_id,
                )
            pol = policies.get(str(resource.source_policy_id))
            dec = evaluate_policy(
                subj_map,
                pol,
                action="read" if action in {"document:read", "section:read"} else action,
                evaluated_at=eval_ts,
            )
            return AuthzDecision(
                allowed=dec.allowed,
                internal_reason=dec.reason_code,
                policy_id=resource.source_policy_id,
                policy_version=dec.policy_version,
                action=action,
                resource_id=resource.resource_id,
                evaluated_at=eval_ts,
                correlation_id=corr_id,
            )

        if resource.resource_type == "chunk":
            doc_id = resource.document_id or resource.resource_id
            doc_map = {
                "id": doc_id,
                "tenant_id": resource.tenant_id,
                "source_policy_id": resource.source_policy_id,
                "active": resource.document_active,
            }
            span_map = {
                "id": resource.resource_id,
                "document_id": doc_id,
                "tenant_id": resource.tenant_id,
                "policy_id": resource.chunk_policy_id,
                "active": resource.chunk_active,
            }
            dec = evaluate_span_access(
                subj_map,
                doc_map,
                span_map,
                policies,
                action="read" if action == "chunk:read" else action,
                evaluated_at=eval_ts,
            )
            if not dec.allowed:
                return AuthzDecision(
                    allowed=False,
                    internal_reason=dec.reason_code,
                    policy_id=resource.chunk_policy_id or resource.source_policy_id,
                    policy_version=dec.policy_version,
                    action=action,
                    resource_id=resource.resource_id,
                    evaluated_at=eval_ts,
                    correlation_id=corr_id,
                )
            # Fail closed on malformed/empty effective_policy_ids or effective_policy_versions when supplied.
            eff_ids = resource.effective_policy_ids
            if not isinstance(eff_ids, (tuple, list)) or (resource.effective_policy_versions is not None and len(eff_ids) == 0):
                return AuthzDecision(
                    allowed=False,
                    internal_reason="MALFORMED_OR_EMPTY_EFFECTIVE_POLICIES",
                    policy_id=resource.chunk_policy_id or resource.source_policy_id,
                    policy_version=dec.policy_version,
                    action=action,
                    resource_id=resource.resource_id,
                    evaluated_at=eval_ts,
                    correlation_id=corr_id,
                )
            eff_vers = resource.effective_policy_versions
            if eff_vers is not None and not isinstance(eff_vers, Mapping):
                return AuthzDecision(
                    allowed=False,
                    internal_reason="MALFORMED_EFFECTIVE_POLICY_VERSIONS",
                    policy_id=resource.chunk_policy_id or resource.source_policy_id,
                    policy_version=dec.policy_version,
                    action=action,
                    resource_id=resource.resource_id,
                    evaluated_at=eval_ts,
                    correlation_id=corr_id,
                )

            # Conjunction check over all contributing derived-chunk policies using current DB policy state.
            for extra_pid in eff_ids:
                if not isinstance(extra_pid, str) or not extra_pid.strip():
                    return AuthzDecision(
                        allowed=False,
                        internal_reason="MALFORMED_EFFECTIVE_POLICY_ID",
                        policy_id=None,
                        policy_version=None,
                        action=action,
                        resource_id=resource.resource_id,
                        evaluated_at=eval_ts,
                        correlation_id=corr_id,
                    )
                if eff_vers is not None:
                    raw_ver = eff_vers.get(extra_pid)
                    cur_pol = policies.get(extra_pid)
                    if (
                        isinstance(raw_ver, bool)
                        or not isinstance(raw_ver, int)
                        or raw_ver <= 0
                        or cur_pol is None
                        or raw_ver > int(cur_pol.get("version", 0))
                    ):
                        return AuthzDecision(
                            allowed=False,
                            internal_reason="INVALID_OR_STALE_POLICY_VERSION",
                            policy_id=extra_pid,
                            policy_version=cur_pol.get("version") if cur_pol else None,
                            action=action,
                            resource_id=resource.resource_id,
                            evaluated_at=eval_ts,
                            correlation_id=corr_id,
                        )
                extra_dec = evaluate_span_access(
                    subj_map,
                    doc_map,
                    {**span_map, "policy_id": extra_pid},
                    policies,
                    action="read" if action == "chunk:read" else action,
                    evaluated_at=eval_ts,
                )
                if not extra_dec.allowed:
                    return AuthzDecision(
                        allowed=False,
                        internal_reason=extra_dec.reason_code,
                        policy_id=extra_pid,
                        policy_version=extra_dec.policy_version,
                        action=action,
                        resource_id=resource.resource_id,
                        evaluated_at=eval_ts,
                        correlation_id=corr_id,
                    )
            return AuthzDecision(
                allowed=True,
                internal_reason=dec.reason_code,
                policy_id=resource.chunk_policy_id or resource.source_policy_id,
                policy_version=dec.policy_version,
                action=action,
                resource_id=resource.resource_id,
                evaluated_at=eval_ts,
                correlation_id=corr_id,
            )

        return AuthzDecision(
            allowed=False,
            internal_reason="UNKNOWN_RESOURCE_OR_ACTION",
            policy_id=None,
            policy_version=None,
            action=action,
            resource_id=resource.resource_id,
            evaluated_at=eval_ts,
            correlation_id=corr_id,
        )
