"""Tamper-protected security audit service backed by rag.audit_logs."""
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import desc, select

from backend.app.core.logging import sanitize_log_payload
from backend.app.database.session import AdminDatabaseBroker
from backend.app.models.runtime import AuditLog


class AuditService:
    """Records and queries structured security audit events without logging secrets."""

    def __init__(self, admin_broker: AdminDatabaseBroker) -> None:
        self._admin_broker = admin_broker

    def record_event(
        self,
        *,
        tenant_id: str,
        user_id: str,
        action: str,
        resource_type: str,
        resource_id: str,
        decision: str,
        reason_code: str,
        policy_version: int | None = None,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> uuid.UUID:
        """Persist a sanitized audit event in an isolated admin transaction."""
        normalized_decision = decision if decision in {"allow", "deny", "info"} else "info"
        safe_details = sanitize_log_payload(dict(details or {}))
        if correlation_id:
            safe_details["correlation_id"] = correlation_id

        event_id = uuid.uuid4()
        with self._admin_broker.session() as session:
            session.add(
                AuditLog(
                    id=event_id,
                    tenant_id=tenant_id or "unknown",
                    user_id=user_id or "anonymous",
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    decision=normalized_decision,
                    reason_code=reason_code,
                    policy_version=policy_version,
                    details=safe_details,
                )
            )
        return event_id

    def list_tenant_logs(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
        action: str | None = None,
        decision: str | None = None,
        user_id: str | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Return recent audit events strictly scoped to the caller's tenant."""
        with self._admin_broker.session() as session:
            stmt = select(AuditLog).where(AuditLog.tenant_id == tenant_id)
            if action:
                stmt = stmt.where(AuditLog.action == action)
            if decision:
                stmt = stmt.where(AuditLog.decision == decision)
            if user_id:
                stmt = stmt.where(AuditLog.user_id == user_id)
            if date_from is not None:
                stmt = stmt.where(AuditLog.created_at >= date_from)
            if date_to is not None:
                stmt = stmt.where(AuditLog.created_at <= date_to)
            stmt = stmt.order_by(desc(AuditLog.created_at)).limit(limit).offset(offset)
            rows = session.execute(stmt).scalars().all()
            return [
                {
                    "id": str(row.id),
                    "tenant_id": row.tenant_id,
                    "user_id": row.user_id,
                    "action": row.action,
                    "resource_type": row.resource_type,
                    "resource_id": row.resource_id,
                    "decision": row.decision,
                    "reason_code": row.reason_code,
                    "policy_version": row.policy_version,
                    "details": row.details,
                    "created_at": row.created_at.isoformat(),
                }
                for row in rows
            ]
