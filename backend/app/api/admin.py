"""Tenant administration and policy management API routes."""
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query

from backend.app.api.deps import (
    get_audit_service,
    get_authz_service,
    get_correlation_id,
    get_current_subject,
    get_ingestion_service,
    get_policy_admin_service,
)
from backend.app.audit.service import AuditService
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import (
    AuthorizationService,
    EvaluationContext,
    ResourceContext,
)
from backend.app.core.exceptions import AuthorizationDeniedError
from backend.app.ingestion.service import SecureIngestionService
from backend.app.policies.service import PolicyAdminService
from backend.app.schemas.admin import (
    AdminDepartmentResponse,
    AdminDocumentItemResponse,
    AdminDocumentUpdateRequest,
    AdminOverviewResponse,
    AdminRoleResponse,
    AdminUserResponse,
    AuditLogEntryResponse,
    AuditLogPageResponse,
    PolicyCreateRequest,
    PolicyGrantRequest,
    PolicyResponse,
    PolicyUpdateRequest,
    RoleAssignmentRequest,
    UserAttributeDeleteRequest,
    UserAttributeRequest,
    UserProfileAdminUpdateRequest,
    UserStatusUpdateRequest,
)

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


def _to_policy_response(p: dict[str, Any]) -> PolicyResponse:
    return PolicyResponse(
        id=str(p["id"]),
        tenant_id=str(p["tenant_id"]),
        description=str(p.get("description", "")),
        classification=str(p.get("classification", "internal")),
        department_id=p.get("department"),
        allowed_departments=p.get("allowed_departments"),
        required_project=p.get("required_project"),
        min_clearance=int(p.get("min_clearance", 1)),
        allowed_actions=list(p.get("allowed_actions") or ["read"]),
        valid_from=p.get("valid_from"),
        valid_until=p.get("valid_until"),
        active=bool(p.get("active", False)),
        version=int(p.get("version", 1)),
        role_allow=list(p.get("roles") or []),
        role_deny=list(p.get("denied_roles") or []),
        user_allow=list(p.get("users") or []),
        user_deny=list(p.get("denied_users") or []),
    )


@router.get("/users", response_model=list[AdminUserResponse])
def admin_list_users(
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> list[AdminUserResponse]:
    rows = policy_admin.list_users(subject, correlation_id)
    return [AdminUserResponse(**row) for row in rows]


@router.patch("/users/{user_id}/status")
def admin_update_user_status(
    user_id: str,
    payload: UserStatusUpdateRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    return policy_admin.set_user_active(
        subject,
        user_id,
        payload.active,
        correlation_id,
        target_tenant_id=payload.tenant_id,
    )


@router.post("/users/{user_id}/roles")
def admin_assign_role(
    user_id: str,
    payload: RoleAssignmentRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, str]:
    return policy_admin.assign_role(
        subject,
        user_id,
        payload.role_name,
        correlation_id,
        target_tenant_id=payload.tenant_id,
    )


@router.delete("/users/{user_id}/roles/{role_name}")
def admin_revoke_role(
    user_id: str,
    role_name: str,
    tenant_id: str | None = Query(default=None),
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, str]:
    return policy_admin.revoke_role(
        subject,
        user_id,
        role_name,
        correlation_id,
        target_tenant_id=tenant_id,
    )


@router.put("/users/{user_id}/attributes")
def admin_set_user_attribute(
    user_id: str,
    payload: UserAttributeRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, str]:
    return policy_admin.set_user_attribute(
        subject, user_id, payload.key, payload.value, correlation_id
    )


@router.delete("/users/{user_id}/attributes")
def admin_delete_user_attribute(
    user_id: str,
    payload: UserAttributeDeleteRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    return policy_admin.delete_user_attribute(
        subject, user_id, payload.key, correlation_id, value=payload.value
    )


@router.get("/roles", response_model=list[AdminRoleResponse])
def admin_list_roles(
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> list[AdminRoleResponse]:
    rows = policy_admin.list_roles(subject, correlation_id)
    return [AdminRoleResponse(**row) for row in rows]


@router.get("/policies", response_model=list[PolicyResponse])
def admin_list_policies(
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> list[PolicyResponse]:
    rows = policy_admin.list_policies(subject, correlation_id)
    return [_to_policy_response(p) for p in rows]


@router.post("/policies", status_code=201)
def admin_create_policy(
    payload: PolicyCreateRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    return policy_admin.create_policy(subject, payload.model_dump(), correlation_id)


@router.patch("/policies/{policy_id}")
def admin_update_policy(
    policy_id: str,
    payload: PolicyUpdateRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    return policy_admin.update_policy(
        subject, policy_id, payload.model_dump(exclude_unset=True), correlation_id
    )


@router.post("/policies/{policy_id}/grants")
def admin_set_policy_grant(
    policy_id: str,
    payload: PolicyGrantRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    return policy_admin.set_policy_grant(
        subject,
        policy_id,
        payload.grant_type,
        payload.principal,
        payload.effect,
        correlation_id,
    )


@router.post("/policies/{policy_id}/revoke")
def admin_revoke_policy(
    policy_id: str,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    return policy_admin.revoke_policy(subject, policy_id, correlation_id)


@router.get("/audit-logs", response_model=AuditLogPageResponse)
def admin_list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    action: str | None = Query(default=None, max_length=128),
    decision: str | None = Query(default=None, max_length=16),
    user_id: str | None = Query(default=None, max_length=128),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    subject: AuthenticatedSubject = Depends(get_current_subject),
    authz_service: AuthorizationService = Depends(get_authz_service),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> AuditLogPageResponse:
    authz_decision = authz_service.authorize(
        subject,
        "admin:audit:read",
        ResourceContext(
            resource_type="tenant_audit_logs",
            resource_id=subject.tenant_id,
            tenant_id=subject.tenant_id,
        ),
        EvaluationContext(correlation_id=correlation_id),
    )
    if not authz_decision.allowed:
        audit_service.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="admin:audit:read",
            resource_type="tenant_audit_logs",
            resource_id=subject.tenant_id,
            decision="deny",
            reason_code=authz_decision.internal_reason,
            correlation_id=correlation_id,
        )
        raise AuthorizationDeniedError()

    rows = audit_service.list_tenant_logs(
        subject.tenant_id,
        limit=limit,
        offset=offset,
        action=action,
        decision=decision,
        user_id=user_id,
        date_from=date_from,
        date_to=date_to,
    )
    items = [
        AuditLogEntryResponse(
            id=row["id"],
            tenant_id=row["tenant_id"],
            user_id=row["user_id"],
            action=row["action"],
            resource_type=row["resource_type"],
            resource_id=row["resource_id"],
            decision=row["decision"],
            reason_code=row["reason_code"],
            policy_version=row["policy_version"],
            correlation_id=str(row["details"].get("correlation_id", "")) or None,
            details=row["details"],
            created_at=row["created_at"],
        )
        for row in rows
    ]
    return AuditLogPageResponse(items=items, limit=limit, offset=offset)


@router.get("/departments", response_model=list[AdminDepartmentResponse])
def admin_list_departments(
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> list[AdminDepartmentResponse]:
    rows = policy_admin.list_departments(subject, correlation_id)
    return [AdminDepartmentResponse(**r) for r in rows]


@router.patch("/users/{user_id}")
def admin_update_user_profile(
    user_id: str,
    payload: UserProfileAdminUpdateRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    return policy_admin.update_user(
        subject,
        user_id,
        payload.model_dump(exclude_unset=True),
        correlation_id,
        target_tenant_id=payload.tenant_id,
    )


@router.delete("/policies/{policy_id}/grants")
def admin_delete_policy_grant(
    policy_id: str,
    grant_type: str = Query(..., pattern="^(user|role)$"),
    principal: str = Query(..., min_length=1, max_length=128),
    effect: str = Query(..., pattern="^(allow|deny)$"),
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    return policy_admin.delete_policy_grant(
        subject,
        policy_id,
        grant_type,
        principal,
        effect,
        correlation_id,
    )


@router.get("/documents", response_model=list[AdminDocumentItemResponse])
def admin_list_documents(
    subject: AuthenticatedSubject = Depends(get_current_subject),
    ingestion_service: SecureIngestionService = Depends(get_ingestion_service),
    correlation_id: str = Depends(get_correlation_id),
) -> list[AdminDocumentItemResponse]:
    rows = ingestion_service.list_tenant_documents_admin(subject, correlation_id)
    return [AdminDocumentItemResponse(**r) for r in rows]


@router.patch("/documents/{document_id}", response_model=AdminDocumentItemResponse)
def admin_update_document(
    document_id: str,
    payload: AdminDocumentUpdateRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    ingestion_service: SecureIngestionService = Depends(get_ingestion_service),
    correlation_id: str = Depends(get_correlation_id),
) -> AdminDocumentItemResponse:
    row = ingestion_service.update_document_admin(
        subject,
        document_id,
        source_policy_id=payload.source_policy_id,
        department_id=payload.department_id,
        active=payload.active,
        title=payload.title,
        correlation_id=correlation_id,
    )
    return AdminDocumentItemResponse(**row)


@router.delete("/documents/{document_id}", response_model=AdminDocumentItemResponse)
def admin_deactivate_document(
    document_id: str,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    ingestion_service: SecureIngestionService = Depends(get_ingestion_service),
    correlation_id: str = Depends(get_correlation_id),
) -> AdminDocumentItemResponse:
    row = ingestion_service.deactivate_document_admin(subject, document_id, correlation_id)
    return AdminDocumentItemResponse(**row)


@router.get("/overview", response_model=AdminOverviewResponse)
def admin_overview(
    subject: AuthenticatedSubject = Depends(get_current_subject),
    policy_admin: PolicyAdminService = Depends(get_policy_admin_service),
    ingestion_service: SecureIngestionService = Depends(get_ingestion_service),
    correlation_id: str = Depends(get_correlation_id),
) -> AdminOverviewResponse:
    id_metrics = policy_admin.get_identity_policy_overview(subject, correlation_id)
    doc_metrics = ingestion_service.get_tenant_document_metrics(subject, correlation_id)
    return AdminOverviewResponse(
        tenant_id=subject.tenant_id,
        **id_metrics,
        **doc_metrics,
    )
