"""Identity self-service endpoints (/api/v1/me)."""
from fastapi import APIRouter, Depends

from backend.app.api.deps import get_authz_service, get_correlation_id, get_current_subject
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import (
    ADMIN_ACTIONS,
    AuthorizationService,
    EvaluationContext,
    ResourceContext,
)
from backend.app.schemas.auth import (
    AuthorizedPolicySummary,
    PermissionSummaryResponse,
    UserProfileResponse,
)

router = APIRouter(prefix="/api/v1", tags=["identity"])


@router.get("/me", response_model=UserProfileResponse)
def get_me(subject: AuthenticatedSubject = Depends(get_current_subject)) -> UserProfileResponse:
    return UserProfileResponse(
        user_id=subject.user_id,
        tenant_id=subject.tenant_id,
        department_id=subject.department_id,
        clearance=subject.clearance,
        active=subject.active,
        roles=sorted(subject.roles),
        projects=sorted(subject.projects),
        oidc_sub=subject.oidc_sub,
    )


@router.get("/me/permissions", response_model=PermissionSummaryResponse)
def get_my_permissions(
    subject: AuthenticatedSubject = Depends(get_current_subject),
    authz_service: AuthorizationService = Depends(get_authz_service),
    correlation_id: str = Depends(get_correlation_id),
) -> PermissionSummaryResponse:
    policies = authz_service.load_tenant_policies(subject.tenant_id)
    ctx = EvaluationContext(correlation_id=correlation_id, policies=policies)

    authorized: list[AuthorizedPolicySummary] = []
    for pid in sorted(policies):
        pol = policies[pid]
        decision = authz_service.authorize(
            subject,
            "read",
            ResourceContext(
                resource_type="policy_check",
                resource_id=pid,
                tenant_id=subject.tenant_id,
                source_policy_id=pid,
            ),
            ctx,
        )
        if decision.allowed:
            authorized.append(
                AuthorizedPolicySummary(
                    policy_id=pid,
                    classification=str(pol.get("classification", "internal")),
                    allowed_actions=list(pol.get("allowed_actions") or ["read"]),
                    version=int(pol.get("version", 1)),
                )
            )

    admin_actions = sorted(ADMIN_ACTIONS) if "tenant_admin" in subject.roles and subject.active else []
    return PermissionSummaryResponse(
        user_id=subject.user_id,
        tenant_id=subject.tenant_id,
        roles=sorted(subject.roles),
        clearance=subject.clearance,
        admin_actions=admin_actions,
        authorized_policies=authorized,
    )
