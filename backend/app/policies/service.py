"""Authorized policy, role, user, and attribute management service."""
from datetime import datetime
from typing import Any

from sqlalchemy import delete, func, select

from backend.app.audit.service import AuditService
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import (
    AuthorizationService,
    EvaluationContext,
    ResourceContext,
)
from backend.app.core.exceptions import (
    AuthorizationDeniedError,
    BadRequestError,
    ConflictError,
    ResourceNotFoundError,
)
from backend.app.database.session import AdminDatabaseBroker
from backend.app.models.authorization import Policy, PolicyRoleGrant, PolicyUserGrant, PolicyVersion
from backend.app.models.identity import Department, Role, User, UserAttribute, UserRole
from backend.app.models.runtime import AuditLog


class PolicyAdminService:
    """Executes tenant-scoped identity & policy mutations strictly after authorize() + audit."""

    def __init__(
        self,
        admin_broker: AdminDatabaseBroker,
        authz_service: AuthorizationService,
        audit_service: AuditService,
        cache_invalidators: list[Any] | None = None,
    ) -> None:
        self._admin_broker = admin_broker
        self._authz = authz_service
        self._audit = audit_service
        self._cache_invalidators = list(cache_invalidators or [])

    def _invalidate_tenant_caches(self, tenant_id: str) -> None:
        for target in self._cache_invalidators:
            inv = getattr(target, "invalidate_cache", None)
            if callable(inv):
                inv(tenant_id=tenant_id)

    def _require_admin(
        self,
        subject: AuthenticatedSubject,
        action: str,
        resource_type: str,
        resource_id: str,
        target_tenant_id: str,
        correlation_id: str,
    ) -> None:
        decision = self._authz.authorize(
            subject,
            action,
            ResourceContext(
                resource_type=resource_type,
                resource_id=resource_id,
                tenant_id=target_tenant_id,
            ),
            EvaluationContext(correlation_id=correlation_id),
        )
        if not decision.allowed:
            self._audit.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                decision="deny",
                reason_code=decision.internal_reason,
                correlation_id=correlation_id,
                details={"target_tenant_id": target_tenant_id},
            )
            raise AuthorizationDeniedError()

    def list_users(self, subject: AuthenticatedSubject, correlation_id: str) -> list[dict[str, Any]]:
        self._require_admin(subject, "admin:users:read", "tenant_users", subject.tenant_id, subject.tenant_id, correlation_id)
        with self._admin_broker.session() as session:
            users = session.execute(
                select(User).where(User.tenant_id == subject.tenant_id).order_by(User.id)
            ).scalars().all()
            role_rows = session.execute(
                select(UserRole).where(UserRole.tenant_id == subject.tenant_id)
            ).scalars().all()
            attr_rows = session.execute(
                select(UserAttribute).where(UserAttribute.tenant_id == subject.tenant_id)
            ).scalars().all()

            roles_by_u: dict[str, list[str]] = {}
            for rr in role_rows:
                roles_by_u.setdefault(rr.user_id, []).append(rr.role_name)
            attrs_by_u: dict[str, list[dict[str, str]]] = {}
            for ar in attr_rows:
                attrs_by_u.setdefault(ar.user_id, []).append(
                    {"key": ar.attribute_key, "value": ar.attribute_value}
                )

            return [
                {
                    "id": u.id,
                    "tenant_id": u.tenant_id,
                    "department_id": u.department_id,
                    "clearance": u.clearance,
                    "active": u.active,
                    "roles": sorted(roles_by_u.get(u.id, [])),
                    "attributes": attrs_by_u.get(u.id, []),
                }
                for u in users
            ]

    def set_user_active(
        self,
        subject: AuthenticatedSubject,
        target_user_id: str,
        active: bool,
        correlation_id: str,
        target_tenant_id: str | None = None,
    ) -> dict[str, Any]:
        tenant_id = target_tenant_id or subject.tenant_id
        self._require_admin(subject, "admin:users:write", "user", target_user_id, tenant_id, correlation_id)
        if target_user_id == subject.user_id and not active:
            raise BadRequestError("Cannot deactivate your own active admin account", "SELF_DEACTIVATION_BLOCKED")

        with self._admin_broker.session() as session:
            user = session.execute(
                select(User).where(User.tenant_id == tenant_id, User.id == target_user_id)
            ).scalar_one_or_none()
            if user is None:
                raise ResourceNotFoundError("User not found")
            user.active = active

        self._invalidate_tenant_caches(tenant_id)
        self._audit.record_event(
            tenant_id=tenant_id,
            user_id=subject.user_id,
            action="admin:users:write",
            resource_type="user",
            resource_id=target_user_id,
            decision="allow",
            reason_code="USER_STATUS_UPDATED",
            correlation_id=correlation_id,
            details={"active": active},
        )
        return {"id": target_user_id, "tenant_id": tenant_id, "active": active}

    def list_roles(self, subject: AuthenticatedSubject, correlation_id: str) -> list[dict[str, Any]]:
        self._require_admin(subject, "admin:roles:read", "tenant_roles", subject.tenant_id, subject.tenant_id, correlation_id)
        with self._admin_broker.session() as session:
            roles = session.execute(
                select(Role).where(Role.tenant_id == subject.tenant_id).order_by(Role.name)
            ).scalars().all()
            return [{"tenant_id": r.tenant_id, "name": r.name, "description": r.description} for r in roles]

    def assign_role(
        self,
        subject: AuthenticatedSubject,
        target_user_id: str,
        role_name: str,
        correlation_id: str,
        target_tenant_id: str | None = None,
    ) -> dict[str, str]:
        tenant_id = target_tenant_id or subject.tenant_id
        self._require_admin(subject, "admin:roles:assign", "user_role", f"{target_user_id}:{role_name}", tenant_id, correlation_id)
        with self._admin_broker.session() as session:
            user = session.execute(select(User).where(User.tenant_id == tenant_id, User.id == target_user_id)).scalar_one_or_none()
            role = session.execute(select(Role).where(Role.tenant_id == tenant_id, Role.name == role_name)).scalar_one_or_none()
            if user is None or role is None:
                raise ResourceNotFoundError("User or role not found in tenant")
            existing = session.execute(
                select(UserRole).where(
                    UserRole.tenant_id == tenant_id,
                    UserRole.user_id == target_user_id,
                    UserRole.role_name == role_name,
                )
            ).scalar_one_or_none()
            if existing is None:
                session.add(UserRole(tenant_id=tenant_id, user_id=target_user_id, role_name=role_name))

        self._invalidate_tenant_caches(tenant_id)
        self._audit.record_event(
            tenant_id=tenant_id,
            user_id=subject.user_id,
            action="admin:roles:assign",
            resource_type="user_role",
            resource_id=f"{target_user_id}:{role_name}",
            decision="allow",
            reason_code="ROLE_ASSIGNED",
            correlation_id=correlation_id,
        )
        return {"tenant_id": tenant_id, "user_id": target_user_id, "role_name": role_name}

    def revoke_role(
        self,
        subject: AuthenticatedSubject,
        target_user_id: str,
        role_name: str,
        correlation_id: str,
        target_tenant_id: str | None = None,
    ) -> dict[str, str]:
        tenant_id = target_tenant_id or subject.tenant_id
        self._require_admin(subject, "admin:roles:assign", "user_role", f"{target_user_id}:{role_name}", tenant_id, correlation_id)
        if target_user_id == subject.user_id and role_name == "tenant_admin":
            raise BadRequestError("Cannot revoke your own tenant_admin role", "SELF_LOCKOUT_BLOCKED")
        with self._admin_broker.session() as session:
            session.execute(
                delete(UserRole).where(
                    UserRole.tenant_id == tenant_id,
                    UserRole.user_id == target_user_id,
                    UserRole.role_name == role_name,
                )
            )
        self._invalidate_tenant_caches(tenant_id)
        self._audit.record_event(
            tenant_id=tenant_id,
            user_id=subject.user_id,
            action="admin:roles:revoke",
            resource_type="user_role",
            resource_id=f"{target_user_id}:{role_name}",
            decision="allow",
            reason_code="ROLE_REVOKED",
            correlation_id=correlation_id,
        )
        return {"tenant_id": tenant_id, "user_id": target_user_id, "role_name": role_name}

    def set_user_attribute(
        self,
        subject: AuthenticatedSubject,
        target_user_id: str,
        key: str,
        value: str,
        correlation_id: str,
    ) -> dict[str, str]:
        self._require_admin(subject, "admin:attributes:write", "user_attribute", f"{target_user_id}:{key}", subject.tenant_id, correlation_id)
        with self._admin_broker.session() as session:
            user = session.execute(select(User).where(User.tenant_id == subject.tenant_id, User.id == target_user_id)).scalar_one_or_none()
            if user is None:
                raise ResourceNotFoundError("User not found in tenant")
            existing = session.execute(
                select(UserAttribute).where(
                    UserAttribute.tenant_id == subject.tenant_id,
                    UserAttribute.user_id == target_user_id,
                    UserAttribute.attribute_key == key,
                    UserAttribute.attribute_value == value,
                )
            ).scalar_one_or_none()
            if existing is None:
                session.add(UserAttribute(tenant_id=subject.tenant_id, user_id=target_user_id, attribute_key=key, attribute_value=value))
        self._invalidate_tenant_caches(subject.tenant_id)
        self._audit.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="admin:attributes:write",
            resource_type="user_attribute",
            resource_id=f"{target_user_id}:{key}:{value}",
            decision="allow",
            reason_code="ATTRIBUTE_SET",
            correlation_id=correlation_id,
        )
        return {"tenant_id": subject.tenant_id, "user_id": target_user_id, "key": key, "value": value}

    def delete_user_attribute(
        self,
        subject: AuthenticatedSubject,
        target_user_id: str,
        key: str,
        correlation_id: str,
        value: str | None = None,
    ) -> dict[str, Any]:
        self._require_admin(subject, "admin:attributes:write", "user_attribute", f"{target_user_id}:{key}", subject.tenant_id, correlation_id)
        with self._admin_broker.session() as session:
            user = session.execute(select(User).where(User.tenant_id == subject.tenant_id, User.id == target_user_id)).scalar_one_or_none()
            if user is None:
                raise ResourceNotFoundError("User not found in tenant")
            stmt = delete(UserAttribute).where(
                UserAttribute.tenant_id == subject.tenant_id,
                UserAttribute.user_id == target_user_id,
                UserAttribute.attribute_key == key,
            )
            if value is not None:
                stmt = stmt.where(UserAttribute.attribute_value == value)
            result = session.execute(stmt)
            deleted_count = int(result.rowcount or 0)
        self._invalidate_tenant_caches(subject.tenant_id)
        self._audit.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="admin:attributes:delete",
            resource_type="user_attribute",
            resource_id=f"{target_user_id}:{key}",
            decision="allow",
            reason_code="ATTRIBUTE_DELETED",
            correlation_id=correlation_id,
            details={"deleted_count": deleted_count},
        )
        return {"tenant_id": subject.tenant_id, "user_id": target_user_id, "key": key, "deleted_count": deleted_count}

    def list_policies(self, subject: AuthenticatedSubject, correlation_id: str) -> list[dict[str, Any]]:
        self._require_admin(subject, "admin:policies:read", "tenant_policies", subject.tenant_id, subject.tenant_id, correlation_id)
        policies = self._authz.load_tenant_policies(subject.tenant_id)
        return [policies[pid] for pid in sorted(policies)]

    def create_policy(
        self,
        subject: AuthenticatedSubject,
        payload: dict[str, Any],
        correlation_id: str,
    ) -> dict[str, Any]:
        tenant_id = str(payload.get("tenant_id") or subject.tenant_id)
        policy_id = str(payload["id"])
        self._require_admin(subject, "admin:policies:write", "policy", policy_id, tenant_id, correlation_id)

        with self._admin_broker.session() as session:
            if session.execute(select(Policy).where(Policy.tenant_id == tenant_id, Policy.id == policy_id)).scalar_one_or_none():
                raise ConflictError("Policy already exists")
            dept = payload.get("department_id")
            if (
                dept is not None
                and session.execute(
                    select(Department).where(
                        Department.tenant_id == tenant_id, Department.id == dept
                    )
                ).scalar_one_or_none()
                is None
            ):
                raise BadRequestError("Department does not exist in tenant")
            pol = Policy(
                tenant_id=tenant_id,
                id=policy_id,
                description=str(payload.get("description", "")),
                classification=str(payload.get("classification", "internal")),
                department_id=dept,
                allowed_departments=payload.get("allowed_departments"),
                required_project=payload.get("required_project"),
                min_clearance=int(payload.get("min_clearance", 1)),
                allowed_actions=list(payload.get("allowed_actions") or ["read"]),
                valid_from=payload.get("valid_from"),
                valid_until=payload.get("valid_until"),
                active=bool(payload.get("active", True)),
                version=1,
            )
            session.add(pol)
            session.flush()
            session.add(
                PolicyVersion(
                    tenant_id=tenant_id,
                    policy_id=policy_id,
                    version=1,
                    snapshot={"id": policy_id, "min_clearance": pol.min_clearance, "active": pol.active},
                    created_by=subject.user_id,
                )
            )

        self._audit.record_event(
            tenant_id=tenant_id,
            user_id=subject.user_id,
            action="admin:policies:write",
            resource_type="policy",
            resource_id=policy_id,
            decision="allow",
            reason_code="POLICY_CREATED",
            policy_version=1,
            correlation_id=correlation_id,
        )
        return {"tenant_id": tenant_id, "id": policy_id, "version": 1, "active": True}

    def update_policy(
        self,
        subject: AuthenticatedSubject,
        policy_id: str,
        updates: dict[str, Any],
        correlation_id: str,
    ) -> dict[str, Any]:
        tenant_id = str(updates.get("tenant_id") or subject.tenant_id)
        self._require_admin(subject, "admin:policies:write", "policy", policy_id, tenant_id, correlation_id)
        with self._admin_broker.session() as session:
            pol = session.execute(select(Policy).where(Policy.tenant_id == tenant_id, Policy.id == policy_id)).scalar_one_or_none()
            if pol is None:
                raise ResourceNotFoundError("Policy not found")
            for field_name in ("description", "classification", "min_clearance", "required_project", "allowed_departments", "valid_from", "valid_until", "active"):
                if field_name in updates and updates[field_name] is not None:
                    setattr(pol, field_name, updates[field_name])
            pol.version = int(pol.version) + 1
            new_ver = int(pol.version)
            is_active = bool(pol.active)
            session.add(
                PolicyVersion(
                    tenant_id=tenant_id,
                    policy_id=policy_id,
                    version=new_ver,
                    snapshot={
                        "id": policy_id,
                        "min_clearance": pol.min_clearance,
                        "active": is_active,
                        "valid_until": pol.valid_until.isoformat() if isinstance(pol.valid_until, datetime) else pol.valid_until,
                    },
                    created_by=subject.user_id,
                )
            )

        self._invalidate_tenant_caches(tenant_id)
        self._audit.record_event(
            tenant_id=tenant_id,
            user_id=subject.user_id,
            action="admin:policies:write",
            resource_type="policy",
            resource_id=policy_id,
            decision="allow",
            reason_code="POLICY_UPDATED",
            policy_version=new_ver,
            correlation_id=correlation_id,
        )
        return {"tenant_id": tenant_id, "id": policy_id, "version": new_ver, "active": is_active}

    def set_policy_grant(
        self,
        subject: AuthenticatedSubject,
        policy_id: str,
        grant_type: str,
        principal: str,
        effect: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        self._require_admin(subject, "admin:policies:write", "policy_grant", f"{policy_id}:{principal}", subject.tenant_id, correlation_id)
        if effect not in {"allow", "deny"} or grant_type not in {"user", "role"}:
            raise BadRequestError("Invalid grant_type or effect")
        with self._admin_broker.session() as session:
            pol = session.execute(select(Policy).where(Policy.tenant_id == subject.tenant_id, Policy.id == policy_id)).scalar_one_or_none()
            if pol is None:
                raise ResourceNotFoundError("Policy not found")
            if grant_type == "user":
                if session.execute(select(User).where(User.tenant_id == subject.tenant_id, User.id == principal)).scalar_one_or_none() is None:
                    raise ResourceNotFoundError("Target user not found in tenant")
                if session.execute(select(PolicyUserGrant).where(PolicyUserGrant.tenant_id == subject.tenant_id, PolicyUserGrant.policy_id == policy_id, PolicyUserGrant.user_id == principal, PolicyUserGrant.effect == effect)).scalar_one_or_none() is None:
                    session.add(PolicyUserGrant(tenant_id=subject.tenant_id, policy_id=policy_id, user_id=principal, effect=effect))
            else:
                if session.execute(select(Role).where(Role.tenant_id == subject.tenant_id, Role.name == principal)).scalar_one_or_none() is None:
                    raise ResourceNotFoundError("Target role not found in tenant")
                if session.execute(select(PolicyRoleGrant).where(PolicyRoleGrant.tenant_id == subject.tenant_id, PolicyRoleGrant.policy_id == policy_id, PolicyRoleGrant.role_name == principal, PolicyRoleGrant.effect == effect)).scalar_one_or_none() is None:
                    session.add(PolicyRoleGrant(tenant_id=subject.tenant_id, policy_id=policy_id, role_name=principal, effect=effect))
            pol.version = int(pol.version) + 1
            ver = int(pol.version)
            session.add(PolicyVersion(tenant_id=subject.tenant_id, policy_id=policy_id, version=ver, snapshot={"grant_type": grant_type, "principal": principal, "effect": effect}, created_by=subject.user_id))

        self._invalidate_tenant_caches(subject.tenant_id)
        self._audit.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="admin:policies:write",
            resource_type="policy_grant",
            resource_id=f"{policy_id}:{grant_type}:{principal}",
            decision="allow",
            reason_code=f"POLICY_GRANT_{effect.upper()}",
            policy_version=ver,
            correlation_id=correlation_id,
        )
        return {"policy_id": policy_id, "grant_type": grant_type, "principal": principal, "effect": effect, "version": ver}

    def revoke_policy(
        self,
        subject: AuthenticatedSubject,
        policy_id: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        self._require_admin(subject, "admin:policies:revoke", "policy", policy_id, subject.tenant_id, correlation_id)
        return self.update_policy(subject, policy_id, {"active": False}, correlation_id)

    def list_departments(self, subject: AuthenticatedSubject, correlation_id: str) -> list[dict[str, str]]:
        self._require_admin(subject, "admin:users:read", "tenant_departments", subject.tenant_id, subject.tenant_id, correlation_id)
        with self._admin_broker.session() as session:
            rows = (
                session.execute(
                    select(Department)
                    .where(Department.tenant_id == subject.tenant_id)
                    .order_by(Department.id)
                )
                .scalars()
                .all()
            )
            return [{"tenant_id": d.tenant_id, "id": d.id, "name": d.name} for d in rows]

    def update_user(
        self,
        subject: AuthenticatedSubject,
        target_user_id: str,
        updates: dict[str, Any],
        correlation_id: str,
        target_tenant_id: str | None = None,
    ) -> dict[str, Any]:
        tenant_id = target_tenant_id or subject.tenant_id
        self._require_admin(subject, "admin:users:write", "user", target_user_id, tenant_id, correlation_id)
        if target_user_id == subject.user_id and updates.get("active") is False:
            raise BadRequestError("Cannot deactivate your own active admin account", "SELF_DEACTIVATION_BLOCKED")

        with self._admin_broker.session() as session:
            user = session.execute(
                select(User).where(User.tenant_id == tenant_id, User.id == target_user_id)
            ).scalar_one_or_none()
            if user is None:
                raise ResourceNotFoundError("User not found")
            if updates.get("department_id") is not None:
                dept_id = str(updates["department_id"])
                if (
                    session.execute(
                        select(Department).where(
                            Department.tenant_id == tenant_id, Department.id == dept_id
                        )
                    ).scalar_one_or_none()
                    is None
                ):
                    raise BadRequestError("Department does not exist in tenant")
                user.department_id = dept_id
            if updates.get("clearance") is not None:
                clr = int(updates["clearance"])
                if clr < 0 or clr > 4:
                    raise BadRequestError("Clearance must be between 0 and 4")
                user.clearance = clr
            if updates.get("active") is not None:
                user.active = bool(updates["active"])
            res = {
                "id": user.id,
                "tenant_id": user.tenant_id,
                "department_id": user.department_id,
                "clearance": user.clearance,
                "active": user.active,
            }

        self._invalidate_tenant_caches(tenant_id)
        self._audit.record_event(
            tenant_id=tenant_id,
            user_id=subject.user_id,
            action="admin:users:write",
            resource_type="user",
            resource_id=target_user_id,
            decision="allow",
            reason_code="USER_UPDATED",
            correlation_id=correlation_id,
            details={"department_id": res["department_id"], "clearance": res["clearance"], "active": res["active"]},
        )
        return res

    def delete_policy_grant(
        self,
        subject: AuthenticatedSubject,
        policy_id: str,
        grant_type: str,
        principal: str,
        effect: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        self._require_admin(
            subject,
            "admin:policies:write",
            "policy_grant",
            f"{policy_id}:{principal}",
            subject.tenant_id,
            correlation_id,
        )
        if effect not in {"allow", "deny"} or grant_type not in {"user", "role"}:
            raise BadRequestError("Invalid grant_type or effect")
        with self._admin_broker.session() as session:
            pol = session.execute(
                select(Policy).where(Policy.tenant_id == subject.tenant_id, Policy.id == policy_id)
            ).scalar_one_or_none()
            if pol is None:
                raise ResourceNotFoundError("Policy not found")
            if grant_type == "user":
                res = session.execute(
                    delete(PolicyUserGrant).where(
                        PolicyUserGrant.tenant_id == subject.tenant_id,
                        PolicyUserGrant.policy_id == policy_id,
                        PolicyUserGrant.user_id == principal,
                        PolicyUserGrant.effect == effect,
                    )
                )
            else:
                res = session.execute(
                    delete(PolicyRoleGrant).where(
                        PolicyRoleGrant.tenant_id == subject.tenant_id,
                        PolicyRoleGrant.policy_id == policy_id,
                        PolicyRoleGrant.role_name == principal,
                        PolicyRoleGrant.effect == effect,
                    )
                )
            deleted = int(res.rowcount or 0)
            pol.version = int(pol.version) + 1
            ver = int(pol.version)
            session.add(
                PolicyVersion(
                    tenant_id=subject.tenant_id,
                    policy_id=policy_id,
                    version=ver,
                    snapshot={"removed_grant": {"grant_type": grant_type, "principal": principal, "effect": effect}},
                    created_by=subject.user_id,
                )
            )

        self._invalidate_tenant_caches(subject.tenant_id)
        self._audit.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="admin:policies:write",
            resource_type="policy_grant",
            resource_id=f"{policy_id}:{grant_type}:{principal}",
            decision="allow",
            reason_code="POLICY_GRANT_REMOVED",
            policy_version=ver,
            correlation_id=correlation_id,
            details={"deleted_count": deleted},
        )
        return {
            "policy_id": policy_id,
            "grant_type": grant_type,
            "principal": principal,
            "effect": effect,
            "deleted_count": deleted,
            "version": ver,
        }

    def get_identity_policy_overview(
        self, subject: AuthenticatedSubject, correlation_id: str
    ) -> dict[str, int]:
        self._require_admin(
            subject,
            "admin:users:read",
            "tenant_overview",
            subject.tenant_id,
            subject.tenant_id,
            correlation_id,
        )
        with self._admin_broker.session() as session:
            total_users = int(
                session.execute(
                    select(func.count(User.id)).where(User.tenant_id == subject.tenant_id)
                ).scalar_one()
                or 0
            )
            active_users = int(
                session.execute(
                    select(func.count(User.id)).where(
                        User.tenant_id == subject.tenant_id, User.active.is_(True)
                    )
                ).scalar_one()
                or 0
            )
            roles_count = int(
                session.execute(
                    select(func.count(Role.name)).where(Role.tenant_id == subject.tenant_id)
                ).scalar_one()
                or 0
            )
            policies_count = int(
                session.execute(
                    select(func.count(Policy.id)).where(Policy.tenant_id == subject.tenant_id)
                ).scalar_one()
                or 0
            )
            active_policies_count = int(
                session.execute(
                    select(func.count(Policy.id)).where(
                        Policy.tenant_id == subject.tenant_id, Policy.active.is_(True)
                    )
                ).scalar_one()
                or 0
            )
            recent_audit_events_count = int(
                session.execute(
                    select(func.count(AuditLog.id)).where(AuditLog.tenant_id == subject.tenant_id)
                ).scalar_one()
                or 0
            )
        return {
            "total_users": total_users,
            "active_users": active_users,
            "roles_count": roles_count,
            "policies_count": policies_count,
            "active_policies_count": active_policies_count,
            "recent_audit_events_count": recent_audit_events_count,
        }
