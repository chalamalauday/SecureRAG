"""Trusted user identity resolution from validated OIDC claims into PostgreSQL."""
from dataclasses import dataclass

from sqlalchemy import select

from backend.app.auth.oidc import ValidatedTokenClaims
from backend.app.core.exceptions import AuthenticationError, AuthorizationDeniedError
from backend.app.database.session import AdminDatabaseBroker
from backend.app.models.identity import Tenant, User, UserAttribute, UserRole


@dataclass(frozen=True)
class AuthenticatedSubject:
    """Authoritative internal SecureRAG identity resolved from PostgreSQL."""

    user_id: str
    tenant_id: str
    department_id: str
    clearance: int
    active: bool
    roles: frozenset[str]
    projects: frozenset[str]
    oidc_sub: str
    token_jti: str | None = None


class IdentityResolutionService:
    """Maps a validated OIDC subject to an authoritative PostgreSQL user record.

    Never trusts client-supplied user_id, tenant_id, roles, or clearance headers.
    """

    def __init__(self, admin_broker: AdminDatabaseBroker) -> None:
        self._admin_broker = admin_broker

    def resolve_subject(self, claims: ValidatedTokenClaims) -> AuthenticatedSubject:
        """Look up internal user by issuer-qualified (`iss#sub`) or canonical OIDC subject."""
        with self._admin_broker.session() as session:
            issuer_qualified_sub = f"{claims.iss.rstrip('/')}#{claims.sub}"
            # 1. Explicit issuer+subject mapping in rag.user_attributes (`oidc_subject`),
            # falling back to bare `claims.sub` oidc_subject only when issuer-scoped absent.
            mapped = session.execute(
                select(UserAttribute.tenant_id, UserAttribute.user_id).where(
                    UserAttribute.attribute_key == "oidc_subject",
                    UserAttribute.attribute_value == issuer_qualified_sub,
                )
            ).all()
            if not mapped:
                mapped = session.execute(
                    select(UserAttribute.tenant_id, UserAttribute.user_id).where(
                        UserAttribute.attribute_key == "oidc_subject",
                        UserAttribute.attribute_value == claims.sub,
                    )
                ).all()

            user_row: User | None = None
            if len(mapped) > 1:
                raise AuthenticationError("Ambiguous OIDC subject mapping", "IDENTITY_AMBIGUOUS")
            if len(mapped) == 1:
                t_id, u_id = mapped[0]
                user_row = session.execute(
                    select(User).where(User.tenant_id == t_id, User.id == u_id)
                ).scalar_one_or_none()
            else:
                # 2. Direct subject-to-id match (used when IdP sub equals canonical user.id).
                matches = session.execute(select(User).where(User.id == claims.sub)).scalars().all()
                if len(matches) > 1:
                    raise AuthenticationError("Ambiguous user subject identifier", "IDENTITY_AMBIGUOUS")
                if len(matches) == 1:
                    user_row = matches[0]

            if user_row is None:
                raise AuthenticationError("Unknown identity subject", "IDENTITY_UNKNOWN")

            tenant_row = session.execute(
                select(Tenant).where(Tenant.id == user_row.tenant_id)
            ).scalar_one_or_none()
            if tenant_row is None or not tenant_row.active:
                raise AuthorizationDeniedError("Tenant is inactive or missing", "TENANT_INACTIVE")

            if claims.tenant_claim is not None and claims.tenant_claim != user_row.tenant_id:
                raise AuthenticationError("Token tenant claim mismatch", "TENANT_CLAIM_MISMATCH")

            if not user_row.active:
                raise AuthorizationDeniedError("User account is inactive", "USER_INACTIVE")

            roles = frozenset(
                session.execute(
                    select(UserRole.role_name).where(
                        UserRole.tenant_id == user_row.tenant_id,
                        UserRole.user_id == user_row.id,
                    )
                )
                .scalars()
                .all()
            )
            projects = frozenset(
                session.execute(
                    select(UserAttribute.attribute_value).where(
                        UserAttribute.tenant_id == user_row.tenant_id,
                        UserAttribute.user_id == user_row.id,
                        UserAttribute.attribute_key == "project",
                    )
                )
                .scalars()
                .all()
            )

            return AuthenticatedSubject(
                user_id=user_row.id,
                tenant_id=user_row.tenant_id,
                department_id=user_row.department_id,
                clearance=user_row.clearance,
                active=user_row.active,
                roles=roles,
                projects=projects,
                oidc_sub=claims.sub,
                token_jti=claims.jti,
            )
