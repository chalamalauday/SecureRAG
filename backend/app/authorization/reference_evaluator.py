"""Reference authorization evaluator supporting RBAC, ABAC, ACL, and expiration.

Used for Phase 1 synthetic dataset validation and baseline retrieval experiments.
"""
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from backend.app.core.config import DEFAULT_REFERENCE_TIME, parse_utc_timestamp


@dataclass(frozen=True)
class AuthorizationDecision:
    """Structured authorization decision returned by the reference evaluator."""

    allowed: bool
    reason_code: str
    policy_version: int | None
    evaluated_at: str
    audit_id: str


def _deny(
    reason_code: str,
    evaluated_at: str,
    policy_version: int | None = None,
    generate_audit_id: bool = True,
) -> AuthorizationDecision:
    return AuthorizationDecision(
        allowed=False,
        reason_code=reason_code,
        policy_version=policy_version,
        evaluated_at=evaluated_at,
        audit_id=str(uuid.uuid4()) if generate_audit_id else "",
    )


def _check_policy_window(policy: Mapping[str, Any], eval_dt: datetime) -> str | None:
    """Return a denial reason code if the policy validity window does not cover eval_dt."""
    valid_from = policy.get("valid_from")
    valid_until = policy.get("valid_until")
    try:
        if valid_from is not None and eval_dt < parse_utc_timestamp(str(valid_from)):
            return "POLICY_NOT_YET_VALID"
        if valid_until is not None and eval_dt >= parse_utc_timestamp(str(valid_until)):
            return "POLICY_EXPIRED"
    except ValueError:
        return "INVALID_POLICY_METADATA"
    return None


def _check_abac_constraints(user: Mapping[str, Any], policy: Mapping[str, Any]) -> str | None:
    """Validate mandatory ABAC attributes on the user against policy constraints."""
    min_clearance = policy.get("min_clearance")
    user_clearance = user.get("clearance")
    if not isinstance(min_clearance, int) or not isinstance(user_clearance, int):
        return "INVALID_CLEARANCE_METADATA"
    if user_clearance < min_clearance:
        return "INSUFFICIENT_CLEARANCE"

    single_dept = policy.get("department")
    allowed_depts = policy.get("allowed_departments")
    user_dept = user.get("department")
    if single_dept is not None and user_dept != single_dept:
        return "DEPARTMENT_MISMATCH"
    if allowed_depts is not None and user_dept not in allowed_depts:
        return "DEPARTMENT_MISMATCH"

    required_project = policy.get("required_project")
    if required_project is not None:
        user_projects = set(user.get("projects") or ())
        if required_project not in user_projects:
            return "PROJECT_MEMBERSHIP_REQUIRED"
    return None


def evaluate_policy(
    user: Mapping[str, Any] | None,
    policy: Mapping[str, Any] | None,
    action: str = "read",
    evaluated_at: str = DEFAULT_REFERENCE_TIME,
    generate_audit_id: bool = True,
) -> AuthorizationDecision:
    """Evaluate a single policy against a subject under RBAC, ABAC, ACL, and validity rules."""
    if not user or user.get("active") is not True:
        return _deny("SUBJECT_INACTIVE_OR_MISSING", evaluated_at, generate_audit_id=generate_audit_id)
    if not policy or policy.get("active", True) is not True:
        return _deny("POLICY_MISSING_OR_INACTIVE", evaluated_at, generate_audit_id=generate_audit_id)

    policy_version = policy.get("version")
    if not isinstance(policy_version, int) or policy_version < 1:
        return _deny("INVALID_POLICY_METADATA", evaluated_at, generate_audit_id=generate_audit_id)

    if policy.get("tenant_id") != user.get("tenant_id"):
        return _deny("TENANT_MISMATCH", evaluated_at, policy_version, generate_audit_id=generate_audit_id)

    try:
        eval_dt = parse_utc_timestamp(evaluated_at)
    except ValueError:
        return _deny("INVALID_EVALUATION_TIMESTAMP", evaluated_at, policy_version, generate_audit_id=generate_audit_id)

    window_denial = _check_policy_window(policy, eval_dt)
    if window_denial:
        return _deny(window_denial, evaluated_at, policy_version, generate_audit_id=generate_audit_id)

    allowed_actions = policy.get("allowed_actions") or ["read"]
    if action not in allowed_actions:
        return _deny("ACTION_NOT_PERMITTED", evaluated_at, policy_version, generate_audit_id=generate_audit_id)

    user_id = user.get("id")
    user_roles = set(user.get("roles") or ())
    if user_id in set(policy.get("denied_users") or ()):
        return _deny("EXPLICIT_USER_DENY", evaluated_at, policy_version, generate_audit_id=generate_audit_id)
    if user_roles & set(policy.get("denied_roles") or ()):
        return _deny("EXPLICIT_ROLE_DENY", evaluated_at, policy_version, generate_audit_id=generate_audit_id)

    abac_denial = _check_abac_constraints(user, policy)
    if abac_denial:
        return _deny(abac_denial, evaluated_at, policy_version, generate_audit_id=generate_audit_id)

    has_role_grant = bool(user_roles & set(policy.get("roles") or ()))
    has_user_grant = user_id in set(policy.get("users") or ())
    if not (has_role_grant or has_user_grant):
        return _deny("NO_MATCHING_GRANT", evaluated_at, policy_version, generate_audit_id=generate_audit_id)

    return AuthorizationDecision(
        allowed=True,
        reason_code="ALLOW",
        policy_version=policy_version,
        evaluated_at=evaluated_at,
        audit_id=str(uuid.uuid4()) if generate_audit_id else "",
    )


def evaluate_span_access(
    user: Mapping[str, Any] | None,
    document: Mapping[str, Any] | None,
    span: Mapping[str, Any] | None,
    policies: Mapping[str, Mapping[str, Any]],
    action: str = "read",
    evaluated_at: str = DEFAULT_REFERENCE_TIME,
    generate_audit_id: bool = True,
) -> AuthorizationDecision:
    """Enforce tenant consistency plus both source document and span policies."""
    if not user or user.get("active") is not True:
        return _deny("SUBJECT_INACTIVE_OR_MISSING", evaluated_at, generate_audit_id=generate_audit_id)
    if not document or document.get("active") is not True:
        return _deny("DOCUMENT_MISSING_OR_INACTIVE", evaluated_at, generate_audit_id=generate_audit_id)
    if not span or span.get("active", True) is not True:
        return _deny("SPAN_MISSING_OR_INACTIVE", evaluated_at, generate_audit_id=generate_audit_id)

    if not (user.get("tenant_id") == document.get("tenant_id") == span.get("tenant_id")):
        return _deny("TENANT_MISMATCH", evaluated_at, generate_audit_id=generate_audit_id)
    if span.get("document_id") != document.get("id"):
        return _deny("DOCUMENT_SPAN_MISMATCH", evaluated_at, generate_audit_id=generate_audit_id)

    doc_decision = evaluate_policy(
        user,
        policies.get(str(document.get("source_policy_id"))),
        action=action,
        evaluated_at=evaluated_at,
        generate_audit_id=generate_audit_id,
    )
    if not doc_decision.allowed:
        return doc_decision

    return evaluate_policy(
        user,
        policies.get(str(span.get("policy_id"))),
        action=action,
        evaluated_at=evaluated_at,
        generate_audit_id=generate_audit_id,
    )
