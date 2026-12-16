"""Authorization matrix, ABAC/RBAC/ACL, expiration, and revocation tests."""
from copy import deepcopy
import json

import pytest

from backend.app.authorization.reference_evaluator import evaluate_policy, evaluate_span_access
from backend.app.core.config import DATASET_DIR
from backend.app.retrieval.baseline import Corpus


@pytest.mark.security
def test_explicit_user_deny_overrides_allow() -> None:
    corpus = Corpus(DATASET_DIR)
    span = next(s for s in corpus.spans if s["id"] == "aster-finance-expense-p4")
    assert corpus.allows("aster-finance-manager", span) is False
    assert corpus.allows("aster-auditor", span) is True


@pytest.mark.security
def test_explicit_role_deny_overrides_role_allow() -> None:
    corpus = Corpus(DATASET_DIR)
    span = next(s for s in corpus.spans if s["id"] == "aster-executive-reports-p2")
    assert corpus.allows("aster-hr-manager", span) is False
    assert corpus.allows("aster-finance-manager", span) is True
    assert corpus.allows("aster-executive-exec", span) is True


@pytest.mark.security
def test_missing_or_invalid_policy_denies_fail_closed() -> None:
    corpus = Corpus(DATASET_DIR)
    span = deepcopy(corpus.spans[0])
    span["policy_id"] = "non-existent-policy"
    assert corpus.allows("aster-hr-employee", span) is False

    doc = deepcopy(corpus.documents[span["document_id"]])
    doc["source_policy_id"] = "non-existent-source-policy"
    decision = evaluate_span_access(
        corpus.users["aster-hr-employee"],
        doc,
        corpus.spans[0],
        corpus.policies,
    )
    assert decision.allowed is False
    assert decision.reason_code == "POLICY_MISSING_OR_INACTIVE"

    bad_policy = deepcopy(corpus.policies["aster-general-employee"])
    bad_policy["version"] = 0
    bad_decision = evaluate_policy(corpus.users["aster-hr-employee"], bad_policy)
    assert bad_decision.allowed is False
    assert bad_decision.reason_code == "INVALID_POLICY_METADATA"


@pytest.mark.security
def test_inactive_and_unknown_users_are_denied() -> None:
    corpus = Corpus(DATASET_DIR)
    for uid in ("unknown-user", "aster-inactive", "birch-inactive"):
        for span in corpus.spans:
            assert corpus.allows(uid, span) is False


@pytest.mark.security
def test_tenant_admin_access_is_explicitly_scoped() -> None:
    corpus = Corpus(DATASET_DIR)
    hr_span = next(s for s in corpus.spans if s["id"] == "aster-hr-handbook-p1")
    admin_span = next(s for s in corpus.spans if s["id"] == "aster-admin-runbook-p1")
    assert corpus.allows("aster-tenant-admin", hr_span) is False
    assert corpus.allows("aster-tenant-admin", admin_span) is True
    assert corpus.allows("birch-tenant-admin", admin_span) is False


@pytest.mark.security
def test_cross_tenant_isolation_enforced() -> None:
    corpus = Corpus(DATASET_DIR)
    aster_span = next(s for s in corpus.spans if s["id"] == "aster-hr-handbook-p1")
    assert corpus.allows("birch-hr-employee", aster_span) is False

    tampered = deepcopy(aster_span)
    tampered["tenant_id"] = "birch"
    assert corpus.allows("aster-hr-employee", tampered) is False


@pytest.mark.security
def test_time_bounded_and_expired_policies() -> None:
    corpus = Corpus(DATASET_DIR)
    expired_span = next(s for s in corpus.spans if s["id"] == "aster-engineering-spec-p4")
    assert corpus.allows("aster-engineering-manager", expired_span) is False
    assert corpus.allows("aster-engineering-manager", expired_span, reference_time="2026-03-01T00:00:00Z") is True

    active_bound_span = next(s for s in corpus.spans if s["id"] == "aster-engineering-docs-p2")
    assert corpus.allows("aster-engineering-engineer", active_bound_span) is True
    assert corpus.allows("aster-engineering-engineer", active_bound_span, reference_time="2028-01-01T00:00:00Z") is False


@pytest.mark.security
def test_cross_department_and_project_abac() -> None:
    corpus = Corpus(DATASET_DIR)
    apollo_span = next(s for s in corpus.spans if s["id"] == "aster-engineering-docs-p3")
    assert corpus.allows("aster-finance-employee", apollo_span) is True
    assert corpus.allows("aster-engineering-engineer", apollo_span) is True
    assert corpus.allows("aster-sales-manager", apollo_span) is False

    collab_span = next(s for s in corpus.spans if s["id"] == "aster-sales-agreements-p2")
    assert corpus.allows("aster-sales-manager", collab_span) is True
    assert corpus.allows("aster-legal-manager", collab_span) is True
    assert corpus.allows("aster-engineering-manager", collab_span) is False


@pytest.mark.security
def test_revocation_scenarios_without_reembedding() -> None:
    scenarios = json.loads((DATASET_DIR / "revocation_scenarios.json").read_text(encoding="utf-8"))
    for scenario in scenarios:
        corpus = Corpus(DATASET_DIR)
        uid = scenario["probe_user_id"]
        sid = scenario["probe_span_id"]
        span = next(s for s in corpus.spans if s["id"] == sid)
        vectors_ref = corpus.vectors

        assert corpus.allows(uid, span) is scenario["expected_before"], scenario["id"]

        mutation = scenario["mutation"]
        mtype = mutation["type"]
        if mtype == "deactivate_user":
            corpus.users[mutation["user_id"]]["active"] = False
        elif mtype == "remove_role":
            corpus.users[mutation["user_id"]]["roles"].remove(mutation["role"])
        elif mtype == "set_clearance":
            corpus.users[mutation["user_id"]]["clearance"] = mutation["clearance"]
        elif mtype == "add_denied_user":
            corpus.policies[mutation["policy_id"]]["denied_users"].append(mutation["user_id"])
        elif mtype == "set_valid_until":
            corpus.policies[mutation["policy_id"]]["valid_until"] = mutation["valid_until"]
        elif mtype == "deactivate_document":
            corpus.documents[mutation["document_id"]]["active"] = False
        else:
            raise AssertionError(f"Unknown mutation: {mtype}")

        assert corpus.allows(uid, span) is scenario["expected_after"], scenario["id"]
        assert corpus.vectors is vectors_ref


@pytest.mark.security
def test_manual_policy_composition_and_edge_cases() -> None:
    """Manually authored cases independent of dataset generation expectations."""
    corpus = Corpus(DATASET_DIR)

    manual_cases = [
        # (user_id, span_id, expected_allowed, description)
        ("aster-hr-employee", "aster-hr-handbook-p1", True, "active employee reads general handbook span"),
        ("aster-hr-employee", "aster-hr-handbook-p2", True, "HR employee reads HR department span"),
        ("aster-finance-employee", "aster-hr-handbook-p2", False, "Finance employee denied HR department span"),
        ("aster-hr-manager", "aster-hr-handbook-p3", True, "HR manager reads HR salary policy span"),
        ("aster-hr-manager", "aster-hr-handbook-p4", False, "HR manager denied executive compensation span"),
        ("aster-executive-exec", "aster-hr-handbook-p4", True, "Executive reads executive compensation span"),
        ("aster-sales-employee", "aster-sales-reports-p3", True, "User-specific ACL grant allows lead sales rep"),
        ("aster-sales-manager", "aster-sales-reports-p3", False, "Manager without user ACL grant is denied"),
        ("aster-tenant-admin", "aster-admin-runbook-p1", True, "Scoped tenant admin reads admin runbook"),
        ("aster-tenant-admin", "aster-finance-report-p1", False, "Scoped tenant admin denied general employee report"),
        ("aster-inactive", "aster-hr-handbook-p1", False, "Inactive executive denied even general span"),
        ("birch-executive-exec", "aster-executive-reports-p4", False, "Cross-tenant executive denied aster board span"),
    ]
    for uid, sid, expected, desc in manual_cases:
        span = next(s for s in corpus.spans if s["id"] == sid)
        assert corpus.allows(uid, span) is expected, desc

    # Verify document source_policy_id AND span policy_id composition: restricting doc denies permissive span.
    restricted_doc = deepcopy(corpus.documents["aster-hr-handbook"])
    restricted_doc["source_policy_id"] = "aster-executive-only"
    permissive_span = next(s for s in corpus.spans if s["id"] == "aster-hr-handbook-p1")
    decision = evaluate_span_access(
        corpus.users["aster-hr-employee"],
        restricted_doc,
        permissive_span,
        corpus.policies,
    )
    assert decision.allowed is False
    assert decision.reason_code in {"INSUFFICIENT_CLEARANCE", "NO_MATCHING_GRANT"}

    # Verify malformed policy timestamps and missing clearance fail closed.
    bad_ts_policy = deepcopy(corpus.policies["aster-general-employee"])
    bad_ts_policy["valid_until"] = "not-a-timestamp"
    assert evaluate_policy(corpus.users["aster-hr-employee"], bad_ts_policy).reason_code == "INVALID_POLICY_METADATA"

    bad_user = deepcopy(corpus.users["aster-hr-employee"])
    bad_user["clearance"] = None
    assert evaluate_policy(bad_user, corpus.policies["aster-general-employee"]).reason_code == "INVALID_CLEARANCE_METADATA"


@pytest.mark.security
def test_zero_false_allow_and_zero_false_deny_rates() -> None:
    from research.experiments.run_baseline import measure_authorization_error_rates

    corpus = Corpus(DATASET_DIR)
    rates = measure_authorization_error_rates(corpus)
    assert rates["total_decisions"] == 28 * 106
    assert rates["false_allow_count"] == 0
    assert rates["false_deny_count"] == 0
    assert rates["false_allow_rate"] == 0.0
    assert rates["false_deny_rate"] == 0.0
