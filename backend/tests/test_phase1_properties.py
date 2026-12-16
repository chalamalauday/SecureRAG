"""Property-based security invariants using Hypothesis."""
from copy import deepcopy

from hypothesis import given, settings, strategies as st
import pytest

from backend.app.authorization.reference_evaluator import evaluate_policy
from backend.app.core.config import DATASET_DIR
from backend.app.retrieval.baseline import Corpus

CORPUS = Corpus(DATASET_DIR)
USER_IDS = sorted(CORPUS.users.keys())


@pytest.mark.property
@settings(max_examples=50)
@given(
    roles=st.lists(st.sampled_from(["employee", "manager", "hr_manager", "executive", "auditor"]), min_size=1, max_size=5),
    clearance=st.integers(min_value=0, max_value=4),
)
def test_inactive_user_always_denied_regardless_of_roles_or_clearance(roles: list[str], clearance: int) -> None:
    user = {
        "id": "prop-inactive",
        "tenant_id": "aster",
        "department": "hr",
        "roles": roles,
        "projects": ["project-apollo", "project-orion"],
        "clearance": clearance,
        "active": False,
    }
    policy = CORPUS.policies["aster-general-employee"]
    decision = evaluate_policy(user, policy)
    assert decision.allowed is False


@pytest.mark.property
@settings(max_examples=50)
@given(
    user_id=st.text(min_size=1, max_size=24),
    role=st.sampled_from(["employee", "manager", "executive"]),
    clearance=st.integers(min_value=1, max_value=4),
)
def test_explicit_deny_always_overrides_user_and_role_allow(user_id: str, role: str, clearance: int) -> None:
    user = {
        "id": user_id,
        "tenant_id": "aster",
        "department": "finance",
        "roles": [role],
        "projects": [],
        "clearance": clearance,
        "active": True,
    }
    policy = deepcopy(CORPUS.policies["aster-general-employee"])
    policy["roles"] = [role]
    policy["users"] = [user_id]
    policy["denied_users"] = [user_id]
    assert evaluate_policy(user, policy).allowed is False

    policy["denied_users"] = []
    policy["denied_roles"] = [role]
    assert evaluate_policy(user, policy).allowed is False


@pytest.mark.property
@settings(max_examples=50)
@given(
    user_id=st.sampled_from(USER_IDS),
    query=st.text(min_size=0, max_size=120),
    granularity=st.sampled_from(["document", "section", "chunk"]),
    top_k=st.integers(min_value=1, max_value=15),
)
def test_strict_pre_retrieval_never_scores_unauthorized_spans(
    user_id: str,
    query: str,
    granularity: str,
    top_k: int,
) -> None:
    expected = {sid for sid, allowed in CORPUS.truth.items() if user_id in allowed}
    outcome = CORPUS.search(user_id, query, granularity=granularity, timing="pre", top_k=top_k)
    assert set(outcome["scored_ids"]) <= expected
    assert set(outcome["candidate_ids"]) <= expected
    assert set(outcome["returned_ids"]) <= expected
