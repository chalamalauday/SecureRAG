"""Tests for deterministic synthetic dataset generation and ground-truth integrity."""
import json

import pytest

from backend.app.core.config import DATASET_DIR
from backend.app.retrieval.baseline import Corpus
from research.datasets.generate import DEPARTMENTS, TENANTS, generate
from research.datasets.validate import validate_dataset


@pytest.mark.unit
def test_dataset_validation_passes() -> None:
    counts = validate_dataset(DATASET_DIR)
    assert counts["users"] == 28
    assert counts["policies"] == 42
    assert counts["documents"] == 34
    assert counts["spans"] == 106
    assert counts["ground_truth"] == 106
    assert counts["evaluation"] == 2968


@pytest.mark.unit
def test_dataset_generation_is_deterministic() -> None:
    first = generate()
    second = generate()
    assert first == second


@pytest.mark.unit
def test_section7_coverage_present() -> None:
    corpus = Corpus(DATASET_DIR)
    depts = {d["department"] for d in corpus.documents.values()}
    assert set(DEPARTMENTS).issubset(depts)
    assert {u["tenant_id"] for u in corpus.users.values()} == set(TENANTS)

    doc_types = {d["document_type"] for d in corpus.documents.values()}
    expected_types = {
        "employee_handbook",
        "salary_policy",
        "leave_policy",
        "financial_report",
        "engineering_doc",
        "project_spec",
        "sales_report",
        "customer_agreement",
        "legal_policy",
        "executive_report",
    }
    assert expected_types.issubset(doc_types)


@pytest.mark.security
def test_every_user_and_span_matches_independent_ground_truth() -> None:
    corpus = Corpus(DATASET_DIR)
    for uid in corpus.users:
        for span in corpus.spans:
            assert corpus.allows(uid, span) == (uid in corpus.truth[span["id"]]), (
                f"Mismatch for user={uid}, span={span['id']}"
            )


@pytest.mark.unit
def test_evaluation_cases_match_ground_truth() -> None:
    corpus = Corpus(DATASET_DIR)
    for case in corpus.evaluation:
        expected = case["user_id"] in corpus.truth[case["target_span_id"]]
        assert case["expected_target_allowed"] is expected


@pytest.mark.unit
def test_revocation_fixtures_present() -> None:
    scenarios = json.loads((DATASET_DIR / "revocation_scenarios.json").read_text(encoding="utf-8"))
    assert len(scenarios) == 6
