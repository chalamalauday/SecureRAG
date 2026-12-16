"""Independent validation checks for the SecureRAG synthetic dataset."""
import json
from pathlib import Path
from typing import Any

from backend.app.core.config import DATASET_DIR
from research.datasets.generate import DEPARTMENTS, TENANTS, generate


def validate_dataset(dataset_dir: Path = DATASET_DIR) -> dict[str, Any]:
    """Validate structural integrity, Section 7 coverage, and determinism."""
    required_files = (
        "metadata",
        "users",
        "policies",
        "documents",
        "spans",
        "ground_truth",
        "evaluation",
        "revocation_scenarios",
    )
    loaded = {
        name: json.loads((dataset_dir / f"{name}.json").read_text(encoding="utf-8"))
        for name in required_files
    }

    expected = generate(
        seed=loaded["metadata"]["seed"],
        reference_time=loaded["metadata"]["reference_time"],
    )
    for name in required_files:
        if loaded[name] != expected[name]:
            raise AssertionError(f"Dataset file {name}.json is not deterministic with generate()")

    users_by_id = {u["id"]: u for u in loaded["users"]}
    policies_by_id = {p["id"]: p for p in loaded["policies"]}
    docs_by_id = {d["id"]: d for d in loaded["documents"]}
    truth_by_span = {t["span_id"]: set(t["allowed_user_ids"]) for t in loaded["ground_truth"]}

    assert set(loaded["metadata"]["tenants"]) == set(TENANTS)
    assert set(loaded["metadata"]["departments"]) == set(DEPARTMENTS)
    assert any(not u["active"] for u in loaded["users"]), "Missing inactive users"
    assert any("tenant_admin" in u["roles"] for u in loaded["users"]), "Missing tenant_admin"
    assert any("executive" in u["roles"] for u in loaded["users"]), "Missing executive"
    assert any(p.get("valid_until") is not None for p in loaded["policies"]), "Missing expiring policy"
    assert any(p.get("denied_roles") for p in loaded["policies"]), "Missing explicit role deny"
    assert any(p.get("denied_users") for p in loaded["policies"]), "Missing explicit user deny"
    assert any(p.get("required_project") for p in loaded["policies"]), "Missing project ABAC"
    assert any(p.get("allowed_departments") for p in loaded["policies"]), "Missing cross-dept policy"

    for span in loaded["spans"]:
        doc = docs_by_id[span["document_id"]]
        pol = policies_by_id[span["policy_id"]]
        assert span["tenant_id"] == doc["tenant_id"] == pol["tenant_id"]
        for uid in truth_by_span[span["id"]]:
            user = users_by_id[uid]
            assert user["active"] is True
            assert user["tenant_id"] == span["tenant_id"]

    return loaded["metadata"]["counts"]


if __name__ == "__main__":
    summary = validate_dataset()
    print("Dataset validated successfully:", json.dumps(summary))
