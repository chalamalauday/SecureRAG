"""Deterministic Phase 4 synthetic mixed-permission ingestion evaluation dataset (v4-ingest).

Preserves the original `research/datasets/v1/` corpus completely untouched. Generates realistic
multi-region enterprise documents (HR, Finance, Engineering, Legal, Executive) across two tenants
(`aster`, `birch`) with independent security boundary & chunk authorization specifications.
"""
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from backend.app.core.config import REPO_ROOT

PHASE4_DATASET_DIR = REPO_ROOT / "research" / "datasets" / "phase4_ingestion_v1"
PHASE4_DATASET_SEED = 20261210
PHASE4_REFERENCE_TIME = "2026-12-10T00:00:00Z"


def _repeat_clause(sentence: str, count: int) -> str:
    return " ".join(sentence for _ in range(count))


@dataclass(frozen=True)
class IngestionEvalDoc:
    document_id: str
    tenant_id: str
    department_id: str
    document_type: str
    title: str
    file_format: str
    content: str
    source_policy_id: str
    section_policies: dict[str, str]
    span_policies: dict[str, str]
    expected_region_policies: list[tuple[str, ...]]  # independent boundary ground truth


def build_phase4_policies() -> dict[str, dict[str, Any]]:
    """Authoritative policy set with independent rule specs covering RBAC, ABAC, ACL, deny, expiry."""
    return {
        "pol_aster_public": {
            "id": "pol_aster_public",
            "tenant_id": "aster",
            "classification": "internal",
            "department": None,
            "allowed_departments": None,
            "required_project": None,
            "min_clearance": 1,
            "allowed_actions": ["read"],
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2099-01-01T00:00:00Z",
            "active": True,
            "version": 1,
            "roles": ["employee"],
            "denied_roles": [],
            "users": [],
            "denied_users": [],
        },
        "pol_aster_hr_comp": {
            "id": "pol_aster_hr_comp",
            "tenant_id": "aster",
            "classification": "restricted",
            "department": "hr",
            "allowed_departments": ["hr"],
            "required_project": None,
            "min_clearance": 3,
            "allowed_actions": ["read"],
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2099-01-01T00:00:00Z",
            "active": True,
            "version": 2,
            "roles": ["hr_manager"],
            "denied_roles": ["auditor"],
            "users": [],
            "denied_users": ["aster-hr-employee"],
        },
        "pol_aster_fin_table": {
            "id": "pol_aster_fin_table",
            "tenant_id": "aster",
            "classification": "restricted",
            "department": "finance",
            "allowed_departments": ["finance"],
            "required_project": None,
            "min_clearance": 3,
            "allowed_actions": ["read"],
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2099-01-01T00:00:00Z",
            "active": True,
            "version": 1,
            "roles": ["finance_manager"],
            "denied_roles": [],
            "users": [],
            "denied_users": [],
        },
        "pol_aster_eng_apollo": {
            "id": "pol_aster_eng_apollo",
            "tenant_id": "aster",
            "classification": "confidential",
            "department": "engineering",
            "allowed_departments": ["engineering"],
            "required_project": "apollo",
            "min_clearance": 2,
            "allowed_actions": ["read"],
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2099-01-01T00:00:00Z",
            "active": True,
            "version": 1,
            "roles": ["engineer", "manager"],
            "denied_roles": [],
            "users": [],
            "denied_users": ["aster-blocked-eng"],
        },
        "pol_aster_legal_expired": {
            "id": "pol_aster_legal_expired",
            "tenant_id": "aster",
            "classification": "restricted",
            "department": "legal",
            "allowed_departments": ["legal"],
            "required_project": None,
            "min_clearance": 2,
            "allowed_actions": ["read"],
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2023-01-01T00:00:00Z",
            "active": True,
            "version": 1,
            "roles": ["legal_counsel"],
            "denied_roles": [],
            "users": [],
            "denied_users": [],
        },
        "pol_aster_exec_strat": {
            "id": "pol_aster_exec_strat",
            "tenant_id": "aster",
            "classification": "executive",
            "department": "executive",
            "allowed_departments": ["executive"],
            "required_project": None,
            "min_clearance": 4,
            "allowed_actions": ["read"],
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2099-01-01T00:00:00Z",
            "active": True,
            "version": 1,
            "roles": ["executive"],
            "denied_roles": [],
            "users": [],
            "denied_users": [],
        },
        "pol_birch_internal": {
            "id": "pol_birch_internal",
            "tenant_id": "birch",
            "classification": "internal",
            "department": None,
            "allowed_departments": None,
            "required_project": None,
            "min_clearance": 1,
            "allowed_actions": ["read"],
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2099-01-01T00:00:00Z",
            "active": True,
            "version": 1,
            "roles": ["employee"],
            "denied_roles": [],
            "users": [],
            "denied_users": [],
        },
        "pol_birch_exec": {
            "id": "pol_birch_exec",
            "tenant_id": "birch",
            "classification": "executive",
            "department": "executive",
            "allowed_departments": ["executive"],
            "required_project": None,
            "min_clearance": 4,
            "allowed_actions": ["read"],
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2099-01-01T00:00:00Z",
            "active": True,
            "version": 1,
            "roles": ["executive"],
            "denied_roles": [],
            "users": [],
            "denied_users": [],
        },
    }


def build_phase4_eval_documents() -> list[IngestionEvalDoc]:
    """Create controlled mixed-permission enterprise documents with boundary shifts inside sections."""
    # Note block indices (1-based) match MarkdownParser block emission order.
    hr_md = "\n\n".join(
        [
            "# Aster Enterprise HR & Compensation Handbook",
            _repeat_clause(
                "Standard Aster paid time off allows 20 annual leave days plus public holidays for full-time staff.",
                18,
            ),
            _repeat_clause(
                "CONFIDENTIAL HR SALARY BAND: L6 Staff Engineer compensation ranges from 215000 to 260000 USD with 20 percent bonus.",
                14,
            ),
            "## Executive Bonus Addendum",
            _repeat_clause(
                "EXECUTIVE ONLY: Board-approved retention equity awards vest quarterly upon EBITDA margin targets.",
                12,
            ),
        ]
    )

    fin_md = "\n\n".join(
        [
            "# Q4 Consolidated Financial Summary",
            _repeat_clause(
                "Aster quarterly operating updates highlight steady enterprise subscription renewals and cloud cost discipline.",
                18,
            ),
            "| Metric | Q3 Actual | Q4 Restricted Forecast |\n| --- | --- | --- |\n| Gross Margin | 71.2% | 74.8% (Finance Restricted) |\n| Cash Reserve | 42.1M | 46.5M (Finance Restricted) |",
            _repeat_clause(
                "General variance notes explain foreign exchange adjustments across European billing entities.",
                16,
            ),
        ]
    )

    eng_md = "\n\n".join(
        [
            "# Engineering Platform Architecture Overview",
            _repeat_clause(
                "All engineering teams use standardized CI build pipelines and parameterized PostgreSQL query libraries.",
                18,
            ),
            _repeat_clause(
                "PROJECT APOLLO KEY ROTATION: Hardware security modules rotate tenant context keys every 24 hours via internal RPC.",
                16,
            ),
        ]
    )

    legal_md = "\n\n".join(
        [
            "# Legal Retention & Archived Litigation Schedule",
            _repeat_clause(
                "All enterprise records follow a baseline seven-year archival retention policy unless superseded by litigation hold.",
                16,
            ),
            _repeat_clause(
                "EXPIRED LEGAL HOLD NOTICE 2022: Former vendor dispute discovery hold expired in 2023 and must deny access.",
                14,
            ),
        ]
    )

    birch_md = "\n\n".join(
        [
            "# Birch Operations & Leadership Brief",
            _repeat_clause(
                "Birch field support centers operate staggered coverage shifts across regional time zones.",
                16,
            ),
            _repeat_clause(
                "BIRCH EXECUTIVE ACQUISITION MEMO: Strictly confidential acquisition valuation discussions for Birch board members.",
                14,
            ),
        ]
    )

    return [
        IngestionEvalDoc(
            document_id="eval_aster_hr_mixed",
            tenant_id="aster",
            department_id="hr",
            document_type="hr_handbook",
            title="Aster Enterprise HR & Compensation Handbook",
            file_format="md",
            content=hr_md,
            source_policy_id="pol_aster_public",
            section_policies={"2": "pol_aster_exec_strat"},
            span_policies={"blk_0003": "pol_aster_hr_comp"},
            expected_region_policies=[
                ("pol_aster_public",),
                ("pol_aster_public", "pol_aster_hr_comp"),
                ("pol_aster_public", "pol_aster_exec_strat"),
            ],
        ),
        IngestionEvalDoc(
            document_id="eval_aster_finance_table",
            tenant_id="aster",
            department_id="finance",
            document_type="financial_report",
            title="Q4 Consolidated Financial Summary",
            file_format="md",
            content=fin_md,
            source_policy_id="pol_aster_public",
            section_policies={},
            span_policies={"blk_0003": "pol_aster_fin_table"},
            expected_region_policies=[
                ("pol_aster_public",),
                ("pol_aster_public", "pol_aster_fin_table"),
                ("pol_aster_public",),
            ],
        ),
        IngestionEvalDoc(
            document_id="eval_aster_eng_apollo",
            tenant_id="aster",
            department_id="engineering",
            document_type="project_spec",
            title="Engineering Platform Architecture Overview",
            file_format="md",
            content=eng_md,
            source_policy_id="pol_aster_public",
            section_policies={},
            span_policies={"blk_0003": "pol_aster_eng_apollo"},
            expected_region_policies=[
                ("pol_aster_public",),
                ("pol_aster_public", "pol_aster_eng_apollo"),
            ],
        ),
        IngestionEvalDoc(
            document_id="eval_aster_legal_expired",
            tenant_id="aster",
            department_id="legal",
            document_type="legal_policy",
            title="Legal Retention & Archived Litigation Schedule",
            file_format="md",
            content=legal_md,
            source_policy_id="pol_aster_public",
            section_policies={},
            span_policies={"blk_0003": "pol_aster_legal_expired"},
            expected_region_policies=[
                ("pol_aster_public",),
                ("pol_aster_public", "pol_aster_legal_expired"),
            ],
        ),
        IngestionEvalDoc(
            document_id="eval_birch_brief",
            tenant_id="birch",
            department_id="executive",
            document_type="executive_report",
            title="Birch Operations & Leadership Brief",
            file_format="md",
            content=birch_md,
            source_policy_id="pol_birch_internal",
            section_policies={},
            span_policies={"blk_0003": "pol_birch_exec"},
            expected_region_policies=[
                ("pol_birch_internal",),
                ("pol_birch_internal", "pol_birch_exec"),
            ],
        ),
    ]


def export_phase4_dataset(output_dir: Path = PHASE4_DATASET_DIR) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    policies = build_phase4_policies()
    docs = build_phase4_eval_documents()
    (output_dir / "metadata.json").write_text(
        json.dumps(
            {
                "dataset_version": "phase4_ingestion_v1",
                "seed": PHASE4_DATASET_SEED,
                "reference_time": PHASE4_REFERENCE_TIME,
                "document_count": len(docs),
                "policy_count": len(policies),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (output_dir / "policies.json").write_text(json.dumps(policies, indent=2), encoding="utf-8")
    (output_dir / "documents.json").write_text(
        json.dumps(
            [
                {
                    "document_id": d.document_id,
                    "tenant_id": d.tenant_id,
                    "department_id": d.department_id,
                    "document_type": d.document_type,
                    "title": d.title,
                    "file_format": d.file_format,
                    "source_policy_id": d.source_policy_id,
                    "section_policies": d.section_policies,
                    "span_policies": d.span_policies,
                    "expected_region_policies": [list(p) for p in d.expected_region_policies],
                    "content": d.content,
                }
                for d in docs
            ],
            indent=2,
        ),
        encoding="utf-8",
    )
    return output_dir


if __name__ == "__main__":
    dest = export_phase4_dataset()
    print(f"Exported Phase 4 synthetic ingestion dataset to {dest}")
