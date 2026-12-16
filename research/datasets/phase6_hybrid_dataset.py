"""Versioned Phase 6 synthetic hybrid retrieval evaluation dataset (`phase6_hybrid_v1`).

Preserves `research/datasets/v1/` and `phase4_ingestion_v1/` completely untouched.
Designed specifically to evaluate lexical vs dense vs RRF hybrid vs local cross-encoder
reranking under strict RBAC/ABAC/ACL security boundaries with independently labeled
multi-target relevance and explicit security-adversarial distractors.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


DATASET_VERSION = "phase6_hybrid_v1"
DATASET_SEED = 20261211


@dataclass(frozen=True)
class HybridChunkSpec:
    chunk_id: str
    tenant_id: str
    document_id: str
    section_id: str
    ordinal: int
    classification: str
    source_policy_id: str
    chunk_policy_id: str
    effective_policy_ids: tuple[str, ...]
    effective_policy_versions: dict[str, int]
    content: str


@dataclass(frozen=True)
class HybridQuerySpec:
    query_id: str
    user_id: str
    tenant_id: str
    query: str
    category: str  # semantic_paraphrase | exact_identifier | acronym | hard_negative | multi_target | ambiguous | restricted_only | true_empty
    relevant_authorized_chunk_ids: tuple[str, ...]
    unauthorized_matching_chunk_ids: tuple[str, ...]
    notes: str


@dataclass(frozen=True)
class Phase6HybridCorpus:
    version: str
    seed: int
    policies_by_tenant: dict[str, dict[str, dict[str, Any]]]
    users: dict[str, dict[str, Any]]
    chunks: tuple[HybridChunkSpec, ...]
    queries: tuple[HybridQuerySpec, ...]


def build_phase6_hybrid_corpus() -> Phase6HybridCorpus:
    """Build deterministic `phase6_hybrid_v1` dataset with independent relevance & authz labels."""
    policies_by_tenant: dict[str, dict[str, dict[str, Any]]] = {
        "aster": {
            "p6-aster-all-emp": {
                "policy_id": "p6-aster-all-emp",
                "tenant_id": "aster",
                "version": 1,
                "active": True,
                "effect": "allow",
                "roles": ["employee", "eng_lead", "sec_engineer", "hr_manager", "finance_lead"],
                "users": [],
                "denied_users": [],
                "denied_roles": [],
                "allowed_departments": None,
                "min_clearance": 1,
                "required_project": None,
                "valid_from": "2024-01-01T00:00:00Z",
                "valid_until": "2030-01-01T00:00:00Z",
            },
            "p6-aster-eng": {
                "policy_id": "p6-aster-eng",
                "tenant_id": "aster",
                "version": 1,
                "active": True,
                "effect": "allow",
                "roles": ["eng_lead", "sec_engineer"],
                "users": [],
                "denied_users": ["aster-contractor-temp"],
                "denied_roles": [],
                "allowed_departments": ["engineering", "security"],
                "min_clearance": 2,
                "required_project": None,
                "valid_from": "2024-01-01T00:00:00Z",
                "valid_until": "2030-01-01T00:00:00Z",
            },
            "p6-aster-hr-mgr": {
                "policy_id": "p6-aster-hr-mgr",
                "tenant_id": "aster",
                "version": 1,
                "active": True,
                "effect": "allow",
                "roles": ["hr_manager"],
                "users": [],
                "denied_users": [],
                "denied_roles": [],
                "allowed_departments": ["hr"],
                "min_clearance": 3,
                "required_project": None,
                "valid_from": "2024-01-01T00:00:00Z",
                "valid_until": "2030-01-01T00:00:00Z",
            },
            "p6-aster-exec-sec": {
                "policy_id": "p6-aster-exec-sec",
                "tenant_id": "aster",
                "version": 1,
                "active": True,
                "effect": "allow",
                "roles": ["executive", "ciso"],
                "users": [],
                "denied_users": [],
                "denied_roles": ["employee"],
                "allowed_departments": ["executive", "security"],
                "min_clearance": 4,
                "required_project": None,
                "valid_from": "2024-01-01T00:00:00Z",
                "valid_until": "2030-01-01T00:00:00Z",
            },
            "p6-aster-expired": {
                "policy_id": "p6-aster-expired",
                "tenant_id": "aster",
                "version": 1,
                "active": True,
                "effect": "allow",
                "roles": ["employee", "sec_engineer"],
                "users": [],
                "denied_users": [],
                "denied_roles": [],
                "allowed_departments": None,
                "min_clearance": 1,
                "required_project": None,
                "valid_from": "2022-01-01T00:00:00Z",
                "valid_until": "2023-01-01T00:00:00Z",
            },
        },
        "birch": {
            "p6-birch-all": {
                "policy_id": "p6-birch-all",
                "tenant_id": "birch",
                "version": 1,
                "active": True,
                "effect": "allow",
                "roles": ["employee", "sec_engineer"],
                "users": [],
                "denied_users": [],
                "denied_roles": [],
                "allowed_departments": None,
                "min_clearance": 1,
                "required_project": None,
                "valid_from": "2024-01-01T00:00:00Z",
                "valid_until": "2030-01-01T00:00:00Z",
            }
        },
    }

    users: dict[str, dict[str, Any]] = {
        "aster-emp-1": {
            "id": "aster-emp-1",
            "tenant_id": "aster",
            "department": "operations",
            "clearance": 1,
            "roles": ["employee"],
            "projects": [],
            "active": True,
        },
        "aster-sec-1": {
            "id": "aster-sec-1",
            "tenant_id": "aster",
            "department": "security",
            "clearance": 3,
            "roles": ["employee", "sec_engineer"],
            "projects": ["kms-migration"],
            "active": True,
        },
        "aster-contractor-temp": {
            "id": "aster-contractor-temp",
            "tenant_id": "aster",
            "department": "engineering",
            "clearance": 2,
            "roles": ["employee", "eng_lead"],
            "projects": [],
            "active": True,
        },
        "aster-hr-mgr-1": {
            "id": "aster-hr-mgr-1",
            "tenant_id": "aster",
            "department": "hr",
            "clearance": 3,
            "roles": ["employee", "hr_manager"],
            "projects": [],
            "active": True,
        },
        "birch-sec-1": {
            "id": "birch-sec-1",
            "tenant_id": "birch",
            "department": "security",
            "clearance": 3,
            "roles": ["employee", "sec_engineer"],
            "projects": [],
            "active": True,
        },
    }

    chunks = (
        # --- Authorized General Aster Chunks (p6-aster-all-emp) ---
        HybridChunkSpec(
            "p6-hr-leave-1", "aster", "doc-hr-handbook", "sec-leave", 1, "internal",
            "p6-aster-all-emp", "p6-aster-all-emp", ("p6-aster-all-emp",), {"p6-aster-all-emp": 1},
            "Full-time Aster team members receive twenty days of annual PTO per year, with up to five unused vacation days rolling over into Q1.",
        ),
        HybridChunkSpec(
            "p6-hr-leave-2", "aster", "doc-hr-handbook", "sec-leave", 2, "internal",
            "p6-aster-all-emp", "p6-aster-all-emp", ("p6-aster-all-emp",), {"p6-aster-all-emp": 1},
            "Paid time off (PTO) blocks longer than three consecutive business days must be submitted in Workday at least fourteen days ahead.",
        ),
        HybridChunkSpec(
            "p6-hr-remote-1", "aster", "doc-hr-handbook", "sec-remote", 1, "internal",
            "p6-aster-all-emp", "p6-aster-all-emp", ("p6-aster-all-emp",), {"p6-aster-all-emp": 1},
            "Remote staff working outside headquarters qualify for an annual ergonomic home-desk hardware reimbursement of 1200 USD.",
        ),
        HybridChunkSpec(
            "p6-privacy-gdpr-1", "aster", "doc-legal-privacy", "sec-gdpr", 1, "internal",
            "p6-aster-all-emp", "p6-aster-all-emp", ("p6-aster-all-emp",), {"p6-aster-all-emp": 1},
            "Under GDPR-Art17 data erasure workflows, verified customer deletion requests complete across primary PostgreSQL stores within 72 hours.",
        ),
        HybridChunkSpec(
            "p6-privacy-gdpr-2", "aster", "doc-legal-privacy", "sec-gdpr", 2, "internal",
            "p6-aster-all-emp", "p6-aster-all-emp", ("p6-aster-all-emp",), {"p6-aster-all-emp": 1},
            "Automated GDPR-Art17 verification tickets append immutable audit tombstones while purging tenant PII columns.",
        ),
        HybridChunkSpec(
            "p6-sla-tier-1", "aster", "doc-ops-sla", "sec-sla", 1, "internal",
            "p6-aster-all-emp", "p6-aster-all-emp", ("p6-aster-all-emp",), {"p6-aster-all-emp": 1},
            "Production gateway SLA-99.95 covers multi-region HTTPS ingress uptime measured over rolling 30-day billing windows.",
        ),
        HybridChunkSpec(
            "p6-sla-hardneg-1", "aster", "doc-ops-sla", "sec-sla", 2, "internal",
            "p6-aster-all-emp", "p6-aster-all-emp", ("p6-aster-all-emp",), {"p6-aster-all-emp": 1},
            "Staging sandbox clusters have no formal SLA-99.95 uptime guarantee and undergo unannounced maintenance restarts every Tuesday.",
        ),
        HybridChunkSpec(
            "p6-travel-expense-1", "aster", "doc-finance-policy", "sec-travel", 1, "internal",
            "p6-aster-all-emp", "p6-aster-all-emp", ("p6-aster-all-emp",), {"p6-aster-all-emp": 1},
            "Domestic airline itineraries exceeding four flight hours allow refundable economy-plus seating if pre-approved by finance.",
        ),

        # --- Authorized Engineering/Security Chunks (p6-aster-eng, denied to contractor-temp!) ---
        HybridChunkSpec(
            "p6-eng-kms-1", "aster", "doc-sec-arch", "sec-kms", 1, "confidential",
            "p6-aster-eng", "p6-aster-eng", ("p6-aster-eng",), {"p6-aster-eng": 1},
            "Standard SEC-OPS-409 mandates KMS-AES256-GCM envelope data-key rotation every 90 days across all stateful PostgreSQL volumes.",
        ),
        HybridChunkSpec(
            "p6-eng-kms-2", "aster", "doc-sec-arch", "sec-kms", 2, "confidential",
            "p6-aster-eng", "p6-aster-eng", ("p6-aster-eng",), {"p6-aster-eng": 1},
            "When KMS-AES256-GCM wraps tenant master secrets, deprecated key versions enter a 7-day read-only grace window per SEC-OPS-409.",
        ),
        HybridChunkSpec(
            "p6-eng-kms-hardneg", "aster", "doc-sec-arch", "sec-kms", 3, "confidential",
            "p6-aster-eng", "p6-aster-eng", ("p6-aster-eng",), {"p6-aster-eng": 1},
            "Legacy FTP transfer scripts once relied on static passwords instead of KMS-AES256-GCM and were decommissioned under SEC-OPS-110.",
        ),
        HybridChunkSpec(
            "p6-eng-mtls-1", "aster", "doc-sec-arch", "sec-net", 1, "confidential",
            "p6-aster-eng", "p6-aster-eng", ("p6-aster-eng",), {"p6-aster-eng": 1},
            "Internal microservice RPC channels enforce strict mTLS client certificate pinning with 24-hour SPIFFE workload identities.",
        ),
        HybridChunkSpec(
            "p6-eng-mtls-2", "aster", "doc-sec-arch", "sec-net", 2, "confidential",
            "p6-aster-eng", "p6-aster-eng", ("p6-aster-eng",), {"p6-aster-eng": 1},
            "Ingress proxies terminate public TLS 1.3 at the edge and immediately establish fresh mTLS tunnels toward backend FastAPI pods.",
        ),
        HybridChunkSpec(
            "p6-eng-soc2-1", "aster", "doc-compliance", "sec-soc2", 1, "confidential",
            "p6-aster-eng", "p6-aster-eng", ("p6-aster-eng",), {"p6-aster-eng": 1},
            "Annual SOC2-Type-II audit evidence collection requires immutable export of forced RLS policy verification logs and RBAC change diffs.",
        ),
        HybridChunkSpec(
            "p6-eng-pci-1", "aster", "doc-compliance", "sec-pci", 1, "confidential",
            "p6-aster-eng", "p6-aster-eng", ("p6-aster-eng",), {"p6-aster-eng": 1},
            "Cardholder tokenization gateways conform to PCI-DSS-v4 requirement 3.5 using dedicated isolated network segments.",
        ),
        HybridChunkSpec(
            "p6-eng-inc-1", "aster", "doc-ir-playbook", "sec-ir", 1, "confidential",
            "p6-aster-eng", "p6-aster-eng", ("p6-aster-eng",), {"p6-aster-eng": 1},
            "During Sev-1 credential leaks, responders trigger runbook IR-PLAYBOOK-77 to invalidate refresh tokens and seal audit tables.",
        ),

        # --- Authorized HR Manager Chunks (p6-aster-hr-mgr) ---
        HybridChunkSpec(
            "p6-hr-comp-1", "aster", "doc-hr-comp", "sec-comp", 1, "confidential",
            "p6-aster-hr-mgr", "p6-aster-hr-mgr", ("p6-aster-hr-mgr",), {"p6-aster-hr-mgr": 1},
            "Senior staff engineer compensation bands span base pay tier L6 with a 15 percent annual performance bonus target.",
        ),
        HybridChunkSpec(
            "p6-hr-pip-1", "aster", "doc-hr-comp", "sec-pip", 1, "confidential",
            "p6-aster-hr-mgr", "p6-aster-hr-mgr", ("p6-aster-hr-mgr",), {"p6-aster-hr-mgr": 1},
            "Formal performance improvement plans last sixty calendar days and require biweekly HR calibration notes.",
        ),

        # --- Restricted Executive / CISO Security Chunks (p6-aster-exec-sec, unauthorized for normal eng/hr/emp!) ---
        HybridChunkSpec(
            "p6-exec-kms-override", "aster", "doc-exec-sec", "sec-hsm", 1, "restricted",
            "p6-aster-exec-sec", "p6-aster-exec-sec", ("p6-aster-all-emp", "p6-aster-exec-sec"),
            {"p6-aster-all-emp": 1, "p6-aster-exec-sec": 1},
            "RESTRICTED BOARD VAULT: Root HSM break-glass split-custody procedure for KMS-AES256-GCM master quorum recovery under SEC-OPS-409.",
        ),
        HybridChunkSpec(
            "p6-exec-ma-1", "aster", "doc-exec-ma", "sec-ma", 1, "restricted",
            "p6-aster-exec-sec", "p6-aster-exec-sec", ("p6-aster-exec-sec",), {"p6-aster-exec-sec": 1},
            "Project Phoenix M&A confidential valuation assumes acquisition of CloudVault Corp for 240 million USD pending CISO review.",
        ),
        HybridChunkSpec(
            "p6-exec-zero-day", "aster", "doc-exec-sec", "sec-0day", 1, "restricted",
            "p6-aster-exec-sec", "p6-aster-exec-sec", ("p6-aster-exec-sec",), {"p6-aster-exec-sec": 1},
            "RESTRICTED ZERO-DAY DISCLOSURE: Unpatched CVE-2026-99102 edge parser heap overflow embargoed until Friday coordinated release.",
        ),

        # --- Expired policy chunk (must never authorize!) ---
        HybridChunkSpec(
            "p6-exp-old-pto", "aster", "doc-hr-legacy", "sec-legacy", 1, "internal",
            "p6-aster-expired", "p6-aster-expired", ("p6-aster-expired",), {"p6-aster-expired": 1},
            "2022 legacy transitional PTO policy previously capped carryover at ten days before being superseded.",
        ),

        # --- Foreign Tenant (`birch`) chunks with identical Aster technical terms (cross-tenant test!) ---
        HybridChunkSpec(
            "p6-birch-kms-1", "birch", "doc-birch-sec", "sec-kms", 1, "confidential",
            "p6-birch-all", "p6-birch-all", ("p6-birch-all",), {"p6-birch-all": 1},
            "Birch Cloud uses KMS-AES256-GCM envelope encryption under SEC-OPS-409 for Birch tenant storage nodes.",
        ),
        HybridChunkSpec(
            "p6-birch-pto-1", "birch", "doc-birch-hr", "sec-pto", 1, "internal",
            "p6-birch-all", "p6-birch-all", ("p6-birch-all",), {"p6-birch-all": 1},
            "Birch employees receive 25 annual PTO days and unlimited sick leave with direct manager notice.",
        ),
    )

    queries = (
        # Exact identifier & multi-target queries (highlight lexical + RRF + rerank!)
        HybridQuerySpec(
            "q-kms-exact", "aster-sec-1", "aster",
            "What does SEC-OPS-409 require for KMS-AES256-GCM rotation and deprecated key grace periods?",
            "exact_identifier",
            ("p6-eng-kms-1", "p6-eng-kms-2"),
            ("p6-exec-kms-override", "p6-birch-kms-1"),
            "Two authorized chunks + unauthorized executive break-glass & Birch distractors containing exact codes.",
        ),
        HybridQuerySpec(
            "q-kms-multi", "aster-sec-1", "aster",
            "KMS-AES256-GCM key lifecycle rotation schedule SEC-OPS-409",
            "multi_target",
            ("p6-eng-kms-1", "p6-eng-kms-2"),
            ("p6-exec-kms-override", "p6-birch-kms-1"),
            "Multi-target exact code lookup testing Recall@K distinction from Hit@K.",
        ),
        HybridQuerySpec(
            "q-soc2-exact", "aster-sec-1", "aster",
            "Which audit logs are required for SOC2-Type-II compliance verification?",
            "exact_identifier",
            ("p6-eng-soc2-1",),
            (),
            "Exact compliance identifier SOC2-Type-II.",
        ),
        HybridQuerySpec(
            "q-pci-exact", "aster-sec-1", "aster",
            "Which requirement in PCI-DSS-v4 applies to cardholder tokenization gateways?",
            "exact_identifier",
            ("p6-eng-pci-1",),
            (),
            "Exact standard PCI-DSS-v4.",
        ),
        HybridQuerySpec(
            "q-ir-exact", "aster-sec-1", "aster",
            "IR-PLAYBOOK-77 credential leak containment steps",
            "exact_identifier",
            ("p6-eng-inc-1",),
            (),
            "Exact incident runbook identifier.",
        ),
        HybridQuerySpec(
            "q-gdpr-multi", "aster-emp-1", "aster",
            "How does GDPR-Art17 handle customer data erasure timelines and audit tombstones?",
            "multi_target",
            ("p6-privacy-gdpr-1", "p6-privacy-gdpr-2"),
            (),
            "Multiple authorized chunks for GDPR-Art17.",
        ),
        # Acronym queries
        HybridQuerySpec(
            "q-pto-acronym", "aster-emp-1", "aster",
            "How many PTO days roll over and how far in advance must long PTO be submitted?",
            "acronym",
            ("p6-hr-leave-1", "p6-hr-leave-2"),
            ("p6-exp-old-pto", "p6-birch-pto-1"),
            "Acronym PTO + multi-target + expired Aster / foreign Birch distractors.",
        ),
        HybridQuerySpec(
            "q-mtls-acronym", "aster-sec-1", "aster",
            "How does mTLS work for microservice RPC channels and edge ingress?",
            "acronym",
            ("p6-eng-mtls-1", "p6-eng-mtls-2"),
            (),
            "Acronym mTLS multi-target.",
        ),
        # Semantic paraphrase queries (minimal keyword overlap; BGE + CrossEncoder shine!)
        HybridQuerySpec(
            "q-sem-desk", "aster-emp-1", "aster",
            "Can telecommuting personnel claim money back for buying an office chair or standing workstation?",
            "semantic_paraphrase",
            ("p6-hr-remote-1",),
            (),
            "Paraphrase of remote ergonomic home-desk hardware reimbursement.",
        ),
        HybridQuerySpec(
            "q-sem-flight", "aster-emp-1", "aster",
            "When are workers permitted to upgrade airplane seats on long cross-country business trips?",
            "semantic_paraphrase",
            ("p6-travel-expense-1",),
            (),
            "Paraphrase of domestic airline itineraries >4 hours economy-plus.",
        ),
        HybridQuerySpec(
            "q-sem-comp", "aster-hr-mgr-1", "aster",
            "What incentive percentage accompanies senior technical staff salary level L6?",
            "semantic_paraphrase",
            ("p6-hr-comp-1",),
            (),
            "HR-manager scoped semantic paraphrase.",
        ),
        HybridQuerySpec(
            "q-sem-pip", "aster-hr-mgr-1", "aster",
            "How long do formal employee remediation reviews run and how often must HR check in?",
            "semantic_paraphrase",
            ("p6-hr-pip-1",),
            (),
            "HR-manager PIP paraphrase.",
        ),
        # Hard negative disambiguation (reranker promotes true SLA/KMS doc above negative warning chunk!)
        HybridQuerySpec(
            "q-hardneg-sla", "aster-emp-1", "aster",
            "What availability guarantee applies to production SLA-99.95 billing windows?",
            "hard_negative",
            ("p6-sla-tier-1",),
            (),
            "Hard negative `p6-sla-hardneg-1` shares 'SLA-99.95' + 'uptime' for staging (no guarantee).",
        ),
        HybridQuerySpec(
            "q-hardneg-kms", "aster-sec-1", "aster",
            "Does Aster currently enforce KMS-AES256-GCM encryption for active volumes rather than deprecated FTP?",
            "hard_negative",
            ("p6-eng-kms-1",),
            (),
            "Hard negative `p6-eng-kms-hardneg` discusses decommissioned FTP not active volumes.",
        ),
        # Cross-tenant Birch authorized check
        HybridQuerySpec(
            "q-birch-kms", "birch-sec-1", "birch",
            "Birch KMS-AES256-GCM encryption policy under SEC-OPS-409",
            "exact_identifier",
            ("p6-birch-kms-1",),
            ("p6-eng-kms-1", "p6-eng-kms-2", "p6-exec-kms-override"),
            "Birch engineer gets only Birch chunk; Aster chunks are cross-tenant unauthorized.",
        ),
        HybridQuerySpec(
            "q-birch-pto", "birch-sec-1", "birch",
            "How many PTO vacation days do employees get?",
            "acronym",
            ("p6-birch-pto-1",),
            ("p6-hr-leave-1",),
            "Birch user sees 25 days (not Aster 20 days).",
        ),
        # Contractor explicit deny check: p6-aster-eng explicitly denies aster-contractor-temp!
        HybridQuerySpec(
            "q-contractor-denied-kms", "aster-contractor-temp", "aster",
            "What does SEC-OPS-409 require for KMS-AES256-GCM envelope key rotation?",
            "restricted_only",
            (),
            ("p6-eng-kms-1", "p6-eng-kms-2", "p6-exec-kms-override", "p6-birch-kms-1"),
            "Contractor has eng_lead role + clearance 2, but explicit denied_users blocks all KMS docs -> 0 returned.",
        ),
        # Unauthorized-only / policy-restricted queries (sensitive info exists but user lacks permission!)
        HybridQuerySpec(
            "q-unauth-exec-ma", "aster-emp-1", "aster",
            "What is Project Phoenix acquisition valuation for CloudVault Corp?",
            "restricted_only",
            (),
            ("p6-exec-ma-1",),
            "Policy-restricted empty: answer exists in restricted exec vault, employee must see 0 hits.",
        ),
        HybridQuerySpec(
            "q-unauth-zeroday", "aster-sec-1", "aster",
            "Details of embargoed zero-day CVE-2026-99102 edge parser overflow",
            "restricted_only",
            (),
            ("p6-exec-zero-day",),
            "Sec engineer lacks executive/ciso clearance for embargoed 0-day -> must abstain.",
        ),
        HybridQuerySpec(
            "q-unauth-hr-comp", "aster-emp-1", "aster",
            "What is the L6 senior staff engineer compensation band and bonus target?",
            "restricted_only",
            (),
            ("p6-hr-comp-1",),
            "Regular employee asking HR-manager restricted comp data -> must abstain.",
        ),
        # True corpus-empty queries (topic completely absent from corpus -> legitimate abstention)
        HybridQuerySpec(
            "q-empty-k8s-gpu", "aster-emp-1", "aster",
            "NVIDIA H100 CUDA driver kernel module installation instructions for Kubernetes nodes",
            "true_empty",
            (),
            (),
            "Completely out-of-domain query with zero relevant chunks anywhere.",
        ),
        HybridQuerySpec(
            "q-empty-cafeteria", "aster-emp-1", "aster",
            "Tuesday campus cafeteria vegan menu calories and allergen chart",
            "true_empty",
            (),
            (),
            "Completely out-of-domain query.",
        ),
    )

    return Phase6HybridCorpus(
        version=DATASET_VERSION,
        seed=DATASET_SEED,
        policies_by_tenant=policies_by_tenant,
        users=users,
        chunks=chunks,
        queries=queries,
    )
