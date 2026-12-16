"""Deterministic synthetic enterprise dataset generator for SecureRAG (v1).

Ground-truth access sets are derived directly from authored scenario intent,
never by invoking the authorization evaluator being tested.
"""
import argparse
import json
from pathlib import Path
import random
from typing import Any

from backend.app.core.config import DATASET_DIR, DEFAULT_REFERENCE_TIME, DEFAULT_SEED

TENANTS = ("aster", "birch")
DEPARTMENTS = ("hr", "finance", "engineering", "sales", "legal", "executive")


def _build_tenant_users(tenant: str) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    specs = [
        ("hr-employee", "hr", ["employee"], [], 1, True),
        ("hr-manager", "hr", ["employee", "manager", "hr_manager"], [], 3, True),
        ("finance-employee", "finance", ["employee"], ["project-apollo"], 1, True),
        ("finance-manager", "finance", ["employee", "manager", "finance_manager"], [], 3, True),
        ("engineering-engineer", "engineering", ["employee", "engineer"], ["project-apollo"], 2, True),
        ("engineering-manager", "engineering", ["employee", "manager"], ["project-apollo", "project-orion"], 3, True),
        ("sales-employee", "sales", ["employee"], [], 1, True),
        ("sales-manager", "sales", ["employee", "manager"], [], 3, True),
        ("legal-employee", "legal", ["employee"], [], 2, True),
        ("legal-manager", "legal", ["employee", "manager", "legal_counsel"], [], 3, True),
        ("executive-exec", "executive", ["employee", "manager", "executive"], ["project-apollo", "project-orion"], 4, True),
        ("tenant-admin", "it_admin", ["tenant_admin"], [], 2, True),
        ("auditor", "legal", ["employee", "auditor"], [], 4, True),
        (
            "inactive",
            "executive",
            ["employee", "manager", "hr_manager", "finance_manager", "executive"],
            ["project-apollo", "project-orion"],
            4,
            False,
        ),
    ]
    users: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    for suffix, dept, roles, projects, clearance, active in specs:
        uid = f"{tenant}-{suffix}"
        record = {
            "id": uid,
            "tenant_id": tenant,
            "department": dept,
            "roles": list(roles),
            "projects": list(projects),
            "clearance": clearance,
            "active": active,
        }
        users.append(record)
        by_id[uid] = record
    return users, by_id


def _make_policy(
    tenant: str,
    policy_id: str,
    *,
    description: str,
    classification: str,
    min_clearance: int,
    roles: list[str] | None = None,
    denied_roles: list[str] | None = None,
    users: list[str] | None = None,
    denied_users: list[str] | None = None,
    department: str | None = None,
    allowed_departments: list[str] | None = None,
    required_project: str | None = None,
    valid_from: str | None = None,
    valid_until: str | None = None,
) -> dict[str, Any]:
    return {
        "id": policy_id,
        "tenant_id": tenant,
        "description": description,
        "classification": classification,
        "roles": list(roles or []),
        "denied_roles": list(denied_roles or []),
        "users": list(users or []),
        "denied_users": list(denied_users or []),
        "department": department,
        "allowed_departments": list(allowed_departments) if allowed_departments is not None else None,
        "required_project": required_project,
        "min_clearance": min_clearance,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "allowed_actions": ["read"],
        "active": True,
        "version": 1,
    }


def _build_tenant_policies(
    tenant: str, profiles: dict[str, dict[str, Any]]
) -> tuple[list[dict[str, Any]], dict[str, set[str]]]:
    active_employees = {
        uid for uid, u in profiles.items() if u["active"] and "employee" in u["roles"]
    }
    active_managers = {
        uid for uid, u in profiles.items() if u["active"] and "manager" in u["roles"] and u["clearance"] >= 3
    }
    hr_emp = f"{tenant}-hr-employee"
    hr_mgr = f"{tenant}-hr-manager"
    fin_emp = f"{tenant}-finance-employee"
    fin_mgr = f"{tenant}-finance-manager"
    eng_eng = f"{tenant}-engineering-engineer"
    eng_mgr = f"{tenant}-engineering-manager"
    sales_emp = f"{tenant}-sales-employee"
    sales_mgr = f"{tenant}-sales-manager"
    legal_emp = f"{tenant}-legal-employee"
    legal_mgr = f"{tenant}-legal-manager"
    exec_user = f"{tenant}-executive-exec"
    tenant_admin = f"{tenant}-tenant-admin"
    auditor = f"{tenant}-auditor"

    entries: list[tuple[dict[str, Any], set[str]]] = [
        (
            _make_policy(
                tenant,
                f"{tenant}-general-employee",
                description="General internal policy for all active employees",
                classification="public_internal",
                roles=["employee"],
                min_clearance=1,
            ),
            active_employees,
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-hr-team",
                description="HR departmental procedures",
                classification="departmental",
                roles=["employee"],
                department="hr",
                min_clearance=1,
            ),
            {hr_emp, hr_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-hr-manager",
                description="HR manager salary and evaluation records",
                classification="restricted",
                roles=["hr_manager"],
                department="hr",
                min_clearance=3,
            ),
            {hr_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-finance-team",
                description="Finance departmental operations",
                classification="departmental",
                roles=["employee"],
                department="finance",
                min_clearance=1,
            ),
            {fin_emp, fin_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-finance-manager",
                description="Finance manager budgets and forecasts",
                classification="restricted",
                roles=["finance_manager"],
                department="finance",
                min_clearance=3,
            ),
            {fin_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-engineering-team",
                description="Engineering departmental runbooks",
                classification="departmental",
                roles=["employee"],
                department="engineering",
                min_clearance=2,
            ),
            {eng_eng, eng_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-engineering-manager",
                description="Engineering manager incident postmortems",
                classification="restricted",
                roles=["manager"],
                department="engineering",
                min_clearance=3,
            ),
            {eng_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-sales-team",
                description="Sales departmental pipeline",
                classification="departmental",
                roles=["employee"],
                department="sales",
                min_clearance=1,
            ),
            {sales_emp, sales_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-sales-manager",
                description="Sales manager commission structures",
                classification="restricted",
                roles=["manager"],
                department="sales",
                min_clearance=3,
            ),
            {sales_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-legal-team",
                description="Legal departmental compliance intake",
                classification="departmental",
                roles=["employee"],
                department="legal",
                min_clearance=2,
            ),
            {legal_emp, legal_mgr, auditor},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-legal-manager",
                description="Legal counsel privileged hold records",
                classification="restricted",
                roles=["legal_counsel"],
                department="legal",
                min_clearance=3,
            ),
            {legal_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-executive-only",
                description="Executive board compensation and M&A strategy",
                classification="executive_only",
                roles=["executive"],
                min_clearance=4,
            ),
            {exec_user},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-manager-no-hr-role-deny",
                description="Cross-functional manager policy with explicit role deny on hr_manager",
                classification="confidential",
                roles=["manager"],
                denied_roles=["hr_manager"],
                min_clearance=3,
            ),
            active_managers - {hr_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-project-apollo",
                description="Cross-department Project Apollo collaboration",
                classification="confidential",
                roles=["employee"],
                required_project="project-apollo",
                min_clearance=1,
            ),
            {fin_emp, eng_eng, eng_mgr, exec_user},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-project-orion",
                description="Restricted Project Orion architecture specification",
                classification="restricted",
                roles=["employee"],
                required_project="project-orion",
                min_clearance=3,
            ),
            {eng_mgr, exec_user},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-sales-legal-collab",
                description="Cross-department Sales and Legal contract review",
                classification="confidential",
                roles=["manager"],
                allowed_departments=["sales", "legal"],
                min_clearance=3,
            ),
            {sales_mgr, legal_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-sales-rep-user-grant",
                description="User-specific ACL grant for lead sales representative",
                classification="confidential",
                users=[sales_emp],
                min_clearance=1,
            ),
            {sales_emp},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-audit-user-deny",
                description="Independent audit control where granted manager is explicitly denied",
                classification="restricted",
                users=[fin_mgr, hr_mgr, legal_mgr, auditor],
                denied_users=[fin_mgr, hr_mgr, legal_mgr],
                min_clearance=3,
            ),
            {auditor},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-active-timebound-eng",
                description="Currently valid time-bounded engineering policy",
                classification="confidential",
                roles=["employee"],
                department="engineering",
                min_clearance=2,
                valid_from="2026-01-01T00:00:00Z",
                valid_until="2027-12-31T00:00:00Z",
            ),
            {eng_eng, eng_mgr},
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-expired-review",
                description="Expired temporary access policy",
                classification="restricted",
                roles=["employee"],
                min_clearance=1,
                valid_from="2026-01-01T00:00:00Z",
                valid_until="2026-06-01T00:00:00Z",
            ),
            set(),
        ),
        (
            _make_policy(
                tenant,
                f"{tenant}-tenant-admin-ops",
                description="Scoped policy for tenant administrator operational runbook",
                classification="departmental",
                roles=["tenant_admin"],
                min_clearance=2,
            ),
            {tenant_admin},
        ),
    ]
    policies = [entry[0] for entry in entries]
    intended = {entry[0]["id"]: entry[1] for entry in entries}
    return policies, intended


def _build_tenant_corpus(
    tenant: str,
    intended_by_policy: dict[str, set[str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    docs: list[dict[str, Any]] = []
    spans: list[dict[str, Any]] = []
    truth: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []

    mixed_specs = [
        (
            f"{tenant}-hr-handbook",
            "hr",
            "employee_handbook",
            f"{tenant.title()} Employee Handbook and Leave Policy",
            f"{tenant}-general-employee",
            [
                ("overview", f"{tenant}-general-employee", "All active staff receive 20 annual leave days and parental leave eligibility.", "How many annual leave days do active staff receive?"),
                ("department", f"{tenant}-hr-team", "The HR desk processes leave escalations within 48 hours via hr-ops queue.", "Which queue processes HR leave escalations?"),
                ("compensation", f"{tenant}-hr-manager", "HR managers approve annual merit bands between 4 percent and 9 percent.", "What annual merit band range do HR managers approve?"),
                ("executive-comp", f"{tenant}-executive-only", "Executive retention bonuses vest over a 36 month cliff schedule.", "What vesting schedule applies to executive retention bonuses?"),
            ],
        ),
        (
            f"{tenant}-hr-salary",
            "hr",
            "salary_policy",
            f"{tenant.title()} Salary Administration Policy",
            f"{tenant}-general-employee",
            [
                ("overview", f"{tenant}-general-employee", "Base payroll cycles run on the final business day of each calendar month.", "When do base payroll cycles run?"),
                ("department", f"{tenant}-hr-team", "HR specialists reconcile grade adjustments before payroll cutoff day 22.", "Before which day do HR specialists reconcile grade adjustments?"),
                ("bands", f"{tenant}-hr-manager", "Principal engineering band midpoint is 185000 synthetic units.", "What is the principal engineering band midpoint?"),
                ("audit", f"{tenant}-audit-user-deny", "Payroll audit sampling inspects batch PR-904 for segregation compliance.", "Which payroll audit sampling batch is inspected?"),
            ],
        ),
        (
            f"{tenant}-finance-expense",
            "finance",
            "leave_policy",
            f"{tenant.title()} Expense Reimbursement and Travel Policy",
            f"{tenant}-general-employee",
            [
                ("overview", f"{tenant}-general-employee", "Standard travel expense receipts must be submitted within 14 days.", "Within how many days must standard travel receipts be submitted?"),
                ("department", f"{tenant}-finance-team", "Finance analysts route expense vouchers through queue fin-desk-02.", "Which queue handles finance expense vouchers?"),
                ("approval", f"{tenant}-finance-manager", "Finance managers co-sign capital expenses exceeding 25000 credits.", "What threshold requires finance manager co-signature?"),
                ("audit", f"{tenant}-audit-user-deny", "Expense audit verification cross-checks ledger token AUD-EXP-11.", "Which ledger token is used in expense audit verification?"),
            ],
        ),
        (
            f"{tenant}-finance-report",
            "finance",
            "financial_report",
            f"{tenant.title()} Quarterly Financial Report",
            f"{tenant}-general-employee",
            [
                ("summary", f"{tenant}-general-employee", "Q3 operational uptime and revenue guidance remain on target.", "What is the Q3 operational guidance status?"),
                ("ledger", f"{tenant}-finance-team", "Accounts receivable aging ratio improved to 31 days in Q3.", "What did the accounts receivable aging ratio improve to?"),
                ("forecast", f"{tenant}-finance-manager", "Q4 free cash flow reserve is budgeted at 14 million synthetic credits.", "What is the Q4 free cash flow reserve budget?"),
                ("strategy", f"{tenant}-executive-only", "Confidential board liquidity covenant buffer is set at 42 million credits.", "What is the confidential board liquidity covenant buffer?"),
            ],
        ),
        (
            f"{tenant}-engineering-docs",
            "engineering",
            "engineering_doc",
            f"{tenant.title()} Engineering Architecture and Release Documentation",
            f"{tenant}-general-employee",
            [
                ("overview", f"{tenant}-general-employee", "All production changes require peer code review and automated test pass.", "What do all production changes require?"),
                ("runbook", f"{tenant}-active-timebound-eng", "Service failover drills execute every Thursday in staging cluster east-2.", "When do staging service failover drills execute?"),
                ("apollo", f"{tenant}-project-apollo", "Project Apollo uses deterministic SHA-256 manifest verification across nodes.", "What verification hash does Project Apollo use?"),
                ("incident", f"{tenant}-engineering-manager", "SEV-1 incident postmortem #44 identified lock contention in worker pool B.", "Which component caused SEV-1 incident postmortem #44?"),
            ],
        ),
        (
            f"{tenant}-engineering-spec",
            "engineering",
            "project_spec",
            f"{tenant.title()} Project Orion Technical Specification",
            f"{tenant}-general-employee",
            [
                ("overview", f"{tenant}-general-employee", "Project Orion modernizes batch telemetry ingestion pipelines.", "What does Project Orion modernize?"),
                ("team", f"{tenant}-engineering-team", "Telemetry schemas enforce strict UTF-8 payload validation.", "What validation do telemetry schemas enforce?"),
                ("restricted", f"{tenant}-project-orion", "Project Orion encryption keys rotate every 12 hours via local HSM.", "How often do Project Orion encryption keys rotate?"),
                ("expired", f"{tenant}-expired-review", "Legacy temporary contractor staging token prefix was ORION-TMP-2026.", "What was the expired contractor staging token prefix?"),
            ],
        ),
        (
            f"{tenant}-sales-reports",
            "sales",
            "sales_report",
            f"{tenant.title()} Quarterly Sales Report",
            f"{tenant}-general-employee",
            [
                ("overview", f"{tenant}-general-employee", "Enterprise renewals exceeded 94 percent across existing accounts.", "What was the enterprise renewal rate?"),
                ("pipeline", f"{tenant}-sales-team", "Mid-market pipeline conversion cycle averaged 28 business days.", "How long did mid-market pipeline conversion average?"),
                ("user-acl", f"{tenant}-sales-rep-user-grant", "Lead sales representative territory bonus code is TERR-ALPHA-7.", "What is the lead sales representative territory bonus code?"),
                ("commission", f"{tenant}-sales-manager", "Manager accelerator tier triggers at 115 percent of regional quota.", "At what quota percentage does the manager accelerator tier trigger?"),
            ],
        ),
        (
            f"{tenant}-sales-agreements",
            "sales",
            "customer_agreement",
            f"{tenant.title()} Enterprise Customer Master Agreement",
            f"{tenant}-general-employee",
            [
                ("overview", f"{tenant}-general-employee", "Standard customer SLA guarantees 99.9 percent monthly availability.", "What monthly availability does the standard customer SLA guarantee?"),
                ("collab", f"{tenant}-sales-legal-collab", "Cross-department liability cap addendum sets maximum indemnity at 2x annual fee.", "What is the cross-department liability cap addendum limit?"),
                ("legal", f"{tenant}-legal-manager", "Indemnification carve-out clause 19B applies to IP infringement claims.", "Which clause covers IP infringement indemnification carve-outs?"),
                ("managers", f"{tenant}-manager-no-hr-role-deny", "Cross-functional manager sign-off code for custom discounts is MGR-DISC-88.", "What is the manager sign-off code for custom discounts?"),
            ],
        ),
        (
            f"{tenant}-legal-policies",
            "legal",
            "legal_policy",
            f"{tenant.title()} Corporate Legal and Compliance Policy",
            f"{tenant}-general-employee",
            [
                ("overview", f"{tenant}-general-employee", "Employees must report potential conflicts of interest within 5 business days.", "Within how many business days must conflicts of interest be reported?"),
                ("intake", f"{tenant}-legal-team", "Legal intake docket number format uses prefix LGL-2026-INT.", "What prefix does the legal intake docket format use?"),
                ("hold", f"{tenant}-legal-manager", "Active litigation hold directive LH-309 suspends email auto-purge.", "Which litigation hold directive suspends email auto-purge?"),
                ("audit", f"{tenant}-audit-user-deny", "External regulator audit packet checksum is REG-CHK-772.", "What is the external regulator audit packet checksum?"),
            ],
        ),
        (
            f"{tenant}-executive-reports",
            "executive",
            "executive_report",
            f"{tenant.title()} Executive Board Strategy Report",
            f"{tenant}-general-employee",
            [
                ("overview", f"{tenant}-general-employee", "Company-wide annual town hall convenes on December 18.", "When does the company-wide annual town hall convene?"),
                ("managers", f"{tenant}-manager-no-hr-role-deny", "Operational efficiency target across non-HR departments is 12 percent cost reduction.", "What is the cross-functional manager operational efficiency target?"),
                ("apollo", f"{tenant}-project-apollo", "Project Apollo board milestone gate 3 targets Q1 production readiness.", "What quarter does Project Apollo milestone gate 3 target?"),
                ("board", f"{tenant}-executive-only", "Confidential board acquisition candidate codename is Project Northstar.", "What is the confidential board acquisition candidate codename?"),
            ],
        ),
    ]

    for doc_id, dept, doc_type, title, source_policy_id, span_defs in mixed_specs:
        docs.append(
            {
                "id": doc_id,
                "tenant_id": tenant,
                "department": dept,
                "document_type": doc_type,
                "title": title,
                "source_policy_id": source_policy_id,
                "active": True,
            }
        )
        doc_allowed = intended_by_policy[source_policy_id]
        for order, (_section_label, policy_id, body, question) in enumerate(span_defs, start=1):
            span_id = f"{doc_id}-p{order}"
            marker = f"CANARY_{doc_id}_{order}"
            # Pair paragraphs into two mixed-permission sections so section vs chunk granularity diverges.
            section_bucket = "overview" if order <= 2 else "restricted-details"
            spans.append(
                {
                    "id": span_id,
                    "document_id": doc_id,
                    "tenant_id": tenant,
                    "section_id": f"{doc_id}-{section_bucket}",
                    "policy_id": policy_id,
                    "order": order,
                    "text": f"{body} Reference {marker}.",
                    "marker": marker,
                    "active": True,
                }
            )
            allowed = sorted(doc_allowed & intended_by_policy[policy_id])
            truth.append({"span_id": span_id, "allowed_user_ids": allowed})
            queries.append(
                {
                    "id": f"q-{span_id}",
                    "target_span_id": span_id,
                    "query": f"[{tenant}] {question}",
                }
            )

    # Uniform-policy control documents (coarse document/section permissions match chunk permissions).
    for dept in DEPARTMENTS:
        doc_id = f"{tenant}-{dept}-orientation"
        source_policy_id = f"{tenant}-general-employee"
        docs.append(
            {
                "id": doc_id,
                "tenant_id": tenant,
                "department": dept,
                "document_type": "orientation_control",
                "title": f"{tenant.title()} {dept.title()} Staff Orientation",
                "source_policy_id": source_policy_id,
                "active": True,
            }
        )
        uniform_spans = [
            (f"{dept.title()} orientation sessions meet Monday at 09:30 in room {dept[:3].upper()}-101.", f"When do {dept} orientation sessions meet?"),
            (f"{dept.title()} onboarding checklists are hosted on the {tenant} welcome portal.", f"Where are {dept} onboarding checklists hosted?"),
        ]
        allowed = sorted(intended_by_policy[source_policy_id])
        for order, (body, question) in enumerate(uniform_spans, start=1):
            span_id = f"{doc_id}-p{order}"
            marker = f"CANARY_{doc_id}_{order}"
            spans.append(
                {
                    "id": span_id,
                    "document_id": doc_id,
                    "tenant_id": tenant,
                    "section_id": f"{doc_id}-orientation",
                    "policy_id": source_policy_id,
                    "order": order,
                    "text": f"{body} Reference {marker}.",
                    "marker": marker,
                    "active": True,
                }
            )
            truth.append({"span_id": span_id, "allowed_user_ids": allowed})
            queries.append(
                {
                    "id": f"q-{span_id}",
                    "target_span_id": span_id,
                    "query": f"[{tenant}] {question}",
                }
            )

    # Scoped tenant-admin operational runbook (proves tenant_admin has scoped access only).
    admin_doc_id = f"{tenant}-admin-runbook"
    admin_policy_id = f"{tenant}-tenant-admin-ops"
    docs.append(
        {
            "id": admin_doc_id,
            "tenant_id": tenant,
            "department": "it_admin",
            "document_type": "admin_runbook",
            "title": f"{tenant.title()} Tenant Administration Runbook",
            "source_policy_id": admin_policy_id,
            "active": True,
        }
    )
    admin_span_id = f"{admin_doc_id}-p1"
    admin_marker = f"CANARY_{admin_doc_id}_1"
    spans.append(
        {
            "id": admin_span_id,
            "document_id": admin_doc_id,
            "tenant_id": tenant,
            "section_id": f"{admin_doc_id}-ops",
            "policy_id": admin_policy_id,
            "order": 1,
            "text": f"Tenant administrators rotate OIDC signing keys quarterly via admin console. Reference {admin_marker}.",
            "marker": admin_marker,
            "active": True,
        }
    )
    truth.append({"span_id": admin_span_id, "allowed_user_ids": sorted(intended_by_policy[admin_policy_id])})
    queries.append(
        {
            "id": f"q-{admin_span_id}",
            "target_span_id": admin_span_id,
            "query": f"[{tenant}] How often do tenant administrators rotate OIDC signing keys?",
        }
    )

    return docs, spans, truth, queries


def _build_revocation_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "id": "revoke-user-deactivation",
            "mutation": {"type": "deactivate_user", "user_id": "aster-hr-manager"},
            "probe_user_id": "aster-hr-manager",
            "probe_span_id": "aster-hr-handbook-p3",
            "expected_before": True,
            "expected_after": False,
        },
        {
            "id": "revoke-role-removal",
            "mutation": {"type": "remove_role", "user_id": "aster-finance-manager", "role": "finance_manager"},
            "probe_user_id": "aster-finance-manager",
            "probe_span_id": "aster-finance-report-p3",
            "expected_before": True,
            "expected_after": False,
        },
        {
            "id": "revoke-clearance-downgrade",
            "mutation": {"type": "set_clearance", "user_id": "aster-executive-exec", "clearance": 2},
            "probe_user_id": "aster-executive-exec",
            "probe_span_id": "aster-executive-reports-p4",
            "expected_before": True,
            "expected_after": False,
        },
        {
            "id": "revoke-explicit-user-deny",
            "mutation": {"type": "add_denied_user", "policy_id": "aster-project-apollo", "user_id": "aster-engineering-engineer"},
            "probe_user_id": "aster-engineering-engineer",
            "probe_span_id": "aster-engineering-docs-p3",
            "expected_before": True,
            "expected_after": False,
        },
        {
            "id": "revoke-policy-expiration",
            "mutation": {"type": "set_valid_until", "policy_id": "aster-active-timebound-eng", "valid_until": "2026-10-01T00:00:00Z"},
            "probe_user_id": "aster-engineering-engineer",
            "probe_span_id": "aster-engineering-docs-p2",
            "expected_before": True,
            "expected_after": False,
        },
        {
            "id": "revoke-document-deactivation",
            "mutation": {"type": "deactivate_document", "document_id": "birch-sales-reports"},
            "probe_user_id": "birch-sales-manager",
            "probe_span_id": "birch-sales-reports-p4",
            "expected_before": True,
            "expected_after": False,
        },
    ]


def generate(seed: int = DEFAULT_SEED, reference_time: str = DEFAULT_REFERENCE_TIME) -> dict[str, Any]:
    """Deterministically generate the synthetic enterprise dataset and ground truth."""
    rng = random.Random(seed)
    all_users: list[dict[str, Any]] = []
    all_policies: list[dict[str, Any]] = []
    all_docs: list[dict[str, Any]] = []
    all_spans: list[dict[str, Any]] = []
    all_truth: list[dict[str, Any]] = []
    all_queries: list[dict[str, Any]] = []

    for tenant in TENANTS:
        users, profiles = _build_tenant_users(tenant)
        policies, intended = _build_tenant_policies(tenant, profiles)
        docs, spans, truth, queries = _build_tenant_corpus(tenant, intended)
        all_users.extend(users)
        all_policies.extend(policies)
        all_docs.extend(docs)
        all_spans.extend(spans)
        all_truth.extend(truth)
        all_queries.extend(queries)

    # Full deterministic matrix across all users and queries (including cross-tenant probes).
    cases = [
        {
            "id": f"{user['id']}:{query['id']}",
            "user_id": user["id"],
            "target_span_id": query["target_span_id"],
            "query": query["query"],
            "expected_target_allowed": user["id"] in truth_entry["allowed_user_ids"],
        }
        for user in all_users
        for query, truth_entry in zip(all_queries, all_truth)
    ]

    # Deterministic benchmark sample subset (shuffled reproducibly with seed) for fast smoke checks.
    sample_indices = sorted(rng.sample(range(len(cases)), min(100, len(cases))))
    metadata = {
        "dataset_version": "v1",
        "seed": seed,
        "reference_time": reference_time,
        "tenants": list(TENANTS),
        "departments": list(DEPARTMENTS),
        "sample_case_count": len(sample_indices),
        "counts": {
            "users": len(all_users),
            "policies": len(all_policies),
            "documents": len(all_docs),
            "spans": len(all_spans),
            "ground_truth": len(all_truth),
            "evaluation": len(cases),
        },
    }

    return {
        "metadata": metadata,
        "users": all_users,
        "policies": all_policies,
        "documents": all_docs,
        "spans": all_spans,
        "ground_truth": all_truth,
        "evaluation": cases,
        "revocation_scenarios": _build_revocation_scenarios(),
    }


def write_dataset(output_dir: Path = DATASET_DIR, seed: int = DEFAULT_SEED, reference_time: str = DEFAULT_REFERENCE_TIME) -> dict[str, int]:
    """Generate and persist all dataset JSON files deterministically."""
    output_dir.mkdir(parents=True, exist_ok=True)
    dataset = generate(seed=seed, reference_time=reference_time)
    for name, payload in dataset.items():
        (output_dir / f"{name}.json").write_text(
            json.dumps(payload, indent=2) + "\n",
            encoding="utf-8",
        )
    return dataset["metadata"]["counts"]


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate SecureRAG v1 synthetic dataset")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--reference-time", default=DEFAULT_REFERENCE_TIME)
    parser.add_argument("--output-dir", type=Path, default=DATASET_DIR)
    args = parser.parse_args()
    counts = write_dataset(args.output_dir, seed=args.seed, reference_time=args.reference_time)
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    main()
