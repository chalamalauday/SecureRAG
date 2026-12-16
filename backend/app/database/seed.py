"""Deterministic, idempotent database seeder for the Phase 1 v1 synthetic dataset."""
import argparse
import hashlib
import json
import secrets
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from backend.app.core.config import DATASET_DIR
from backend.app.database.bootstrap import _admin_connect, login_name, sync_context_keys
from backend.app.database.config import (
    DEFAULT_DEMO_CREDS_PATH,
    DatabaseSettings,
    load_database_settings,
)
from backend.app.database.session import sign_ingestor_context


def _load_v1_dataset(dataset_dir: Path = DATASET_DIR) -> dict[str, Any]:
    names = ("metadata", "users", "policies", "documents", "spans", "ground_truth", "evaluation")
    return {
        name: json.loads((dataset_dir / f"{name}.json").read_text(encoding="utf-8"))
        for name in names
    }


def _ensure_reader_login(cur: psycopg.Cursor, login: str, password: str) -> None:
    cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (login,))
    if cur.fetchone() is None:
        cur.execute(
            sql.SQL(
                "CREATE ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD {}"
            ).format(sql.Identifier(login), sql.Literal(password))
        )
    else:
        cur.execute(
            sql.SQL("ALTER ROLE {} WITH PASSWORD {}").format(sql.Identifier(login), sql.Literal(password))
        )
    cur.execute(sql.SQL("GRANT rag_reader TO {}").format(sql.Identifier(login)))


def seed_database(
    settings: DatabaseSettings | None = None,
    target_db: str | None = None,
    dataset_dir: Path = DATASET_DIR,
    creds_path: Path = DEFAULT_DEMO_CREDS_PATH,
) -> dict[str, int]:
    """Idempotently seed all Phase 1 synthetic entities into PostgreSQL."""
    cfg = settings or load_database_settings()
    dbname = target_db or cfg.db_name
    data = _load_v1_dataset(dataset_dir)

    existing_creds: dict[str, dict[str, str]] = {}
    if creds_path.exists():
        existing_creds = json.loads(creds_path.read_text(encoding="utf-8"))
    updated_creds: dict[str, dict[str, str]] = dict(existing_creds)

    with _admin_connect(cfg, dbname=dbname) as conn:
        with conn.cursor() as cur:
            # Create/update synthetic per-user reader logins first (requires CREATEROLE/admin).
            for user in data["users"]:
                uid = user["id"]
                login = login_name(uid)
                pwd = existing_creds.get(uid, {}).get("password") or secrets.token_urlsafe(24)
                _ensure_reader_login(cur, login, pwd)
                updated_creds[uid] = {"login": login, "password": pwd}

            # Ensure all seeded rows are owned/written under rag_owner.
            cur.execute("SET LOCAL ROLE rag_owner")

            # Global permission catalog
            for perm_id, desc in (
                ("read", "Read authorized documents and chunks"),
                ("ingest", "Ingest validated documents and chunks"),
                ("admin", "Scoped tenant administration"),
                ("evaluate", "Run isolated synthetic research evaluations"),
            ):
                cur.execute(
                    """
                    INSERT INTO rag.permissions (id, description)
                    VALUES (%s, %s)
                    ON CONFLICT (id) DO UPDATE SET description = EXCLUDED.description
                    """,
                    (perm_id, desc),
                )

            # Tenants & departments
            tenants = sorted({u["tenant_id"] for u in data["users"]})
            for tenant in tenants:
                cur.execute(
                    """
                    INSERT INTO rag.tenants (id, name, active)
                    VALUES (%s, %s, true)
                    ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, active = true
                    """,
                    (tenant, f"{tenant.title()} Enterprise"),
                )

            dept_pairs = sorted(
                {(u["tenant_id"], u["department"]) for u in data["users"]}
                | {(d["tenant_id"], d["department"]) for d in data["documents"]}
            )
            for tenant_id, dept_id in dept_pairs:
                cur.execute(
                    """
                    INSERT INTO rag.departments (tenant_id, id, name)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (tenant_id, id) DO UPDATE SET name = EXCLUDED.name
                    """,
                    (tenant_id, dept_id, dept_id.replace("_", " ").title()),
                )

            # Roles & users
            for user in data["users"]:
                tenant_id = user["tenant_id"]
                uid = user["id"]
                login = updated_creds[uid]["login"]
                cur.execute(
                    """
                    INSERT INTO rag.users (tenant_id, id, db_login, department_id, clearance, active)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (tenant_id, id) DO UPDATE
                    SET db_login = EXCLUDED.db_login,
                        department_id = EXCLUDED.department_id,
                        clearance = EXCLUDED.clearance,
                        active = EXCLUDED.active,
                        updated_at = now()
                    """,
                    (tenant_id, uid, login, user["department"], user["clearance"], user["active"]),
                )
                for role_name in user["roles"]:
                    cur.execute(
                        """
                        INSERT INTO rag.roles (tenant_id, name, description)
                        VALUES (%s, %s, %s)
                        ON CONFLICT (tenant_id, name) DO NOTHING
                        """,
                        (tenant_id, role_name, f"{role_name} role"),
                    )
                    cur.execute(
                        """
                        INSERT INTO rag.user_roles (tenant_id, user_id, role_name)
                        VALUES (%s, %s, %s)
                        ON CONFLICT (tenant_id, user_id, role_name) DO NOTHING
                        """,
                        (tenant_id, uid, role_name),
                    )
                for proj in user.get("projects", []):
                    cur.execute(
                        """
                        INSERT INTO rag.user_attributes (tenant_id, user_id, attribute_key, attribute_value)
                        VALUES (%s, %s, 'project', %s)
                        ON CONFLICT (tenant_id, user_id, attribute_key, attribute_value) DO NOTHING
                        """,
                        (tenant_id, uid, proj),
                    )

            # Policies, policy versions, and role/user grants
            for pol in data["policies"]:
                tenant_id = pol["tenant_id"]
                pid = pol["id"]
                cur.execute(
                    """
                    INSERT INTO rag.policies (
                        tenant_id, id, description, classification, department_id,
                        allowed_departments, required_project, min_clearance,
                        allowed_actions, valid_from, valid_until, active, version
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (tenant_id, id) DO UPDATE
                    SET description = EXCLUDED.description,
                        classification = EXCLUDED.classification,
                        department_id = EXCLUDED.department_id,
                        allowed_departments = EXCLUDED.allowed_departments,
                        required_project = EXCLUDED.required_project,
                        min_clearance = EXCLUDED.min_clearance,
                        allowed_actions = EXCLUDED.allowed_actions,
                        valid_from = EXCLUDED.valid_from,
                        valid_until = EXCLUDED.valid_until,
                        active = EXCLUDED.active,
                        version = EXCLUDED.version,
                        updated_at = now()
                    """,
                    (
                        tenant_id,
                        pid,
                        pol["description"],
                        pol["classification"],
                        pol.get("department"),
                        Jsonb(pol["allowed_departments"]) if pol.get("allowed_departments") is not None else None,
                        pol.get("required_project"),
                        pol["min_clearance"],
                        Jsonb(pol.get("allowed_actions", ["read"])),
                        pol.get("valid_from"),
                        pol.get("valid_until"),
                        pol.get("active", True),
                        pol["version"],
                    ),
                )
                cur.execute(
                    """
                    INSERT INTO rag.policy_versions (tenant_id, policy_id, version, snapshot, created_by)
                    VALUES (%s, %s, %s, %s, 'seed')
                    ON CONFLICT (tenant_id, policy_id, version) DO NOTHING
                    """,
                    (tenant_id, pid, pol["version"], Jsonb(pol)),
                )
                for role_name in pol.get("roles", []):
                    cur.execute(
                        "INSERT INTO rag.roles (tenant_id, name, description) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                        (tenant_id, role_name, f"{role_name} role"),
                    )
                    cur.execute(
                        "INSERT INTO rag.policy_role_grants (tenant_id, policy_id, role_name, effect) VALUES (%s, %s, %s, 'allow') ON CONFLICT DO NOTHING",
                        (tenant_id, pid, role_name),
                    )
                for role_name in pol.get("denied_roles", []):
                    cur.execute(
                        "INSERT INTO rag.roles (tenant_id, name, description) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                        (tenant_id, role_name, f"{role_name} role"),
                    )
                    cur.execute(
                        "INSERT INTO rag.policy_role_grants (tenant_id, policy_id, role_name, effect) VALUES (%s, %s, %s, 'deny') ON CONFLICT DO NOTHING",
                        (tenant_id, pid, role_name),
                    )
                for uid in pol.get("users", []):
                    cur.execute(
                        "INSERT INTO rag.policy_user_grants (tenant_id, policy_id, user_id, effect) VALUES (%s, %s, %s, 'allow') ON CONFLICT DO NOTHING",
                        (tenant_id, pid, uid),
                    )
                for uid in pol.get("denied_users", []):
                    cur.execute(
                        "INSERT INTO rag.policy_user_grants (tenant_id, policy_id, user_id, effect) VALUES (%s, %s, %s, 'deny') ON CONFLICT DO NOTHING",
                        (tenant_id, pid, uid),
                    )

            # Evaluation queries (owned by rag_owner)
            users_by_id = {u["id"]: u for u in data["users"]}
            for case in data["evaluation"]:
                tenant_id = users_by_id[case["user_id"]]["tenant_id"]
                cur.execute(
                    """
                    INSERT INTO rag.evaluation_queries (
                        id, dataset_version, tenant_id, user_id, target_span_id, query_text, expected_allowed
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (id) DO NOTHING
                    """,
                    (
                        case["id"],
                        data["metadata"]["dataset_version"],
                        tenant_id,
                        case["user_id"],
                        case["target_span_id"],
                        case["query"],
                        case["expected_target_allowed"],
                    ),
                )

        conn.commit()

    # Documents, versions, sections, and chunks are ingested via rag_ingestor under tenant seal.
    doc_texts: dict[str, list[str]] = {}
    for span in data["spans"]:
        doc_texts.setdefault(span["document_id"], []).append(span["text"])
    pol_meta = {p["id"]: p for p in data["policies"]}
    tenant_ids = sorted({d["tenant_id"] for d in data["documents"]})

    with psycopg.connect(**cfg.psycopg_kwargs(role="ingestor", database=dbname)) as ing_conn:
        for t_id in tenant_ids:
            with ing_conn.cursor() as cur:
                ts_iso, nonce, sig = sign_ingestor_context(t_id, cfg.context_secret)
                cur.execute(
                    "SELECT rag.set_ingestor_tenant_context(%s, CAST(%s AS timestamptz), %s, %s)",
                    (t_id, ts_iso, nonce, sig),
                )
                for doc in (d for d in data["documents"] if d["tenant_id"] == t_id):
                    did = doc["id"]
                    doc_sha = hashlib.sha256("\n".join(doc_texts.get(did, [])).encode("utf-8")).hexdigest()
                    meta_sha = hashlib.sha256(f"{t_id}|{did}|{doc['source_policy_id']}".encode()).hexdigest()
                    cur.execute(
                        """
                        INSERT INTO rag.documents (
                            tenant_id, id, department_id, document_type, title, source_policy_id, current_version, active
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, 1, %s)
                        ON CONFLICT (tenant_id, id) DO UPDATE
                        SET department_id = EXCLUDED.department_id,
                            document_type = EXCLUDED.document_type,
                            title = EXCLUDED.title,
                            source_policy_id = EXCLUDED.source_policy_id,
                            active = EXCLUDED.active,
                            updated_at = now()
                        """,
                        (
                            t_id,
                            did,
                            doc["department"],
                            doc["document_type"],
                            doc["title"],
                            doc["source_policy_id"],
                            doc["active"],
                        ),
                    )
                    cur.execute(
                        """
                        INSERT INTO rag.document_versions (
                            tenant_id, document_id, version, source_uri, content_sha256, metadata_sha256, created_by
                        )
                        VALUES (%s, %s, 1, %s, %s, %s, 'seed')
                        ON CONFLICT (tenant_id, document_id, version) DO UPDATE
                        SET content_sha256 = EXCLUDED.content_sha256,
                            metadata_sha256 = EXCLUDED.metadata_sha256
                        """,
                        (t_id, did, f"synthetic://{t_id}/{did}", doc_sha, meta_sha),
                    )

                section_ordinals: dict[str, dict[str, int]] = {}
                for span in (s for s in data["spans"] if s["tenant_id"] == t_id):
                    did = span["document_id"]
                    sec_id = span["section_id"]
                    sec_map = section_ordinals.setdefault(did, {})
                    if sec_id not in sec_map:
                        sec_map[sec_id] = len(sec_map) + 1
                    cur.execute(
                        """
                        INSERT INTO rag.document_sections (tenant_id, document_id, id, title, ordinal)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT (tenant_id, document_id, id) DO NOTHING
                        """,
                        (t_id, did, sec_id, sec_id, sec_map[sec_id]),
                    )
                    pol = pol_meta[span["policy_id"]]
                    sha = hashlib.sha256(span["text"].encode("utf-8")).hexdigest()
                    eff_pids = Jsonb([span["policy_id"]])
                    eff_vers = Jsonb({span["policy_id"]: pol["version"]})
                    cur.execute(
                        """
                        INSERT INTO rag.document_chunks (
                            tenant_id, id, document_id, document_version, section_id, ordinal,
                            policy_id, policy_version, classification, content, content_sha256, marker,
                            effective_policy_ids, effective_policy_versions, active
                        )
                        VALUES (%s, %s, %s, 1, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (tenant_id, id) DO UPDATE
                        SET policy_id = EXCLUDED.policy_id,
                            policy_version = EXCLUDED.policy_version,
                            classification = EXCLUDED.classification,
                            content = EXCLUDED.content,
                            content_sha256 = EXCLUDED.content_sha256,
                            effective_policy_ids = EXCLUDED.effective_policy_ids,
                            effective_policy_versions = EXCLUDED.effective_policy_versions,
                            active = EXCLUDED.active,
                            updated_at = now()
                        """,
                        (
                            t_id,
                            span["id"],
                            did,
                            sec_id,
                            span["order"],
                            span["policy_id"],
                            pol["version"],
                            pol["classification"],
                            span["text"],
                            sha,
                            span.get("marker"),
                            eff_pids,
                            eff_vers,
                            span.get("active", True),
                        ),
                    )
            ing_conn.commit()

    with _admin_connect(cfg, dbname=dbname) as count_conn, count_conn.cursor() as cur:
        counts = {}
        for tbl in ("users", "policies", "documents", "document_chunks", "evaluation_queries"):
            cur.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier("rag", tbl)))
            cnt_row = cur.fetchone()
            counts[tbl] = int(cnt_row[0]) if cnt_row else 0

    # Persist local developer-only reader fixture credentials safely without printing them.
    creds_path.write_text(json.dumps(updated_creds, indent=2) + "\n", encoding="utf-8")
    sync_context_keys(cfg, dbname)
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed Phase 1 v1 synthetic dataset into PostgreSQL")
    parser.add_argument("--target-db", default=None)
    args = parser.parse_args()
    counts = seed_database(target_db=args.target_db)
    print("Seeded counts:", json.dumps(counts))


if __name__ == "__main__":
    main()
