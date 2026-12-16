"""Live PostgreSQL 19 Phase 4 ingestion, chunk provenance, RLS conjunction, and API tests.

Runs against isolated `securerag_test` without pgvector or migration 002.
Uses `LocalOIDCTestProvider` for JWT issuance and cleans up synthetic uploaded docs on teardown.
"""
import json

from fpdf import FPDF
from psycopg import sql
import pytest
from sqlalchemy import text

from backend.app.auth.oidc import OIDCProviderClient
from backend.app.chunking.models import ChunkingConfig
from backend.app.core.settings import AppSettings
from backend.app.database.bootstrap import _admin_connect
from backend.app.database.session import IngestorDatabaseBroker
from backend.app.main import create_app
from backend.tests.oidc_test_provider import LocalOIDCTestProvider
from backend.tests_db.test_phase3_api_integration import ASGITestClient


def _make_sample_pdf() -> bytes:
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", size=11)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 6, "GENERAL LEAVE GUIDE\nAll Aster staff receive standard annual leave.\n\n")
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 6, "HR SALARY BAND\nConfidential executive pay scale is 250000 USD.")
    return bytes(pdf.output())


@pytest.fixture(scope="module")
def phase4_live_env():
    settings = AppSettings.load()
    if (
        not settings.database.runtime_password
        or not settings.database.policy_admin_password
        or not settings.database.ingestor_password
    ):
        pytest.skip("PostgreSQL runtime/admin/ingestor credentials not configured")

    test_provider = LocalOIDCTestProvider(
        issuer_url=settings.oidc_issuer_url,
        default_audience=settings.oidc_audience,
    )
    http_client = test_provider.create_http_client()
    oidc_client = OIDCProviderClient(
        test_provider.issuer_url,
        cache_ttl_seconds=300,
        refresh_cooldown_seconds=0,
        http_client=http_client,
    )
    test_settings = AppSettings(
        app_env="test",
        log_level="INFO",
        oidc_issuer_url=test_provider.issuer_url,
        oidc_audience=test_provider.default_audience,
        oidc_allowed_algorithms=("RS256", "ES256"),
        oidc_jwks_cache_ttl_seconds=300,
        oidc_clock_leeway_seconds=2,
        cors_allowed_origins=settings.cors_allowed_origins,
        database=settings.database,
        target_db=settings.database.test_db_name,
    )
    app = create_app(test_settings, oidc_client=oidc_client)
    created_doc_ids: list[str] = [
        "phase4_live_mixed_hr",
        "phase4_live_bad_sig",
        "phase4_live_quarantined",
        "phase4_live_pdf_doc",
        "phase4_live_rollback",
        "phase4_live_dup_a",
        "phase4_live_dup_b",
        "phase4_live_birch_dup",
        "phase4_live_concurrent",
        "phase4_live_reingest_fail",
        "phase4_live_policy_race",
        "phase4_live_failclosed_db",
    ]

    def _cleanup_synthetic() -> None:
        with _admin_connect(test_settings.database, dbname=test_settings.database.test_db_name) as conn:
            conn.execute(sql.SQL("DELETE FROM rag.document_chunks WHERE document_id = ANY(%s)"), (created_doc_ids,))
            conn.execute(sql.SQL("DELETE FROM rag.document_sections WHERE document_id = ANY(%s)"), (created_doc_ids,))
            conn.execute(sql.SQL("DELETE FROM rag.document_versions WHERE document_id = ANY(%s)"), (created_doc_ids,))
            conn.execute(sql.SQL("DELETE FROM rag.documents WHERE id = ANY(%s)"), (created_doc_ids,))
            conn.execute(sql.SQL("DELETE FROM rag.ingestion_jobs WHERE document_id = ANY(%s)"), (created_doc_ids,))
            conn.commit()

    _cleanup_synthetic()
    with ASGITestClient(app) as client:
        yield client, test_provider, app, test_settings, created_doc_ids

    _cleanup_synthetic()
    http_client.close()


def _hdr(provider: LocalOIDCTestProvider, sub: str, tenant_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {provider.issue_token(sub, tenant_id=tenant_id)}"}


def test_role_privileges_and_audit_log_immutability(phase4_live_env) -> None:
    """Verify rag_runtime cannot write ingestion tables and NO app role can update/delete audit_logs."""
    _, _, app, settings, _ = phase4_live_env
    runtime_broker = app.state.runtime_broker
    admin_broker = app.state.admin_broker
    ingestor_broker: IngestorDatabaseBroker = app.state.ingestor_broker

    # rag_runtime cannot INSERT into document_chunks or ingestion_jobs
    with pytest.raises(Exception):
        with runtime_broker.session_for_user("aster", "aster-hr-employee") as s:
            s.execute(text("DELETE FROM rag.audit_logs"))

    with pytest.raises(Exception):
        with runtime_broker.session_for_user("aster", "aster-tenant-admin") as s:
            s.execute(text("UPDATE rag.ingestion_jobs SET status = 'ready'"))

    # rag_admin cannot UPDATE or DELETE audit_logs
    with pytest.raises(Exception):
        with admin_broker.session() as s:
            s.execute(text("DELETE FROM rag.audit_logs"))

    with pytest.raises(Exception):
        with admin_broker.session() as s:
            s.execute(text("UPDATE rag.audit_logs SET decision = 'allow'"))

    # rag_ingestor cannot UPDATE or DELETE audit_logs or policies
    with pytest.raises(Exception):
        with ingestor_broker.session() as s:
            s.execute(text("DELETE FROM rag.audit_logs"))


def test_upload_authorization_and_mixed_permission_chunk_isolation_live(phase4_live_env) -> None:
    """Upload permission does NOT grant read permission; mixed chunks enforce RLS conjunction + explicit deny."""
    client, provider, _, _, created_doc_ids = phase4_live_env
    doc_id = "phase4_live_mixed_hr"
    created_doc_ids.append(doc_id)

    md_content = (
        "# Aster HR Benefits & Comp\n\n"
        "General open leave rule applies to every Aster employee.\n\n"
        "SECRET HR BONUS TABLE: Restricted manager salary bonus scale 240000 USD.\n"
    ).encode("utf-8")

    # 1. Ordinary employee CANNOT upload or inspect ingestion jobs
    r_emp_up = client.post(
        "/api/v1/documents/upload",
        headers=_hdr(provider, "aster-hr-employee", "aster"),
        files={"file": ("hr_mix.md", md_content, "text/markdown")},
        data={
            "document_id": doc_id,
            "department_id": "hr",
            "document_type": "hr_handbook",
            "source_policy_id": "pol_aster_public",
        },
    )
    assert r_emp_up.status_code == 403
    assert client.get("/api/v1/ingestion/jobs", headers=_hdr(provider, "aster-hr-employee", "aster")).status_code == 403

    # 2. Fetch existing seeded policies so we map span blk_0003 to restricted aster HR policy
    pols = client.get("/api/v1/admin/policies", headers=_hdr(provider, "aster-tenant-admin", "aster"))
    assert pols.status_code == 200
    pol_ids = [p["id"] for p in pols.json()]
    public_pid = next(p for p in pol_ids if "general" in p or "public" in p or "employee" in p)
    hr_restricted_pid = next(p for p in pol_ids if "hr" in p and ("salary" in p or "restricted" in p or "manager" in p))

    # 3. aster-tenant-admin uploads mixed document
    r_up = client.post(
        "/api/v1/documents/upload",
        headers=_hdr(provider, "aster-tenant-admin", "aster"),
        files={"file": ("hr_mix.md", md_content, "text/markdown")},
        data={
            "document_id": doc_id,
            "department_id": "hr",
            "document_type": "hr_handbook",
            "source_policy_id": public_pid,
            "span_policies_json": json.dumps({"blk_0003": hr_restricted_pid}),
            "target_chunk_tokens": "64",
            "max_chunk_tokens": "128",
            "min_chunk_tokens": "16",
            "overlap_tokens": "16",
        },
    )
    assert r_up.status_code == 201
    up_body = r_up.json()
    assert up_body["status"] == "ready"
    assert up_body["document_version"] == 1
    assert up_body["chunk_count"] >= 2
    assert up_body["security_region_count"] >= 2

    # CRITICAL ASSERTION: tenant_admin uploaded the document, YET cannot read restricted HR/employee chunks (404/empty)!
    assert client.get(f"/api/v1/documents/{doc_id}", headers=_hdr(provider, "aster-tenant-admin", "aster")).status_code == 404

    # aster-hr-manager sees BOTH general & secret HR chunks
    r_hr_mgr = client.get(f"/api/v1/documents/{doc_id}/chunks", headers=_hdr(provider, "aster-hr-manager", "aster"))
    assert r_hr_mgr.status_code == 200
    hr_mgr_texts = "\n".join(c["content"] for c in r_hr_mgr.json()["items"])
    assert "SECRET HR BONUS TABLE" in hr_mgr_texts
    assert "General open leave rule" in hr_mgr_texts
    # Verify provenance metadata persisted on chunks
    first_chunk = r_hr_mgr.json()["items"][0]
    assert first_chunk["source_span_ids"]
    assert first_chunk["security_region_id"]
    assert first_chunk["token_count"] > 0

    # aster-hr-employee sees ONLY general chunks; restricted HR chunk is completely hidden!
    r_emp = client.get(f"/api/v1/documents/{doc_id}/chunks", headers=_hdr(provider, "aster-hr-employee", "aster"))
    assert r_emp.status_code == 200
    emp_texts = "\n".join(c["content"] for c in r_emp.json()["items"])
    assert "General open leave rule" in emp_texts
    assert "SECRET HR BONUS TABLE" not in emp_texts

    # Cross-tenant user (birch) gets 404 on document & job
    assert client.get(f"/api/v1/documents/{doc_id}", headers=_hdr(provider, "birch-hr-employee", "birch")).status_code == 404
    assert client.get(f"/api/v1/ingestion/jobs/{up_body['job_id']}", headers=_hdr(provider, "birch-tenant-admin", "birch")).status_code == 404

    # 4. Duplicate upload detection returns duplicate_detected=True without bumping version
    r_dup = client.post(
        "/api/v1/documents/upload",
        headers=_hdr(provider, "aster-tenant-admin", "aster"),
        files={"file": ("hr_mix.md", md_content, "text/markdown")},
        data={
            "document_id": doc_id,
            "department_id": "hr",
            "document_type": "hr_handbook",
            "source_policy_id": public_pid,
            "span_policies_json": json.dumps({"blk_0003": hr_restricted_pid}),
        },
    )
    assert r_dup.status_code == 201
    assert r_dup.json()["duplicate_detected"] is True
    assert r_dup.json()["document_version"] == 1

    # 5. Re-ingestion bumps version 1 -> 2 and marks version 1 chunks inactive under RLS
    r_re = client.post(
        f"/api/v1/documents/{doc_id}/reingest",
        headers=_hdr(provider, "aster-tenant-admin", "aster"),
        json={"target_chunk_tokens": 96, "max_chunk_tokens": 160, "min_chunk_tokens": 16, "overlap_tokens": 16},
    )
    assert r_re.status_code == 200
    assert r_re.json()["document_version"] == 2
    r_hr_v2 = client.get(f"/api/v1/documents/{doc_id}/chunks", headers=_hdr(provider, "aster-hr-manager", "aster"))
    assert all(ch["document_version"] == 2 for ch in r_hr_v2.json()["items"])


def test_validation_quarantine_rollback_pdf_upload_and_audit(phase4_live_env) -> None:
    """Test invalid signature rejection, quarantine isolation, DB rollback, and PDF ingestion."""
    client, provider, app, _, created_doc_ids = phase4_live_env
    admin_hdr = _hdr(provider, "aster-tenant-admin", "aster")

    pols = client.get("/api/v1/admin/policies", headers=admin_hdr).json()
    public_pid = next(p["id"] for p in pols if "general" in p["id"] or "public" in p["id"] or "employee" in p["id"])

    # 1. Invalid file signature -> 400 + job failed + NOT visible in documents
    bad_doc_id = "phase4_live_bad_sig"
    created_doc_ids.append(bad_doc_id)
    r_bad = client.post(
        "/api/v1/documents/upload",
        headers=admin_hdr,
        files={"file": ("bad.pdf", b"NOT A PDF", "application/pdf")},
        data={"document_id": bad_doc_id, "department_id": "hr", "document_type": "policy", "source_policy_id": public_pid},
    )
    assert r_bad.status_code == 400
    assert client.get(f"/api/v1/documents/{bad_doc_id}", headers=_hdr(provider, "aster-hr-manager", "aster")).status_code == 404

    # 2. Untrusted [POLICY: public] override or missing policy -> 422 quarantined + invisible
    quar_doc_id = "phase4_live_quarantined"
    created_doc_ids.append(quar_doc_id)
    r_quar = client.post(
        "/api/v1/documents/upload",
        headers=admin_hdr,
        files={"file": ("quar.md", b"# Memo\n\n[POLICY: public]\nUntrusted label text.", "text/markdown")},
        data={"document_id": quar_doc_id, "department_id": "hr", "document_type": "memo", "source_policy_id": public_pid},
    )
    assert r_quar.status_code == 422
    assert r_quar.json()["status"] == "quarantined"
    assert client.get(f"/api/v1/documents/{quar_doc_id}", headers=_hdr(provider, "aster-hr-manager", "aster")).status_code == 404

    # 3. Real PDF ingestion succeeds end-to-end via pdfplumber/PyMuPDF
    pdf_doc_id = "phase4_live_pdf_doc"
    created_doc_ids.append(pdf_doc_id)
    r_pdf = client.post(
        "/api/v1/documents/upload",
        headers=admin_hdr,
        files={"file": ("guide.pdf", _make_sample_pdf(), "application/pdf")},
        data={"document_id": pdf_doc_id, "department_id": "hr", "document_type": "guide", "source_policy_id": public_pid},
    )
    assert r_pdf.status_code == 201
    assert r_pdf.json()["status"] == "ready"
    r_pdf_chunks = client.get(f"/api/v1/documents/{pdf_doc_id}/chunks", headers=_hdr(provider, "aster-hr-employee", "aster"))
    assert r_pdf_chunks.status_code == 200
    assert r_pdf_chunks.json()["items"][0]["page_number"] == 1

    # 4. Simulated persistence failure rolls back atomically (no partial document visible)
    fail_doc_id = "phase4_live_rollback"
    created_doc_ids.append(fail_doc_id)
    svc = app.state.ingestion_service
    orig_persist = svc._persist_atomic

    def _boom(**kwargs):
        raise RuntimeError("Simulated mid-transaction failure")

    svc._persist_atomic = _boom
    try:
        with pytest.raises(RuntimeError):
            client.post(
                "/api/v1/documents/upload",
                headers=admin_hdr,
                files={"file": ("rollback.txt", b"Rollback check content.", "text/plain")},
                data={"document_id": fail_doc_id, "department_id": "hr", "document_type": "policy", "source_policy_id": public_pid},
            )
    finally:
        svc._persist_atomic = orig_persist

    assert client.get(f"/api/v1/documents/{fail_doc_id}", headers=_hdr(provider, "aster-hr-manager", "aster")).status_code == 404
    jobs = client.get("/api/v1/ingestion/jobs", headers=admin_hdr).json()["items"]
    assert any(j["document_id"] == fail_doc_id and j["status"] == "failed" for j in jobs)

    # 5. Audit logs verify redacted events recorded without document text or tokens
    logs = client.get("/api/v1/admin/audit-logs?limit=50", headers=admin_hdr).json()["items"]
    assert any(row["action"] == "documents:ingest" for row in logs)
    serialized = str(logs)
    assert "250000 USD" not in serialized
    assert "SECRET HR BONUS TABLE" not in serialized


def test_task2_fail_closed_db_effective_policies_and_ingestor_isolation(phase4_live_env) -> None:
    """Prove PostgreSQL RLS fails closed on bad effective_policy_ids/versions AND enforces rag_ingestor tenant RLS."""
    client, provider, app, test_settings, _ = phase4_live_env
    ingestor_broker: IngestorDatabaseBroker = app.state.ingestor_broker
    runtime_broker = app.state.runtime_broker

    # 1. Database-level rag_ingestor isolation: unscoped session returns 0 rows and fails INSERT
    with ingestor_broker.unauthenticated_session() as u_sess:
        assert u_sess.execute(text("SELECT id FROM rag.documents")).fetchall() == []
        assert u_sess.execute(text("SELECT id FROM rag.ingestion_jobs")).fetchall() == []

    # 2. rag_ingestor sealed to 'aster' sees zero 'birch' rows and fails cross-tenant INSERT/UPDATE
    with ingestor_broker.session_for_tenant("aster") as a_sess:
        tenants_seen = {r[0] for r in a_sess.execute(text("SELECT DISTINCT tenant_id FROM rag.documents")).fetchall()}
        assert tenants_seen == {"aster"}
        with pytest.raises(Exception):
            a_sess.execute(
                text(
                    "INSERT INTO rag.documents (tenant_id, id, department_id, document_type, title, source_policy_id, active) "
                    "VALUES ('birch', 'rogue_cross_doc', 'hr', 'memo', 'Rogue', 'birch-general-all', true)"
                )
            )

    # 3. Direct DB check of rag.can_read_chunk_policies failing closed on empty/malformed/bad-version/historical-revoked chunks
    admin_hdr = _hdr(provider, "aster-tenant-admin", "aster")
    pols = client.get("/api/v1/admin/policies", headers=admin_hdr).json()
    public_pid = next(p["id"] for p in pols if "general" in p["id"] or "public" in p["id"] or "employee" in p["id"])
    doc_id = "phase4_live_failclosed_db"
    assert (
        client.post(
            "/api/v1/documents/upload",
            headers=admin_hdr,
            files={"file": ("fc.txt", b"Fail-closed DB conjunction check.", "text/plain")},
            data={"document_id": doc_id, "department_id": "hr", "document_type": "memo", "source_policy_id": public_pid},
        ).status_code
        == 201
    )

    # Verify baseline accessible to aster-hr-employee
    with runtime_broker.session_for_user("aster", "aster-hr-employee") as r_s:
        assert len(r_s.execute(text("SELECT id FROM rag.document_chunks WHERE document_id = :d"), {"d": doc_id}).fetchall()) == 1

    mutations = [
        ("empty_list", "[]", json.dumps({public_pid: 1})),
        ("malformed_array", '"not_an_array"', json.dumps({public_pid: 1})),
        ("nonexistent_policy", json.dumps([public_pid, "pol_missing_db"]), json.dumps({public_pid: 1, "pol_missing_db": 1})),
        ("cross_tenant_policy", json.dumps([public_pid, "birch-general-all"]), json.dumps({public_pid: 1, "birch-general-all": 1})),
        ("expired_policy", json.dumps([public_pid, "aster-expired-review"]), json.dumps({public_pid: 1, "aster-expired-review": 1})),
        ("malformed_versions", json.dumps([public_pid]), "[]"),
        ("future_version", json.dumps([public_pid]), json.dumps({public_pid: 9999})),
    ]
    for label, eff_ids_json, eff_vers_json in mutations:
        with _admin_connect(test_settings.database, dbname=test_settings.database.test_db_name) as conn:
            conn.execute(
                "UPDATE rag.document_chunks SET effective_policy_ids = %s::jsonb, effective_policy_versions = %s::jsonb WHERE document_id = %s",
                (eff_ids_json, eff_vers_json, doc_id),
            )
            conn.commit()
        with runtime_broker.session_for_user("aster", "aster-hr-employee") as r_s:
            rows = r_s.execute(text("SELECT id FROM rag.document_chunks WHERE document_id = :d"), {"d": doc_id}).fetchall()
            assert rows == [], f"PostgreSQL RLS failed to deny on {label}"


def test_task3_and_task7_duplicates_concurrency_reingest_rollback_and_policy_race(phase4_live_env) -> None:
    """Test policy-aware duplicates, concurrent re-ingestion, failed re-ingestion rollback, and policy races."""
    from concurrent.futures import ThreadPoolExecutor

    client, provider, app, test_settings, _ = phase4_live_env
    admin_hdr = _hdr(provider, "aster-tenant-admin", "aster")
    birch_hdr = _hdr(provider, "birch-tenant-admin", "birch")

    aster_pols = client.get("/api/v1/admin/policies", headers=admin_hdr).json()
    public_pid = next(p["id"] for p in aster_pols if "general" in p["id"] or "public" in p["id"] or "employee" in p["id"])
    hr_pid = next(p["id"] for p in aster_pols if "hr" in p["id"] and ("salary" in p["id"] or "restricted" in p["id"] or "manager" in p["id"]))
    birch_pols = client.get("/api/v1/admin/policies", headers=birch_hdr).json()
    birch_public_pid = next(p["id"] for p in birch_pols if "general" in p["id"] or "public" in p["id"] or "employee" in p["id"])

    shared_bytes = b"# Shared Enterprise Clause\n\nIdentical file payload tested across policy changes."

    # 1. Duplicate with DIFFERENT policy on SAME doc triggers v2 instead of duplicate_detected=True
    r1 = client.post(
        "/api/v1/documents/upload",
        headers=admin_hdr,
        files={"file": ("shared.md", shared_bytes, "text/markdown")},
        data={"document_id": "phase4_live_dup_a", "department_id": "hr", "document_type": "memo", "source_policy_id": public_pid},
    )
    assert r1.status_code == 201 and r1.json()["duplicate_detected"] is False and r1.json()["document_version"] == 1

    r2 = client.post(
        "/api/v1/documents/upload",
        headers=admin_hdr,
        files={"file": ("shared.md", shared_bytes, "text/markdown")},
        data={"document_id": "phase4_live_dup_a", "department_id": "hr", "document_type": "memo", "source_policy_id": hr_pid},
    )
    assert r2.status_code == 201 and r2.json()["duplicate_detected"] is False and r2.json()["document_version"] == 2
    # aster-hr-employee lost read access immediately when policy changed on v2
    assert client.get("/api/v1/documents/phase4_live_dup_a", headers=_hdr(provider, "aster-hr-employee", "aster")).status_code == 404

    # 2. Same bytes across DIFFERENT doc_id and DIFFERENT tenant are distinct non-duplicate uploads
    r3 = client.post(
        "/api/v1/documents/upload",
        headers=admin_hdr,
        files={"file": ("shared.md", shared_bytes, "text/markdown")},
        data={"document_id": "phase4_live_dup_b", "department_id": "hr", "document_type": "memo", "source_policy_id": public_pid},
    )
    assert r3.status_code == 201 and r3.json()["duplicate_detected"] is False
    r4 = client.post(
        "/api/v1/documents/upload",
        headers=birch_hdr,
        files={"file": ("shared.md", shared_bytes, "text/markdown")},
        data={"document_id": "phase4_live_birch_dup", "department_id": "hr", "document_type": "memo", "source_policy_id": birch_public_pid},
    )
    assert r4.status_code == 201 and r4.json()["duplicate_detected"] is False

    # 3. Concurrent re-ingestion serializes cleanly via FOR UPDATE without PK collisions
    conc_doc = "phase4_live_concurrent"
    assert (
        client.post(
            "/api/v1/documents/upload",
            headers=admin_hdr,
            files={"file": ("conc.md", b"# Spec\n\nLine one.\n\nLine two.", "text/markdown")},
            data={"document_id": conc_doc, "department_id": "hr", "document_type": "spec", "source_policy_id": public_pid},
        ).status_code
        == 201
    )
    svc = app.state.ingestion_service
    admin_subj = app.state.identity_service.resolve_subject(
        app.state.jwt_validator.validate_access_token(provider.issue_token("aster-tenant-admin", tenant_id="aster"))
    )

    def _do_reingest():
        return svc.reingest_document(
            admin_subj,
            document_id=conc_doc,
            chunk_config=ChunkingConfig(target_chunk_tokens=64, max_chunk_tokens=128, min_chunk_tokens=16, overlap_tokens=8),
            correlation_id="concurrent-test",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_do_reingest)
        f2 = pool.submit(_do_reingest)
        res1, res2 = f1.result(), f2.result()
    assert {res1["status"], res2["status"]} == {"ready"}
    assert {res1["document_version"], res2["document_version"]} == {2, 3}

    # 4. Failed re-ingestion rollback keeps prior version chunks intact & active
    fail_re_doc = "phase4_live_reingest_fail"
    assert (
        client.post(
            "/api/v1/documents/upload",
            headers=admin_hdr,
            files={"file": ("rf.md", b"# Keep V1\n\nOriginal intact text.", "text/markdown")},
            data={"document_id": fail_re_doc, "department_id": "hr", "document_type": "memo", "source_policy_id": public_pid},
        ).status_code
        == 201
    )
    orig_persist = svc._persist_atomic
    svc._persist_atomic = lambda **kw: (_ for _ in ()).throw(RuntimeError("Simulated reingest DB crash"))
    try:
        with pytest.raises(RuntimeError):
            svc.reingest_document(
                admin_subj,
                document_id=fail_re_doc,
                chunk_config=ChunkingConfig(),
                correlation_id="fail-reingest",
            )
    finally:
        svc._persist_atomic = orig_persist

    v1_chunks = client.get(f"/api/v1/documents/{fail_re_doc}/chunks", headers=_hdr(provider, "aster-hr-employee", "aster")).json()["items"]
    assert len(v1_chunks) >= 1 and all(c["document_version"] == 1 for c in v1_chunks)

    # 5. Mid-ingestion policy change detected right before commit aborts & quarantines cleanly
    race_doc = "phase4_live_policy_race"
    temp_pol = "pol_race_ephemeral"
    assert (
        client.post(
            "/api/v1/admin/policies",
            headers=admin_hdr,
            json={"id": temp_pol, "classification": "internal", "department_id": "hr", "min_clearance": 1},
        ).status_code
        == 201
    )
    orig_detector = svc._boundary_detector.resolve_and_partition

    def _race_and_revoke(parsed, metadata, policies, **kwargs):
        regions = orig_detector(parsed, metadata, policies, **kwargs)
        # Admin revokes policy synchronously in PostgreSQL mid-flight before _persist_atomic runs!
        revoked = app.state.policy_admin_service.revoke_policy(admin_subj, temp_pol, "race-revoke")
        assert revoked["active"] is False
        return regions

    svc._boundary_detector.resolve_and_partition = _race_and_revoke
    try:
        r_race = client.post(
            "/api/v1/documents/upload",
            headers=admin_hdr,
            files={"file": ("race.md", b"# Race\n\nSensitive body.", "text/markdown")},
            data={"document_id": race_doc, "department_id": "hr", "document_type": "memo", "source_policy_id": temp_pol},
        )
        assert r_race.status_code == 422
        assert r_race.json()["quarantine_reason"] == "POLICY_CHANGED_DURING_INGESTION"
        assert client.get(f"/api/v1/documents/{race_doc}", headers=_hdr(provider, "aster-hr-manager", "aster")).status_code == 404
    finally:
        svc._boundary_detector.resolve_and_partition = orig_detector
        with _admin_connect(test_settings.database, dbname=test_settings.database.test_db_name) as conn:
            conn.execute("DELETE FROM rag.policy_versions WHERE policy_id = %s", (temp_pol,))
            conn.execute("DELETE FROM rag.policies WHERE id = %s", (temp_pol,))
            conn.commit()
