"""Phase 8A live PostgreSQL 19 + FORCE RLS + real Keycloak OIDC + permission lifecycle integration tests."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from backend.app.auth.oidc import OIDCProviderClient
from backend.app.core.settings import AppSettings
from backend.app.database.config import DEFAULT_DEMO_CREDS_PATH
from backend.app.embeddings.provider import (
    BGE_V15_QUERY_INSTRUCTION,
    DEFAULT_PINNED_BGE_REVISION,
    EmbeddingConfig,
    SentenceTransformerEmbeddingProvider,
)
from backend.app.llm.provider import DeterministicMockLLMProvider
from backend.app.main import create_app
from backend.app.retrieval.reranker import (
    DEFAULT_CROSS_ENCODER_MODEL,
    DEFAULT_PINNED_CROSS_ENCODER_REVISION,
    CrossEncoderConfig,
    CrossEncoderReranker,
)
from backend.tests_db.test_phase3_api_integration import ASGITestClient


@pytest.fixture(scope="module")
def phase8_live_env():
    settings = AppSettings.load()
    if (
        not settings.database.runtime_password
        or not settings.database.ingestor_password
        or not settings.database.policy_admin_password
    ):
        pytest.skip("PostgreSQL credentials not configured")

    # Verify Keycloak is reachable on 127.0.0.1:8080
    try:
        r = httpx.get(f"{settings.oidc_issuer_url}/.well-known/openid-configuration", timeout=3.0)
        if r.status_code != 200:
            pytest.skip("Local Keycloak server not ready")
    except Exception:
        pytest.skip("Local Keycloak server not reachable at 127.0.0.1:8080")

    emb_provider = SentenceTransformerEmbeddingProvider(
        EmbeddingConfig(
            model_name="BAAI/bge-small-en-v1.5",
            model_revision=DEFAULT_PINNED_BGE_REVISION,
            device="cpu",
            local_files_only=True,
            normalize_embeddings=True,
            query_instruction=BGE_V15_QUERY_INSTRUCTION,
            reject_over_max_tokens=True,
        )
    )
    reranker = CrossEncoderReranker(
        CrossEncoderConfig(
            model_name=DEFAULT_CROSS_ENCODER_MODEL,
            model_revision=DEFAULT_PINNED_CROSS_ENCODER_REVISION,
            device="cpu",
            max_length=512,
            batch_size=16,
            local_files_only=True,
        )
    )
    mock_llm = DeterministicMockLLMProvider()
    test_settings = AppSettings(
        app_env="development",
        log_level="INFO",
        oidc_issuer_url=settings.oidc_issuer_url,
        oidc_audience=settings.oidc_audience,
        oidc_client_id=settings.oidc_client_id,
        oidc_demo_client_id=settings.oidc_demo_client_id,
        oidc_allowed_algorithms=settings.oidc_allowed_algorithms,
        oidc_jwks_cache_ttl_seconds=300,
        oidc_clock_leeway_seconds=5,
        enable_demo_auth=True,
        rate_limit_enabled=False,
        cors_allowed_origins=settings.cors_allowed_origins,
        database=settings.database,
        target_db=settings.database.test_db_name,
    )
    app = create_app(
        test_settings,
        embedding_provider=emb_provider,
        cross_encoder_reranker=reranker,
        llm_provider=mock_llm,
    )
    with ASGITestClient(app) as client:
        for tid in ("aster", "birch"):
            app.state.embedding_indexing_service.index_tenant_chunks(tid, reembed_existing=False)
        yield {"app": app, "client": client, "settings": test_settings, "llm": mock_llm}


def _real_keycloak_token(issuer_url: str, username: str) -> str:
    creds = json.loads(DEFAULT_DEMO_CREDS_PATH.read_text(encoding="utf-8"))
    pw = creds[username]["keycloak_password"]
    resp = httpx.post(
        f"{issuer_url}/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": "securerag-demo",
            "username": username,
            "password": pw,
            "scope": "openid profile email",
        },
        timeout=10.0,
    )
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


def test_01_live_conversations_force_rls_and_admin_isolation(phase8_live_env) -> None:
    app = phase8_live_env["app"]
    client = phase8_live_env["client"]
    issuer = phase8_live_env["settings"].oidc_issuer_url

    emp_tok = _real_keycloak_token(issuer, "aster-hr-employee")
    mgr_tok = _real_keycloak_token(issuer, "aster-hr-manager")
    adm_tok = _real_keycloak_token(issuer, "aster-tenant-admin")
    birch_tok = _real_keycloak_token(issuer, "birch-hr-employee")

    emp_hdr = {"Authorization": f"Bearer {emp_tok}"}
    mgr_hdr = {"Authorization": f"Bearer {mgr_tok}"}
    adm_hdr = {"Authorization": f"Bearer {adm_tok}"}
    birch_hdr = {"Authorization": f"Bearer {birch_tok}"}

    # 1. rag_admin has ZERO access to private user conversations/messages/dependencies
    with app.state.admin_broker.session() as s:
        for tbl in ("rag.conversations", "rag.messages", "rag.message_dependencies", "rag.conversation_summaries"):
            with pytest.raises(Exception):
                s.execute(text(f"SELECT count(*) FROM {tbl}")).scalar_one()
            s.rollback()

    # 2. Create, list, rename, archive, unarchive conversation for aster-hr-employee
    r_create = client.post("/api/v1/conversations", json={"title": "Leave policy Q&A"}, headers=emp_hdr)
    assert r_create.status_code == 201, r_create.text
    conv_id = r_create.json()["id"]

    try:
        r_list = client.get("/api/v1/conversations", headers=emp_hdr)
        assert r_list.status_code == 200
        assert any(c["id"] == conv_id for c in r_list.json()["items"])

        # Same-tenant manager, tenant_admin, and cross-tenant user CANNOT open or modify private conversation
        assert client.get(f"/api/v1/conversations/{conv_id}", headers=mgr_hdr).status_code == 404
        assert client.get(f"/api/v1/conversations/{conv_id}", headers=adm_hdr).status_code == 404
        assert client.get(f"/api/v1/conversations/{conv_id}", headers=birch_hdr).status_code == 404
        assert client.patch(f"/api/v1/conversations/{conv_id}", json={"title": "Hijacked"}, headers=adm_hdr).status_code == 404

        r_ren = client.patch(f"/api/v1/conversations/{conv_id}", json={"title": "HR Leave Renamed", "archived": True}, headers=emp_hdr)
        assert r_ren.status_code == 200
        assert r_ren.json()["title"] == "HR Leave Renamed"
        assert r_ren.json()["archived"] is True

        # Archived conversation hidden by default, visible with include_archived=true
        assert not any(c["id"] == conv_id for c in client.get("/api/v1/conversations", headers=emp_hdr).json()["items"])
        assert any(c["id"] == conv_id for c in client.get("/api/v1/conversations?include_archived=true", headers=emp_hdr).json()["items"])
    finally:
        r_del = client.delete(f"/api/v1/conversations/{conv_id}", headers=emp_hdr)
        assert r_del.status_code == 200


def test_02_live_dependency_tracking_permission_lifecycle_and_bounded_memory(phase8_live_env) -> None:
    app = phase8_live_env["app"]
    client = phase8_live_env["client"]
    issuer = phase8_live_env["settings"].oidc_issuer_url

    mgr_tok = _real_keycloak_token(issuer, "aster-hr-manager")
    adm_tok = _real_keycloak_token(issuer, "aster-tenant-admin")
    mgr_hdr = {"Authorization": f"Bearer {mgr_tok}"}
    adm_hdr = {"Authorization": f"Bearer {adm_tok}"}

    r_create = client.post("/api/v1/conversations", json={"title": "HR Compensation Check"}, headers=mgr_hdr)
    assert r_create.status_code == 201
    conv_id = r_create.json()["id"]

    try:
        # Ask HR compensation question as HR manager (authorized via hr_manager role + clearance 3)
        r_ask = client.post(
            f"/api/v1/conversations/{conv_id}/ask",
            json={"query": "What is the HR salary band and compensation review rule?", "mode": "hybrid_rerank", "top_k": 5},
            headers=mgr_hdr,
        )
        assert r_ask.status_code == 200, r_ask.text
        ask_data = r_ask.json()
        asst_msg = ask_data["assistant_message"]
        assert asst_msg["status"] == "active"
        assert asst_msg["dependency_count"] >= 1
        assert len(asst_msg["citations"]) >= 1
        first_cite = asst_msg["citations"][0]

        # Revalidating citation while authorized succeeds
        r_cit_ok = client.post(
            "/api/v1/citations/revalidate",
            json={
                "document_id": first_cite["document_id"],
                "section_id": first_cite["section_id"],
                "document_version": first_cite["document_version"],
                "citation_id": first_cite["citation_id"],
            },
            headers=mgr_hdr,
        )
        assert r_cit_ok.status_code == 200
        assert r_cit_ok.json()["authorized"] is True
        assert r_cit_ok.json()["content"]

        # Feedback works on active message
        r_fb = client.post(
            f"/api/v1/conversations/{conv_id}/messages/{asst_msg['id']}/feedback",
            json={"rating": "up", "note": "Clear citation"},
            headers=mgr_hdr,
        )
        assert r_fb.status_code == 200
        assert r_fb.json()["feedback"]["rating"] == "up"

        # Now admin revokes hr_manager role + lowers clearance to 1 -> lifecycle invalidation!
        r_rev_role = client.delete("/api/v1/admin/users/aster-hr-manager/roles/hr_manager", headers=adm_hdr)
        assert r_rev_role.status_code == 200
        r_upd_user = client.patch("/api/v1/admin/users/aster-hr-manager", json={"clearance": 1}, headers=adm_hdr)
        assert r_upd_user.status_code == 200

        # Re-opening conversation MUST invalidate the dependent historical assistant message completely!
        r_open = client.get(f"/api/v1/conversations/{conv_id}", headers=mgr_hdr)
        assert r_open.status_code == 200
        msgs = r_open.json()["messages"]
        hist_asst = [m for m in msgs if m["id"] == asst_msg["id"]][0]
        assert hist_asst["status"] == "invalidated"
        assert hist_asst["citations"] == []
        assert "no longer available" in hist_asst["content"].lower()
        assert r_open.json()["memory_status"]["excluded_invalidated_turns"] >= 1

        # Revalidating the earlier citation now returns authorized=False without exposing content/title
        r_cit_deny = client.post(
            "/api/v1/citations/revalidate",
            json={
                "document_id": first_cite["document_id"],
                "section_id": first_cite["section_id"],
                "document_version": first_cite["document_version"],
                "citation_id": first_cite["citation_id"],
            },
            headers=mgr_hdr,
        )
        assert r_cit_deny.status_code == 200
        assert r_cit_deny.json()["authorized"] is False
        assert r_cit_deny.json()["content"] is None
        assert r_cit_deny.json()["document_title"] is None

        # Follow-up question never receives invalidated assistant answer in LLM prompt
        r_follow = client.post(
            f"/api/v1/conversations/{conv_id}/ask",
            json={"query": "Remind me what annual leave days apply to employees?", "mode": "hybrid_rerank", "top_k": 5},
            headers=mgr_hdr,
        )
        assert r_follow.status_code == 200
        assert r_follow.json()["assistant_message"]["security_metadata"]["history_turns_used"] == 0
    finally:
        # Restore role & clearance cleanly
        client.post("/api/v1/admin/users/aster-hr-manager/roles", json={"role_name": "hr_manager"}, headers=adm_hdr)
        client.patch("/api/v1/admin/users/aster-hr-manager", json={"clearance": 3}, headers=adm_hdr)
        client.delete(f"/api/v1/conversations/{conv_id}", headers=mgr_hdr)


def test_03_live_real_keycloak_oidc_cookies_csrf_refresh_logout(phase8_live_env) -> None:
    client = phase8_live_env["client"]
    issuer = phase8_live_env["settings"].oidc_issuer_url

    # 1. Auth config & PKCE login redirect contain genuine Keycloak S256 parameters
    r_cfg = client.get("/api/v1/auth/config")
    assert r_cfg.status_code == 200
    assert r_cfg.json()["auth_mode"] == "oidc_pkce_bff"
    assert r_cfg.json()["demo_enabled"] is True

    # 2. Genuine Keycloak token accepted directly via Bearer AND verify_keycloak_oidc logic
    emp_tok = _real_keycloak_token(issuer, "aster-hr-employee")
    r_me = client.get("/api/v1/me", headers={"Authorization": f"Bearer {emp_tok}"})
    assert r_me.status_code == 200
    assert r_me.json()["user_id"] == "aster-hr-employee"
    assert r_me.json()["tenant_id"] == "aster"

    # 3. Demo-login exchanges real Keycloak tokens server-side and sets HttpOnly session + CSRF cookies
    r_demo = client.post("/api/v1/auth/demo-login", json={"user_id": "aster-hr-employee"})
    assert r_demo.status_code == 200, r_demo.text
    csrf = r_demo.json()["csrf_token"]
    assert csrf

    # Session check works with HttpOnly cookie
    r_sess = client.get("/api/v1/auth/session")
    assert r_sess.status_code == 200
    assert r_sess.json()["authenticated"] is True
    assert r_sess.json()["user"]["user_id"] == "aster-hr-employee"

    # Mutating cookie request WITHOUT X-CSRF-Token fails closed (403)
    r_no_csrf = client.post("/api/v1/conversations", json={"title": "Should Fail"})
    assert r_no_csrf.status_code == 403
    assert r_no_csrf.json()["error_code"] == "CSRF_VALIDATION_FAILED"

    # Mutating cookie request WITH X-CSRF-Token succeeds
    r_with_csrf = client.post(
        "/api/v1/conversations",
        json={"title": "Cookie CSRF Verified"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_with_csrf.status_code == 201
    cid = r_with_csrf.json()["id"]

    # Refresh rotates tokens via real Keycloak /token endpoint
    r_ref = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert r_ref.status_code == 200
    assert r_ref.json()["authenticated"] is True

    # Cleanup conversation then logout
    client.delete(f"/api/v1/conversations/{cid}", headers={"X-CSRF-Token": csrf})
    r_out = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert r_out.status_code == 200
    assert r_out.json()["logged_out"] is True
    assert "logout" in (r_out.json().get("logout_url") or "")

    # After logout, cookie session is invalid
    r_after = client.get("/api/v1/auth/session")
    assert r_after.status_code == 200
    assert r_after.json()["authenticated"] is False


def test_04_live_document_lifecycle_user_deactivation_and_pkce_redirect(phase8_live_env) -> None:
    app = phase8_live_env["app"]
    client = phase8_live_env["client"]
    issuer = phase8_live_env["settings"].oidc_issuer_url

    adm_tok = _real_keycloak_token(issuer, "aster-tenant-admin")
    emp_tok = _real_keycloak_token(issuer, "aster-hr-employee")
    adm_hdr = {"Authorization": f"Bearer {adm_tok}"}
    emp_hdr = {"Authorization": f"Bearer {emp_tok}"}

    # 1. PKCE S256 login redirect URL
    r_login = client.get("/api/v1/auth/login?redirect_to=/chat", follow_redirects=False)
    assert r_login.status_code == 302
    loc = r_login.headers["location"]
    assert "code_challenge_method=S256" in loc
    assert "client_id=securerag-dashboard" in loc

    # 2. Admin overview, departments, and document listing strictly tenant-scoped
    r_ov = client.get("/api/v1/admin/overview", headers=adm_hdr)
    assert r_ov.status_code == 200
    assert r_ov.json()["tenant_id"] == "aster"
    assert r_ov.json()["active_documents_count"] >= 1
    assert client.get("/api/v1/admin/overview", headers=emp_hdr).status_code == 403

    r_depts = client.get("/api/v1/admin/departments", headers=adm_hdr)
    assert r_depts.status_code == 200
    assert any(d["id"] == "hr" for d in r_depts.json())

    # 3. Upload a temporary document, ask a question about it, then deactivate it & verify conversation invalidation
    import uuid as _uuid

    doc_id = f"p8-temp-{_uuid.uuid4().hex[:8]}"
    upload_res = client.post(
        "/api/v1/documents/upload",
        headers=adm_hdr,
        data={
            "document_id": doc_id,
            "department_id": "hr",
            "document_type": "policy",
            "source_policy_id": "aster-general-employee",
        },
        files={
            "file": (
                f"{doc_id}.md",
                f"# Lifecycle Policy {doc_id}\n\nAster employees receive 450 USD wellness reimbursement annually ({doc_id}).\n".encode("utf-8"),
                "text/markdown",
            )
        },
    )
    assert upload_res.status_code in (200, 201), upload_res.text
    app.state.embedding_indexing_service.index_tenant_chunks("aster", reembed_existing=False)

    conv_id = client.post("/api/v1/conversations", json={"title": "Doc Lifecycle"}, headers=emp_hdr).json()["id"]
    try:
        r_ask = client.post(
            f"/api/v1/conversations/{conv_id}/ask",
            json={"query": "How much wellness reimbursement do Aster employees receive?", "mode": "hybrid_rerank", "top_k": 5},
            headers=emp_hdr,
        )
        assert r_ask.status_code == 200
        asst_id = r_ask.json()["assistant_message"]["id"]

        # Reclassify to executive policy -> employee immediately loses access & message invalidates
        r_reclass = client.patch(
            f"/api/v1/admin/documents/{doc_id}",
            json={"source_policy_id": "aster-executive-only"},
            headers=adm_hdr,
        )
        assert r_reclass.status_code == 200
        r_open = client.get(f"/api/v1/conversations/{conv_id}", headers=emp_hdr)
        assert r_open.status_code == 200
        hist_asst = [m for m in r_open.json()["messages"] if m["id"] == asst_id][0]
        assert hist_asst["status"] == "invalidated"

        # Deactivate document cleanly -> invalidates chunks & embeddings
        r_deact_doc = client.delete(f"/api/v1/admin/documents/{doc_id}", headers=adm_hdr)
        assert r_deact_doc.status_code == 200
        assert r_deact_doc.json()["active"] is False

        # User deactivation immediately rejects active Keycloak token
        assert client.patch("/api/v1/admin/users/aster-hr-employee/status", json={"active": False}, headers=adm_hdr).status_code == 200
        assert client.get("/api/v1/me", headers=emp_hdr).status_code == 403
    finally:
        client.patch("/api/v1/admin/users/aster-hr-employee/status", json={"active": True}, headers=adm_hdr)
        client.delete(f"/api/v1/conversations/{conv_id}", headers=emp_hdr)
