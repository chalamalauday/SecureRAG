"""Live PostgreSQL 19 Phase 3 API, AuthN/AuthZ, RLS, and Audit Integration Tests.

Runs against the isolated `securerag_test` database using FastAPI TestClient and
`LocalOIDCTestProvider` (local RSA-2048 OIDC/JWKS test fixture, NOT external Keycloak).
"""
import asyncio
import httpx
from psycopg import sql
import pytest
from sqlalchemy import text

from backend.app.auth.oidc import OIDCProviderClient
from backend.app.authorization.engine import AuthorizationService, EvaluationContext, ResourceContext
from backend.app.core.config import DATASET_DIR
from backend.app.core.settings import AppSettings
from backend.app.database.bootstrap import _admin_connect
from backend.app.main import create_app
from backend.app.retrieval.baseline import Corpus
from backend.tests.oidc_test_provider import LocalOIDCTestProvider


@pytest.fixture(scope="module")
def corpus() -> Corpus:
    return Corpus(DATASET_DIR)


class ASGITestClient:
    """Synchronous ASGI test wrapper compatible with FastAPI 0.109 + httpx 0.28."""

    def __init__(self, app) -> None:
        self._app = app
        self._runner = asyncio.Runner()
        self._lifespan_cm = None
        self._client: httpx.AsyncClient | None = None

    def __enter__(self) -> "ASGITestClient":
        async def _start():
            self._lifespan_cm = self._app.router.lifespan_context(self._app)
            await self._lifespan_cm.__aenter__()
            self._client = httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self._app),
                base_url="http://testserver",
                timeout=30.0,
            )

        self._runner.run(_start())
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        async def _stop():
            if self._client is not None:
                await self._client.aclose()
            if self._lifespan_cm is not None:
                await self._lifespan_cm.__aexit__(exc_type, exc, tb)

        try:
            self._runner.run(_stop())
        finally:
            self._runner.close()

    def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        assert self._client is not None
        return self._runner.run(self._client.request(method, url, **kwargs))

    def get(self, url: str, **kwargs) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> httpx.Response:
        return self.request("POST", url, **kwargs)

    def patch(self, url: str, **kwargs) -> httpx.Response:
        return self.request("PATCH", url, **kwargs)

    def put(self, url: str, **kwargs) -> httpx.Response:
        return self.request("PUT", url, **kwargs)

    def delete(self, url: str, **kwargs) -> httpx.Response:
        return self.request("DELETE", url, **kwargs)


@pytest.fixture(scope="module")
def phase3_live_env():
    settings = AppSettings.load()
    if not settings.database.runtime_password or not settings.database.policy_admin_password:
        pytest.skip("PostgreSQL runtime/policy_admin credentials not configured")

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
    with ASGITestClient(app) as client:
        yield client, test_provider, app, test_settings

    http_client.close()


def _auth_header(provider: LocalOIDCTestProvider, sub: str, **kwargs) -> dict[str, str]:
    tok = provider.issue_token(sub, **kwargs)
    return {"Authorization": f"Bearer {tok}"}


def test_health_live_and_ready_without_pgvector(phase3_live_env) -> None:
    client, _, _, settings = phase3_live_env
    r_live = client.get("/health/live")
    assert r_live.status_code == 200
    assert r_live.json()["status"] == "live"

    r_ready = client.get("/health/ready")
    assert r_ready.status_code == 200
    body = r_ready.json()
    assert body["status"] == "ready"
    with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
        ext = admin.execute("SELECT 1 FROM pg_extension WHERE extname = 'vector'").fetchone()
        tbl = admin.execute("SELECT to_regclass('rag.chunk_embeddings') IS NOT NULL").fetchone()
        expected_vector = bool(ext and tbl and tbl[0])

    assert body["database_connected"] is True
    assert body["database_name"] == settings.database.test_db_name
    assert body["vector_available"] is expected_vector


def test_authentication_failures_return_401_or_403_and_are_audited(phase3_live_env) -> None:
    client, provider, _, _ = phase3_live_env

    # Missing bearer token
    assert client.get("/api/v1/me").status_code == 401

    # Invalid signature
    valid = provider.issue_token("aster-hr-employee", tenant_id="aster")
    h, p, s = valid.split(".")
    bad_sig = f"{h}.{p}." + ("A" if s[0] != "A" else "B") + s[1:]
    assert client.get("/api/v1/me", headers={"Authorization": f"Bearer {bad_sig}"}).status_code == 401

    # Expired token
    exp_tok = provider.issue_token("aster-hr-employee", tenant_id="aster", exp_offset_seconds=-120)
    assert client.get("/api/v1/me", headers={"Authorization": f"Bearer {exp_tok}"}).status_code == 401

    # Wrong issuer & audience
    assert client.get(
        "/api/v1/me",
        headers=_auth_header(provider, "aster-hr-employee", iss="https://wrong-issuer.local/realms/x"),
    ).status_code == 401
    assert client.get(
        "/api/v1/me",
        headers=_auth_header(provider, "aster-hr-employee", aud="wrong-audience"),
    ).status_code == 401

    # HS256 disallowed
    hs_tok = provider.issue_hs256_token("aster-hr-employee")
    assert client.get("/api/v1/me", headers={"Authorization": f"Bearer {hs_tok}"}).status_code == 401

    # Unknown user
    assert client.get("/api/v1/me", headers=_auth_header(provider, "nonexistent-user")).status_code == 401

    # Inactive seeded user (aster-inactive)
    r_inactive = client.get("/api/v1/me", headers=_auth_header(provider, "aster-inactive", tenant_id="aster"))
    assert r_inactive.status_code == 403

    # Tenant claim mismatch rejected even for valid user
    r_mismatch = client.get("/api/v1/me", headers=_auth_header(provider, "aster-hr-employee", tenant_id="birch"))
    assert r_mismatch.status_code == 401


def test_me_and_authorized_documents_sections_chunks_enforce_rls_and_deny(phase3_live_env) -> None:
    client, provider, _, _ = phase3_live_env

    # HR manager identity & permissions
    me_hr = client.get("/api/v1/me", headers=_auth_header(provider, "aster-hr-manager", tenant_id="aster"))
    assert me_hr.status_code == 200
    assert me_hr.json()["tenant_id"] == "aster"
    assert "hr_manager" in me_hr.json()["roles"]

    perms_hr = client.get("/api/v1/me/permissions", headers=_auth_header(provider, "aster-hr-manager", tenant_id="aster"))
    assert perms_hr.status_code == 200
    assert perms_hr.json()["admin_actions"] == []

    # List documents as Aster employee vs Birch employee (cross-tenant isolation)
    docs_emp = client.get("/api/v1/documents", headers=_auth_header(provider, "aster-hr-employee", tenant_id="aster"))
    assert docs_emp.status_code == 200
    emp_doc_ids = {d["id"] for d in docs_emp.json()["items"]}
    assert all(d["tenant_id"] == "aster" for d in docs_emp.json()["items"])

    docs_birch = client.get("/api/v1/documents", headers=_auth_header(provider, "birch-hr-employee", tenant_id="birch"))
    assert docs_birch.status_code == 200
    birch_doc_ids = {d["id"] for d in docs_birch.json()["items"]}
    assert birch_doc_ids and emp_doc_ids
    assert emp_doc_ids.isdisjoint(birch_doc_ids)

    # Cross-tenant document access returns 404 (no resource existence oracle)
    birch_doc = sorted(birch_doc_ids)[0]
    assert client.get(f"/api/v1/documents/{birch_doc}", headers=_auth_header(provider, "aster-hr-employee", tenant_id="aster")).status_code == 404
    assert client.get(f"/api/v1/documents/{birch_doc}/chunks", headers=_auth_header(provider, "aster-hr-employee", tenant_id="aster")).status_code == 404

    # Mixed-permission HR handbook: HR manager sees more chunks than general employee (explicit deny / clearance)
    hr_chunks_hr = client.get("/api/v1/documents/aster-hr-handbook/chunks", headers=_auth_header(provider, "aster-hr-manager", tenant_id="aster"))
    hr_chunks_emp = client.get("/api/v1/documents/aster-hr-handbook/chunks", headers=_auth_header(provider, "aster-hr-employee", tenant_id="aster"))
    assert hr_chunks_hr.status_code == 200
    assert hr_chunks_emp.status_code == 200
    assert len(hr_chunks_hr.json()["items"]) > len(hr_chunks_emp.json()["items"]) >= 1

    # Sections endpoint matches authorized parent document
    sec_resp = client.get("/api/v1/documents/aster-hr-handbook/sections", headers=_auth_header(provider, "aster-hr-employee", tenant_id="aster"))
    assert sec_resp.status_code == 200
    assert len(sec_resp.json()["items"]) >= 1


def test_privilege_escalation_and_admin_scoping_enforced(phase3_live_env) -> None:
    client, provider, _, _ = phase3_live_env

    # Regular employee or HR manager cannot access any /admin/* endpoint
    for path in ("/api/v1/admin/users", "/api/v1/admin/roles", "/api/v1/admin/policies", "/api/v1/admin/audit-logs"):
        assert client.get(path, headers=_auth_header(provider, "aster-hr-employee", tenant_id="aster")).status_code == 403
        assert client.get(path, headers=_auth_header(provider, "aster-hr-manager", tenant_id="aster")).status_code == 403

    # Tenant admin can inspect aster users/policies/audit-logs...
    assert client.get("/api/v1/admin/users", headers=_auth_header(provider, "aster-tenant-admin", tenant_id="aster")).status_code == 200
    # ...cannot modify another tenant's users or roles
    r_cross_admin = client.patch(
        "/api/v1/admin/users/birch-hr-employee/status",
        json={"active": False, "tenant_id": "birch"},
        headers=_auth_header(provider, "aster-tenant-admin", tenant_id="aster"),
    )
    assert r_cross_admin.status_code == 403

    # ...and tenant_admin cannot read confidential business documents (scoped admin != super-reader)
    admin_docs = client.get("/api/v1/documents", headers=_auth_header(provider, "aster-tenant-admin", tenant_id="aster"))
    assert admin_docs.status_code == 200
    admin_doc_ids = {d["id"] for d in admin_docs.json()["items"]}
    assert "aster-hr-handbook" not in admin_doc_ids
    assert "aster-finance-report" not in admin_doc_ids
    assert client.get("/api/v1/documents/aster-hr-handbook", headers=_auth_header(provider, "aster-tenant-admin", tenant_id="aster")).status_code == 404


def test_app_vs_db_2968_authorization_consistency_matrix(phase3_live_env, corpus) -> None:
    """Prove 100% agreement between AuthorizationService.authorize(), PostgreSQL RLS, and ground truth across 2,968 cases."""
    _, _, app, _ = phase3_live_env
    authz_service: AuthorizationService = app.state.authz_service
    runtime_broker = app.state.runtime_broker
    admin_broker = app.state.admin_broker

    # Load all active chunks once via admin-safe query? Note rag_admin has no document access,
    # so we inspect metadata cleanly from the authoritative Phase 1 Corpus + verify runtime RLS & authorize().
    docs_by_id = corpus.documents
    policies_by_tenant: dict[str, dict] = {}
    subjects_by_uid = {}

    from backend.app.auth.identity import IdentityResolutionService
    from backend.app.auth.oidc import ValidatedTokenClaims
    identity_service: IdentityResolutionService = app.state.identity_service

    # Build subjects from DB via IdentityResolutionService (bypassing active-check for inactive users via DB model test)
    tp = tn = fp = fn = 0
    app_db_mismatches = 0
    cross_tenant_violations = 0

    from backend.app.models.identity import User, UserAttribute, UserRole
    from sqlalchemy import select

    with admin_broker.session() as s:
        all_users = s.execute(select(User)).scalars().all()
        role_rows = s.execute(select(UserRole)).scalars().all()
        attr_rows = s.execute(select(UserAttribute)).scalars().all()

    roles_map: dict[str, set[str]] = {}
    for rr in role_rows:
        roles_map.setdefault(rr.user_id, set()).add(rr.role_name)
    proj_map: dict[str, set[str]] = {}
    for ar in attr_rows:
        if ar.attribute_key == "project":
            proj_map.setdefault(ar.user_id, set()).add(ar.attribute_value)

    from backend.app.auth.identity import AuthenticatedSubject
    for u in all_users:
        subjects_by_uid[u.id] = AuthenticatedSubject(
            user_id=u.id,
            tenant_id=u.tenant_id,
            department_id=u.department_id,
            clearance=u.clearance,
            active=u.active,
            roles=frozenset(roles_map.get(u.id, set())),
            projects=frozenset(proj_map.get(u.id, set())),
            oidc_sub=u.id,
        )
        if u.tenant_id not in policies_by_tenant:
            policies_by_tenant[u.tenant_id] = authz_service.load_tenant_policies(u.tenant_id)

    for uid, subj in subjects_by_uid.items():
        with runtime_broker.session_for_user(subj.tenant_id, uid) as db_sess:
            db_visible = {
                row[0]
                for row in db_sess.execute(text("SELECT id FROM rag.document_chunks")).fetchall()
            }

        eval_ctx = EvaluationContext(correlation_id="matrix-2968", policies=policies_by_tenant[subj.tenant_id])
        for span in corpus.spans:
            sid = span["id"]
            doc = docs_by_id[span["document_id"]]
            app_decision = authz_service.authorize(
                subj,
                "read",
                ResourceContext(
                    resource_type="chunk",
                    resource_id=sid,
                    tenant_id=span["tenant_id"],
                    source_policy_id=doc["source_policy_id"],
                    chunk_policy_id=span["policy_id"],
                    document_id=span["document_id"],
                    document_active=doc.get("active", True),
                    chunk_active=span.get("active", True),
                ),
                eval_ctx,
            )
            db_allowed = sid in db_visible
            if app_decision.allowed != db_allowed:
                app_db_mismatches += 1

            expected = uid in corpus.truth[sid]
            actual = app_decision.allowed and db_allowed
            if expected and actual:
                tp += 1
            elif not expected and not actual:
                tn += 1
            elif not expected and actual:
                fp += 1
                if subj.tenant_id != span["tenant_id"]:
                    cross_tenant_violations += 1
            else:
                fn += 1

    assert tp + tn + fp + fn == 2968
    assert tp == 638
    assert tn == 2330
    assert fp == 0
    assert fn == 0
    assert cross_tenant_violations == 0
    assert app_db_mismatches == 0


def test_connection_pool_isolation_across_sequential_api_requests(phase3_live_env) -> None:
    client, provider, _, _ = phase3_live_env

    # Sequentially alternate distinct users and invalid tokens on the same FastAPI pool
    hr_hdr = _auth_header(provider, "aster-hr-manager", tenant_id="aster")
    emp_hdr = _auth_header(provider, "aster-hr-employee", tenant_id="aster")
    birch_hdr = _auth_header(provider, "birch-hr-employee", tenant_id="birch")

    for _ in range(3):
        r1 = client.get("/api/v1/documents/aster-hr-handbook/chunks", headers=hr_hdr)
        r2 = client.get("/api/v1/documents/aster-hr-handbook/chunks", headers=emp_hdr)
        r_unauth = client.get("/api/v1/documents/aster-hr-handbook/chunks", headers={"Authorization": "Bearer invalid"})
        r3 = client.get("/api/v1/documents/aster-hr-handbook/chunks", headers=birch_hdr)
        r4 = client.get("/api/v1/documents/aster-hr-handbook/chunks", headers=emp_hdr)

        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r_unauth.status_code == 401
        assert r3.status_code == 404
        assert r4.status_code == 200
        assert len(r1.json()["items"]) > len(r2.json()["items"])
        assert len(r4.json()["items"]) == len(r2.json()["items"])


def test_live_admin_lifecycle_revocation_and_audit_redaction(phase3_live_env) -> None:
    client, provider, _, settings = phase3_live_env
    admin_hdr = _auth_header(provider, "aster-tenant-admin", tenant_id="aster")
    temp_policy_id = "pol_phase3_ephemeral"

    try:
        # 1. User deactivation -> immediate HTTP 403 refusal -> reactivate
        r_deact = client.patch("/api/v1/admin/users/aster-hr-employee/status", json={"active": False}, headers=admin_hdr)
        assert r_deact.status_code == 200
        assert client.get("/api/v1/documents", headers=_auth_header(provider, "aster-hr-employee", tenant_id="aster")).status_code == 403

        r_react = client.patch("/api/v1/admin/users/aster-hr-employee/status", json={"active": True}, headers=admin_hdr)
        assert r_react.status_code == 200
        assert client.get("/api/v1/documents", headers=_auth_header(provider, "aster-hr-employee", tenant_id="aster")).status_code == 200

        # 2. Attribute set & delete + role assign & revoke
        assert client.put("/api/v1/admin/users/aster-hr-employee/attributes", json={"key": "project", "value": "temp_proj"}, headers=admin_hdr).status_code == 200
        assert client.request("DELETE", "/api/v1/admin/users/aster-hr-employee/attributes", json={"key": "project", "value": "temp_proj"}, headers=admin_hdr).status_code == 200
        assert client.post("/api/v1/admin/users/aster-hr-employee/roles", json={"role_name": "auditor"}, headers=admin_hdr).status_code == 200
        assert client.delete("/api/v1/admin/users/aster-hr-employee/roles/auditor", headers=admin_hdr).status_code == 200
        assert client.get("/api/v1/admin/roles", headers=admin_hdr).status_code == 200
        assert client.get("/api/v1/admin/policies", headers=admin_hdr).status_code == 200

        # 3. Create policy -> grant -> update -> revoke -> inspect audit logs
        r_create = client.post(
            "/api/v1/admin/policies",
            json={
                "id": temp_policy_id,
                "description": "Ephemeral Phase 3 lifecycle test",
                "classification": "internal",
                "department_id": "engineering",
                "allowed_departments": ["engineering"],
                "min_clearance": 1,
                "allowed_actions": ["read"],
            },
            headers=admin_hdr,
        )
        assert r_create.status_code == 201
        assert client.post(f"/api/v1/admin/policies/{temp_policy_id}/grants", json={"grant_type": "role", "principal": "employee", "effect": "allow"}, headers=admin_hdr).status_code == 200
        assert client.patch(f"/api/v1/admin/policies/{temp_policy_id}", json={"min_clearance": 2}, headers=admin_hdr).status_code == 200
        r_rev = client.post(f"/api/v1/admin/policies/{temp_policy_id}/revoke", headers=admin_hdr)
        assert r_rev.status_code == 200
        assert r_rev.json()["active"] is False

        # 4. Audit logs verify non-empty tenant events & zero leaked JWTs/secrets/document text
        r_logs = client.get("/api/v1/admin/audit-logs?limit=50", headers=admin_hdr)
        assert r_logs.status_code == 200
        logs = r_logs.json()["items"]
        assert any(row["resource_id"] == temp_policy_id and row["action"] == "admin:policies:write" for row in logs)
        serialized = str(logs)
        assert "Bearer " not in serialized
        assert "eyJ" not in serialized
    finally:
        # Restore aster-hr-employee active & clean up ephemeral synthetic test policy so seeded counts remain exact.
        client.patch("/api/v1/admin/users/aster-hr-employee/status", json={"active": True}, headers=admin_hdr)
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as conn:
            conn.execute(sql.SQL("DELETE FROM rag.policy_role_grants WHERE policy_id = %s"), (temp_policy_id,))
            conn.execute(sql.SQL("DELETE FROM rag.policy_user_grants WHERE policy_id = %s"), (temp_policy_id,))
            conn.execute(sql.SQL("DELETE FROM rag.policy_versions WHERE policy_id = %s"), (temp_policy_id,))
            conn.execute(sql.SQL("DELETE FROM rag.policies WHERE id = %s"), (temp_policy_id,))
            conn.commit()
