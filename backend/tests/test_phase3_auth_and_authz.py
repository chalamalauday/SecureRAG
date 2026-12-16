"""Phase 3 unit tests for OIDC/JWT validation, AuthorizationService, and log sanitization.

Note: These tests exercise a local RSA-2048 OIDC/JWKS test provider (`LocalOIDCTestProvider`),
NOT a live external Keycloak server daemon.
"""
import importlib
import sys

import pytest

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.auth.oidc import JWTValidator, OIDCProviderClient
from backend.app.authorization.engine import AuthorizationService, EvaluationContext, ResourceContext
from backend.app.core.exceptions import AuthenticationError
from backend.app.core.logging import sanitize_log_payload
from backend.app.core.settings import AppSettings
from backend.tests.oidc_test_provider import LocalOIDCTestProvider


@pytest.fixture()
def oidc_env():
    provider = LocalOIDCTestProvider()
    settings = AppSettings(
        oidc_issuer_url=provider.issuer_url,
        oidc_audience=provider.default_audience,
        oidc_allowed_algorithms=("RS256", "ES256"),
        oidc_jwks_cache_ttl_seconds=300,
        oidc_clock_leeway_seconds=2,
    )
    http_client = provider.create_http_client()
    oidc_client = OIDCProviderClient(
        provider.issuer_url,
        cache_ttl_seconds=300,
        refresh_cooldown_seconds=0,
        http_client=http_client,
    )
    validator = JWTValidator(settings, oidc_client)
    yield provider, settings, oidc_client, validator
    http_client.close()


def test_oidc_valid_token_and_jwks_caching(oidc_env) -> None:
    provider, _, _, validator = oidc_env
    tok1 = provider.issue_token("u_hr_mgr", tenant_id="aster")
    tok2 = provider.issue_token("u_eng1", tenant_id="aster")

    c1 = validator.validate_access_token(tok1)
    c2 = validator.validate_access_token(tok2)

    assert c1.sub == "u_hr_mgr"
    assert c1.tenant_claim == "aster"
    assert c2.sub == "u_eng1"
    assert provider.discovery_hits == 1
    assert provider.jwks_hits == 1


def test_oidc_key_rotation_refreshes_jwks_and_rejects_unknown_kid(oidc_env) -> None:
    provider, _, _, validator = oidc_env
    tok1 = provider.issue_token("u_hr_mgr")
    assert validator.validate_access_token(tok1).sub == "u_hr_mgr"

    provider.rotate_key("key-2")
    tok2 = provider.issue_token("u_hr_mgr", kid="key-2")
    assert validator.validate_access_token(tok2).sub == "u_hr_mgr"
    assert provider.jwks_hits == 2

    bad_kid_tok = provider.issue_token("u_hr_mgr", kid="key-1").split(".")
    # Tamper header with nonexistent kid while keeping invalid signature.
    import base64, json
    hdr = json.dumps({"alg": "RS256", "typ": "JWT", "kid": "nonexistent-kid"}).encode("utf-8")
    mangled = base64.urlsafe_b64encode(hdr).rstrip(b"=").decode("ascii") + "." + bad_kid_tok[1] + "." + bad_kid_tok[2]
    with pytest.raises(AuthenticationError) as exc:
        validator.validate_access_token(mangled)
    assert exc.value.error_code == "JWT_UNKNOWN_KID"


def test_oidc_rejects_tampered_expired_nbf_issuer_audience_and_alg(oidc_env) -> None:
    provider, _, _, validator = oidc_env

    # 1. Invalid signature (flip one char in signature segment).
    valid = provider.issue_token("u_emp1")
    h, p, s = valid.split(".")
    tampered_sig = ("A" if s[0] != "A" else "B") + s[1:]
    with pytest.raises(AuthenticationError):
        validator.validate_access_token(f"{h}.{p}.{tampered_sig}")

    # 2. Expired token (beyond 2s leeway).
    expired = provider.issue_token("u_emp1", exp_offset_seconds=-60)
    with pytest.raises(AuthenticationError) as exc_exp:
        validator.validate_access_token(expired)
    assert exc_exp.value.error_code == "JWT_EXPIRED"

    # 3. Not-before in future (beyond 2s leeway).
    future_nbf = provider.issue_token("u_emp1", nbf_offset_seconds=120)
    with pytest.raises(AuthenticationError) as exc_nbf:
        validator.validate_access_token(future_nbf)
    assert exc_nbf.value.error_code == "JWT_NOT_YET_VALID"

    # 4. Wrong issuer.
    wrong_iss = provider.issue_token("u_emp1", iss="https://evil.example/realms/fake")
    with pytest.raises(AuthenticationError) as exc_iss:
        validator.validate_access_token(wrong_iss)
    assert exc_iss.value.error_code == "JWT_INVALID_ISSUER"

    # 5. Wrong audience.
    wrong_aud = provider.issue_token("u_emp1", aud="other-api")
    with pytest.raises(AuthenticationError) as exc_aud:
        validator.validate_access_token(wrong_aud)
    assert exc_aud.value.error_code == "JWT_INVALID_AUDIENCE"

    # 6. Disallowed HS256 & alg=none attacks.
    hs_tok = provider.issue_hs256_token("u_emp1")
    with pytest.raises(AuthenticationError) as exc_alg:
        validator.validate_access_token(hs_tok)
    assert exc_alg.value.error_code == "JWT_UNSUPPORTED_ALG"

    import base64, json
    none_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    none_tok = f"{none_hdr}.{p}."
    with pytest.raises(AuthenticationError):
        validator.validate_access_token(none_tok)


def test_centralized_authorization_engine_rbac_abac_acl_and_admin_scoping() -> None:
    engine = AuthorizationService()
    policies = {
        "pol_eng": {
            "id": "pol_eng",
            "tenant_id": "aster",
            "department": "eng",
            "allowed_departments": ["eng"],
            "required_project": "apollo",
            "min_clearance": 2,
            "allowed_actions": ["read"],
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2099-01-01T00:00:00Z",
            "active": True,
            "version": 3,
            "roles": ["engineer"],
            "denied_roles": ["contractor"],
            "users": [],
            "denied_users": ["u_blocked"],
        },
        "pol_expired": {
            "id": "pol_expired",
            "tenant_id": "aster",
            "department": "eng",
            "allowed_departments": ["eng"],
            "required_project": None,
            "min_clearance": 1,
            "allowed_actions": ["read"],
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2021-01-01T00:00:00Z",
            "active": True,
            "version": 1,
            "roles": ["engineer"],
            "denied_roles": [],
            "users": [],
            "denied_users": [],
        },
    }
    ctx = EvaluationContext(correlation_id="corr-1", evaluated_at="2026-06-01T00:00:00Z", policies=policies)

    eng_allowed = AuthenticatedSubject(
        user_id="u_eng1", tenant_id="aster", department_id="eng", clearance=2,
        active=True, roles=frozenset({"employee", "engineer"}), projects=frozenset({"apollo"}), oidc_sub="u_eng1"
    )
    res_doc = ResourceContext(resource_type="document", resource_id="d1", tenant_id="aster", source_policy_id="pol_eng")
    d_ok = engine.authorize(eng_allowed, "read", res_doc, ctx)
    assert d_ok.allowed is True
    assert d_ok.policy_version == 3
    assert d_ok.correlation_id == "corr-1"

    # Explicit user deny overrides engineer role + clearance + project.
    eng_denied_user = AuthenticatedSubject(
        user_id="u_blocked", tenant_id="aster", department_id="eng", clearance=4,
        active=True, roles=frozenset({"engineer"}), projects=frozenset({"apollo"}), oidc_sub="u_blocked"
    )
    assert engine.authorize(eng_denied_user, "read", res_doc, ctx).allowed is False

    # Explicit role deny overrides allow.
    eng_denied_role = AuthenticatedSubject(
        user_id="u_eng2", tenant_id="aster", department_id="eng", clearance=4,
        active=True, roles=frozenset({"engineer", "contractor"}), projects=frozenset({"apollo"}), oidc_sub="u_eng2"
    )
    assert engine.authorize(eng_denied_role, "read", res_doc, ctx).allowed is False

    # Inactive user denied.
    inactive = AuthenticatedSubject(
        user_id="u_eng1", tenant_id="aster", department_id="eng", clearance=4,
        active=False, roles=frozenset({"engineer"}), projects=frozenset({"apollo"}), oidc_sub="u_eng1"
    )
    assert engine.authorize(inactive, "read", res_doc, ctx).allowed is False

    # Cross-tenant denied.
    other_tenant = AuthenticatedSubject(
        user_id="u_birch", tenant_id="birch", department_id="eng", clearance=4,
        active=True, roles=frozenset({"engineer"}), projects=frozenset({"apollo"}), oidc_sub="u_birch"
    )
    assert engine.authorize(other_tenant, "read", res_doc, ctx).allowed is False

    # Expired policy denied.
    res_exp = ResourceContext(resource_type="document", resource_id="d2", tenant_id="aster", source_policy_id="pol_expired")
    assert engine.authorize(eng_allowed, "read", res_exp, ctx).allowed is False

    # Missing policy metadata fails closed.
    res_missing = ResourceContext(resource_type="document", resource_id="d3", tenant_id="aster", source_policy_id=None)
    assert engine.authorize(eng_allowed, "read", res_missing, ctx).allowed is False

    # Tenant admin is scoped strictly to admin:* actions within tenant, NOT business documents.
    t_admin = AuthenticatedSubject(
        user_id="u_admin", tenant_id="aster", department_id="it", clearance=1,
        active=True, roles=frozenset({"tenant_admin"}), projects=frozenset(), oidc_sub="u_admin"
    )
    assert engine.authorize(t_admin, "admin:policies:write", ResourceContext("policy", "p1", "aster"), ctx).allowed is True
    assert engine.authorize(t_admin, "admin:policies:write", ResourceContext("policy", "p1", "birch"), ctx).allowed is False
    assert engine.authorize(t_admin, "read", res_doc, ctx).allowed is False
    assert engine.authorize(eng_allowed, "admin:users:read", ResourceContext("tenant_users", "aster", "aster"), ctx).allowed is False


def test_log_sanitization_strips_secrets_tokens_and_document_content() -> None:
    raw = {
        "authorization": "Bearer eyJhbGci...",
        "access_token": "secret-jwt",
        "password": "my-db-password",
        "context_secret": "hmac-key",
        "content": "Confidential HR salary table",
        "safe_field": "ok",
        "nested": {"jwt": "eyJ...", "document_text": "secret body", "count": 3},
    }
    redacted = sanitize_log_payload(raw)
    assert redacted["authorization"] == "[REDACTED]"
    assert redacted["access_token"] == "[REDACTED]"
    assert redacted["password"] == "[REDACTED]"
    assert redacted["context_secret"] == "[REDACTED]"
    assert redacted["content"] == "[REDACTED]"
    assert redacted["safe_field"] == "ok"
    assert redacted["nested"]["jwt"] == "[REDACTED]"
    assert redacted["nested"]["document_text"] == "[REDACTED]"
    assert redacted["nested"]["count"] == 3


def test_phase3_app_imports_without_pgvector_or_embedding_model() -> None:
    """Confirm Phase 3 FastAPI modules do not require pgvector or migration 002."""
    for mod in list(sys.modules):
        if mod.startswith("backend.app.models.embeddings") or mod.startswith("pgvector"):
            del sys.modules[mod]

    main_mod = importlib.import_module("backend.app.main")
    importlib.reload(main_mod)
    assert "pgvector" not in sys.modules
    assert "backend.app.models.embeddings" not in sys.modules
