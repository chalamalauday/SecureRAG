# Keycloak OIDC Integration Guide (Native Windows)

## 1. Local Deployment Topology (No Docker)

- **Keycloak Version:** `26.8.2` installed at `%LOCALAPPDATA%\SecureRag\keycloak\keycloak-26.8.2` with OpenJDK (`jdk-23`).
- **Startup Script:** `scripts/start_keycloak_windows.ps1` binds `http://127.0.0.1:8080` in `start-dev` mode importing `configs/keycloak/securerag-realm.json`.
- **Realm & Clients (`securerag`):**
  - `securerag-dashboard`: Public Authorization Code + mandatory **PKCE `S256`** client for interactive browser SSO (`redirectUris`: `http://127.0.0.1:5173/*`, `http://localhost:5173/*`, `http://127.0.0.1:8000/api/v1/auth/callback`).
  - `securerag-demo`: Development/testing client supporting direct-grant automated test token exchange (`scripts/setup_keycloak_users.py`) — never exposes passwords or tokens to the browser.

## 2. Backend-for-Frontend (BFF) Session Strategy (§10)

Access tokens, refresh tokens, and ID tokens are **never** stored in `localStorage` or browser JavaScript memory:
1. `GET /api/v1/auth/login` generates an ephemeral PKCE `(code_verifier, code_challenge)` pair + `state` nonce in `AuthSessionStore` and redirects to Keycloak `/protocol/openid-connect/auth` (`code_challenge_method=S256`).
2. `GET /api/v1/auth/callback` validates `state`, exchanges the authorization code server-side using `code_verifier`, verifies the JWT via `JWTValidator` (RS256/ES256, JWKS caching + key rotation refresh, `iss`, `aud`, `exp`, `nbf`, skipping Keycloak 26 `use: "enc"` RSA-OAEP keys), resolves `IdentityResolutionService` (`oidc_subject` -> active PostgreSQL user + tenant), and sets an **`HttpOnly; SameSite=Lax; Path=/`** `securerag_session` cookie.
3. State-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) verify an in-memory per-session `X-CSRF-Token` header via `hmac.compare_digest`.
4. `POST /api/v1/auth/refresh` exchanges the server-side Keycloak `refresh_token` and rotates the `csrf_token`.
5. `POST /api/v1/auth/logout` destroys the server session, clears cookies, and emits Keycloak's `end_session_endpoint` URL (`id_token_hint`).

## 3. Startup & User Sync Commands

```powershell
# 1. Start native Keycloak 26.8.2 on 127.0.0.1:8080
powershell -NoProfile -File "scripts\start_keycloak_windows.ps1"

# 2. Sync canonical v1 users and PostgreSQL oidc_subject mappings
$env:PYTHONPATH='.'
python scripts\setup_keycloak_users.py

# 3. Verify live OIDC token issuance + JWT validation
python scripts\verify_keycloak_oidc.py
```

## 4. Verification Coverage

- Live token validation & inactive/rotation rejection: `backend/tests/test_phase3_auth_and_authz.py`
- Live Keycloak OIDC cookies, CSRF enforcement, token refresh, logout, PKCE redirect: `backend/tests_db/test_phase8_conversations_and_keycloak_live.py` (`test_03`, `test_04`)
- Live browser SSO redirect verified in `frontend/e2e/phase8_e2e.spec.ts`.
