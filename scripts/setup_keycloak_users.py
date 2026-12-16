"""Configure real Keycloak demo user passwords and issuer#sub PostgreSQL mappings (no Docker).

Reads Keycloak bootstrap admin credentials from environment (`KEYCLOAK_ADMIN` / `KEYCLOAK_ADMIN_PASSWORD`)
or `%LOCALAPPDATA%\\SecureRag\\.env`, sets strong random passwords on synthetic realm users stored solely in
`%LOCALAPPDATA%\\SecureRag\\.demo-credentials.json`, and maps each Keycloak UUID `sub` into `rag.user_attributes`
(`oidc_subject = "<issuer>#<kc_sub>"`) across `securerag` and `securerag_test`.
"""
from __future__ import annotations

import json
import os
import secrets

from dotenv import dotenv_values
import httpx
from sqlalchemy import select

from backend.app.core.settings import AppSettings
from backend.app.database.config import DEFAULT_DEMO_CREDS_PATH, resolve_env_path
from backend.app.database.session import AdminDatabaseBroker
from backend.app.models.identity import User, UserAttribute

REALM_USERS: tuple[tuple[str, str], ...] = (
    ("aster", "aster-tenant-admin"),
    ("aster", "aster-hr-manager"),
    ("aster", "aster-hr-employee"),
    ("aster", "aster-engineering-engineer"),
    ("aster", "aster-engineering-manager"),
    ("aster", "aster-executive-exec"),
    ("birch", "birch-hr-employee"),
    ("birch", "birch-tenant-admin"),
)


def configure_keycloak_and_mappings(
    *,
    kc_base_url: str = "http://127.0.0.1:8080",
    admin_user: str | None = None,
    admin_password: str | None = None,
) -> dict[str, str]:
    settings = AppSettings.load()
    env_vals = dotenv_values(resolve_env_path())
    kc_user = admin_user or os.environ.get("KC_BOOTSTRAP_ADMIN_USERNAME") or str(env_vals.get("KC_BOOTSTRAP_ADMIN_USERNAME") or "admin")
    kc_pass = admin_password or os.environ.get("KC_BOOTSTRAP_ADMIN_PASSWORD") or str(env_vals.get("KC_BOOTSTRAP_ADMIN_PASSWORD") or "admin")
    issuer = f"{kc_base_url.rstrip('/')}/realms/securerag"

    creds: dict[str, dict[str, str]] = {}
    if DEFAULT_DEMO_CREDS_PATH.exists():
        creds = json.loads(DEFAULT_DEMO_CREDS_PATH.read_text(encoding="utf-8"))

    mappings: dict[str, str] = {}
    with httpx.Client(timeout=15.0) as client:
        tok_resp = client.post(
            f"{kc_base_url.rstrip('/')}/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": kc_user,
                "password": kc_pass,
            },
        )
        tok_resp.raise_for_status()
        admin_token = tok_resp.json()["access_token"]
        headers = {"Authorization": f"Bearer {admin_token}"}

        for tenant_id, username in REALM_USERS:
            u_resp = client.get(
                f"{kc_base_url.rstrip('/')}/admin/realms/securerag/users",
                params={"username": username, "exact": "true"},
                headers=headers,
            )
            u_resp.raise_for_status()
            users = u_resp.json()
            if not users:
                raise RuntimeError(f"Keycloak realm user '{username}' not found")
            kc_uid = str(users[0]["id"])

            pw = creds.get(username, {}).get("keycloak_password") or secrets.token_urlsafe(20)
            pw_resp = client.put(
                f"{kc_base_url.rstrip('/')}/admin/realms/securerag/users/{kc_uid}/reset-password",
                headers=headers,
                json={"type": "password", "value": pw, "temporary": False},
            )
            pw_resp.raise_for_status()
            entry = dict(creds.get(username, {}))
            entry["keycloak_password"] = pw
            entry["keycloak_sub"] = kc_uid
            creds[username] = entry
            mappings[username] = kc_uid

    DEFAULT_DEMO_CREDS_PATH.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_DEMO_CREDS_PATH.write_text(json.dumps(creds, indent=2), encoding="utf-8")

    # Persist issuer#sub mappings in both primary and test PostgreSQL databases
    for dbname in (settings.database.db_name, settings.database.test_db_name):
        broker = AdminDatabaseBroker(settings.database, database=dbname)
        try:
            with broker.session() as session:
                for tenant_id, username in REALM_USERS:
                    u_row = session.execute(
                        select(User).where(User.tenant_id == tenant_id, User.id == username)
                    ).scalar_one_or_none()
                    if u_row is None:
                        continue
                    kc_uid = mappings[username]
                    sub_val = f"{issuer}#{kc_uid}"
                    existing = session.execute(
                        select(UserAttribute).where(
                            UserAttribute.tenant_id == tenant_id,
                            UserAttribute.user_id == username,
                            UserAttribute.attribute_key == "oidc_subject",
                        )
                    ).scalars().all()
                    for ex in existing:
                        if ex.attribute_value != sub_val:
                            session.delete(ex)
                    if not any(ex.attribute_value == sub_val for ex in existing):
                        session.add(
                            UserAttribute(
                                tenant_id=tenant_id,
                                user_id=username,
                                attribute_key="oidc_subject",
                                attribute_value=sub_val,
                            )
                        )
        finally:
            broker.dispose()

    return mappings


if __name__ == "__main__":
    res = configure_keycloak_and_mappings()
    print(f"Configured {len(res)} Keycloak users and PostgreSQL oidc_subject mappings.")
