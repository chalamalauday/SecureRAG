"""Standalone verification script for live external Keycloak OIDC integration (no Docker).

Usage (once Keycloak is running locally on http://127.0.0.1:8080 with realm `securerag`):
  python -m scripts.verify_keycloak_oidc --token <JWT_ACCESS_TOKEN>
"""
import argparse
import sys

from backend.app.auth.identity import IdentityResolutionService
from backend.app.auth.oidc import JWTValidator, OIDCProviderClient
from backend.app.core.settings import AppSettings
from backend.app.database.session import AdminDatabaseBroker


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify external Keycloak OIDC token + DB mapping.")
    parser.add_argument("--token", required=True, help="Bearer access token issued by Keycloak")
    args = parser.parse_args()

    settings = AppSettings.load()
    client = OIDCProviderClient(settings.oidc_issuer_url)
    admin_broker = AdminDatabaseBroker(settings.database)
    try:
        validator = JWTValidator(settings, client)
        claims = validator.validate_access_token(args.token)
        subject = IdentityResolutionService(admin_broker).resolve_subject(claims)
        print(
            f"OK: verified external OIDC sub={claims.sub} -> user={subject.user_id} "
            f"tenant={subject.tenant_id} roles={sorted(subject.roles)}"
        )
        return 0
    finally:
        client.close()
        admin_broker.dispose()


if __name__ == "__main__":
    sys.exit(main())
