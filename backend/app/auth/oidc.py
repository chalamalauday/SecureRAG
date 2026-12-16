"""Standards-based OIDC Discovery, JWKS caching, and strict JWT validation."""
import logging
import time
from dataclasses import dataclass
from threading import Lock
from typing import Any, cast

import httpx
import jwt
from jwt import InvalidTokenError, PyJWK

from backend.app.core.exceptions import AuthenticationError
from backend.app.core.settings import AppSettings

logger = logging.getLogger("securerag.auth.oidc")


@dataclass(frozen=True)
class ValidatedTokenClaims:
    """Verified OIDC access token claims."""

    sub: str
    iss: str
    aud: str | list[str]
    exp: int
    iat: int
    nbf: int | None = None
    jti: str | None = None
    tenant_claim: str | None = None


class OIDCProviderClient:
    """Fetches and caches OIDC discovery metadata and JWKS signing keys safely."""

    def __init__(
        self,
        issuer_url: str,
        *,
        cache_ttl_seconds: int = 300,
        refresh_cooldown_seconds: int = 10,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.issuer_url = issuer_url.rstrip("/")
        self.cache_ttl_seconds = cache_ttl_seconds
        self.refresh_cooldown_seconds = refresh_cooldown_seconds
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(timeout=15.0)
        self._lock = Lock()
        self._jwks_uri: str | None = None
        self._keys_by_kid: dict[str, PyJWK] = {}
        self._keys_fetched_at: float = 0.0
        self._last_forced_refresh: float = 0.0

    def discover(self) -> dict[str, Any]:
        """Retrieve and validate the provider's OpenID Connect discovery document."""
        url = f"{self.issuer_url}/.well-known/openid-configuration"
        try:
            resp = self._client.get(url)
            resp.raise_for_status()
            doc = resp.json()
        except Exception as exc:
            raise AuthenticationError("Identity provider discovery failed", "OIDC_DISCOVERY_FAILED") from exc

        discovered_issuer = str(doc.get("issuer", "")).rstrip("/")
        if discovered_issuer != self.issuer_url:
            raise AuthenticationError("OIDC issuer mismatch in discovery document", "OIDC_ISSUER_MISMATCH")
        jwks_uri = doc.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not jwks_uri.startswith(("http://", "https://")):
            raise AuthenticationError("Invalid JWKS URI in discovery document", "OIDC_INVALID_JWKS_URI")
        self._jwks_uri = jwks_uri
        return cast(dict[str, Any], doc)

    def _refresh_jwks(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and self._keys_by_kid and (now - self._keys_fetched_at) < self.cache_ttl_seconds:
            return
        if force and (now - self._last_forced_refresh) < self.refresh_cooldown_seconds and self._keys_by_kid:
            return
        if self._jwks_uri is None:
            self.discover()
        assert self._jwks_uri is not None
        try:
            resp = self._client.get(self._jwks_uri)
            resp.raise_for_status()
            payload = resp.json()
        except Exception as exc:
            raise AuthenticationError("Failed to retrieve JWKS keys", "OIDC_JWKS_FAILED") from exc

        keys_list = payload.get("keys")
        if not isinstance(keys_list, list):
            raise AuthenticationError("Malformed JWKS payload", "OIDC_JWKS_MALFORMED")

        parsed: dict[str, PyJWK] = {}
        for item in keys_list:
            if not isinstance(item, dict) or not item.get("kid"):
                continue
            # Keycloak 26 publishes RSA-OAEP encryption keys ("use": "enc") alongside signing keys ("use": "sig").
            if item.get("use") == "enc":
                continue
            try:
                parsed[str(item["kid"])] = PyJWK.from_dict(item)
            except (jwt.PyJWKError, KeyError, TypeError, ValueError) as exc:
                logger.debug("Skipping unsupported JWK entry: %s", type(exc).__name__)
                continue
        self._keys_by_kid = parsed
        self._keys_fetched_at = now
        if force:
            self._last_forced_refresh = now

    def get_jwk_for_kid(self, kid: str) -> PyJWK:
        """Return cached PyJWK for `kid`, refreshing once if unseen (bounded by cooldown)."""
        with self._lock:
            self._refresh_jwks(force=False)
            if kid in self._keys_by_kid:
                return self._keys_by_kid[kid]
            self._refresh_jwks(force=True)
            if kid not in self._keys_by_kid:
                raise AuthenticationError("Unknown token signing key identifier", "JWT_UNKNOWN_KID")
            return self._keys_by_kid[kid]

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


class JWTValidator:
    """Strict standards-based JWT validator using PyJWT + OIDC JWKS."""

    def __init__(self, settings: AppSettings, oidc_client: OIDCProviderClient) -> None:
        self.settings = settings
        self.oidc_client = oidc_client
        self.allowed_algorithms = set(settings.oidc_allowed_algorithms)

    def validate_access_token(self, token: str) -> ValidatedTokenClaims:
        """Validate JWT header, signature, issuer, audience, exp, and nbf."""
        if not token or not token.strip():
            raise AuthenticationError("Missing bearer token", "JWT_MISSING")

        try:
            header = jwt.get_unverified_header(token)
        except InvalidTokenError as exc:
            raise AuthenticationError("Malformed token header", "JWT_MALFORMED") from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in self.allowed_algorithms or alg.lower() == "none":
            raise AuthenticationError("Unsupported token signing algorithm", "JWT_UNSUPPORTED_ALG")

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            raise AuthenticationError("Missing token key identifier", "JWT_MISSING_KID")

        signing_key = self.oidc_client.get_jwk_for_kid(kid)

        try:
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=list(self.allowed_algorithms),
                issuer=self.settings.oidc_issuer_url,
                audience=self.settings.oidc_audience,
                leeway=self.settings.oidc_clock_leeway_seconds,
                options={
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_iss": True,
                    "verify_aud": True,
                    "require": ["exp", "iat", "sub", "iss", "aud"],
                },
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("Access token has expired", "JWT_EXPIRED") from exc
        except jwt.ImmatureSignatureError as exc:
            raise AuthenticationError("Access token not yet valid", "JWT_NOT_YET_VALID") from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthenticationError("Invalid token issuer", "JWT_INVALID_ISSUER") from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthenticationError("Invalid token audience", "JWT_INVALID_AUDIENCE") from exc
        except InvalidTokenError as exc:
            raise AuthenticationError("Invalid access token", "JWT_INVALID") from exc

        sub = str(claims.get("sub", "")).strip()
        if not sub:
            raise AuthenticationError("Token subject missing", "JWT_MISSING_SUB")

        return ValidatedTokenClaims(
            sub=sub,
            iss=str(claims["iss"]),
            aud=claims["aud"],
            exp=int(claims["exp"]),
            iat=int(claims["iat"]),
            nbf=int(claims["nbf"]) if claims.get("nbf") is not None else None,
            jti=str(claims["jti"]) if claims.get("jti") is not None else None,
            tenant_claim=str(claims["tenant_id"]) if claims.get("tenant_id") is not None else None,
        )
