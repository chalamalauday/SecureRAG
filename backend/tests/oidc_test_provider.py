"""In-process local RSA-2048 OIDC Discovery + JWKS test provider (NOT external Keycloak).

Generates real RSA-2048 key pairs at test runtime (no static private keys in repo),
serves standards-compliant `/.well-known/openid-configuration` and `/protocol/openid-connect/certs`
over `httpx.MockTransport`, and signs/mangles RS256/HS256 JWTs for security tests.
"""
import base64
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import jwt


def _b64uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _rsa_to_jwk(public_key: rsa.RSAPublicKey, kid: str) -> dict[str, Any]:
    numbers = public_key.public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _b64uint(numbers.n),
        "e": _b64uint(numbers.e),
    }


class LocalOIDCTestProvider:
    """Standards-compliant local OIDC/JWKS test fixture supporting key rotation & failure injection."""

    def __init__(
        self,
        issuer_url: str = "http://127.0.0.1:8080/realms/securerag",
        default_audience: str = "securerag-api",
    ) -> None:
        self.issuer_url = issuer_url.rstrip("/")
        self.default_audience = default_audience
        self._keys: dict[str, rsa.RSAPrivateKey] = {}
        self._active_kid = "key-1"
        self.rotate_key("key-1")
        self.discovery_hits = 0
        self.jwks_hits = 0

    def rotate_key(self, new_kid: str) -> None:
        self._keys[new_kid] = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._active_kid = new_kid

    def jwks_payload(self) -> dict[str, Any]:
        return {
            "keys": [
                _rsa_to_jwk(priv.public_key(), kid)
                for kid, priv in self._keys.items()
            ]
        }

    def discovery_payload(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer_url,
            "jwks_uri": f"{self.issuer_url}/protocol/openid-connect/certs",
            "id_token_signing_alg_values_supported": ["RS256"],
        }

    def create_mock_transport(self) -> httpx.MockTransport:
        provider = self

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url == f"{provider.issuer_url}/.well-known/openid-configuration":
                provider.discovery_hits += 1
                return httpx.Response(200, json=provider.discovery_payload())
            if url == f"{provider.issuer_url}/protocol/openid-connect/certs":
                provider.jwks_hits += 1
                return httpx.Response(200, json=provider.jwks_payload())
            return httpx.Response(404, json={"error": "not_found"})

        return httpx.MockTransport(handler)

    def create_http_client(self) -> httpx.Client:
        return httpx.Client(transport=self.create_mock_transport(), timeout=5.0)

    def issue_token(
        self,
        sub: str,
        *,
        tenant_id: str | None = None,
        aud: str | list[str] | None = None,
        iss: str | None = None,
        exp_offset_seconds: int = 300,
        nbf_offset_seconds: int = 0,
        kid: str | None = None,
        extra_claims: dict[str, Any] | None = None,
    ) -> str:
        now = int(time.time())
        key_id = kid or self._active_kid
        priv = self._keys[key_id]
        payload: dict[str, Any] = {
            "sub": sub,
            "iss": iss if iss is not None else self.issuer_url,
            "aud": aud if aud is not None else self.default_audience,
            "iat": now,
            "exp": now + exp_offset_seconds,
            "nbf": now + nbf_offset_seconds,
            "jti": f"jti-{sub}-{now}",
        }
        if tenant_id is not None:
            payload["tenant_id"] = tenant_id
        if extra_claims:
            payload.update(extra_claims)
        return jwt.encode(payload, priv, algorithm="RS256", headers={"kid": key_id})

    def issue_hs256_token(self, sub: str, secret: str = "insecure-symmetric-secret-32-bytes!!") -> str:
        now = int(time.time())
        payload = {
            "sub": sub,
            "iss": self.issuer_url,
            "aud": self.default_audience,
            "iat": now,
            "exp": now + 300,
        }
        return jwt.encode(payload, secret, algorithm="HS256", headers={"kid": self._active_kid})
