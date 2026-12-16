"""Server-side PKCE OIDC + HttpOnly cookie session store and CSRF protection."""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from threading import Lock

SESSION_COOKIE_NAME = "securerag_session"
CSRF_COOKIE_NAME = "securerag_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"


@dataclass
class PendingAuthState:
    state: str
    nonce: str
    code_verifier: str
    redirect_to: str
    created_at: float


@dataclass
class AuthSessionRecord:
    session_id: str
    csrf_token: str
    access_token: str
    refresh_token: str | None
    id_token: str | None
    user_id: str
    tenant_id: str
    expires_at: int
    created_at: float
    client_id: str = "securerag-dashboard"


def generate_pkce_pair() -> tuple[str, str]:
    """Generate RFC 7636 PKCE verifier and S256 challenge."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


class AuthSessionStore:
    """Thread-safe, bounded server-side store for OIDC PKCE states and HttpOnly sessions."""

    def __init__(self, *, pkce_ttl_seconds: int = 300, max_sessions: int = 2048) -> None:
        self._pkce_ttl = pkce_ttl_seconds
        self._max_sessions = max_sessions
        self._lock = Lock()
        self._pending: dict[str, PendingAuthState] = {}
        self._sessions: dict[str, AuthSessionRecord] = {}

    def create_pkce_state(self, *, redirect_to: str = "/") -> tuple[PendingAuthState, str]:
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verifier, challenge = generate_pkce_pair()
        entry = PendingAuthState(
            state=state,
            nonce=nonce,
            code_verifier=verifier,
            redirect_to=redirect_to,
            created_at=time.monotonic(),
        )
        now = time.monotonic()
        with self._lock:
            expired = [k for k, v in self._pending.items() if (now - v.created_at) > self._pkce_ttl]
            for k in expired:
                del self._pending[k]
            self._pending[state] = entry
        return entry, challenge

    def pop_pkce_state(self, state: str) -> PendingAuthState | None:
        now = time.monotonic()
        with self._lock:
            entry = self._pending.pop(state, None)
            if entry is None or (now - entry.created_at) > self._pkce_ttl:
                return None
            return entry

    def create_session(
        self,
        *,
        access_token: str,
        refresh_token: str | None,
        id_token: str | None,
        user_id: str,
        tenant_id: str,
        expires_at: int,
        client_id: str = "securerag-dashboard",
    ) -> AuthSessionRecord:
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        rec = AuthSessionRecord(
            session_id=sid,
            csrf_token=csrf,
            access_token=access_token,
            refresh_token=refresh_token,
            id_token=id_token,
            user_id=user_id,
            tenant_id=tenant_id,
            expires_at=expires_at,
            created_at=time.time(),
            client_id=client_id,
        )
        with self._lock:
            if len(self._sessions) >= self._max_sessions:
                oldest = sorted(self._sessions.items(), key=lambda p: p[1].created_at)[:64]
                for k, _ in oldest:
                    del self._sessions[k]
            self._sessions[sid] = rec
        return rec

    def get_session(self, session_id: str | None) -> AuthSessionRecord | None:
        if not session_id:
            return None
        with self._lock:
            return self._sessions.get(session_id)

    def update_session_tokens(
        self,
        session_id: str,
        *,
        access_token: str,
        refresh_token: str | None,
        id_token: str | None,
        expires_at: int,
    ) -> AuthSessionRecord | None:
        with self._lock:
            rec = self._sessions.get(session_id)
            if rec is None:
                return None
            rec.access_token = access_token
            if refresh_token:
                rec.refresh_token = refresh_token
            if id_token:
                rec.id_token = id_token
            rec.expires_at = expires_at
            return rec

    def delete_session(self, session_id: str | None) -> AuthSessionRecord | None:
        if not session_id:
            return None
        with self._lock:
            return self._sessions.pop(session_id, None)


def is_safe_redirect_path(target: str | None) -> str:
    """Allow only relative single-slash paths to prevent open redirects."""
    if not target or not target.startswith("/") or target.startswith("//"):
        return "/"
    return target
