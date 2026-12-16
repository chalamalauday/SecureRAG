"""Production HTTP security headers, request size enforcement, and sliding-window rate limiting."""
from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import ASGIApp


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach defensive HTTP security headers and prevent API response caching."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault(
                "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
            )
        return response


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject oversized JSON/form payloads early before reading into memory."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_json_bytes: int = 262_144,
        max_upload_bytes: int = 20_971_520,
    ) -> None:
        super().__init__(app)
        self.max_json_bytes = max_json_bytes
        self.max_upload_bytes = max_upload_bytes

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                size = int(cl)
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"error_code": "INVALID_CONTENT_LENGTH", "message": "Invalid Content-Length header"},
                )
            limit = (
                self.max_upload_bytes
                if request.url.path.endswith("/documents/upload")
                else self.max_json_bytes
            )
            if size > limit:
                return JSONResponse(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    content={"error_code": "PAYLOAD_TOO_LARGE", "message": "Request payload exceeds allowed limit"},
                )
        return await call_next(request)


class SlidingWindowRateLimiterMiddleware(BaseHTTPMiddleware):
    """Bounded in-memory sliding-window rate limiter per client IP and endpoint group."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        enabled: bool = True,
        general_rpm: int = 240,
        auth_rpm: int = 60,
        ask_rpm: int = 60,
        window_seconds: float = 60.0,
    ) -> None:
        super().__init__(app)
        self.enabled = enabled
        self.general_rpm = general_rpm
        self.auth_rpm = auth_rpm
        self.ask_rpm = ask_rpm
        self.window_seconds = window_seconds
        self._lock = Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if not self.enabled or request.url.path.startswith("/health/"):
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        path = request.url.path
        if path in {
            "/api/v1/auth/login",
            "/api/v1/auth/callback",
            "/api/v1/auth/demo-login",
            "/api/v1/auth/refresh",
            "/api/v1/auth/logout",
        }:
            group, limit = "auth", self.auth_rpm
        elif path.endswith("/ask"):
            group, limit = "ask", self.ask_rpm
        else:
            group, limit = "general", self.general_rpm

        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = (client_ip, group)
        with self._lock:
            dq = self._buckets[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={
                        "error_code": "RATE_LIMIT_EXCEEDED",
                        "message": "Too many requests; please retry shortly.",
                    },
                )
            dq.append(now)
            # Evict stale idle keys cleanly to bound memory
            if len(self._buckets) > 4096:
                stale = [k for k, v in self._buckets.items() if not v or v[-1] < cutoff]
                for k in stale:
                    del self._buckets[k]

        return await call_next(request)
