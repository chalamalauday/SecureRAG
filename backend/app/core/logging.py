"""Structured JSON logging with correlation IDs and sensitive-field redaction."""
import json
import logging
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

CORRELATION_ID_CTX: ContextVar[str] = ContextVar("correlation_id", default="")

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "authorization",
        "jwt",
        "cookie",
        "sig",
        "signature",
        "private_key",
        "content",
        "chunk_text",
        "document_text",
        "raw_text",
    }
)


def sanitize_log_payload(value: Any) -> Any:
    """Recursively redact sensitive keys so credentials, JWTs, and chunk text are never logged."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if key_lower in SENSITIVE_KEYS or any(
                s in key_lower for s in ("password", "secret", "token", "authorization")
            ):
                sanitized[str(k)] = "[REDACTED]"
            else:
                sanitized[str(k)] = sanitize_log_payload(v)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [sanitize_log_payload(item) for item in value]
    return value


class JsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON with UTC timestamp and correlation ID."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "correlation_id": CORRELATION_ID_CTX.get(""),
            "message": record.getMessage(),
        }
        extra_data = getattr(record, "structured", None)
        if isinstance(extra_data, dict):
            payload["details"] = sanitize_log_payload(extra_data)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure root SecureRAG structured logger once."""
    logger = logging.getLogger("securerag")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    logger.propagate = False
    return logger
