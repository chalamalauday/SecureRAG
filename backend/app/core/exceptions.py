"""Centralized domain exceptions and non-leaky FastAPI exception handlers."""
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from backend.app.core.logging import CORRELATION_ID_CTX


class SecureRAGError(Exception):
    """Base application error carrying safe public code and HTTP status."""

    def __init__(self, status_code: int, error_code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.message = message


class AuthenticationError(SecureRAGError):
    def __init__(self, message: str = "Authentication required", error_code: str = "AUTH_FAILED") -> None:
        super().__init__(status.HTTP_401_UNAUTHORIZED, error_code, message)


class AuthorizationDeniedError(SecureRAGError):
    def __init__(self, message: str = "Access denied", error_code: str = "ACCESS_DENIED") -> None:
        super().__init__(status.HTTP_403_FORBIDDEN, error_code, message)


class ResourceNotFoundError(SecureRAGError):
    def __init__(self, message: str = "Resource not found", error_code: str = "NOT_FOUND") -> None:
        super().__init__(status.HTTP_404_NOT_FOUND, error_code, message)


class ConflictError(SecureRAGError):
    def __init__(self, message: str = "Resource conflict", error_code: str = "CONFLICT") -> None:
        super().__init__(status.HTTP_409_CONFLICT, error_code, message)


class BadRequestError(SecureRAGError):
    def __init__(self, message: str = "Invalid request", error_code: str = "BAD_REQUEST") -> None:
        super().__init__(status.HTTP_400_BAD_REQUEST, error_code, message)


class VectorUnavailableError(SecureRAGError):
    def __init__(
        self,
        message: str = "Vector storage extension (pgvector) is unavailable; strict retrieval cannot fall back to unrestricted search",
        error_code: str = "VECTOR_EXTENSION_UNAVAILABLE",
    ) -> None:
        super().__init__(status.HTTP_503_SERVICE_UNAVAILABLE, error_code, message)


def _error_response(status_code: int, error_code: str, message: str) -> JSONResponse:
    headers = {"WWW-Authenticate": "Bearer"} if status_code == status.HTTP_401_UNAUTHORIZED else None
    return JSONResponse(
        status_code=status_code,
        headers=headers,
        content={
            "error_code": error_code,
            "message": message,
            "correlation_id": CORRELATION_ID_CTX.get(""),
        },
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Attach structured exception handlers that never leak internal policy or stack secrets."""

    @app.exception_handler(SecureRAGError)
    async def _handle_domain_error(_request: Request, exc: SecureRAGError) -> JSONResponse:
        return _error_response(exc.status_code, exc.error_code, exc.message)

    @app.exception_handler(HTTPException)
    async def _handle_http_error(_request: Request, exc: HTTPException) -> JSONResponse:
        return _error_response(exc.status_code, "HTTP_ERROR", str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(_request: Request, _exc: RequestValidationError) -> JSONResponse:
        return _error_response(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            "Request validation failed",
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(_request: Request, _exc: Exception) -> JSONResponse:
        return _error_response(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "An internal error occurred",
        )
