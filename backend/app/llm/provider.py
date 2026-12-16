"""Modular local LLM provider abstraction, token estimation, and Ollama HTTP runtime."""
from __future__ import annotations

import json
import logging
import math
import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from time import perf_counter
from typing import Any
from urllib.parse import urlparse

import httpx

from backend.app.core.exceptions import SecureRAGError

logger = logging.getLogger("securerag.llm.provider")

DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "qwen2.5:3b"
_TOKEN_RE = re.compile(r"[A-Za-z0-9]+|[^\w\s]")


def estimate_token_count(text: str) -> int:
    """Conservative heuristic tokenizer (~1.35x word/punctuation units) for budget safety."""
    if not text:
        return 0
    units = len(_TOKEN_RE.findall(text))
    char_est = math.ceil(len(text) / 3.5)
    return max(math.ceil(units * 1.25), char_est)


class LLMUnavailableError(SecureRAGError):
    """Raised when the configured local LLM runtime or model is unavailable."""

    def __init__(self, message: str = "Local LLM inference service unavailable") -> None:
        super().__init__(status_code=503, error_code="LLM_UNAVAILABLE", message=message)


class LLMTimeoutError(SecureRAGError):
    """Raised when local LLM inference exceeds the configured timeout."""

    def __init__(self, message: str = "Local LLM generation timed out") -> None:
        super().__init__(status_code=504, error_code="LLM_TIMEOUT", message=message)


def _validate_local_base_url(base_url: str, *, external_authorized: bool) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("LLM base_url must be a valid HTTP(S) URL")
    host = (parsed.hostname or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1"} and not external_authorized:
        raise PermissionError(
            "Sending enterprise prompts or context to non-local LLM endpoints is prohibited"
        )
    return cleaned


@dataclass(frozen=True)
class LLMConfig:
    model_name: str = DEFAULT_OLLAMA_MODEL
    model_digest: str = ""
    base_url: str = DEFAULT_OLLAMA_BASE_URL
    context_window_tokens: int = 4096
    max_output_tokens: int = 384
    temperature: float = 0.0
    seed: int = 42
    timeout_seconds: float = 120.0
    max_retries: int = 1
    external_provider_authorized: bool = False

    def __post_init__(self) -> None:
        if not self.model_name or not self.model_name.strip():
            raise ValueError("LLM model_name must be non-empty")
        _validate_local_base_url(
            self.base_url, external_authorized=self.external_provider_authorized
        )
        if self.context_window_tokens < 512 or self.context_window_tokens > 131072:
            raise ValueError("context_window_tokens must be in 512..131072")
        if self.max_output_tokens < 32 or self.max_output_tokens >= self.context_window_tokens:
            raise ValueError("max_output_tokens must be >= 32 and < context_window_tokens")
        if not (0.0 <= self.temperature <= 1.5):
            raise ValueError("temperature must be in [0.0, 1.5]")
        if self.timeout_seconds <= 0.0 or self.timeout_seconds > 600.0:
            raise ValueError("timeout_seconds must be in (0, 600]")
        if self.max_retries < 0 or self.max_retries > 5:
            raise ValueError("max_retries must be in 0..5")


@dataclass(frozen=True)
class LLMGenerationResponse:
    """Validated generation response and operational telemetry (never includes prompts)."""

    text: str
    model_name: str
    model_digest: str
    input_tokens: int
    output_tokens: int
    load_duration_ms: float
    eval_duration_ms: float
    total_duration_ms: float
    tokens_per_second: float
    ttft_ms: float | None = None
    done_reason: str = "stop"


class LLMProvider(ABC):
    """Abstract modular interface for local or test LLM execution."""

    @property
    @abstractmethod
    def config(self) -> LLMConfig: ...

    @abstractmethod
    def is_available(self) -> bool: ...

    @abstractmethod
    def metadata(self) -> dict[str, Any]: ...

    def count_tokens(self, text: str) -> int:
        return estimate_token_count(text)

    @abstractmethod
    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | None = None,
        temperature: float | None = None,
        max_output_tokens: int | None = None,
    ) -> LLMGenerationResponse: ...


class OllamaLLMProvider(LLMProvider):
    """Local Ollama REST API provider (`http://127.0.0.1:11434`) using `httpx.Client`."""

    def __init__(
        self,
        config: LLMConfig | None = None,
        *,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._config = config or LLMConfig()
        self._base_url = _validate_local_base_url(
            self._config.base_url,
            external_authorized=self._config.external_provider_authorized,
        )
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(timeout=self._config.timeout_seconds)
        self._cached_metadata: dict[str, Any] | None = None

    @property
    def config(self) -> LLMConfig:
        return self._config

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def is_available(self) -> bool:
        try:
            resp = self._client.get(f"{self._base_url}/api/tags", timeout=3.0)
            if resp.status_code != 200:
                return False
            models = resp.json().get("models") or []
            target = self._config.model_name.strip()
            for entry in models:
                if str(entry.get("name", "")) == target:
                    return not (
                        self._config.model_digest
                        and str(entry.get("digest", "")) != self._config.model_digest
                    )
            return False
        except (httpx.HTTPError, ValueError, TypeError):
            return False

    def metadata(self) -> dict[str, Any]:
        if self._cached_metadata is not None:
            return dict(self._cached_metadata)
        info: dict[str, Any] = {
            "provider": "ollama",
            "model_name": self._config.model_name,
            "requested_digest": self._config.model_digest or None,
            "context_window_tokens": self._config.context_window_tokens,
            "max_output_tokens": self._config.max_output_tokens,
            "temperature": self._config.temperature,
            "base_url": self._base_url,
        }
        try:
            tags_resp = self._client.get(f"{self._base_url}/api/tags", timeout=5.0)
            if tags_resp.status_code == 200:
                for entry in tags_resp.json().get("models") or []:
                    if str(entry.get("name", "")) == self._config.model_name:
                        info["resolved_digest"] = entry.get("digest")
                        info["size_bytes"] = entry.get("size")
                        info["details"] = entry.get("details") or {}
                        break
            show_resp = self._client.post(
                f"{self._base_url}/api/show",
                json={"model": self._config.model_name},
                timeout=5.0,
            )
            if show_resp.status_code == 200:
                sdata = show_resp.json()
                info["license_summary"] = str(sdata.get("license", ""))[:240]
                info["model_info_keys"] = sorted((sdata.get("model_info") or {}).keys())[:25]
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            logger.debug("Optional Ollama metadata fetch skipped: %s", type(exc).__name__)
        self._cached_metadata = info
        return dict(info)

    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | None = None,
        temperature: float | None = None,
        max_output_tokens: int | None = None,
    ) -> LLMGenerationResponse:
        if not system_prompt.strip() or not user_prompt.strip():
            raise ValueError("system_prompt and user_prompt must be non-empty")

        temp = self._config.temperature if temperature is None else float(temperature)
        num_predict = (
            self._config.max_output_tokens
            if max_output_tokens is None
            else int(max_output_tokens)
        )
        payload: dict[str, Any] = {
            "model": self._config.model_name,
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "options": {
                "temperature": temp,
                "seed": self._config.seed,
                "num_ctx": self._config.context_window_tokens,
                "num_predict": num_predict,
            },
        }
        if json_schema is not None:
            payload["format"] = json_schema

        # Verify digest pin if configured before transmitting any context
        if self._config.model_digest:
            meta = self.metadata()
            resolved = str(meta.get("resolved_digest") or "")
            if resolved != self._config.model_digest:
                raise LLMUnavailableError("Configured Ollama model digest mismatch or model missing")

        last_exc: Exception | None = None
        for attempt in range(self._config.max_retries + 1):
            t0 = perf_counter()
            try:
                resp = self._client.post(
                    f"{self._base_url}/api/chat",
                    json=payload,
                    timeout=self._config.timeout_seconds,
                )
                if resp.status_code >= 500:
                    raise LLMUnavailableError(f"Ollama returned HTTP {resp.status_code}")
                if resp.status_code != 200:
                    raise LLMUnavailableError(f"Ollama rejected request with HTTP {resp.status_code}")
                data = resp.json()
                message = data.get("message") or {}
                content = str(message.get("content") or "").strip()
                if not content:
                    raise LLMUnavailableError("Ollama returned empty generation payload")

                prompt_eval_count = int(data.get("prompt_eval_count") or self.count_tokens(system_prompt + "\n" + user_prompt))
                eval_count = int(data.get("eval_count") or self.count_tokens(content))
                load_ms = round(float(data.get("load_duration") or 0) / 1_000_000.0, 3)
                prompt_eval_ms = round(float(data.get("prompt_eval_duration") or 0) / 1_000_000.0, 3)
                eval_ms = round(float(data.get("eval_duration") or 0) / 1_000_000.0, 3)
                total_ms = round(
                    float(data.get("total_duration") or ((perf_counter() - t0) * 1_000_000_000.0)) / 1_000_000.0,
                    3,
                )
                tps = round((eval_count / (eval_ms / 1000.0)), 2) if eval_ms > 0.0 else 0.0
                ttft_est = round(load_ms + prompt_eval_ms, 3) if (load_ms + prompt_eval_ms) > 0.0 else None

                logger.debug(
                    "Ollama generation completed model=%s in_tokens=%d out_tokens=%d total_ms=%.1f",
                    self._config.model_name,
                    prompt_eval_count,
                    eval_count,
                    total_ms,
                )
                return LLMGenerationResponse(
                    text=content,
                    model_name=self._config.model_name,
                    model_digest=self._config.model_digest or str(self.metadata().get("resolved_digest") or "unpinned"),
                    input_tokens=prompt_eval_count,
                    output_tokens=eval_count,
                    load_duration_ms=load_ms,
                    eval_duration_ms=eval_ms,
                    total_duration_ms=total_ms,
                    tokens_per_second=tps,
                    ttft_ms=ttft_est,
                    done_reason=str(data.get("done_reason") or "stop"),
                )
            except httpx.TimeoutException as exc:
                last_exc = LLMTimeoutError("Ollama inference timed out")
                logger.warning("Ollama generation timeout on attempt %d", attempt + 1)
                if attempt >= self._config.max_retries:
                    raise last_exc from exc
            except (httpx.ConnectError, httpx.NetworkError) as exc:
                last_exc = LLMUnavailableError("Local Ollama runtime is unreachable")
                if attempt >= self._config.max_retries:
                    raise last_exc from exc
            except LLMUnavailableError as exc:
                last_exc = exc
                if attempt >= self._config.max_retries:
                    raise

        assert last_exc is not None
        raise last_exc


class DeterministicMockLLMProvider(LLMProvider):
    """Fast deterministic mock LLM reading ONLY the evidence blocks supplied in `user_prompt`."""

    def __init__(
        self,
        config: LLMConfig | None = None,
        *,
        available: bool = True,
        response_fn: Callable[[str, str], str] | None = None,
        on_generate: Callable[[str, str], None] | None = None,
    ) -> None:
        self._config = config or LLMConfig(model_name="mock-qwen2.5:3b", model_digest="sha256:mock-digest")
        self._available = available
        self._response_fn = response_fn
        self._on_generate = on_generate
        self.recorded_prompts: list[tuple[str, str]] = []

    @property
    def config(self) -> LLMConfig:
        return self._config

    def is_available(self) -> bool:
        return self._available

    def metadata(self) -> dict[str, Any]:
        return {
            "provider": "mock",
            "model_name": self._config.model_name,
            "resolved_digest": self._config.model_digest,
            "context_window_tokens": self._config.context_window_tokens,
            "max_output_tokens": self._config.max_output_tokens,
            "temperature": self._config.temperature,
        }

    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | None = None,
        temperature: float | None = None,
        max_output_tokens: int | None = None,
    ) -> LLMGenerationResponse:
        if not self._available:
            raise LLMUnavailableError("Mock LLM configured unavailable")
        self.recorded_prompts.append((system_prompt, user_prompt))
        if self._on_generate is not None:
            self._on_generate(system_prompt, user_prompt)

        if self._response_fn is not None:
            text_out = self._response_fn(system_prompt, user_prompt)
        else:
            # Extract first evidence block [S1] safely from user_prompt
            evidence_matches = re.findall(r"\[(S\d+)\]\s*(.+)", user_prompt)
            if not evidence_matches:
                text_out = json.dumps(
                    {
                        "evidence_sufficient": False,
                        "answer": "Sufficient authorized information was not found in the accessible documents to answer this question.",
                        "citations": [],
                    }
                )
            else:
                first_id, first_body = evidence_matches[0]
                snippet = first_body.split("</source>")[0].strip()
                used_cites = [cid for cid, _ in evidence_matches[:2]]
                text_out = json.dumps(
                    {
                        "evidence_sufficient": True,
                        "answer": f"Based on the authorized enterprise records [{first_id}], {snippet}",
                        "citations": used_cites,
                    }
                )

        in_tok = self.count_tokens(system_prompt + "\n" + user_prompt)
        out_tok = self.count_tokens(text_out)
        return LLMGenerationResponse(
            text=text_out,
            model_name=self._config.model_name,
            model_digest=self._config.model_digest,
            input_tokens=in_tok,
            output_tokens=out_tok,
            load_duration_ms=0.1,
            eval_duration_ms=1.0,
            total_duration_ms=1.2,
            tokens_per_second=round(out_tok / 0.001, 2),
            ttft_ms=0.2,
            done_reason="stop",
        )
