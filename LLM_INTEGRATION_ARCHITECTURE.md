# SecureRAG Local LLM Integration Architecture (Phase 7)

## 1. Hardware Audit & Model Selection Rationale

Measured local Windows 11 development host capabilities:
- **CPU:** 13th Gen Intel(R) Core(TM) i5-13500H (12 cores, 16 logical processors)
- **GPU:** Intel(R) Iris(R) Xe integrated graphics (no discrete NVIDIA CUDA VRAM)
- **RAM:** 15.70 GB total physical RAM (~4.98 GB available free memory alongside OS, IDE, PostgreSQL 19, and local transformer models)
- **Disk:** 157.19 GB free on `C:`

Based on these constraints, **`qwen2.5:3b` (`Qwen/Qwen2.5-3B-Instruct`, GGUF `Q4_K_M`, 3.1B parameters, ~1.93 GB on disk)** was selected over `qwen2.5:7b` (`~4.7+ GB` weights + runtime KV cache would exceed comfortable free RAM headroom alongside PyTorch embedding/reranking models and PostgreSQL 19):

- **Runtime:** Official native Windows Ollama (`v0.40.22`, MIT License, SHA-256 `540e14f8a23d49aa0af3fdcd558e9208dfcb8d61ae6356a923dd988`, Authenticode `Valid`), installed in user space without Docker and bound strictly to loopback `http://127.0.0.1:11434`.
- **Model Identifier & Digest:** `qwen2.5:3b`, digest `357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b` (`qwen2` architecture, `32768` native context length, configured `num_ctx = 4096`, `num_predict = 384`, `temperature = 0.0`, `seed = 42`).
- **License:** Qwen Research License Agreement (verified via `POST /api/show` on local Ollama).

---

## 2. Modular Provider Abstraction (`LLMProvider`)

Implemented in [provider.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/llm/provider.py):

- **`LLMConfig`:** Enforces local-only loopback binding (`127.0.0.1`, `localhost`, `::1`) unless `external_provider_authorized=True` (`PermissionError` otherwise), explicit context/output bounds, bounded retry policy, and timeout limits (`<= 600s`).
- **`OllamaLLMProvider`:** Direct `httpx.Client` adapter (zero LangChain/orchestration framework bloat) exposing `is_available()`, `metadata()` (`/api/tags` + `/api/show`), `count_tokens()` conservative budget estimator, and synchronous non-streaming `generate()` (`/api/chat`, `stream: false`, JSON schema enforcement via `format`). Verifies pinned `model_digest` when configured before transmitting context.
- **`DeterministicMockLLMProvider`:** Isolated fast unit/DB-security mock reading exclusively the `[S1]..[Sn]` blocks present inside `user_prompt`, separated strictly from real-model tests ([test_phase7_ollama_live.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/tests_db/test_phase7_ollama_live.py)).

---

## 3. Operational Failure Semantics & Observability

| Failure Condition | System Behavior |
| :--- | :--- |
| Ollama unreachable / wrong digest | Fails closed with `LLMUnavailableError` -> HTTP `503 LLM_UNAVAILABLE` + audit deny event |
| Inference timeout exceeded | Retries bounded (`max_retries`), then fails closed with `LLMTimeoutError` -> HTTP `504 LLM_TIMEOUT` |
| Malformed JSON output | At most 1 bounded repair prompt; persistent failure aborts cleanly to `insufficient_evidence` without releasing raw model text |
| Prompt/passage logging | Strictly prohibited; only model name, token counts, and durations appear in `DEBUG` logs |
