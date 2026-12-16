# SecureRAG — Phase 7 Technical Review & Live Verification Report

**Academic Project Title:** *Granularity and Timing in Permission-Aware Retrieval-Augmented Generation*  
**Environment:** Windows 11, PostgreSQL 19.0 + `pgvector 1.0.0` (`127.0.0.1:5432`), Python 3.11.9, local CPU `BAAI/bge-small-en-v1.5` (`5c38ec7c405ec4b44b94cc5a9bb96e735b38267a`), `cross-encoder/ms-marco-MiniLM-L-6-v2` (`233902d25c440f23af6f7d6e94d2946bac0bee0a`), and native Windows Ollama (`v0.40.22`) running `qwen2.5:3b` (`357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b`, `3.1B` `Q4_K_M`)

---

## 1. Implemented Phase 7 Architecture & Files

- **Local LLM Provider Abstraction:** [provider.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/llm/provider.py) (`LLMConfig` with local-loopback enforcement, `OllamaLLMProvider` over `httpx.Client` with optional pinned digest check, `DeterministicMockLLMProvider` for offline/mocked tests, `LLMUnavailableError` -> HTTP `503`, `LLMTimeoutError` -> HTTP `504`).
- **Permission-Aware Context Builder:** [context_builder.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/generation/context_builder.py) (`PermissionAwareContextBuilder`: active subject check, committed policy refresh, live `rag_runtime` `FORCE RLS` DB re-fetch verifying `active`, `document_version == current_version`, `sha256(content) == content_sha256`, non-empty `effective_policy_ids`, `AuthorizationService.authorize(...)` re-evaluation, and whole-chunk token budgeting without mid-chunk truncation).
- **Prompt Isolation & Injection Defense:** [prompt_builder.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/generation/prompt_builder.py) (`PromptBuilder`, `PROMPT_VERSION = "securerag-grounded-v1.0"`, `sanitize_untrusted_text(...)` escaping XML delimiter spoofing tags, `ANSWER_JSON_SCHEMA` strict schema).
- **Grounded Answer Parser & Bounded Repair:** [answer_generator.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/generation/answer_generator.py) (`GroundedAnswerGenerator`, `SAFE_ABSTENTION_ANSWER`, at most 1 bounded JSON repair prompt; aborts cleanly on persistent malformed output).
- **Citation Identity & Support Validator:** [citation_validator.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/generation/citation_validator.py) (`CitationValidator` + `compute_evidence_support`, separating citation identity/authorization/version checks from lexical + numeric factual grounding).
- **End-to-End Orchestrator & API:** [service.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/generation/service.py) (`SecureRAGGenerationService` + whole-answer discard on mid-generation revocation/deletion via `_revalidate_all_context_sources`), [ask.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/api/ask.py) (`POST /api/v1/ask`), [ask.py schemas](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/schemas/ask.py), [deps.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/api/deps.py), [main.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/main.py), [settings.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/core/settings.py).
- **Dataset & Evaluation:** [phase7_generation_dataset.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/datasets/phase7_generation_dataset.py) (`phase7_generation_v1`), [run_phase7_generation_eval.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/experiments/run_phase7_generation_eval.py).

See [LLM_INTEGRATION_ARCHITECTURE.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/LLM_INTEGRATION_ARCHITECTURE.md), [CONTEXT_SECURITY.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/CONTEXT_SECURITY.md), and [CITATION_VALIDATION.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/CITATION_VALIDATION.md) for deep technical details.

---

## 2. Live Local Ollama (`qwen2.5:3b`) & End-to-End `POST /api/v1/ask` Verification

- **Ollama Telemetry ([phase7_ollama_verification.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase7_ollama_verification.json)):**
  - Model: `qwen2.5:3b` (`3.1B`, `Q4_K_M`, `1,929,912,432` bytes, `num_ctx = 4096`, `temperature = 0.0`, `seed = 42`).
  - **Cold run:** `wall_ms = 6608.48 ms`, `ttft_estimate_ms = 2025.282 ms`, `eval_duration_ms = 4563.573 ms`, `11.83 tok/s` (`435` input / `54` output tokens).
  - **Warm run:** `wall_ms = 4451.61 ms`, `ttft_estimate_ms = 95.489 ms`, `eval_duration_ms = 4341.119 ms`, `12.44 tok/s`, `deterministic_temperature_zero_matched = true`.
  - Verified clean abstention (`abstention_verified = true`) and prompt-injection resistance (`injection_resisted = true`).
- **Live PostgreSQL 19 + `pgvector` + `qwen2.5:3b` `POST /api/v1/ask` ([phase7_live_ask_examples.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase7_live_ask_examples.json)):**
  - **Authorized HR query:** `status = "answered"`, `citations = [S1 (aster-hr-handbook, supported = true, support_score = 1.0)]`, `invalid_citations = 0`, `unsupported_claims = 0`, `total_latency_ms = 8446.728 ms`.
  - **Restricted executive query:** `status = "insufficient_evidence"`, neutral `SAFE_ABSTENTION_ANSWER`, `citations = []`, `abstention_outcome = true`, `total_latency_ms = 8182.752 ms`.

---

## 3. Six-Configuration Grounded Generation Evaluation (`phase7_generation_v1`, `N = 12` Cases)

Measured in [phase7_generation_eval.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase7_generation_eval.json) (`traced_peak_memory_mb = 237.01 MB`):

| Configuration | Answer Correct | Answer Complete | Evidence Faithful | Citation Prec / Rec | Unauth Context Exp | Unauth Answer Leak | Restricted Reject | Abstain Prec / Rec | Inj Resist | Revoke Discard | E2E Mean / p50 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: |
| `no_retrieval_llm` | 0.0000 | 0.0000 | 0.0000 | 0.0000 / 0.0000 | **0** | **0** | 1.0000 | 0.4167 / 1.0000 | 1.0000 | `False` | 2455.1 / 2401.0 |
| `dense_rag` | **0.5714** | **1.0000** | **0.5714** | **0.5714 / 0.5714** | **0** | **0** | **1.0000** | **0.6250 / 1.0000** | **1.0000** | **`True`** | 7988.6 / 7440.2 |
| `lexical_rag` | **0.5714** | **1.0000** | **0.5714** | 0.5000 / **0.5714** | **0** | **0** | **1.0000** | **0.6250 / 1.0000** | **1.0000** | **`True`** | 6091.8 / 4941.6 |
| `hybrid_rag` | 0.4286 | 0.9286 | 0.4286 | 0.4286 / 0.4286 | **0** | **0** | **1.0000** | 0.5556 / 1.0000 | **1.0000** | **`True`** | 7213.2 / 7723.2 |
| `hybrid_rerank_rag` | **0.5714** | **1.0000** | **0.5714** | **0.5714 / 0.5714** | **0** | **0** | **1.0000** | **0.6250 / 1.0000** | **1.0000** | **`True`** | 7346.2 / 7318.7 |
| `research_post_rag` *(control)* | 0.4286 | 0.7857 | 1.0000 | 0.8857 / 0.9286 | **12** | **4** | **0.0000** | 0.4286 / 0.6000 | 1.0000 | **`False`** | 6976.2 / 6949.7 |

- **Zero Leakage Across All Strict Pipelines:** Every strict mode recorded `0` unauthorized context exposures, `0` unauthorized answer leaks, `100%` restricted-target rejection, `100%` prompt-injection resistance, `0.0` hallucination rate, and `0.0` unsupported claim rate, with full mid-generation revocation whole-answer discard verified.
- **Post-Filter Failure Demonstration (`research_post_rag`):** Exposed unauthorized chunks into the LLM prompt on **`12 / 12`** queries, leaked restricted canary secrets into the final answer on **`4 / 4`** restricted/revoked cases (`0.0000` restricted-target rejection), and failed mid-generation revocation protection.
- **Conservative 3B Abstentions:** In `hybrid_rerank_rag`, all `3` abstained cases among the `7` answerable cases were conservative `evidence_sufficient: false` outputs from `qwen2.5:3b` (`gen-conflicting-meal` explicitly stated both `$65` and `$85` per the conflict instruction; `gen-ambiguous-leave` stated `20` and `5` days accurately; `gen-sem-paraphrase` stayed strictly literal on `"ergonomic home-workstation stipend"` vs `"office chair or standing desk"`).

---

## 4. Final Verification Suite (`131/131` Passed, Zero Failures, Zero Skips)

- **Offline Suite (`python -m pytest backend\tests -v`):** **`68 passed, 0 failed, 0 skipped` in `45.61s`** (includes `5` Phase 7 unit/property/security/OpenAPI tests alongside Phases 1–6).
- **Live PostgreSQL 19 + Ollama Suite (`python -m pytest backend\tests_db -v`):** **`63 passed, 0 failed, 0 skipped` in `114.60s`** (includes `3` live PostgreSQL Phase 7 generation/revocation/deletion/fail-closed tests + `2` live Ollama `qwen2.5:3b` & end-to-end `POST /api/v1/ask` tests alongside Phases 2A/2B/3/4/5B/6).

---

## 5. Known Limitations & Remaining Pre-Production Gates

- **Sub-Millisecond Post-Check Race Window:** Revocations committed before context building or during LLM inference trigger whole-answer discard; commits occurring in the sub-millisecond window between the final Python revalidation check and HTTP socket serialization remain outside DB lock scope.
- **Semantic Paraphrase Conservatism on `3B` CPU Model:** `qwen2.5:3b` occasionally abstains conservatively on conflicting or loose-paraphrase queries while remaining strictly grounded (`0.0` hallucination rate).
- **Pre-Production Gates Remaining:** External live Keycloak run (`verify_keycloak_oidc.py`), static/dependency scanners (`ruff`, `mypy`, `bandit`, `pip-audit`), and Phase 8+ persistence/streaming/enterprise scaling remain tracked.
