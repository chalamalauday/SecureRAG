# SecureRAG Local Cross-Encoder Reranking Architecture (Phase 6)

## 1. Model Selection & Local CPU Verification

Implemented in [reranker.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/retrieval/reranker.py):

- **Model:** `cross-encoder/ms-marco-MiniLM-L-6-v2`
- **Pinned Revision:** `233902d25c440f23af6f7d6e94d2946bac0bee0a`
- **Execution:** Local PyTorch CPU (`device="cpu"`, `local_files_only=True`, `max_length=512`, `batch_size=16`)
- **External API Guard:** `CrossEncoderConfig` blocks remote HTTP/API prefixes (`http://`, `https://`, `openai:`, `cohere:`, `bedrock:`, `vertex:`) unless explicitly overridden (`external_provider_authorized=True`, disabled by default).
- **Confidentiality:** Query-passage pairs are never logged; only the integer candidate count is emitted at `DEBUG` level.

Measured CPU telemetry ([phase6_cross_encoder_verification.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase6_cross_encoder_verification.json)):
- Model load time: `113,579.49 ms` (lazy-loaded/cached per process; `load_traced_peak_mb = 226.85 MB`)
- Single `(query, passage)` inference: `145.57 ms`
- Batch-20 `(query, passages)` inference (`batch_size=16`): `229.13 ms`
- Repeatability max logit drift: `7.2e-7`
- Sample uncalibrated logits: relevant HR leave (`+10.1606`), related PTO rules (`-1.5540`), unrelated pgvector (`-11.3546`), unrelated K8s (`-11.3744`).

> **Important Score Interpretation Note:** MS MARCO cross-encoder outputs are **uncalibrated raw logits** in $(-\infty, +\infty)$, **not** calibrated relevance probabilities in $[0, 1]$. Negative logits frequently rank highly relevant passages above more-negative distractors (`-1.55 > -11.35`). Thresholding raw logits as probabilities is prohibited.

---

## 2. Authorization Revalidation & Fail-Closed Handling

Before any text reaches `CrossEncoderReranker.rerank(...)`, `HybridRetrievalService` enforces:
1. **Pre-Rerank Revalidation:** `SharedAuthorizationContext.revalidate_candidates(...)` refreshes committed tenant policies from PostgreSQL (`rag_admin` snapshot) and re-evaluates `AuthorizationService.authorize(...)` on every fused candidate. Any chunk whose policy became inactive, expired, or explicitly denied during branch execution is dropped (`final_authorization_denials`) **before** neural inference runs (`test_04_live_concurrent_mid_flight_revocation_hybrid_and_rerank` verified revoked passages never reach `predict()`).
2. **Post-Rerank Final Revalidation:** Immediately after cross-encoder logits are computed (before returning top-K results), committed policies are refreshed again and re-checked. Any revocation committed *during* CPU cross-encoder inference (`~296–326 ms` window) blocks response delivery cleanly.
3. **Failure Semantics (`CrossEncoderUnavailableError`):**
   - `allow_degraded_fallback=False` (default): raises `CrossEncoderUnavailableError` -> **HTTP `503 CROSS_ENCODER_UNAVAILABLE`** + `decision="deny"` audit log. Never falls back silently.
   - `allow_degraded_fallback=True`: degrades explicitly to authorized RRF ranking (`trace.degraded_mode=True`, `trace.actual_retrieval_mode="hybrid"`, `trace.cross_encoder_inference_pairs=0`).
4. **Finite-Logit & Deterministic Tie-Breaking:** Any `NaN`/`Inf` model score raises `ValueError`; candidates sort deterministically by `(-rerank_logit, -rrf_score, chunk_id)`.
