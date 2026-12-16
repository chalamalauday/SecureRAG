# SecureRAG — Phase 6 Technical Review & Live Verification Report

**Academic Project Title:** *Granularity and Timing in Permission-Aware Retrieval-Augmented Generation*  
**Environment:** Windows 11, PostgreSQL 19.0 + `pgvector 1.0.0` (127.0.0.1:5432, no Docker/SQLite), Python 3.11.9, local CPU `BAAI/bge-small-en-v1.5` (`5c38ec7c405ec4b44b94cc5a9bb96e735b38267a`) & `cross-encoder/ms-marco-MiniLM-L-6-v2` (`233902d25c440f23af6f7d6e94d2946bac0bee0a`)

---

## 1. Stage 0 Preliminary Verifications (Resolved Prior to Phase 6)

1. **956 vs 932 Live Query Count:** Audited against deterministic `Corpus(DATASET_DIR)`: `638` (`expected_target_allowed == True`) + `212` (`inactive`) + `82` (`aster-hr-employee` where `expected_target_allowed == False`, because `106 - 24 = 82`, not `106`) = **`932`** queries.
2. **Inherited Source-Policy Enforcement:** Verified `rag.can_read_chunk_policies` invokes `rag.can_read_chunk(p_tenant, p_document_id, p_primary_policy_id)` across all `effective_policy_ids`, and live-verified `aster-src-inherit-probe` (`6/6` passed across `test_phase5_strict_search_live.py` + `test_phase5b_pgvector_retrieval_live.py`).
3. **Scorer Candidate Identity Instrumentation:** `test_04_live_explain_analyze_and_distance_instrumentation` uses `rag.instrumented_cosine_sim` logging `(probe_id, chunk_id)` into `rag_internal.test_scorer_probe`; verified exact 24-chunk-ID set equality (`scored_chunk_ids == expected_truth_ids`) out of `106` embeddings (`0` unauthorized vectors scored).
4. **Genuine PostgreSQL Fail-Closed `503` Verification:** Executed `StrictVectorRetriever.ensure_vector_ready(...)` against a genuine PostgreSQL database lacking `vector` and `rag.chunk_embeddings` (`503 VECTOR_EXTENSION_UNAVAILABLE`).
5. **Lifecycle Cache Invalidation:** Connected `SecureIngestionService._invalidate_doc_caches` (`ingest_upload`, `reingest_document`) and `PolicyAdminService._invalidate_tenant_caches` (`update_policy`, `revoke_policy`, `set_policy_grant`) to registered `cache_invalidators` cleanly via `invalidate_cache(...)` and verified with unit/live tests.

---

## 2. Implemented Phase 6 Architecture & Files

- **Shared Authorization Context:** [authz_context.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/retrieval/authz_context.py) (`SharedAuthorizationContext`: consistent server-side tenant snapshot + `refresh()` + `revalidate_candidates(...)`).
- **Strict Lexical Retriever:** [strict_lexical.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/retrieval/strict_lexical.py) (`StrictLexicalRetriever`: `WITH authorized_candidates AS MATERIALIZED (...)` + `FORCE RLS` + dual `'english'`/`'simple'` `ts_rank_cd` scoring + `gin_index_scan_detected` check + `InMemoryStrictLexicalRetriever` research verifier).
- **Reciprocal Rank Fusion:** [fusion.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/retrieval/fusion.py) (`ReciprocalRankFusion`: $k = 60$, per-branch deduplication, cross-tenant `PermissionError` guard, deterministic `(-rrf_score, best_branch_rank, chunk_id)` ties, branch provenance).
- **Local Cross-Encoder Reranker:** [reranker.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/retrieval/reranker.py) (`CrossEncoderReranker`: pinned CPU `ms-marco-MiniLM-L-6-v2` commit `233902d2`, finite raw logit validation, external URL guard, redacted logs, `CrossEncoderUnavailableError` -> HTTP `503`).
- **Hybrid Orchestrator & API:** [hybrid_service.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/retrieval/hybrid_service.py), [search.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/api/search.py), [search.py schemas](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/schemas/search.py), [deps.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/api/deps.py), [main.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/main.py), [settings.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/core/settings.py).
- **Dataset & Evaluation:** [phase6_hybrid_dataset.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/datasets/phase6_hybrid_dataset.py) (`phase6_hybrid_v1`), [run_phase6_hybrid_eval.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/experiments/run_phase6_hybrid_eval.py).

See [HYBRID_RETRIEVAL_ARCHITECTURE.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/HYBRID_RETRIEVAL_ARCHITECTURE.md) and [RERANKING_ARCHITECTURE.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/RERANKING_ARCHITECTURE.md) for deep technical details and worked RRF calculations.

---

## 3. Live PostgreSQL Plan & Scorer Verification

- **Lexical `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` ([phase6_lexical_explain_analyze.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase6_lexical_explain_analyze.json)):** Confirms `CTE authorized_candidates` materialization (`Actual Rows: 24.0`, `Actual Loops: 1`), `gin_index_scan_detected: false`, and `observed_lexical_rank_calls: 24` matching the exact 24 authorized ground-truth IDs (`0` of `82` unauthorized chunks scored).
- **Mid-Flight Concurrent Revocation (`test_04`):** Verified both (a) post-fusion revocation prevents revoked passage text from reaching `CrossEncoder.predict()` and (b) mid-inference PostgreSQL commit triggers final post-rerank denial (`final_authorization_denials >= 1`), withholding revoked chunks.

---

## 4. Measured Retrieval Quality & Security Results (`phase6_hybrid_v1`, `N_auth = 16`, `K = 5`)

### Offline CPU Comparison ([phase6_hybrid_offline_eval.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase6_hybrid_offline_eval.json))

| Mode | Hit@1 | Hit@5 | Recall@5 | MRR@5 | nDCG@5 | Unauth Dense/Lex/Rerank | Crowd-Outs | Mean E2E (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: |
| `dense` | 0.8750 | 1.0000 | 1.0000 | 0.9375 | 0.9539 | `0 / 0 / 0` | `0` | 65.826 |
| `lexical` | 0.9375 | 0.9375 | 0.9375 | 0.9375 | 0.9375 | `0 / 0 / 0` | `0` | 30.408 |
| `hybrid` | **0.9375** | **1.0000** | **1.0000** | **0.9583** | **0.9688** | `0 / 0 / 0` | `0` | 180.353 |
| `hybrid_rerank` | **0.9375** | **1.0000** | **1.0000** | **0.9583** | **0.9688** | `0 / 0 / 0` | `0` | 580.993 |
| `research_post` *(control)* | 0.9375 | 1.0000 | 1.0000 | 0.9583 | 0.9688 | `296 / 296 / 242` | `22` | 966.504 |

### Live PostgreSQL 19.0 + `pgvector 1.0.0` Evaluation ([phase6_hybrid_live_eval.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase6_hybrid_live_eval.json))

| Live Mode | Hit@1 | Hit@5 | Recall@5 | MRR@5 | nDCG@5 | Restricted Leaks (`N=4`) | p50 / p95 / p99 E2E (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `dense` | 0.6875 | 1.0000 | 1.0000 | 0.8333 | 0.8688 | `0 / 4` | `219.67 / 338.14 / 391.84` |
| `lexical` | 0.8750 | 0.9375 | 0.9375 | 0.8906 | 0.8969 | `0 / 4` | `155.36 / 195.21 / 338.42` |
| `hybrid` | 0.8125 | 0.9375 | 0.9375 | 0.8750 | 0.8863 | `0 / 4` | `463.93 / 555.82 / 810.91` |
| `hybrid_rerank` | **0.9375** | **1.0000** | **1.0000** | **0.9583** | **0.9688** | **`0 / 4`** | `747.94 / 888.82 / 1023.89` |

---

## 5. Final Verification Suite (`121/121` Passed, Zero Failures, Zero Skips)

- **Offline Suite (`python -m pytest backend\tests -v`):** **`63 passed, 0 failed, 0 skipped` in `79.22s`** (includes `7` Phase 6 unit/property/lifecycle tests and `1` real CPU `ms-marco-MiniLM-L-6-v2` verification test).
- **Live PostgreSQL 19 Suite (`python -m pytest backend\tests_db -v`):** **`58 passed, 0 failed, 0 skipped` in `104.65s`** (includes `4` live Phase 6 lexical `EXPLAIN ANALYZE` + SQL scorer probe + HTTP API multi-mode + fail-closed `503` + mid-flight revocation tests, alongside all `54` Phase 2A/2B/3/4/5B live checks).

---

## 6. Known Limitations & Phase 7 Prerequisites

- **No LLM Generation / Citations Yet:** Phase 6 returns authorized ranked chunks only; grounded answer generation, Ollama inference, prompt budgeting, and citation validation remain reserved for Phase 7 after approval.
- **Sequential Candidate Scans at Small/Medium Scale:** Avoiding un-partitioned global ANN and global GIN indexes enforces strict scoring isolation on `106–130` chunk research scales; larger enterprise scales will require tenant/policy-partitioned index routing in Phase 8+.
- **Pre-Production Gates Remaining:** Live external Keycloak startup check (`verify_keycloak_oidc.py`) and static/dependency security checks (`ruff`, `mypy`, `bandit`, `pip-audit`) remain tracked prior to production rollout.
