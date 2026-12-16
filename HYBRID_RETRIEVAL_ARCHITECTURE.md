# SecureRAG Hybrid Retrieval Architecture (Phase 6)

## 1. Design Principle: Security First Across Both Branches

Traditional hybrid retrieval runs an unrestricted ANN vector scan plus an unrestricted full-text GIN scan, fuses the top-K candidates via Reciprocal Rank Fusion (RRF), and filters permissions only at the end. That design leaks unauthorized candidates into dense cosine distance, lexical `ts_rank_cd` scoring, RRF rank fusion, and cross-encoder inference—and causes **candidate crowd-out** when unauthorized documents displace legitimate results inside fixed top-K branch pools.

In Phase 6 (`StrictLexicalRetriever` + `StrictVectorRetriever` + `SharedAuthorizationContext` + `ReciprocalRankFusion` + `HybridRetrievalService`), **authorization is enforced before scoring, fusion, and reranking**:

```text
Authenticated Request (OIDC/JWT)
  └─> Identity & Tenant Resolution (IdentityResolutionService -> PostgreSQL rag.users)
        └─> SharedAuthorizationContext Snapshot (committed rag.policies for tenant)
              ├── Strict Dense Branch (StrictVectorRetriever)
              │     └─ WITH authorized_candidates AS MATERIALIZED (...) + FORCE RLS + vector(384)
              └── Strict Lexical Branch (StrictLexicalRetriever)
                    └─ WITH authorized_candidates AS MATERIALIZED (...) + FORCE RLS + ts_rank_cd
              └─> Branch Revalidation (refreshed policies)
              └─> ReciprocalRankFusion (k = 60, strict tenant boundary, deterministic ties)
              └─> Pre-Rerank Authorization Revalidation (refreshed committed policies)
              └─> Local CPU CrossEncoderReranker (ms-marco-MiniLM-L-6-v2, only if authorized)
              └─> Final Post-Rerank Authorization Revalidation (refreshed committed policies)
              └─> Authorized Top-K Response + Full Stage RetrievalSecurityTrace
```

---

## 2. Authorization-First PostgreSQL Lexical Retrieval (`StrictLexicalRetriever`)

Implemented in [strict_lexical.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/retrieval/strict_lexical.py):

1. **Materialized Authorization Fence:**
   `WITH authorized_candidates AS MATERIALIZED (...)` selects only rows from `rag.document_chunks c` joined to `rag.documents d` under `rag_runtime` `FORCE ROW LEVEL SECURITY` (`rag.can_read_chunk_policies` + defensive non-empty JSONB checks on `effective_policy_ids` and `effective_policy_versions`).
2. **Parameterized Dual-Dictionary Lexical Scoring Inside `scored`:**
   After `authorized_candidates` materializes, `ts_rank_cd` scores **only** those authorized rows:
   - Natural language recall via `websearch_to_tsquery('english', :query_text)` on `to_tsvector('english', a.content)`
   - Exact technical identifier & acronym precision (`KMS-AES256-GCM`, `SEC-OPS-409`, `SOC2-Type-II`, `mTLS`, `PTO`) via sanitized parameterized `to_tsquery('simple', :simple_or_query)` with explicit `1.25x` boost on `to_tsvector('simple', a.content)`.
3. **No Shared Global GIN Index Prior to Authorization:**
   Unlike global `CREATE INDEX ... USING gin (to_tsvector(...))` scans—where an index scan physically probes inverted posting lists across *unauthorized* tenants and rows before heap-filter visibility—omitting a shared global GIN index guarantees inverted matching touches zero unauthorized chunks. `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` verification in [phase6_lexical_explain_analyze.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase6_lexical_explain_analyze.json) confirms `materialized_cte_present: true` (`24.0` actual rows inside `CTE authorized_candidates`) and `gin_index_scan_detected: false`, and controlled `rag.instrumented_lexical_rank(...)` probing confirmed exact 24-chunk set equality (`0` unauthorized rows scored out of `106`).
4. **Limitation & Future Scaling:**
   Sequential `to_tsvector` computation over `authorized_candidates` scales linearly with a single user's authorized candidate pool (`~57.5 ms` execution plan runtime at 106 chunks / 24 authorized). Tenant-partitioned or policy-partitioned tsvector materializations remain a Phase 8+ optimization option if authorized pools grow into tens of thousands of chunks.

---

## 3. Reciprocal Rank Fusion (`ReciprocalRankFusion`) & Worked Example

Implemented in [fusion.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/retrieval/fusion.py):

$$\text{RRF}(d) = \sum_{b \in \{\text{dense}, \text{lexical}\}} \frac{w_b}{k + \text{rank}_b(d)}$$

- **Defaults:** $k = 60$, $w_{\text{dense}} = w_{\text{lexical}} = 1.0$, `dense_candidates = 20`, `lexical_candidates = 20`, `fused_candidates = 20`, `top_k = 5`.
- **Security & Provenance:**
  - Enforces `item.tenant_id == expected_tenant_id` (`PermissionError` on mismatch).
  - Deduplicates per branch by `(tenant_id, chunk_id)` so repeated entries cannot inflate RRF scores.
  - Missing branch handling: chunks appearing in only one branch simply receive a single term.
  - Deterministic tie-breaking: `(-rrf_score, best_branch_rank, chunk_id)`.

### Worked Example (`k = 60`)
Suppose chunk `C_exact` (`p6-eng-kms-1`) ranks **#1** in lexical (`score = 0.41`) and **#4** in dense (`sim = 0.72`), while semantic distractor `C_sem` (`p6-eng-kms-hardneg`) ranks **#1** in dense (`sim = 0.78`) and is absent from top lexical matches:
- $\text{RRF}(C_{\text{exact}}) = \frac{1}{60 + 1} + \frac{1}{60 + 4} = 0.01639344 + 0.01562500 = \mathbf{0.03201844}$
- $\text{RRF}(C_{\text{sem}}) = \frac{1}{60 + 1} = \mathbf{0.01639344}$

`C_exact` moves cleanly to **rank #1** prior to reranking despite ranking #4 in dense retrieval—while unauthorized distractor `p6-exec-kms-override` (which would otherwise score higher than `C_exact` in both dense and lexical) was excluded **before** either branch ranked candidates.
