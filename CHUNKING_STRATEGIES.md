# SecureRAG — Security Boundary Detection & Chunking Strategies

## 1. Security Boundary Detection Algorithm

`SecurityBoundaryDetector.resolve_and_partition(...)` computes the exact minimal contiguous regions whose effective authorization conjunction is invariant:

```text
Input: ParsedDocument(blocks), TrustedIngestionMetadata, TenantPolicies
1. Verify metadata.source_policy_id exists, is active, and matches metadata.tenant_id; else QUARANTINE.
2. Validate every section_policies / span_policies / ai_restrictive_suggestions reference; else QUARANTINE.
3. For each block b in parsed.blocks:
   a. If b has inline untrusted label hint AND lacks matching trusted section/span mapping -> QUARANTINE.
   b. Compute effective_policy_ids = unique([source_policy_id, section_policy_id?, span_policy_id?, *ai_extra]).
   c. Build canonical region_signature = SHA256(tenant_id, source_policy_id, sorted(policy ID + version + department + project + clearance + validity + allow/deny rules)).
   d. Preserve distinct policy IDs even if classification labels match (no heuristic merging).
4. Group contiguous spans ONLY while BOTH section_id AND region_signature match identically.
Output: Ordered list[SecurityRegion]
```

**Why naive equivalence heuristics are prohibited:** Two policies both labeled `"restricted"` (e.g., `pol_hr_comp` vs `pol_fin_table`) protect disjoint roles/departments. Always requiring matching policy identities & rule fingerprints prevents cross-department leakage.

---

## 2. Permission-Aware Chunking Pseudocode

Initial default parameters (`ChunkingConfig`): `target_chunk_tokens = 384`, `max_chunk_tokens = 512`, `min_chunk_tokens = 64`, `overlap_tokens = 64`. `PermissionAwareSemanticChunker` delegates intra-region splitting to any `SemanticSplitterInterface`:
- **`StructureLexicalSplitter`** (Phase 4 lightweight structural/lexical splitter)
- **`NeuralSemanticSplitter`** (Phase 5 embedding-driven splitter in [neural_semantic.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/chunking/neural_semantic.py) using disjoint left/right sentence-window `BAAI/bge-small-en-v1.5` cosine similarity strictly *within* each `SecurityRegion`)

```text
function chunk_regions(regions, document_version, config):
    chunks = []
    ordinal = 0
    for region in regions:                          # SECURITY INVARIANT: 1 region at a time
        segments = splitter.split_region(region, config)
        overlap_text = ""; overlap_spans = (); overlap_tokens = 0
        bucket = []
        for seg in segments:
            if bucket and (overlap_tokens + sum(bucket) + seg.tokens > config.max_chunk_tokens
                           or sum(bucket) >= config.target_chunk_tokens):
                emit chunk from (overlap_text + bucket), inherit region.effective_policy_ids
                overlap_text = last N<=config.overlap_tokens tokens of bucket[-1]
                overlap_spans = bucket[-1].source_span_ids   # strictly inside SAME region!
                bucket = []
            bucket.append(seg)
        emit final bucket chunk (never merged across regions even if < min_chunk_tokens)
        validate ChunkValidator.validate_chunk(...)
    return chunks
```

---

## 3. Research Experiment: Controlled Preliminary Comparison (`phase4_ingestion_v1`)

Executed reproducibly via `python -m research.experiments.run_phase4_chunking_experiment` across **5 mixed-permission enterprise documents** (`2,517` total source tokens; `target=384, max=512, min=64, overlap=64`, seed `20261210`). *Note: Because this controlled dataset contains 5 synthetic documents, reported figures are preliminary structural validation baselines; larger corpus scale experiments are scheduled for Phase 9 without altering `phase4_ingestion_v1`.*

| Strategy | Environment | Chunks | Avg Tokens | Min–Max | Boundary Violations (Rate) | Unauth Overlaps (Rate) | Coverage | Metadata Complete | Time (ms) |
| :--- | :--- | :---: | ---: | :---: | :---: | :---: | ---: | ---: | ---: |
| `fixed_size` | Offline Research Only | 9 | 308.11 | 131–384 | **6 (0.6667)** | **1 (0.1111)** | 1.0000 | 0.3333 | 5.585 |
| `structure_aware` | Offline Research Only | 10 | 274.60 | 147–379 | **6 (0.6000)** | **4 (0.4000)** | 1.0000 | 0.4000 | 7.971 |
| `permission_aware` | Production Default (Structure + Lexical) | **12** | 209.75 | 37–294 | **0 (0.0000)** | **0 (0.0000)** | 1.0000 | **1.0000** | 8.535 |

**Key Research Findings:**
1. **`fixed_size`** combines incompatible security regions on `6/9` chunks (`66.7%`) and leaks overlap across boundaries.
2. **`structure_aware`** splits cleanly on Markdown headings, yet STILL produces `6/10` (`60%`) boundary violations and **`4` unauthorized overlaps** whenever permissions change between adjacent paragraphs or tables within the same section.
3. **`permission_aware`** trades a controlled chunk-count increase (`9–10 -> 12`) and permits small security-isolated chunks (`min = 37` tokens for a restricted Q4 Finance table) to guarantee **0 boundary violations**, **0 unauthorized overlaps**, and **100% metadata completeness**.

---

## 4. Phase 5 Four-Strategy Comparison (Including `NeuralSemanticSplitter` + `BAAI/bge-small-en-v1.5`)

Executed reproducibly via `python -m research.experiments.run_phase5_semantic_chunking_experiment` (preserving Phase 4 benchmarks intact; output in [phase5_semantic_chunking_benchmark.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase5_semantic_chunking_benchmark.json)):

| Strategy | Chunks | Avg Tokens | Boundary Violations (Rate) | Unauth Overlaps (Rate) | Intra-Chunk Coherence | Time (ms) |
| :--- | :---: | ---: | :---: | :---: | ---: | ---: |
| `fixed_size` | 9 | 308.11 | 6 (0.6667) | 1 (0.1111) | 0.9754 | 2.493 |
| `structure_aware` | 10 | 274.60 | 6 (0.6000) | 4 (0.4000) | 0.9809 | 2.157 |
| `permission_aware_lexical` | 12 | 209.75 | **0 (0.0000)** | **0 (0.0000)** | 0.9969 | 3.259 |
| `permission_aware_neural` | 12 | 209.75 | **0 (0.0000)** | **0 (0.0000)** | 0.9969 | 648.433 (cold batch) / 141.546 (warm cache) |

On a multi-topic single-region document (`test_phase5_bge_model_real.py`), `NeuralSemanticSplitter` additionally splits travel reimbursement clauses from Kubernetes/mTLS clauses inside one `SecurityRegion` while preserving zero merging across adjacent restricted regions. Window embeddings use `split_regions_batch()` and a tenant-, content-, and revision-scoped bounded LRU cache (`NeuralSemanticSplitter._window_cache`), accounting for BGE `[CLS]`/`[SEP]` special tokens via `count_tokens()`. Note: Identical 12-chunk output on `phase4_ingestion_v1` reflects short single-topic regions in that 5-document corpus and is not used to claim neural chunking superiority.
