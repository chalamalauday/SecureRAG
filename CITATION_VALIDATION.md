# SecureRAG Citation Validation & Post-Generation Authorization (Phase 7)

## 1. Two Distinct Dimensions: Identity Validity vs Factual Support

A major failure mode in naive RAG applications is treating `"S1" in context_ids` as proof that the answer is factually grounded. `CitationValidator` ([citation_validator.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/generation/citation_validator.py)) separates **citation identity validity** from **evidence support**:

1. **Citation Identity & Authorization Validation:**
   For every citation returned in `citations` JSON or referenced inline (`[S1]`):
   - Verifies the identifier exists in `context_sources_by_id` and was explicitly included in the prompt (`included_in_prompt_ids`).
   - Verifies live document version matches `src.document_version` (when `live_chunk_versions` is supplied from PostgreSQL).
   - Re-evaluates `AuthorizationService.authorize(subject, "read", ResourceContext(...), eval_ctx)` against refreshed policies.
   - Any unmatched (`S99`), omitted, stale, or unauthorized citation is recorded in `invalid_citation_ids`.
2. **Evidence-Support Verification (`compute_evidence_support`):**
   Computes lexical content-token overlap and numeric preservation (`\b\d+(?:\.\d+)?\b`) between the generated `answer` and the cited `TrustedContextSource.content`, outputting `supported: bool` and `support_score: float`. Valid citation identifiers paired with unrelated claims are explicitly flagged in `unsupported_citations` rather than silently trusted.

---

## 2. Fail-Closed Enforcement on Fabricated Citations & Malformed Output

- **Malformed JSON Output (`GroundedAnswerGenerator`):** Executes at most one bounded schema-repair prompt (`max_repair_attempts = 1`). If JSON parsing or schema types (`evidence_sufficient: bool`, non-empty `answer: str`, `citations: list[str]`) still fail, generation aborts cleanly to neutral `insufficient_evidence`—**unvalidated raw model text is never released**.
- **Fabricated Citations:** If `invalid_citation_ids` is non-empty, OR `evidence_sufficient == True` with zero valid citations, `SecureRAGGenerationService` increments `discarded_generations` and returns `SAFE_ABSTENTION_ANSWER` (`insufficient_evidence`) with zero citations.

---

## 3. Whole-Answer Discard on Concurrent Mid-Generation Revocation

Because LLMs synthesize prose across all sources in context, deleting a single revoked citation after generation leaves paraphrased secrets inside `answer`. Immediately before releasing any response, `SecureRAGGenerationService._revalidate_all_context_sources(...)` refreshes user active status (`rag.users`), reloads committed `rag.policies` / grants, and re-fetches live `rag.document_chunks` & `rag.documents` (`active`, `current_version`, `content_sha256`):

- If **any** source in `context_sources` became inactive, deleted, stale-versioned, hash-mismatched, or policy-denied during generation (`post_denials > 0`), the **entire generated answer is discarded** (`discarded_generations += 1`).
- Subject to bounded retry (`max_regeneration_attempts = 1`), if remaining authorized sources survive, sources are re-numbered `S1..Sk` and regenerated cleanly without the revoked source; otherwise a generic `insufficient_evidence` abstention is returned without confirming whether inaccessible documents existed.
- **Verified Race Window Limitation:** Changes committed *before* context building or *during* LLM inference are caught and blocked before HTTP serialization; policy commits landing in the sub-millisecond window between the final Python authorization check and HTTP socket write remain outside database transaction lock scope.
