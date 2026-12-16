# SecureRAG Permission-Aware Context Construction & Security Architecture (Phase 7)

## 1. Design Goal: Untrusted Texts Inside Strictly Trusted Provenance Envelopes

Retrieval alone does not protect an LLM pipeline if retrieved passages can carry stale policies, deleted source versions, or cross-boundary data into a prompt—or if the LLM is tricked by prompt injection into disregarding instructions or leaking metadata. `PermissionAwareContextBuilder` ([context_builder.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/generation/context_builder.py)) enforces a mandatory verification gate between Phase 6 retrieval and Phase 7 prompt assembly.

---

## 2. Context Construction Algorithm

Given `(subject, query, candidates, shared_authz)`:

1. **Active Identity Check:** Verify `subject` is present and `subject.active == True`.
2. **Committed Policy Refresh:** Call `shared_ctx.refresh()` to reload the latest committed tenant policies, grants, explicit denies, expirations, and classifications from PostgreSQL (`rag_admin` snapshot).
3. **Live Database Re-Fetch & Integrity Verification (`rag_runtime` `FORCE RLS`):**
   Query `rag.document_chunks c JOIN rag.documents d` by `tenant_id` and candidate `chunk_id` list under `rag.set_trusted_context` + `FORCE RLS`, requiring:
   - `d.active = true` and `c.active = true`
   - `c.document_version = d.current_version` (rejects superseded/stale versions)
   - `sha256(c.content) == c.content_sha256` (rejects tampered or inconsistent hashes)
   - Non-empty `effective_policy_ids` containing `c.policy_id`, positive `effective_policy_versions`, and non-null `d.source_policy_id`
4. **Application Authorization Re-Evaluation:** Run `AuthorizationService.authorize(subject, "read", ResourceContext(...), eval_ctx)` using freshly loaded DB provenance (`source_policy_id`, `chunk_policy_id`, `effective_policy_ids`, `effective_policy_versions`).
5. **Conservative Token Budgeting Without Mid-Chunk Truncation:**
   Compute `available_budget = max_context_tokens - reserved_output_tokens - system_overhead_tokens - count_tokens(query)`. Each surviving source is admitted in retrieval rank order only if `count_tokens(content) + per_source_wrapper_tokens` fits within remaining budget; oversized tail chunks are omitted whole rather than truncated mid-sentence.
6. **Trusted Provenance vs Response-Local Handles:**
   Every admitted entry yields a `TrustedContextSource` recording `(tenant_id, document_id, document_version, section_id, chunk_id, source_span_ids, content_hash, effective_policy_ids, effective_policy_versions, source_policy_id, chunk_policy_id, security_region_id, retrieval_rank, inclusion_order, token_count)` while assigning an opaque handle (`S1`, `S2`, ...).

---

## 3. Prompt Isolation & Injection Defense-in-Depth (`PromptBuilder`)

Implemented in [prompt_builder.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/generation/prompt_builder.py) (`PROMPT_VERSION = "securerag-grounded-v1.0"`):

- **Instruction Hierarchy:** `system_prompt` pins immutable grounding rules, forbids outside knowledge or speculation about restricted documents, and requires strict JSON output matching `ANSWER_JSON_SCHEMA`.
- **Delimiter Neutralization:** `sanitize_untrusted_text(...)` escapes XML-like boundary spoofing tags (`</retrieved_evidence>`, `<system>`, `<source>`, `<instructions>`) inside both untrusted documents and user queries into `[ESCAPED_TAG]`.
- **Zero Sensitive Metadata Exposure:** Prompts contain **only** `<source id="S1">\n[S1] <sanitized text>\n</source>`. Internal `chunk_id`, `policy_id`, `effective_policy_ids`, `classification`, DB strings, and JWTs never enter LLM payloads.
- **Zero Tools / Zero DB Access:** The local LLM receives passive text in a single non-streaming completion call (`stream: false`) and possesses zero tool, SQL, filesystem, or network capabilities.
- **Residual Risk Acknowledgment:** No prompt wrapper guarantees 100% immunity against adversarial semantic phrasing in *already-authorized* text (e.g., convincing the LLM to output misleading prose derived from authorized passages). Authorization isolation guarantees the model can never see or leak *unauthorized* passages regardless of what adversarial prompt appears.
