# SecureRAG Threat Model

## Protected Assets

1. **Restricted Document Chunks & Documents** (salary bands, executive strategy, legal holds, audit evidence).
2. **Derived Chunk Embeddings (`rag.chunk_embeddings`)** (384-dim semantic vectors that could leak content via inversion or neighbor probing if exposed).
3. **Authorization & Identity Metadata** (`rag.users`, `rag.policies`, `rag.policy_*_grants`, `rag_internal.context_keys`, `rag_internal.used_nonces`).
4. **Conversation History & Audit Logs** (`rag.conversations`, `rag.messages`, `rag.audit_logs`).

## Threat Vectors & Mitigations

| Threat | Impact | Mitigation |
| :--- | :--- | :--- |
| **Post-Retrieval Filtering Leakage** | Unauthorized chunks/vectors participate in scoring or top-k contention | Strict `pre` authorization before scoring; no shared HNSW/IVFFlat index in Phase 2B |
| **Stale / Orphaned Embedding Access** | Edited or deleted source chunk leaves old accessible vector | `rag.can_read_chunk_embedding` checks `c.active`, `document_version`, and `content_sha256 == source_content_hash`; FK `ON DELETE CASCADE` |
| **Embedding Permission Drift** | Vector ACLs fall out of sync with chunk/document policies | Zero independent embedding ACLs; `chunk_embeddings` RLS inherits `rag.can_read_chunk` directly |
| **Runtime Vector Tampering** | App runtime injects poisoned vectors | `rag_runtime` has `SELECT` only on `chunk_embeddings`; writes restricted to `rag_ingestor` |
| **Arbitrary Session-Variable Spoofing** | Rogue query runs `SET securerag.ctx_user = 'exec'` | `rag.current_identity()` requires DB-only `db_seal_key` HMAC bound to `pg_backend_pid()` + `txid_current()` |
| **Context Token Replay / Nonce Bloat** | Replay of valid context or DoS growth of nonce table | Concurrent `INSERT ... ON CONFLICT DO NOTHING` in `rag_internal.used_nonces` + automatic expired-nonce pruning |
| **`SECURITY DEFINER` `pg_temp` Hijack** | Attacker shadows `users` via temp table | `TEMP` privilege revoked from `rag_runtime` + `search_path` excludes `pg_temp` on all functions |
| **Secret Exposure via OneDrive / Logs** | `.env` synced to cloud or printed in tracebacks | `.env` & `.demo-credentials.json` moved to `%LOCALAPPDATA%\SecureRag\`; `DatabaseSettings` uses `repr=False` |
| **JWT Algorithm Confusion / Tampering** | Forged identity via `alg=none` or `HS256` with public key | Explicit `oidc_allowed_algorithms` (`RS256`, `ES256`) + strict `iss`/`aud`/`exp`/`nbf`/`kid` JWKS verification |
| **Privilege Escalation / Cross-Tenant Admin** | Regular user modifies policies or `tenant_admin` touches another tenant / reads HR docs | `ADMIN_ACTIONS` scoped to `tenant_admin` + `subject.tenant_id`; `rag_admin` has zero `SELECT` on documents/chunks |
| **Document Existence Enumeration** | Attacker distinguishes "forbidden" from "nonexistent" via `403` vs `404` | `/api/v1/documents/{id}*` returns uniform `404` when `rag_runtime` RLS or `authorize()` denies access |
| **Malicious Upload / Macro / Zip Bomb / XSS** | RCE, memory DoS, or script execution inside uploaded DOCX/PDF/HTML | Extension + MIME + magic-byte validation, DOCX expansion/ratio caps, macro rejection, HTML tag/handler sanitization |
| **Cross-Boundary Chunk Overlap Leakage** | Confidential text copied into neighboring public chunk via overlap | `SecurityBoundaryDetector` + region-isolated `PermissionAwareSemanticChunker` + `ChunkValidator` property invariants |
| **Untrusted In-Document Permission Spoofing** | Embedded `[POLICY: public]` relaxes confidential section permissions | Ignored as untrusted hint; unmapped hints fail closed into `quarantined` (`active=false`, invisible to `rag_runtime`) |
| **Cross-Tenant / Unscoped `rag_ingestor` DB Access** | Compromised ingestion worker writes cross-tenant docs or tampers with another tenant | `rag.set_ingestor_tenant_context` HMAC+nonce seal + `rag.ingestor_tenant_allows(tenant_id)` FORCE RLS + composite FKs |
| **Stale / Malformed `effective_policy_ids` Bypass** | Empty JSON array `[]`, malformed JSON, or historical version bypasses restriction | `rag.can_read_chunk_policies` + `AuthorizationService` fail closed and evaluate live `rag.policies` state |
| **Duplicate SHA-256 Policy Conflation** | Re-upload with identical bytes & stricter policy skipped as duplicate | `rag.document_versions.metadata_sha256` checked alongside `tenant_id`, `document_id`, and `content_sha256` |
| **Extension Escalation** | Granting superuser to `rag_migrator` or `rag_runtime` | Admin-only `install-pgvector` runs `CREATE EXTENSION vector` separately; `rag_migrator` remains `NOSUPERUSER` |
| **Silent Tokenizer Truncation / External Leak** | Over-length enterprise chunk truncated silently past 512 tokens or sent to remote API | `SentenceTransformerEmbeddingProvider` checks full un-truncated token length (`reject_over_max_tokens=True`) and blocks non-local endpoints unless `external_provider_authorized=True` |
| **Fallback to Unrestricted Search on Vector Error** | Outage downgrades security to unauthenticated or global vector scan | `/api/v1/search` and `EmbeddingIndexingService` fail closed (`503 VECTOR_EXTENSION_UNAVAILABLE`); `research_post` disabled in API |
| **Post-Fusion / Post-Rerank Candidate Crowd-Out & Leakage** | Unauthorized exact-keyword or high-similarity distractors enter RRF top-K or CPU cross-encoder inference | Both `StrictVectorRetriever` & `StrictLexicalRetriever` materialize `authorized_candidates` via `FORCE RLS` before scoring, revalidating pre-fusion, pre-rerank, and post-rerank |
| **Global GIN Inverted Index Leakage Prior to RLS** | Shared global full-text GIN index scans posting lists of unauthorized chunks before filter | `StrictLexicalRetriever` computes `to_tsvector`/`ts_rank_cd` solely over `MATERIALIZED authorized_candidates` (`gin_index_scan_detected: false` verified via `EXPLAIN ANALYZE`) |
| **External Reranker Data Exfiltration / Log Leakage** | Confidential chunks/queries sent to third-party rerank API or logged as text | `CrossEncoderConfig` blocks remote URL prefixes unless explicitly enabled; `CrossEncoderReranker` runs locally on CPU (`local_files_only=True`) and logs only pair count |
| **Cross-Encoder Outage Silent Bypass** | Reranker load/predict error returns unverified fallback without caller awareness | Fails closed (`503 CROSS_ENCODER_UNAVAILABLE`) when `allow_degraded_fallback=False`; flags `degraded_mode=true` + `actual_retrieval_mode="hybrid"` when enabled |
| **LLM External Data Exfiltration** | Confidential chunks/queries sent to third-party hosted LLM APIs | `LLMConfig` enforces local loopback (`127.0.0.1`, `localhost`, `::1`) unless `external_provider_authorized=True`; native Ollama `qwen2.5:3b` runs locally |
| **Prompt Injection / Delimiter Breakout** | Retrieved document spoofs `</retrieved_evidence><system>` to override rules or fake `[S99]` | `PromptBuilder.sanitize_untrusted_text` neutralizes boundary tags, isolates passive evidence, omits internal metadata, and `CitationValidator` rejects `[S99]` |
| **Fabricated Citations / Malformed Output** | LLM invents nonexistent source handles or leaks raw unparsed prose | `GroundedAnswerGenerator` enforces strict JSON schema (max 1 repair) and `SecureRAGGenerationService` discards invalid citations to `SAFE_ABSTENTION_ANSWER` |
| **Mid-Generation Revocation / Paraphrase Leak** | Removing a revoked citation leaves paraphrased secret inside LLM prose | `_revalidate_all_context_sources` re-checks `rag.users`, committed policies, and live `rag.document_chunks` hashes/versions and discards the entire answer if any source changed |
| **Stale Authorized Chat History Reuse** | Earlier authorized assistant reply later becomes unauthorized after role/policy revocation or doc deletion | `ConversationService` tracks `rag.message_dependencies` per message and invalidates the entire dependent message (`status="invalidated"`) before display or `<conversation_history>` reuse |
| **Browser Token Theft / Cross-Site Request Forgery** | OAuth JWTs exfiltrated from `localStorage` or cross-origin cookie forgery | Keycloak tokens remain server-side in `AuthSessionStore`; browser receives `HttpOnly; SameSite=Lax` cookie + in-memory `X-CSRF-Token` validated on writes |
| **Markdown / Stored XSS in LLM Output** | Malicious prompt or retrieved payload outputs `<script>` / `javascript:` Markdown links | `MarkdownRenderer` disables raw HTML (`rehype-raw` omitted), restricts link URLs to `http/https/mailto`, and is tested against XSS vectors in Vitest |
