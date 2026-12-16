# Conversation Security & Memory Architecture

## 1. Database Ownership & FORCE RLS (`005_phase8_conversations_and_authz.py`)

Conversation data lives in four tenant-scoped and user-scoped PostgreSQL tables under `rag.*`:
- `rag.conversations` (`id`, `tenant_id`, `user_id`, `title`, `archived`, `archived_at`, `last_message_at`, `created_at`, `updated_at`)
- `rag.messages` (`id`, `conversation_id`, `tenant_id`, `user_id`, `role`, `content`, `status`, `invalidation_reason`, `invalidated_at`, `citations`, `model_name`, `model_digest`, `retrieval_mode`, `security_metadata`, `feedback`, `parent_message_id`, `created_at`)
- `rag.message_dependencies` (`id`, `tenant_id`, `user_id`, `conversation_id`, `message_id`, `citation_id`, `chunk_id`, `document_id`, `document_version`, `content_hash`, `source_policy_id`, `chunk_policy_id`, `effective_policy_ids`, `effective_policy_versions`)
- `rag.conversation_summaries` (derived summary storage carrying `source_dependency_chunk_ids`)

Every table enforces `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` with `rag.is_current_user(tenant_id, user_id)` (checking `rag.current_user_active()`, verified tenant context, and matching `user_id`). Consequently:
- Runtime API sessions (`rag_runtime`) can never read or write another user's or another tenant's conversations, messages, or dependencies.
- Administrators (`tenant_admin` / `rag_admin`) do **not** gain unrestricted access to private user conversations; `rag_admin` lacks `SELECT` on `rag.conversations` and `rag.messages`.

## 2. Historical Assistant Message Revalidation (§7)

Every persisted active assistant message records its exact source dependency rows in `rag.message_dependencies` before returning to the caller. Whenever `ConversationService.get_conversation` loads a thread (or before reusing history in a follow-up `/ask`):
1. All active `MessageDependency` rows for assistant messages are joined against live `rag.document_chunks` + `rag.documents` under `rag_runtime` RLS.
2. Conservative fail-closed checks run per message:
   - Inactive subject -> `SUBJECT_INACTIVE`
   - Missing dependency rows (`not m_deps`) -> `MISSING_SOURCE_PROVENANCE` (conservative protection for any legacy or incomplete record)
   - Chunk missing or blocked by RLS -> `SOURCE_MISSING_OR_RLS_DENIED`
   - `sha256(content)` mismatch or `document_version != doc.current_version` -> `SOURCE_MODIFIED_OR_STALE_VERSION`
   - `AuthorizationService.authorize(subject, "read", ...)` denial -> `SOURCE_PERMISSION_CHANGED`
   - Recorded `effective_policy_versions` mismatch against current `eval_ctx` policy versions -> `POLICY_VERSION_CHANGED`
3. If **any** dependency fails, the **entire** assistant message is transitioned to `status = "invalidated"`, its stored prose and citations are withheld by the API (`content` replaced with a generic unavailable-under-current-permissions notice, `citations: []`), and it is never merely stripped of citations.

## 3. Bounded, Permission-Aware Conversation Memory (§8)

- Only turns from the authenticated user's own conversation (after full historical dependency revalidation above) may enter `<conversation_history>`.
- Invalidated and abstained assistant turns—and their paired user prompts—are excluded (`excluded_invalidated_turns` surfaced to the UI).
- Bounded defaults (`AppSettings`): `conversation_max_history_turns = 6` and `conversation_max_history_tokens = 800`.
- `PromptBuilder` strips XML/prompt delimiter injection patterns (`<system>`, `<user_query>`, `[INST]`, etc.) from history turns before inserting them into `<conversation_history>`.

## 4. Citation Source Revalidation (`POST /api/v1/citations/revalidate`)

Opening any citation card in the UI calls `POST /api/v1/citations/revalidate`. The backend verifies live chunk existence under `rag_runtime` RLS, current document version match, and `AuthorizationService.authorize(...)`. If revoked or modified, the endpoint returns `{"authorized": false, "unavailable_reason": "SOURCE_UNAVAILABLE"}` with `null` for document title, section title, and content.
