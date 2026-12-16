# Permission Lifecycle & Response-Release Consistency

## 1. Covered Lifecycle Transitions (§9)

| Event | Mechanism & Database Effect | Cache & History Effect | Verified Coverage |
| --- | --- | --- | --- |
| **Role assign/remove** | Updates `rag.user_roles` via `PolicyAdminService` | Clears tenant policy cache + query/retrieval caches; next conversation open revalidates `MessageDependency` | `test_phase8_conversations_and_keycloak_live.py`, `test_phase3_api_integration.py` |
| **Department / Clearance change** | Updates `rag.users.department_id` / `clearance` (`PATCH /api/v1/admin/users/{id}`) | Clears tenant caches; ABAC & clearance checks evaluate updated attributes immediately | `test_phase8_conversations_and_keycloak_live.py` |
| **ACL grants & explicit deny** | Inserts/deletes `rag.policy_role_grants` / `rag.policy_user_grants` and increments `policy.version` | Clears tenant caches; explicit deny overrides allow across retrieval & historical message revalidation | Playwright Scenario 4–6, `test_phase8_conversations_and_keycloak_live.py` |
| **Policy update / revocation** | Updates rule or sets `active = false`, increments `policy.version` | `POLICY_VERSION_CHANGED` / `SOURCE_PERMISSION_CHANGED` invalidates prior chat responses | `test_phase8_conversations_and_keycloak_live.py` |
| **User deactivation** | Sets `rag.users.active = false` | `IdentityResolutionService` & OIDC `get_current_subject` reject subsequent requests (`403`); DB `rag.current_user_active()` fails RLS | `test_phase8_conversations_and_keycloak_live.py` (`test_04`) |
| **Document reclassification** | Updates `rag.documents.source_policy_id` (`PATCH /api/v1/admin/documents/{id}`), syncs chunk policies | Clears embedding/chunk caches; re-evaluates read access on next query & history open | `test_phase8_conversations_and_keycloak_live.py` (`test_04`) |
| **Document deactivation / deletion** | Sets `rag.documents.active = false` & deactivates chunks/versions | Hides chunks/embeddings under RLS; invalidates dependent historical assistant messages | `test_phase8_conversations_and_keycloak_live.py`, `test_phase2b_pgvector.py` |
| **Document re-ingestion** | Creates `v(N+1)`, marks old `chunk_embeddings` stale/inactive (`vN`), increments `current_version` | Old `MessageDependency` fails `SOURCE_MODIFIED_OR_STALE_VERSION` when `dep.document_version != current_version` | `test_phase4_ingestion_live.py`, `test_phase2b_pgvector.py` |

## 2. Transaction Isolation, Snapshots & Remaining Race Windows

- **PostgreSQL `READ COMMITTED` Snapshots vs. Multi-Second LLM Latency:**
  - Authorization-first retrieval opens a `rag_runtime` transaction, verifies HMAC identity (`rag.set_trusted_context`), and retrieves only currently authorized chunks/embeddings.
  - Because local LLM generation (`qwen2.5:3b`) takes ~`5.5–10 s`, permissions could change *during* generation.
- **Pre-Persistence Response-Release Consistency Gate:**
  - After LLM generation and `CitationValidator` finish, `SecureRAGGenerationService` runs a **final fresh DB revalidation check** on the subject's `active` status and every `context_source` + cited chunk before returning `AskResponse`.
  - In `ConversationService.ask_in_conversation`, a second live verification pass (`_verify_dependencies_live`) runs **immediately before persisting `asst_msg` and `MessageDependency` rows**. If any source was revoked, reclassified, or version-bumped during LLM generation, the candidate answer is discarded (`discarded_generations += 1`) and persisted cleanly as a safe abstention (`Insufficient authorized evidence`) with zero leaked content.
- **Honest Guarantee Boundary:**
  - Once an authorized response has been serialized into an HTTP response and displayed on the user's screen during a valid transaction, retrospective revocation cannot un-render pixels already delivered to the browser tab until the user refreshes, opens the conversation again, or clicks a citation (which triggers live revalidation). We do not claim instantaneous browser-push revocation across idle open tabs.
