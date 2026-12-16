# SecureRAG User Guide

## 1. Signing In

- Click **Sign in with Keycloak SSO** on `/login` for standard Enterprise OIDC login.
- In development/demonstration environments (`ENABLE_DEMO_AUTH=true`), choose an **Authorized Demo Profile** card to test different enterprise roles through genuine Keycloak sessions.

## 2. Using the AI Assistant (`/chat`)

- **Start / Manage Conversations:** Click **New chat** in the left rail, search past conversations, rename or archive threads, or delete threads you own. All conversations are private to your authenticated user ID and enforced by PostgreSQL `FORCE RLS` (even administrators cannot read them).
- **Keyboard Shortcuts:** Press `Enter` to send your question; press `Shift+Enter` for a multiline query. Use **Stop** while generation is running to cancel via `AbortController`.
- **Advanced Retrieval Settings:** Click the sliders icon next to the composer to switch between `hybrid_rerank`, `hybrid`, `dense`, and `lexical`, adjust `top_k` (`3`, `5`, `8`), or toggle bounded conversation memory (`6` turns / `800` tokens).
- **Verifying Citations:** Click any validated citation button (`S1 document-id · v1`) beneath an answer to open the **Source Provenance Verification** drawer, which performs a live permission recheck before rendering the authorized excerpt.
- **Revoked Historical Responses:** If your access to a referenced document is later revoked or updated, reopening that thread automatically hides the affected assistant answer with an explanatory banner and excludes it from future LLM memory.

## 3. Knowledge Base & Profile

- **Knowledge Base (`/knowledge`):** Search authorized documents, filter by department or document type, and preview permitted sections and chunks.
- **Identity & Session (`/profile`):** View your verified user ID, tenant, department, clearance level, roles, and elevated actions, toggle Light/Dark mode, or sign out cleanly.
