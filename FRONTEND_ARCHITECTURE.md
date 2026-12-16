# Frontend Architecture (`frontend/`)

## 1. Technology Stack & Pinned Structure

- **Core:** React 18.3, TypeScript 5.7 (strict mode), Vite 6.4, Tailwind CSS 3.4, shadcn/ui-style Radix UI primitives (`@radix-ui/react-dialog`, `@radix-ui/react-tabs`, `@radix-ui/react-slot`), Lucide Icons.
- **Routing & State:** React Router v7 (`BrowserRouter`), TanStack Query v5, React Hook Form + Zod.
- **Visualization & Rendering:** Recharts 2.15 (`isAnimationActive={false}` for crisp deterministic chart rendering), `react-markdown` + `remark-gfm` (strict URL scheme allowlist, zero `rehype-raw`).
- **Testing:** Vitest 3 + React Testing Library + jsdom (`src/tests/`), Playwright (`e2e/`).

## 2. Directory Organization (§29)

```text
frontend/
  e2e/
    phase8_e2e.spec.ts
  src/
    app/App.tsx
    components/
      chat/MarkdownRenderer.tsx
      citations/CitationPanel.tsx
      layout/AppShell.tsx
      ui/ (alert, badge, button, card, dialog, input, skeleton, tabs)
    features/
      admin/AdminDashboardPage.tsx
      audit/AuditLogsPage.tsx
      auth/ (AuthContext.tsx, LoginPage.tsx, AccessDeniedPage.tsx, ThemeProvider.tsx)
      conversations/ChatPage.tsx
      ingestion/IngestionPage.tsx
      knowledge/KnowledgeBasePage.tsx
      policies/PoliciesAdminPage.tsx
      profile/ProfilePage.tsx
      research/ResearchPage.tsx
      users/UsersAdminPage.tsx
    lib/utils.ts
    routes/ProtectedRoute.tsx
    services/api.ts
    styles/index.css
    tests/ (setup.ts, security-markdown.test.tsx, auth-and-session.test.tsx, chat-and-citations.test.tsx, roles-and-layout.test.tsx)
    types/api.ts
```

## 3. API Integration & Security Controls (§28)

- **BFF Session & CSRF (`frontend/src/services/api.ts`):**
  - Sends `credentials: "include"` on every `/api/*` request so `HttpOnly; SameSite=Lax` `securerag_session` cookie stays invisible to JavaScript.
  - Holds `csrf_token` in module memory only (`setCsrfToken`) and injects `X-CSRF-Token` automatically on `POST`, `PUT`, `PATCH`, and `DELETE`.
  - Never stores OAuth tokens, JWTs, or confidential chat payloads in `localStorage` or `sessionStorage` (only UI theme preference `"light" | "dark"` uses `localStorage`).
- **Session Refresh & Expiry:**
  - Single-flight deduplicated `401` retry against `POST /api/v1/auth/refresh`; on failure triggers `sessionExpiredHandler()` to wipe memory state, clear TanStack Query cache, and redirect to `/login` with an expiry notice.
- **Tenant & User Cache Isolation:**
  - All TanStack Query keys include `[..., user?.tenant_id, user?.user_id]` AND `AuthContext` calls `queryClient.clear()` on login, logout, session expiry, or identity change.
- **Array Normalization:** `fetchNormalizedList` normalizes top-level array endpoints (`/api/v1/admin/users`, `/roles`, `/policies`, `/departments`, `/documents`) uniformly to `{ items }`.
- **Same-Origin Dev Proxy:** `vite.config.ts` proxies `/api` and `/health` directly to `http://127.0.0.1:8000` (`changeOrigin: false`) so `HttpOnly` session cookies and OIDC redirects share `127.0.0.1:5173`.
