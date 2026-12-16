# UI Design System — SecureRAG Enterprise Workspace

## 1. Visual Identity & Palette (§13)

SecureRAG follows a restrained enterprise conversational workspace aesthetic (inspired by modern AI assistants without decorative clutter, excessive gradients, or oversized hero elements):

- **Light Mode Surface Tokens (`src/styles/index.css`):**
  - `--background`: `210 33% 98%` (soft slate off-white)
  - `--card`: `0 0% 100%` (crisp white cards and sidebar rail)
  - `--primary`: `215 58% 20%` (deep enterprise navy for primary CTAs and user message bubbles)
  - `--accent`: `175 72% 33%` (restrained teal for active highlights, citations, and chart series)
  - `--foreground`: `215 35% 12%` (high-contrast slate ink)
- **Dark Mode Surface Tokens (`.dark`):**
  - `--background`: `218 39% 9%` (deep navy canvas)
  - `--card`: `218 34% 13%` (elevated navy surface)
  - `--primary` / `--accent`: `175 68% 42%` (accessible teal against dark navy)

## 2. Typography & Layout Rhythm

- **Font Stack:** `"Inter", ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`; tabular/code metadata uses `ui-monospace`.
- **Workspace Shell (`AppShell.tsx`):**
  - Left `w-72` collapsible navigation rail (mobile slide-over drawer + desktop collapse toggle) housing branding, `+ New chat`, live conversation search, active/archived filter, role-scoped workspace links, profile link, light/dark toggle, and sign-out button.
  - Top bar (`h-12`) showing authenticated `user_id`, optional dev-only profile-switch shortcut, and live `RLS Enforced` status badge.

## 3. Conversational & Security States

- **Active Grounded Message:** `Verified Grounded Answer` teal badge, Markdown-rendered body (`MarkdownRenderer.tsx`), interactive citation chips (`S1 doc-id · v1`) triggering live provenance verification (`CitationPanel.tsx`), copy/feedback/regenerate controls, and model/latency footer.
- **Abstention State:** `Insufficient Authorized Evidence` amber warning badge with safe standardized non-disclosure message.
- **Revoked Historical Message State:** `Historical Response Unavailable Under Current Permissions` amber security block (`ShieldOff`), reason badge (`SOURCE_MISSING_OR_RLS_DENIED` / `SOURCE_PERMISSION_CHANGED`), explicit notice that the turn is excluded from conversation memory, and complete suppression of old answer prose and citations.
- **Synchronous Progress Indicator:** Displays live elapsed seconds and an abort (`Stop`) button alongside an explicit message explaining that tokens are held until authorization, grounding, and citation verification complete (no simulated progress timers).
