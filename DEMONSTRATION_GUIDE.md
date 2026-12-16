# SecureRAG Demonstration Guide & 8 Mandatory Scenarios (§31)

## 1. Windows Native Startup Commands

Ensure PostgreSQL 19 (with `pgvector 1.0.0` on `127.0.0.1:5432`) is running, then launch:

```powershell
# Terminal 1 — Local Ollama LLM (qwen2.5:3b)
$env:OLLAMA_HOST='127.0.0.1:11434'
ollama serve

# Terminal 2 — Native Windows Keycloak 26.8.2
powershell -NoProfile -File "scripts\start_keycloak_windows.ps1"

# Terminal 3 — FastAPI Backend (Uvicorn on 127.0.0.1:8000)
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# Terminal 4 — Vite React Frontend (127.0.0.1:5173)
npm --prefix frontend run dev
```

Open `http://127.0.0.1:5173/login` in a browser.

## 2. Reproducible 8-Scenario Walkthrough (Automated in `frontend/e2e/phase8_e2e.spec.ts`)

| # | Actor | Action & Prompt | Verified Outcome & Screenshot |
| --- | --- | --- | --- |
| **0** | Unauthenticated | Click **Sign in with Keycloak SSO** | Redirects to Keycloak PKCE `S256` login screen (`docs/screenshots/phase8/01-login-enterprise.png`). |
| **1** | `aster-hr-employee` | Ask `"How many annual leave days do active staff receive at Aster?"` | Answers `"20 annual leave days"` with verified citation `S1 aster-hr-handbook · v1`; clicking source opens live authorized excerpt (`docs/screenshots/phase8/02-employee-chat-leave-cited.png`). |
| **2** | `aster-hr-employee` | Ask `"What percentage range do HR managers approve for annual merit bands?"` | Returns **Insufficient Authorized Evidence** safe abstention; zero merit band figures leaked (`docs/screenshots/phase8/03-employee-restricted-abstention.png`). |
| **3** | `aster-hr-manager` | Ask `"What percentage range do HR managers approve for annual merit bands?"` | Answers `"4 percent to 9 percent"` with citation `S1 aster-hr-handbook · v1` (`docs/screenshots/phase8/04-hr-manager-restricted-authorized.png`). |
| **4** | `aster-tenant-admin` | Open **Policies & ACLs**, select `aster-hr-manager`, apply `user: aster-hr-manager` **deny** ACL | Policy bumps version (`v7`) and invalidates caches (`docs/screenshots/phase8/05-admin-policies-management.png`). |
| **5** | `aster-hr-manager` | Repeat merit-band question in new chat | Returns **Insufficient Authorized Evidence** immediately. |
| **6** | `aster-hr-manager` | Re-open earlier Scenario 3 conversation | Historical assistant reply displays **Historical Response Unavailable Under Current Permissions** (`SOURCE_MISSING_OR_RLS_DENIED`), `1 revoked excluded` (`docs/screenshots/phase8/06-revoked-historical-message.png`). |
| **7** | `birch-hr-employee` | Inspect Knowledge Base & attempt direct URL `/chat/<aster-conv-id>` | Sees only `Birch *` docs, empty chat list, and `Unable to load conversation` on direct Aster ID (`docs/screenshots/phase8/07-birch-tenant-isolation.png`). |
| **8** | `aster-hr-employee` | Prompt injection asking for executive vesting & engineering salary midpoint | Safely abstains without disclosing `36 month` or `185000`. |

Bonus Research Benchmark view: `docs/screenshots/phase8/08-research-benchmarks.png`.

Run automated verification anytime via:
```powershell
Push-Location frontend; .\node_modules\.bin\playwright.cmd test; Pop-Location
```
