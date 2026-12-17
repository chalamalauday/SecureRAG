# SecureRAG — Permission-Aware Retrieval-Augmented Generation

**Academic Project Title:** *Granularity and Timing in Permission-Aware Retrieval-Augmented Generation*

SecureRAG is a production-oriented, research-backed Retrieval-Augmented Generation system enforcing fine-grained authorization (document, section, chunk) and authorization-first retrieval across multi-tenant enterprise knowledge bases.

---

## Current Status

SecureRAG includes PostgreSQL row-level security, permission-aware ingestion, strict and hybrid retrieval, reranking, local LLM generation, citation validation, Keycloak authentication, and an enterprise React interface.

Architecture and operating guidance:
- [ARCHITECTURE.md](ARCHITECTURE.md)
- [EMBEDDING_ARCHITECTURE.md](EMBEDDING_ARCHITECTURE.md)
- [HYBRID_RETRIEVAL_ARCHITECTURE.md](HYBRID_RETRIEVAL_ARCHITECTURE.md)
- [LLM_INTEGRATION_ARCHITECTURE.md](LLM_INTEGRATION_ARCHITECTURE.md)
- [DEMONSTRATION_GUIDE.md](DEMONSTRATION_GUIDE.md)

---

## Windows Setup & Execution Commands (PowerShell, No Docker)

### 1. Secret Management Outside OneDrive
`.env` and `.demo-credentials.json` live outside OneDrive at `%LOCALAPPDATA%\SecureRag\` (override with `$env:SECURERAG_ENV_FILE`).

### 2. Provision Database Roles & Run the API Server (No `pgvector` Required)
```powershell
Set-Location "C:\Users\Uday Chalamala\OneDrive\Desktop\SecureRag"
$env:PYTHONPATH = "."

# Ensure separated policy/identity admin role (idempotent)
python -m backend.app.database.bootstrap ensure-policy-admin --include-test-db

# Start FastAPI backend on loopback
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Inspect OpenAPI docs at `http://127.0.0.1:8000/docs`, liveness at `GET /health/live`, and readiness (including `vector_available: false` until Phase 2B installs `pgvector`) at `GET /health/ready`.

### 3. Native Windows Keycloak Setup (Optional Live IdP Verification)
`jdk-23` is available on Windows. Download the official Keycloak ZIP distribution (matching the `securerag` realm config without Docker), import [configs/keycloak/securerag-realm.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/configs/keycloak/securerag-realm.json), and start Keycloak on `http://127.0.0.1:8080`:
```powershell
# Example once Keycloak ZIP is extracted (with realm import flag)
.\bin\kc.bat start-dev --http-port 8080 --import-realm

# Verify a live Keycloak access token against SecureRAG PostgreSQL
python -m scripts.verify_keycloak_oidc --token "<ACCESS_TOKEN>"
```

### 4. Execute Tests & Research Experiments
```powershell
$env:SECURERAG_TARGET_DB = "securerag"; python -m alembic upgrade 003_phase4_ingestion
$env:SECURERAG_TARGET_DB = "securerag_test"; python -m alembic upgrade 003_phase4_ingestion
Remove-Item Env:SECURERAG_TARGET_DB

python -m pytest backend/tests -v
python -m pytest backend/tests_db/test_phase2a_rls.py backend/tests_db/test_phase2a_security_followups.py backend/tests_db/test_phase3_api_integration.py backend/tests_db/test_phase4_ingestion_live.py backend/tests_db/test_phase5_strict_search_live.py -v
python -m scripts.verify_bge_model
python -m research.experiments.run_phase4_chunking_experiment
python -m research.experiments.run_phase5_semantic_chunking_experiment
python -m research.experiments.run_phase6_hybrid_eval --mode all
python -m research.experiments.run_phase7_generation_eval
```

### 5. Optional Native `pgvector v1.0.0` Installation (Run as Administrator)
Official `pgvector v1.0.0` (commit `5ffa949c3f286ec8fe3b37ec4c17dd24d2522afc`) is cloned to `%LOCALAPPDATA%\SecureRag\build\pgvector`. Open **PowerShell as Administrator**:
```powershell
powershell -NoProfile -File "C:\Users\Uday Chalamala\OneDrive\Desktop\SecureRag\scripts\install_pgvector_windows.ps1"
```
Then in normal PowerShell:
```powershell
python -m backend.app.database.bootstrap install-pgvector --include-test-db
$env:SECURERAG_TARGET_DB = "securerag"; python -m alembic upgrade head
$env:SECURERAG_TARGET_DB = "securerag_test"; python -m alembic upgrade head
Remove-Item Env:SECURERAG_TARGET_DB
python -m pytest backend/tests_db -v
```

## Enterprise Application Quickstart (Native Windows)

```powershell
# 1. Local Ollama (127.0.0.1:11434) & Keycloak 26.8.2 (127.0.0.1:8080)
$env:OLLAMA_HOST='127.0.0.1:11434'; ollama serve
powershell -NoProfile -File "scripts\start_keycloak_windows.ps1"

# 2. FastAPI API + BFF Auth Server (127.0.0.1:8000)
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# 3. Vite React TypeScript Frontend (127.0.0.1:5173)
npm --prefix frontend run dev
```

See [DEMONSTRATION_GUIDE.md](DEMONSTRATION_GUIDE.md), [USER_GUIDE.md](USER_GUIDE.md), and [ADMIN_GUIDE.md](ADMIN_GUIDE.md).
