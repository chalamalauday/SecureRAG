# SecureRAG Architecture

## Architectural Style

SecureRAG is structured as a **modular monolith** with strict logical boundaries between identity, authorization, database enforcement, ingestion, embedding storage, retrieval, generation, auditing, and offline research evaluation.

---

## Implemented Modules (Phases 1, 2A, 2B)

| Module | Path | Responsibility |
| :--- | :--- | :--- |
| Core Config | [config.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/core/config.py) | Canonical repo paths, deterministic seed/timestamp config, UTC parsing |
| Reference Authorization | [reference_evaluator.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/authorization/reference_evaluator.py) | Fail-closed RBAC + ABAC + ACL + expiration evaluation |
| Baseline Retrieval | [baseline.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/retrieval/baseline.py) | In-memory 9-mode research baseline with scorer-boundary tracking |
| Database Config & Session | [config.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/database/config.py), [session.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/database/session.py) | Non-OneDrive `.env` resolution (`SECURERAG_ENV_FILE`), `repr=False` secrets, HMAC signer, pooled `RuntimeDatabaseBroker` |
| DB Bootstrap & Seeder | [bootstrap.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/database/bootstrap.py), [seed.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/database/seed.py), [verify_phase2a.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/database/verify_phase2a.py) | Role setup, admin-scoped `install-pgvector`, idempotent v1 seeding, live matrix check |
| SQLAlchemy 2.x Models | [backend/app/models/](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/models/__init__.py) | 20 relational tables + `ChunkEmbedding` (`Vector(384)`) in `rag` schema |
| Alembic Migrations | [001_phase2a_relational_rls.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/migrations/versions/001_phase2a_relational_rls.py), [002_phase2b_pgvector.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/migrations/versions/002_phase2b_pgvector.py), [003_phase4_ingestion.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/migrations/versions/003_phase4_ingestion.py), [003b_phase4_security_hardening.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/migrations/versions/003b_phase4_security_hardening.py), [004_reconcile_phase2b_phase4.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/migrations/versions/004_reconcile_phase2b_phase4.py) | Phase 2A relational+RLS (live), Phase 2B `pgvector` (pending Admin UAC), Phase 4 + hardening (live), and merge reconciliation `004` (offline SQL verified; live awaits Phase 2B) |
| Phase 2B Embeddings | [synthetic.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/embeddings/synthetic.py), [embeddings.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/repositories/embeddings.py) | Deterministic 384-dim test vectors + `ChunkEmbeddingRepository` (isolated; not imported by Phase 3 API) |
| Phase 3 App Core | [settings.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/core/settings.py), [logging.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/core/logging.py), [exceptions.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/core/exceptions.py) | Settings, correlation IDs, redacted JSON logging, error handlers |
| Phase 3 AuthN & Identity | [oidc.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/auth/oidc.py), [identity.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/auth/identity.py) | OIDC Discovery, JWKS caching/rotation, `PyJWT` checks, DB identity resolution |
| Phase 3 AuthZ, Admin, Audit | [engine.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/authorization/engine.py), [policies/service.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/policies/service.py), [audit/service.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/audit/service.py) | Centralized `authorize()`, tenant-scoped admin CRUD/versioning, audit logs |
| Phase 3 FastAPI REST API | [main.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/main.py), [api/router.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/api/router.py), [schemas/](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/schemas/__init__.py) | Versioned endpoints (`/health/*`, `/api/v1/me*`, `/api/v1/documents*`, `/api/v1/admin/*`, `/api/v1/ingestion/*`) |
| Phase 4 Ingestion & Parsers | [validator.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/ingestion/validator.py), [parsers.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/ingestion/parsers.py), [security_boundary.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/ingestion/security_boundary.py), [ingestion/service.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/ingestion/service.py) | Upload validation, 5-format parsing, `SecurityBoundaryDetector`, lifecycle jobs, `rag_ingestor` persistence |
| Phase 4 Chunking & Baselines | [chunking/permission_aware.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/chunking/permission_aware.py), [neural_semantic.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/chunking/neural_semantic.py), [chunking/strategies.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/chunking/strategies.py) | `PermissionAwareSemanticChunker`, `StructureLexicalSplitter`, Phase 5 `NeuralSemanticSplitter` (disjoint boundary windows), `ChunkValidator`, isolated research baselines |
| Phase 5 Embeddings & Strict Retrieval | [embeddings/provider.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/embeddings/provider.py), [embeddings/service.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/embeddings/service.py), [strict_retriever.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/retrieval/strict_retriever.py), [api/search.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/api/search.py) | `SentenceTransformerEmbeddingProvider` (`BAAI/bge-small-en-v1.5` commit `5c38ec7c405ec4b44b94cc5a9bb96e735b38267a`, token-limit guard, L2 checks), `EmbeddingIndexingService`, `StrictVectorRetriever` (`MATERIALIZED` CTE + observed `RetrievalSecurityTrace`), `POST /api/v1/search` |

---

## Phase 3 Authenticated Request Lifecycle

```mermaid
flowchart LR
    Client["Client (Bearer JWT)"] --> FastAPI["FastAPI + Correlation ID Middleware"]
    FastAPI --> JWT["JWTValidator (OIDC Discovery + Cached JWKS RS256/ES256)"]
    JWT --> IdRes["IdentityResolutionService (rag_admin -> rag.users, roles, attributes)"]
    IdRes --> AuthZ["AuthorizationService.authorize (RBAC/ABAC/ACL + Deny Precedence)"]
    AuthZ -->|"/api/v1/documents*"| RuntimeDB["RuntimeDatabaseBroker (rag_runtime + HMAC set_trusted_context + FORCE RLS)"]
    AuthZ -->|"/api/v1/admin/*"| AdminDB["AdminDatabaseBroker (rag_admin -> policies/users/audit_logs)"]
    IdRes & AuthZ & RuntimeDB & AdminDB --> Audit["AuditService (rag.audit_logs redacted)"]
```

---

## Updated Database ER Diagram (Phase 2A + Phase 2B)

```mermaid
erDiagram
    TENANTS ||--o{ DEPARTMENTS : owns
    TENANTS ||--o{ USERS : scopes
    TENANTS ||--o{ ROLES : scopes
    TENANTS ||--o{ POLICIES : scopes
    DEPARTMENTS ||--o{ USERS : assigns
    DEPARTMENTS ||--o{ POLICIES : restricts
    DEPARTMENTS ||--o{ DOCUMENTS : organizes
    USERS ||--o{ USER_ROLES : holds
    ROLES ||--o{ USER_ROLES : granted_to
    USERS ||--o{ USER_ATTRIBUTES : carries
    POLICIES ||--o{ POLICY_VERSIONS : tracks
    POLICIES ||--o{ POLICY_ROLE_GRANTS : grants_denies
    ROLES ||--o{ POLICY_ROLE_GRANTS : target
    POLICIES ||--o{ POLICY_USER_GRANTS : grants_denies
    USERS ||--o{ POLICY_USER_GRANTS : target
    POLICIES ||--o{ DOCUMENTS : source_policy
    DOCUMENTS ||--o{ DOCUMENT_VERSIONS : versions
    DOCUMENTS ||--o{ DOCUMENT_SECTIONS : partitions
    DOCUMENT_VERSIONS ||--o{ DOCUMENT_CHUNKS : contains
    DOCUMENT_SECTIONS ||--o{ DOCUMENT_CHUNKS : groups
    POLICIES ||--o{ DOCUMENT_CHUNKS : chunk_policy
    DOCUMENT_CHUNKS ||--o{ CHUNK_EMBEDDINGS : embeds
    DOCUMENT_VERSIONS ||--o{ CHUNK_EMBEDDINGS : pins_version
    USERS ||--o{ CONVERSATIONS : owns
    CONVERSATIONS ||--o{ MESSAGES : contains
```

---

## Embedding Table & Multi-Model Dimension Upgrade Strategy

`rag.chunk_embeddings` stores:
- `id` (`UUID` PK), `tenant_id`, `chunk_id`, `document_id`, `document_version`, `document_version_id`
- `source_content_hash` (`SHA-256` 64-hex), `embedding_model`, `embedding_model_revision`
- `embedding` (`public.vector(384)` for initial `BAAI/bge-small-en-v1.5`), `is_valid`, `invalidated_at`, `created_at`, `updated_at`
- `uq_chunk_embeddings_versioned_identity` on `(tenant_id, chunk_id, document_version, source_content_hash, embedding_model, embedding_model_revision)` plus partial unique index `uq_chunk_embeddings_active_per_model` (`WHERE is_valid = true AND invalidated_at IS NULL`) and `CHECK (vector_dims(embedding) = 384)`.

**Embedding Regeneration on Content Update (Same Model):**
When a chunk's text or `document_version` changes without changing `embedding_model`/`embedding_model_revision`, `ChunkEmbeddingRepository.regenerate_embedding(...)` atomically invalidates the prior active row (`is_valid = false`, `invalidated_at = now()`) and inserts the new versioned row. Prior stale rows are immediately hidden from direct SQL queries by PostgreSQL RLS (`rag.can_read_chunk_embedding` enforces `c.document_version = p_doc_version AND c.content_sha256 = p_source_hash`).

**Supporting Future Models with Different Dimensions:**
1. *Same-dimension upgrade (384-dim):* Insert rows under a new `(embedding_model, embedding_model_revision)` alongside existing rows, validate, switch active queries, and invalidate old revisions via `invalidate_embeddings(...)`.
2. *Different-dimension upgrade (e.g., 768-dim or 1024-dim):* Keep `rag.chunk_embeddings` strongly typed at `vector(384)` for strict compile/DB dimension guarantees on `bge-small-en-v1.5`, and introduce a versioned companion table (e.g., `rag.chunk_embeddings_768` or a dimension-specific migration `003_*`) inheriting the exact same `rag.can_read_chunk_embedding(...)` RLS predicate—avoiding un-typed `vector` columns that lose static dimension enforcement.

---

## Updated Role Privilege Matrix

| Role | Login | Inherit | BypassRLS / Super | Permitted Tables & Functions (Phases 2A + 2B) |
| :--- | :---: | :---: | :---: | :--- |
| `rag_owner` | No | No | No | Owns `rag` & `rag_internal` schemas, tables, and functions; read-only owner RLS policies on `documents` and `document_chunks` for `SECURITY DEFINER` helpers |
| `rag_migrator` | Yes | Yes | No | Runs Alembic DDL via `SET LOCAL ROLE rag_owner`; never superuser; cannot install untrusted extensions |
| `rag_ingestor` | Yes | No | No | Sealed per-tenant via `rag.set_ingestor_tenant_context` + `rag.ingestor_tenant_allows(tenant_id)` FORCE RLS; `SELECT` (`tenants`, `departments`, `policies`, `document_chunks`); `SELECT, INSERT, UPDATE` (`documents`, `document_versions`, `document_sections`, `document_chunks`, `ingestion_jobs`); `INSERT` (`audit_logs`); **zero access to `users`, `roles`, `policy_*_grants`, or cross-tenant writes** |
| `rag_runtime` | Yes | No | No | `SELECT` (`documents`, `document_versions`, `document_sections`, `document_chunks`, `chunk_embeddings` via `FORCE RLS`); `SELECT, INSERT` (`conversations`, `messages`, `audit_logs` via `FORCE RLS`); `EXECUTE` (`set_trusted_context`, `can_read_*`, `is_current_user`); **zero write access to policies/users** |
| `rag_admin` | Yes | No | No | `SELECT, INSERT, UPDATE` (`users`, `roles`, `user_roles`, `user_attributes`, `policies`, `policy_versions`, `policy_role_grants`, `policy_user_grants`); `DELETE` (`user_roles`, `user_attributes`, `policy_*_grants`); `SELECT, INSERT` (`audit_logs`); **zero access to business `documents`/`chunks`/`conversations`/`rag_internal`** |
| `rag_reader` | No (group) | No | No | `SELECT` (`document_chunks`, `chunk_embeddings` via `session_user` `FORCE RLS`); `EXECUTE` (`can_read_chunk`, `can_read_chunk_embedding`) |

---

## Implemented Strict Retrieval Pipeline (Live-Verified on PostgreSQL 19.0 + `pgvector 1.0.0`)

```text
Authenticated Identity (OIDC/JWT)
  → Trusted Transaction Context (rag.set_trusted_context)
  → Materialize Authorized Candidate Set (rag.document_chunks + rag.chunk_embeddings via FORCE RLS + defensive policy predicates)
  → Exact Cosine Similarity Scoring over Materialized Authorized Subset ONLY
  → Committed Policy Refresh + Post-Fetch AuthorizationService.authorize(...) Parity Revalidation & Observed RetrievalSecurityTrace
  → Authorized Retrieval Results (HTTP 503 VECTOR_EXTENSION_UNAVAILABLE when pgvector absent)
```

See [EMBEDDING_ARCHITECTURE.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/EMBEDDING_ARCHITECTURE.md) and [phase5b_pg_explain_analyze.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase5b_pg_explain_analyze.json) for verified `BAAI/bge-small-en-v1.5` inference metrics, live `EXPLAIN ANALYZE` plan output, and dimension-evolution design. No shared HNSW or IVFFlat indexes are created.

---

## Implemented Phase 6 Hybrid Retrieval & Reranking Pipeline (Live-Verified on PostgreSQL 19.0)

```text
Authenticated Identity (OIDC/JWT)
  → SharedAuthorizationContext (committed rag.policies tenant snapshot)
  ├── Dense Branch: StrictVectorRetriever (MATERIALIZED authorized_candidates + FORCE RLS + vector(384))
  └── Lexical Branch: StrictLexicalRetriever (MATERIALIZED authorized_candidates + FORCE RLS + ts_rank_cd)
  → Branch Authorization Revalidation (refreshed committed policies)
  → ReciprocalRankFusion (k = 60, tenant-checked, deduplicated, deterministic ties)
  → Pre-Rerank Authorization Revalidation (excludes newly revoked chunks before transformer inference)
  → CrossEncoderReranker (cross-encoder/ms-marco-MiniLM-L-6-v2, rev 233902d2, local CPU)
  → Final Post-Rerank Authorization Revalidation
  → Top-K Authorized Results + Observed Multi-Stage RetrievalSecurityTrace (POST /api/v1/search)
```

See [HYBRID_RETRIEVAL_ARCHITECTURE.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/HYBRID_RETRIEVAL_ARCHITECTURE.md), [RERANKING_ARCHITECTURE.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/RERANKING_ARCHITECTURE.md), and [phase6_lexical_explain_analyze.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase6_lexical_explain_analyze.json) for lexical SQL details, worked RRF calculation, CPU reranker telemetry, and no-global-GIN verification.

---

## Implemented Phase 7 Grounded Generation & Citation Validation Pipeline (Live-Verified with Native Windows Ollama `qwen2.5:3b`)

```text
Authenticated Identity (OIDC/JWT)
  → HybridRetrievalService (dense / lexical / hybrid / hybrid_rerank over MATERIALIZED authorized_candidates)
  → PermissionAwareContextBuilder (active user + committed policy refresh + live rag_runtime FORCE RLS re-fetch + hash/version check + whole-chunk token budget)
  → PromptBuilder (instruction hierarchy + XML delimiter neutralization + opaque S1..Sn handles; zero internal policy/chunk IDs)
  → OllamaLLMProvider (local 127.0.0.1:11434 qwen2.5:3b, temp=0.0, JSON schema + bounded 1-retry repair)
  → Post-Generation DB & Policy Revalidation (if ANY context source revoked/stale/deleted -> whole-answer discard & safe regeneration/abstention)
  → CitationValidator (identity + live authorization + lexical/numeric factual support scoring)
  → Grounded Answer or SAFE_ABSTENTION_ANSWER + GenerationSecurityTrace (POST /api/v1/ask)
```

See [LLM_INTEGRATION_ARCHITECTURE.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/LLM_INTEGRATION_ARCHITECTURE.md), [CONTEXT_SECURITY.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/CONTEXT_SECURITY.md), and [CITATION_VALIDATION.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/CITATION_VALIDATION.md) for hardware constraints, prompt isolation, and citation validation rules.

---

## Implemented Phase 8 Enterprise Auth, Conversation Security & React Frontend Architecture

```text
Browser (React 18 + Vite, zero localStorage tokens/chats)
  -> Same-Origin /api Proxy -> FastAPI Security Middleware (Headers + Size Limits + Rate Limits)
  -> Keycloak 26.8.2 OIDC PKCE (S256) BFF Session (HttpOnly cookie + X-CSRF-Token)
  -> ConversationService (rag.conversations / rag.messages / rag.message_dependencies under FORCE RLS)
       -> Revalidate historical MessageDependency provenance (chunk + version + sha256 + policy)
       -> Bounded sanitized <conversation_history> (6 turns / 800 tokens; invalidated turns excluded)
       -> HybridRetrievalService -> ContextBuilder -> Prompt v1.1 (top_k=3) -> Ollama qwen2.5:3b
       -> Pre-Persistence Response-Release Gate -> Persist + Return
```

See [FRONTEND_ARCHITECTURE.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/FRONTEND_ARCHITECTURE.md), [CONVERSATION_SECURITY.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/CONVERSATION_SECURITY.md), [PERMISSION_LIFECYCLE.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/PERMISSION_LIFECYCLE.md), and [KEYCLOAK_INTEGRATION.md](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/KEYCLOAK_INTEGRATION.md).
