# Phase 2 — PostgreSQL and database-backed identity

## Objective
Move the synthetic authorization experiment from in-memory Python rules to an independent database boundary. Phase 1 is unchanged and remains runnable. Phase 2 introduces PostgreSQL 17 + pgvector and normalized tenant-aware authorization tables. Embedding values remain NULL until the ingestion/retrieval milestones.

## Windows setup (VS Code / PowerShell)
Prerequisites: Python 3.10+; Docker Desktop running Linux containers. Run from SecureRAG folder.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-db.txt
.\.venv\Scripts\python.exe -m securerag.db_setup init-env
docker compose up -d
docker compose ps
docker compose logs postgres
```

Wait until the service is healthy. The schema runs on first initialization of the named database volume; if initialization fails, inspect the logs rather than restarting blindly. Use a fresh dedicated project directory/database. Do not delete an existing volume or rerun seed on an existing database without understanding which data would be lost.

```powershell
.\.venv\Scripts\python.exe -m securerag.db_setup seed
.\.venv\Scripts\python.exe -m securerag.db_demo --user aster-finance-employee
.\.venv\Scripts\python.exe -m securerag.db_demo --user aster-finance-manager
.\.venv\Scripts\python.exe -m securerag.db_demo --user aster-inactive
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m unittest discover -s tests_db -v
```

Expected (according to Phase 1 oracle, not database execution in the authoring environment): 22 visible chunks for finance employee, 24 for finance manager, 0 for inactive user. The DB integration suite compares all 24 accounts against all 100 chunk labels (2,400 decisions). It also verifies role flags, direct chunk lookup, database permissions, session identity, RLS enforcement, revocations and tenant FK integrity. Tests temporarily change synthetic records and restore them. Do not run integration tests against a production or shared database.

To stop the container without deleting data:
```powershell
docker compose stop
```

To resume, use `docker compose up -d`; do not run init-env and seed a second time.

## Design choices
- Each fictional user has a unique PostgreSQL login with random generated password and membership of a least-privileged read-only group. `session_user` binds the authorization decision to the authenticating DB login even after SET ROLE. No user-supplied department/clearance or mutable app session GUC is trusted.
- `rag_owner` owns the schema, is NOLOGIN and has no RLS bypass. The bootstrap/seed PostgreSQL administrator is a separate privileged identity, never used by query code. `rag_reader` has select access to the chunks table only. Identity, document and grant tables are not directly exposed. FORCE RLS applies at the table.
- The restricted definer helper can read only the necessary policy metadata and returns a boolean; its search path is fixed, the inner helper is not exposed, and tenant-aware foreign keys ensure source/document/section/policy associations are consistent.
- Effective access = active user + matching tenant + active document and chunk + source policy + chunk policy; an explicit user or role deny overrides any allow; department and clearance conditions must also match.
- The separate policy version column is reserved for future cache invalidation. No distributed revocation guarantee or concurrency protocol yet.
- The service listens only on loopback (default 55432). The generated .env and .demo-credentials.json contain secrets: don't upload, commit, share or deploy them. Keep the project folder private; Windows ACLs are not enforced by the Unix-style file mode. The credentials file is a developer-only fixture that lets the developer impersonate fictional test users; it is not a production identity store. Seed is one-time and refuses overwrite. If seed fails after writing the credential file, inspect the transaction and database before trying again.
- Real OIDC/Keycloak API integration will use a deliberately designed trust boundary, not one privileged DB login with client-controlled identity settings. No web-facing authentication endpoint exists yet.
- The RLS policy enforces row visibility. It does not establish isolation of shared approximate vector index traversal or eliminate every timing/metadata side channel. No ANN index has been created. Authorization-first exact ranking over a materialized permitted subset is planned next.

## Tables
tenants → users/roles → user_roles
tenants → policies → policy_user_grants / policy_role_grants
tenants → documents → sections → chunks
Each document and chunk references an existing policy in the same tenant.

## Verification status
Phase 1 regression tests and Phase 2 setup-helper tests run locally. The authoring environment has no Docker or PostgreSQL server; live schema initialization and the ten integration tests are staged but not executed. Running the above commands against a real fresh database is the acceptance condition for Phase 2. This artifact is not a production security assessment.

Official reference: https://www.postgresql.org/docs/17/ddl-rowsecurity.html
Official reference: https://www.postgresql.org/docs/17/sql-createfunction.html
pgvector reference: https://github.com/pgvector/pgvector
