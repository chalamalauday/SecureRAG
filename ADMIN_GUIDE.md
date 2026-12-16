# SecureRAG Administrator & Ingestor Guide

## 1. Tenant Administration Overview (`/admin`)

Accessible strictly to users holding `tenant_admin` or `auditor` roles (verified server-side per request; scoped strictly to the actor's `tenant_id`):
- View active users, active policies, managed documents, ingestion/quarantine job counts, and recent sanitized audit events.
- **Document Governance & Reclassification:** Change a document's `source_policy_id` or deactivate/restore a document directly. Reclassification and deactivation clear tenant caches and trigger dependency invalidation on dependent chat answers.

## 2. User, Role & ABAC Management (`/admin/users`)

- Search tenant users, update `department_id` or `clearance` (`0–4`), assign/remove RBAC roles, add/remove ABAC attributes (e.g., `project=orion`), and activate/deactivate accounts via confirmation dialogs (self-deactivation is blocked server-side).

## 3. Policy, RBAC, ABAC & ACL Management (`/admin/policies`)

- Create new tenant policies specifying `classification`, `min_clearance`, optional `department_id`, and `required_project`.
- Add or remove `role` / `user` `allow` and explicit `deny` grants (explicit `deny` always overrides `allow`).
- **Revoke Policy:** Sets the policy inactive, increments `policy.version`, invalidates tenant caches, and blocks future retrieval plus historical provenance checks.

## 4. Document Ingestion (`/ingestion`)

For users holding `documents:ingest` / `tenant_admin`:
- Upload `.txt`, `.md`, `.pdf`, `.docx`, or `.html` files with validated `document_id`, `department_id`, `document_type`, and `source_policy_id`.
- Embedded `[POLICY:...]` text markers inside uploaded files are treated as untrusted and never elevate permissions beyond server-validated policies.
- Re-ingest existing documents (`Re-ingest`) to advance document version (`v(N+1)`) and invalidate stale `vN` embeddings and chat dependencies.

## 5. Audit Logs (`/admin/audit`)

Browse append-only tenant audit records filtered by `action`, `user_id`, and `decision` (`allow`/`deny`) with correlation IDs. Raw JWTs, passwords, and chunk contents are redacted before storage.
