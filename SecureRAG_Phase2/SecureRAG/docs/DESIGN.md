# Research design and implementation milestones

## Research question
How does access-control granularity (document, section, chunk) and enforcement timing (pre, during, post retrieval) affect exposure, access precision and retrieval utility?

## Phase 1 threat model
Protected asset: a fictional source span and its retrieval representation.
Subjects: active identities across aster and birch tenants; department employees, managers, auditor, inactive user.
Trust boundary: the controlled experiment reads administrator-owned policy fixtures. The caller's identity selection is for simulation only, not real authentication.
Adversarial scenarios: wrong tenant, role confusion, explicit deny overriding grant, insufficient clearance, missing policy, revoked clearance, coarse-unit over-denial, exposure through late filtering.
Security invariant: in strict pre mode, every invocation of the scorer receives only an eligible vector and the ranked candidate set is a subset of the authorized spans. During mode checks each unit before scoring. Chunk text must be checked again before being printed by the demo.

## Dataset methodology
Every mixed document contains a general paragraph, a department paragraph, a manager-only paragraph, and an auditor-only paragraph; the last has an explicit deny on a granted manager. The first two share one section, the last two another. Uniform control documents have two general-access spans. Ground truth is defined by intended user sets, not by running the evaluator. Fixtures are fictional and not meant to resemble particular real employee data.

## Metrics
- Unauthorized similarity-computation count: number of scored span events outside the ground truth.
- Unauthorized candidate count: raw top-k events outside ground truth before final filtering.
- Unauthorized returned count: final returned events outside ground truth.
- Authorized target hit rate: fraction of user-query pairs where the target span is authorized and found in final top 5. This is a single-target hit statistic, not a complete relevance judgment.
- Elapsed seconds: complete local benchmark, including policy evaluation and scoring. Not representative of production performance.

All event counts aggregate across queries, so a span can contribute multiple times. Zero tested unauthorized returned events is not evidence that search internals are secure. Coarse intersection trades recall for protection; alternative coarse policies can over-grant and should only be explored in isolated synthetic experiments.

## Intended next milestones
1. Database and identity: Docker Compose, PostgreSQL + pgvector, schema and migrations for tenants/users/principals/memberships/documents/source spans/policies/grants/chunks. OIDC identity resolution. Runtime database role must not bypass RLS; verify actual database configuration.
2. Authorization implementation: tenant-aware foreign keys, source and chunk ACLs, fail-closed contextual decisions, authoritative current grants, RLS. OPA and SQL policy conformance tests. Policy version and revocation model.
3. Ingestion: PDF/DOCX parsing, administrator-reviewed source policy metadata, exact provenance, permission-aware semantic chunking, no cross-boundary overlap, quarantine unresolved permissions. Keep restrictive source policy on derived objects.
4. Search: local pretrained embedding model, exact pgvector ranking over an explicitly authorized materialized subset; verify execution plan and scorer invariants with database integration tests. PostgreSQL full-text search restricted to authorized subset; RRF and reranking.
5. RAG: generation only on verified authorized text, server-controlled citations, explicit abstention, no unrestricted fallback, reauthorization before answer release. Disable shared caching and streaming initially.
6. Revocation and adversarial tests: change grants without re-embedding, verify source updates, policy freshness, race handling, stale history, citations, caches, cross-tenant logs, prompt injection, access to original documents. Define a realistic threat model and test against it.
7. Evaluation: same labeled source regions, consistent retrieval parameters, fixed corpus and queries, realistic relevance judgments, repeated measurements. Compare shared ANN only as an explicitly separate research configuration, taking internal traversal into account. Label limitations and avoid unsupported security or novelty claims.
8. Interface and deployment: authenticated React dashboard, role-appropriate upload/ask/admin routes, minimal audit metadata, Docker deployment and independent security review.

No insecure timing baseline or diagnostic trace should be exposed to actual users. A production authorization design must protect caches, search statistics, embeddings, logs, ingestion paths and administrative interfaces in addition to answer content.
