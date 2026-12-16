# Granularity and Timing in Permission-Aware Retrieval-Augmented Generation
**SecureRAG — Phase 1 | Offline research foundation**

This is the first runnable milestone of the final-year project. It contains a fully synthetic corpus, trusted paragraph-level policy assignments, an independent intended-access matrix, a reference authorization evaluator, and a configurable retrieval experiment. No training data, services, paid APIs, or dependencies beyond Python 3.10+ are required.

## Quick start (VS Code / Windows PowerShell)

Extract this ZIP, open the SecureRAG folder in VS Code, then open its terminal. Run each command from that folder:

```powershell
python --version
python -m securerag.generate
python -m unittest discover -s tests -v
python -m securerag.demo --user aster-finance-employee --query "What is the expense reimbursement policy?"
python -m securerag.evaluate
```

If Windows uses the Python launcher, replace `python` with `py`. The generator deterministically rewrites the synthetic JSON datasets. Evaluation rewrites docs/experiment_results.json. No external data is sent anywhere.

Try the demo as `aster-finance-manager`, `aster-auditor`, `birch-finance-employee`, or `aster-inactive`. These are **fictional test identities** selected by the developer, not authenticated users. The demo uses only the strict pre-retrieval method. Do not expose the experimental functions or data to a real user-facing service.

## Project structure

- securerag/generate.py — deterministic synthetic enterprise data generator
- securerag/core.py — RBAC/ABAC/ACL policy checks, conservative granularity, exact retrieval timing variants
- securerag/demo.py — local strict-mode command-line demo
- securerag/evaluate.py — nine experimental configurations, search-stage exposure metrics
- tests/test_core.py — regression tests including scorer-level checks
- data/users.json — 24 fictional identities across two tenants
- data/policies.json — 40 reusable policies, including explicit grants and denies
- data/documents.json — 30 documents (20 mixed-permission and 10 uniform controls)
- data/spans.json — 100 independently labeled atomic source regions; one chunk per span in Phase 1
- data/ground_truth.json — expected allowed user IDs for each span, defined separately from the enforcement evaluator
- data/evaluation.json — 2,400 user/target-query cases
- docs/experiment_results.json — measured local toy experiment
- docs/DESIGN.md — research methodology, security boundaries, next milestones

## Data contract

Each source span has a tenant, document, section, policy, order, and synthetic content marker. The policy engine checks active user and document, tenant consistency, the source document policy, and then the individual chunk policy. Explicit deny wins; department and clearance constraints are mandatory where present; at least one role or individual grant must match. Missing policy denies.

Each chunk is one trusted atomic source region during this milestone; we are not yet parsing PDFs or using token-based semantic chunking. The next ingestion milestone must locate trusted boundaries before splitting, retain provenance and prevent overlaps across differently authorized regions.

## What the nine configurations mean

Granularity: document/section/chunk. Coarse policies conservatively require access to **every** constituent source span. Thus they may over-deny but cannot legitimately broaden access. This holds the indexed units and text constant to isolate the effect of authorization granularity; the baseline deliberately does not merge text into larger vectors.

Timing: pre (construct authorized set before scoring), during (exact scan with per-unit authorization before scoring), post (score full synthetic corpus and filter after top-k). The latter is an intentionally insecure offline control. During and pre have equivalent candidate sets in this simple exact scan; this is expected and not evidence about ANN index internals.

All variants use the same token-count cosine scorer as a dependency-free test double, not a pretrained embedding model. Results are deterministic for counts and target hit rates, but elapsed time varies. Compare real dense embeddings and real database search in later phases.

## Limitations

This is an executable research harness, **not a deployed enterprise service**. All files are locally readable by the developer. There is no actual authentication, tenant-bound DB connection, RLS, OPA, LLM, vector DB, distributed permission revocation, production logging, encryption or validated side-channel protection yet. Successful tests establish only the stated invariants in this synthetic single-process experiment. Never enable the post-filter control on confidential information.

## Phase 2 extension — PostgreSQL and RLS
See [docs/PHASE2.md](docs/PHASE2.md) for Docker setup, identity seeding and database integration tests. The Phase 1 CLI and experiments remain usable without dependencies. Phase 2 adds an actual database schema and separate synthetic DB logins, not real web login/OIDC. Live integration testing requires Docker/PostgreSQL, unavailable in the authoring environment. Do not expose the local lab credentials or services publicly.
