# SecureRAG Project Explanation (Plain-Language Guide)

## What Is SecureRAG?

Normal AI search tools ("RAG systems") turn paragraphs into numerical vectors ("embeddings"), find the closest vectors to a user's question, and pass those paragraphs to an LLM. In an enterprise, a single document often mixes public rules with restricted HR, financial, or legal sections.

**SecureRAG** solves this in two ways:
1. **Granular Authorization:** Permissions apply at document, section, and chunk level.
2. **Authorization-First Retrieval:** Permissions are enforced *before* similarity scoring, and every vector embedding automatically inherits the exact permissions of its source chunk.

## How Phase 2B Vector Storage Works (In Simple Words)

- **Why store embeddings in PostgreSQL (`pgvector`)?** Instead of keeping documents in PostgreSQL and vectors in a separate database (where permissions can easily drift out of sync), `rag.chunk_embeddings` lives right next to `rag.document_chunks` inside PostgreSQL.
- **Inherited Security:** `rag.chunk_embeddings` has **no separate permission list**. Whenever anyone queries an embedding, PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`) checks the live `rag.document_chunks` row—verifying the user is active, in the right tenant, passes both document and chunk policies, is not explicitly denied, and that the embedding's content hash still matches the latest chunk text!
- **Why no HNSW/IVFFlat index yet?** Approximate Nearest Neighbor (ANN) graph indexes traverse neighbors across the whole table before filtering. To protect our research invariant (*never let unauthorized vectors participate in similarity computation*), Phase 2B deliberately avoids shared ANN indexes and prepares for Phase 5's exact scoring over a materialized authorized candidate set.
- **Why synthetic vectors in Phase 2B?** We generate deterministic 384-dimensional test vectors first so we can verify database schema, dimensions, and 2,968-case authorization enforcement cleanly before integrating the real `BAAI/bge-small-en-v1.5` model in Phase 5.

## How Phase 3 Authentication & Authorization Work (In Simple Words)

1. **Identity Check (OIDC/JWT):** Instead of trusting a custom login form or an HTTP header like `X-User-Id: admin`, the FastAPI backend inspects a cryptographically signed JWT Bearer token using public keys fetched from the Identity Provider's JWKS endpoint.
2. **Database Lookup (`rag_admin`):** Once the token's `sub` is verified, SecureRAG looks up that user's real tenant, department, clearance, roles, and active flag in PostgreSQL—so stale tokens cannot grant privileges if a user was just deactivated.
3. **Dual Enforcement (`authorize()` + `FORCE RLS`):** For every `/api/v1/documents` or `/chunks` request, FastAPI checks our centralized `AuthorizationService.authorize(...)` *and* executes the PostgreSQL query under the restricted `rag_runtime` role with a transaction-scoped HMAC identity proof. Even if an admin holds `tenant_admin` rights to create policies, `rag_admin` has no access to business documents, and `rag_runtime` has no write access to policies.

## How Phase 4 Secure Ingestion & Permission-Aware Chunking Work (In Simple Words)

1. **Checking Every Uploaded File Strictly:** Before touching document text, SecureRAG checks the filename, extension, real magic bytes (so an `.exe` or spoofed text cannot pose as a `.pdf`), archive expansion limits against zip bombs, and strips `<script>` tags or VBA macros.
2. **Never Trusting Text Inside a Document:** If someone writes `[POLICY: public]` inside a confidential PDF, SecureRAG never grants access from that text. Only trusted policies already verified in PostgreSQL decide permissions; missing or ambiguous labels put the upload into `quarantined` state where ordinary users cannot see it.
3. **Never Gluing or Overlapping Across Security Boundaries:** Normal RAG splitters cut documents into fixed 384-token windows, which accidentally glues an executive salary line onto the end of a public leave paragraph. SecureRAG's `SecurityBoundaryDetector` finds every place permissions change first, and `PermissionAwareSemanticChunker` splits **only inside one security region at a time**, keeping overlap strictly inside matching permissions.

## How Phase 5 Local Embeddings & Strict Retrieval Work (In Simple Words)

1. **Local Model Only (`BAAI/bge-small-en-v1.5`):** Instead of calling a paid cloud API (which would leak enterprise text externally), SecureRAG runs HuggingFace's 384-dimensional `BAAI/bge-small-en-v1.5` locally on CPU, validates unit L2 norms, and rejects texts longer than `512` tokens so confidential clauses cannot be silently cut off.
2. **Topic Splitting Inside Allowed Regions (`NeuralSemanticSplitter`):** Inside a single security region, disjoint sentence-window cosine similarity finds topic transitions cleanly without ever crossing a permission boundary.
3. **Authorization Before Scoring (`StrictVectorRetriever`):** In PostgreSQL, the retriever materializes `authorized_candidates` using `FORCE ROW LEVEL SECURITY` *before* computing vector distances, then double-checks every returned hit in Python and refuses to fall back (`503`) whenever `pgvector` (`vector.dll`) is unavailable.

## How Phase 6 Hybrid Search & Cross-Encoder Reranking Work (In Simple Words)

1. **Two Authorized Search Branches (`dense` + `lexical`):** Dense vector similarity finds paraphrased concepts (*"hardware cryptographic key lifecycle"*), while PostgreSQL full-text search (`StrictLexicalRetriever`) finds exact technical codes and acronyms (`KMS-AES256-GCM`, `SEC-OPS-409`, `SOC2-Type-II`, `mTLS`, `PTO`). Neither branch touches unauthorized chunks because PostgreSQL checks `FORCE RLS` and materializes `authorized_candidates` *before* computing `vector` distances or `ts_rank_cd`.
2. **Reciprocal Rank Fusion (`k = 60`):** `ReciprocalRankFusion` combines both authorized result lists fairly without needing incompatible similarity scales to match—promoting chunks found strongly by both searchers into a single deduplicated candidate pool.
3. **Local CPU Cross-Encoder Reranking (`ms-marco-MiniLM-L-6-v2`):** Before sending candidate passages to the local CPU cross-encoder, SecureRAG refreshes permissions from PostgreSQL so any newly revoked chunk is removed before neural inference runs. Afterward, it rechecks permissions one last time prior to returning the final top-K chunks—without calling external AI APIs or returning raw vector arrays.

## How Phase 7 Grounded Local LLM Generation Works (In Simple Words)

1. **Local Model Only (`qwen2.5:3b` via Ollama):** Instead of sending confidential records to a cloud LLM, SecureRAG connects strictly to local Ollama on `127.0.0.1:11434` (`LLMConfig` blocks remote URLs by default) and fails closed (`503`/`504`) if Ollama is offline or times out.
2. **Permission-Verified Context & Safe Prompts:** `PermissionAwareContextBuilder` re-fetches every retrieved chunk from PostgreSQL (`FORCE RLS`), checks document versions and SHA-256 hashes, and packs whole authorized chunks into the token budget using opaque `[S1]`, `[S2]` handles—stripping XML spoofing tags and hiding all internal policy or chunk IDs.
3. **Citation Checking & Whole-Answer Revocation Discard:** `CitationValidator` checks both that every cited handle (`S1`) is authorized and that the answer text actually matches the cited evidence. If *any* source in context is revoked or deleted while the LLM is generating, SecureRAG discards the **entire** answer rather than merely removing a citation, preventing paraphrased secrets from leaking.
