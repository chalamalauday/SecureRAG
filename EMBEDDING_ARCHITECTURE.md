# SecureRAG Embedding Architecture

## 1. Configured Embedding Model & Trust Boundaries

- **Model Identifier:** `BAAI/bge-small-en-v1.5`
- **Pinned HuggingFace Snapshot Commit:** `5c38ec7c405ec4b44b94cc5a9bb96e735b38267a`
- **Dimensionality:** `384` (enforced in both `EmbeddingConfig` and `rag.chunk_embeddings vector(384)`)
- **Tokenizer Limit:** `512` tokens (`max_seq_tokens = 512`, `reject_over_max_tokens = True` — inputs exceeding the model limit raise `ValueError` rather than suffering silent truncation)
- **Inference Mode:** Local CPU execution (`device = "cpu"`, `normalize_embeddings = True`); external HTTP/API endpoints (`http://`, `https://`, `openai:`, `cohere:`, `bedrock:`, `vertex:`) raise `PermissionError` unless `external_provider_authorized=True`.
- **Query Instruction Convention:** Uses official BGE v1.5 retrieval prompt (`BGE_V15_QUERY_INSTRUCTION = "Represent this sentence for searching relevant passages: "`) for short retrieval queries via `embed_query(...)`, while document passages are encoded un-prefixed via `embed_texts(...)`.
- **Test Isolation:** Deterministic `LocalDeterministicEmbeddingProvider` (lexical + trigram SHA-256 hashing, L2-normalized 384-dim) is strictly reserved for fast offline unit/property CI checks; neural semantic quality is evaluated exclusively using real `BAAI/bge-small-en-v1.5` weights.

## 2. Pinned Python Dependencies

Verified locally in [pyproject.toml](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/pyproject.toml):
- `sentence-transformers==3.0.1`
- `transformers==4.57.6`
- `torch==2.10.0`
- `huggingface-hub==0.36.2`
- `pgvector==0.5.0`

## 3. CPU Verification Metrics (`phase5_bge_model_verification.json`)

Executed locally (`local_files_only=True`, commit `5c38ec7c405ec4b44b94cc5a9bb96e735b38267a`):
- **Cold Model Load Time:** `36.126 s` (`+417.41 MB` Windows WorkingSet RSS delta: `22.38 MB -> 439.79 MB`)
- **Single-Query Latency (warmed CPU):** `63.7 ms`
- **Batch Throughput (64 synthetic chunks):** `0.6242 s` (`102.53 chunks/sec`)
- **Numerical Integrity:** `384` dims, `all_finite = true`, max L2-norm error `5.53e-08`, batch-vs-single max delta `1.27e-07`, repeat-inference delta `0.0`, and `602`-token overflow rejected cleanly without silent truncation.
- **Enterprise Semantic Pairs:** Leave query similarity to leave passage `0.7355` vs mTLS passage `0.402`; mTLS query similarity to mTLS passage `0.6696` vs leave passage `0.3385`.

## 4. Storage, Stale Invalidation & Future Dimension Upgrades

- Storage schema in [embeddings.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/backend/app/models/embeddings.py) binds each vector to `(tenant_id, chunk_id, document_version, source_content_hash, embedding_model, embedding_model_revision)` with `is_valid` and `invalidated_at`.
- `ChunkEmbeddingRepository.regenerate_embedding(...)` invalidates prior active vectors atomically under `FOR UPDATE` locking when source content or model revision changes, and `StrictVectorRetriever` + RLS reject any mismatch against live `rag.document_chunks.content_sha256` and `document_version`.
- Future non-384-dim models will use dimension-typed companion tables (e.g., `rag.chunk_embeddings_768`) sharing `rag.can_read_chunk_embedding` inheritance rather than untyped `vector` columns.
- **Current Blocker:** Live PostgreSQL `rag.chunk_embeddings` persistence and live `BAAI/bge-small-en-v1.5` SQL indexing await Administrator `vector.dll` compilation.
