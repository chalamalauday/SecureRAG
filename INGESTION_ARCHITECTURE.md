# SecureRAG — Ingestion Architecture

## 1. End-to-End Secure Ingestion Pipeline

```mermaid
flowchart TD
    Upload["Authenticated Upload (POST /api/v1/documents/upload)"] --> AuthZ["Authorize documents:ingest (Tenant Scoped)"]
    AuthZ --> JobInit["Create IngestionJob: status=uploaded (rag_ingestor)"]
    JobInit --> Val["Validate File: Ext, MIME, Size, Magic Signature, Zip-Bomb, No Macros -> validating"]
    Val -->|Invalid| Failed["status=failed + Audit (No Document/Chunk Created)"]
    Val -->|Valid & SHA-256 Duplicate| Dup["status=ready (duplicate_detected=true)"]
    Val -->|New / Changed| Parse["Safe Multi-Format Parse (TXT/MD/PDF/DOCX/HTML) -> parsing"]
    Parse --> PermRes["Trusted Metadata Resolution (Policies DB + No Untrusted Overrides) -> resolving_permissions"]
    PermRes -->|Missing/Invalid/Unmapped Hint| Quar["status=quarantined + Audit (Zero Document/Chunk Visibility)"]
    PermRes -->|Verified| Boundary["SecurityBoundaryDetector -> Ordered SecurityRegions"]
    Boundary --> Chunk["PermissionAwareSemanticChunker -> chunking"]
    Chunk --> ChunkVal["ChunkValidator -> validating_chunks"]
    ChunkVal --> Persist["Atomic rag_ingestor Transaction (Docs, Versions, Sections, Chunks) -> persisting"]
    Persist --> Ready["status=ready + Audit Event (Ready for Phase 5 Embedding)"]
```

---

## 2. Explicit Ingestion Lifecycle States

Tracked in `rag.ingestion_jobs` (enforced by SQL `CHECK` constraint + `FORCE ROW LEVEL SECURITY`):
1. `uploaded` — Initial record created under `rag_ingestor`.
2. `validating` — Extension, MIME, size, filename traversal, magic bytes, DOCX archive limits/macro scan.
3. `parsing` — Structure-preserving text extraction (`TextParser`, `MarkdownParser`, `PDFParser`, `DOCXParser`, `HTMLParser`).
4. `resolving_permissions` — Authoritative PostgreSQL policy resolution and `SecurityBoundaryDetector` validation.
5. `chunking` — `PermissionAwareSemanticChunker` splits strictly within each `SecurityRegion`.
6. `validating_chunks` — `ChunkValidator` proves provenance, policy conjunction, token ceiling, and zero cross-boundary overlap.
7. `persisting` — Single atomic `rag_ingestor` transaction writes `documents`, `document_versions`, `document_sections`, `document_chunks` (and marks older versions `active = false`).
8. `ready` — Document and chunks active and queryable via `rag_runtime` `FORCE RLS`.
9. `failed` — Validation, parser, or persistence error (transaction rolled back; zero partial chunks created).
10. `quarantined` — Missing, cross-tenant, inactive, or ambiguous/untrusted permission metadata; completely invisible to `rag_runtime`.

---

## 3. Supported Formats, Security Guards, and Known Parser Limitations

| Format | Parser | Security Controls | Known Limitations |
| :--- | :--- | :--- | :--- |
| `.txt` | `TextParser` | UTF-8 check, NUL rejection, binary signature rejection, `max_extracted_chars` | Relies on ALL-CAPS or trailing `:` headings for section inference |
| `.md` | `MarkdownParser` | Inline `[POLICY: ...]` stripped cleanly as untrusted hint (quarantined if unmapped) | Does not execute Markdown embedded HTML directly |
| `.pdf` | `PDFParser` (`PyMuPDF` primary / `pdfplumber` `0.11.9` fallback) | `%PDF-` signature + structural check, page cap (`200`), zero JS execution | Image-only / scanned PDFs without embedded text fail closed (`SCANNED_PDF_UNSUPPORTED`); complex merged PDF tables flatten cleanly row-by-row; on hosts without MSVC runtime DLLs, `PyMuPDF` (`fitz._extra`) cannot load so `pdfplumber` handles parsing transparently |
| `.docx` | `DOCXParser` (`python-docx` `1.2.0`) | `PK` signature, zip-bomb expansion ratio/size/entry limits, blocks `vbaProject.bin` macros | Inline embedded images/charts are ignored |
| `.html`/`.htm` | `HTMLParser` (`beautifulsoup4` `4.12.3`) | Strips `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<svg>`, comments, `on*` handlers; never fetches external URLs | Requires valid HTML tag presence (`<`) |

---

## 4. Permission Metadata & Database Conjunction Model

- **Migration `003_phase4_ingestion` (`phase4` branch from `001_phase2a_relational_rls`):**
  - Adds `source_span_ids`, `effective_policy_ids`, `effective_policy_versions`, `security_region_id`, `token_count`, and `strategy_version` to `rag.document_chunks`.
  - Adds `rag.can_read_chunk_policies(tenant_id, document_id, primary_policy_id, effective_policy_ids)` (`SECURITY DEFINER`, `rag_owner`, pinned `search_path = pg_catalog, rag`), enforcing BOTH `rag.can_read_chunk(tenant, doc, primary_policy)` AND the logical **conjunction (`AND`)** of every policy in `effective_policy_ids`, preserving explicit deny precedence!
  - Adds `rag.is_current_tenant(p_tenant)` + `FORCE ROW LEVEL SECURITY` on `rag.ingestion_jobs` (`rag_runtime` holds `SELECT` only within caller's active tenant; only `rag_ingestor` holds `INSERT`/`UPDATE`).
