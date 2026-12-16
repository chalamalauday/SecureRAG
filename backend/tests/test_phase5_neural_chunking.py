"""Offline structural and security-boundary unit tests for NeuralSemanticSplitter."""
import pytest

from backend.app.chunking.models import ChunkingConfig
from backend.app.chunking.neural_semantic import NeuralSemanticSplitter
from backend.app.chunking.permission_aware import PermissionAwareSemanticChunker
from backend.app.embeddings.provider import LocalDeterministicEmbeddingProvider
from backend.app.ingestion.models import AuthorizedSourceSpan, SecurityRegion


def test_neural_splitter_preserves_security_regions_and_provenance_offline() -> None:
    provider = LocalDeterministicEmbeddingProvider()
    splitter = NeuralSemanticSplitter(provider, similarity_threshold=0.80, window_size=1, breakpoint_percentile=25.0)
    chunker = PermissionAwareSemanticChunker(
        ChunkingConfig(target_chunk_tokens=384, max_chunk_tokens=512, min_chunk_tokens=10, overlap_tokens=8),
        splitter=splitter,
    )

    pub_text = (
        "Annual paid vacation accrues each payroll period for all full-time personnel. "
        "Unused vacation balances roll forward up to five business days per fiscal year."
    )
    secret_text = (
        "Executive compensation committee equity awards vest over a four-year cliff schedule. "
        "CONFIDENTIAL_EXEC_SALARY_TOKEN 950000 USD base and bonus structure."
    )

    reg_pub = SecurityRegion(
        region_id="reg_pub",
        tenant_id="aster",
        document_id="doc_hr_1",
        section_id="sec_pub",
        section_title="General Leave",
        section_ordinal=1,
        source_policy_id="pol_pub",
        primary_policy_id="pol_pub",
        primary_policy_version=1,
        effective_policy_ids=("pol_pub",),
        effective_policy_versions={"pol_pub": 1},
        classification="internal",
        region_signature="aster|pol_pub:1",
        spans=(
            AuthorizedSourceSpan(
                span_id="sp_pub",
                tenant_id="aster",
                document_id="doc_hr_1",
                section_id="sec_pub",
                section_title="General Leave",
                section_ordinal=1,
                block_type="paragraph",
                text=pub_text,
                offset_start=0,
                offset_end=len(pub_text),
                page_number=1,
                source_policy_id="pol_pub",
                primary_policy_id="pol_pub",
                primary_policy_version=1,
                effective_policy_ids=("pol_pub",),
                effective_policy_versions={"pol_pub": 1},
                classification="internal",
                region_signature="aster|pol_pub:1",
            ),
        ),
    )
    reg_sec = SecurityRegion(
        region_id="reg_sec",
        tenant_id="aster",
        document_id="doc_hr_1",
        section_id="sec_sec",
        section_title="Executive Compensation",
        section_ordinal=2,
        source_policy_id="pol_pub",
        primary_policy_id="pol_exec",
        primary_policy_version=2,
        effective_policy_ids=("pol_pub", "pol_exec"),
        effective_policy_versions={"pol_pub": 1, "pol_exec": 2},
        classification="restricted",
        region_signature="aster|pol_pub:1,pol_exec:2",
        spans=(
            AuthorizedSourceSpan(
                span_id="sp_sec",
                tenant_id="aster",
                document_id="doc_hr_1",
                section_id="sec_sec",
                section_title="Executive Compensation",
                section_ordinal=2,
                block_type="paragraph",
                text=secret_text,
                offset_start=len(pub_text) + 10,
                offset_end=len(pub_text) + 10 + len(secret_text),
                page_number=2,
                source_policy_id="pol_pub",
                primary_policy_id="pol_exec",
                primary_policy_version=2,
                effective_policy_ids=("pol_pub", "pol_exec"),
                effective_policy_versions={"pol_pub": 1, "pol_exec": 2},
                classification="restricted",
                region_signature="aster|pol_pub:1,pol_exec:2",
            ),
        ),
    )

    chunks = chunker.chunk_regions([reg_pub, reg_sec], document_version=1)
    assert all(ch.strategy_version.endswith("neural-semantic-v1") for ch in chunks)
    pub_chunks = [c for c in chunks if c.security_region_id == "reg_pub"]
    sec_chunks = [c for c in chunks if c.security_region_id == "reg_sec"]
    assert pub_chunks and sec_chunks
    for c in pub_chunks:
        assert "CONFIDENTIAL_EXEC_SALARY_TOKEN" not in c.text
        assert c.overlap_source_span_ids == () or set(c.overlap_source_span_ids) == {"sp_pub"}
    for c in sec_chunks:
        assert "sp_pub" not in c.source_span_ids
        assert set(c.effective_policy_ids) == {"pol_pub", "pol_exec"}

    with pytest.raises(ValueError):
        NeuralSemanticSplitter(provider, window_size=5)
    with pytest.raises(ValueError):
        NeuralSemanticSplitter(provider, similarity_threshold=1.5)


def _make_single_span_region(
    *,
    tenant_id: str,
    document_id: str,
    region_signature: str,
    text: str,
) -> SecurityRegion:
    return SecurityRegion(
        region_id=f"reg_{tenant_id}_{document_id}",
        tenant_id=tenant_id,
        document_id=document_id,
        section_id="sec_1",
        section_title="Section 1",
        section_ordinal=1,
        source_policy_id="pol_a",
        primary_policy_id="pol_a",
        primary_policy_version=1,
        effective_policy_ids=("pol_a",),
        effective_policy_versions={"pol_a": 1},
        classification="restricted",
        region_signature=region_signature,
        spans=(
            AuthorizedSourceSpan(
                span_id="sp_1",
                tenant_id=tenant_id,
                document_id=document_id,
                section_id="sec_1",
                section_title="Section 1",
                section_ordinal=1,
                block_type="paragraph",
                text=text,
                offset_start=0,
                offset_end=len(text),
                page_number=1,
                source_policy_id="pol_a",
                primary_policy_id="pol_a",
                primary_policy_version=1,
                effective_policy_ids=("pol_a",),
                effective_policy_versions={"pol_a": 1},
                classification="restricted",
                region_signature=region_signature,
            ),
        ),
    )


def test_embedding_cache_tenant_content_revision_concurrency_lru_invalidation_and_redaction(caplog) -> None:
    from concurrent.futures import ThreadPoolExecutor
    import logging

    caplog.set_level(logging.DEBUG, logger="securerag.chunking.neural")
    cfg = ChunkingConfig(target_chunk_tokens=384, max_chunk_tokens=512, min_chunk_tokens=5, overlap_tokens=0)

    class _CountingProvider(LocalDeterministicEmbeddingProvider):
        def __init__(self, revision: str = "rev-1") -> None:
            super().__init__(model_revision=revision)
            self.embed_calls = 0

        def embed_texts(self, texts):
            self.embed_calls += 1
            return super().embed_texts(texts)

    provider = _CountingProvider(revision="rev-1")
    splitter = NeuralSemanticSplitter(provider, similarity_threshold=0.80, window_size=0, max_cache_entries=4)

    confidential_text = (
        "SECRET_PROJECT_FALCON budget is 45M USD for FY2027. "
        "CONFIDENTIAL_MERGER_TARGET acquisition closes in Q3."
    )
    reg_aster = _make_single_span_region(
        tenant_id="aster",
        document_id="doc_1",
        region_signature="aster|pol_a:1",
        text=confidential_text,
    )
    reg_birch = _make_single_span_region(
        tenant_id="birch",
        document_id="doc_1",
        region_signature="birch|pol_a:1",
        text=confidential_text,
    )

    # 1. Cold run on aster -> misses; identical text on birch -> MUST NOT hit aster cache (cross-tenant isolation)
    splitter.split_region(reg_aster, cfg)
    misses_after_aster = splitter.cache_misses
    hits_after_aster = splitter.cache_hits
    splitter.split_region(reg_birch, cfg)
    assert splitter.cache_hits == hits_after_aster
    assert splitter.cache_misses > misses_after_aster

    # 2. Warm repeat on aster hits cache without extra provider calls
    calls_before_warm = provider.embed_calls
    splitter.split_region(reg_aster, cfg)
    assert provider.embed_calls == calls_before_warm
    assert splitter.cache_hits > hits_after_aster

    # 3. Changed document content / security context invalidates reuse automatically
    reg_aster_v2 = _make_single_span_region(
        tenant_id="aster",
        document_id="doc_1",
        region_signature="aster|pol_a:2",
        text=confidential_text + " Addendum compensation clause.",
    )
    prev_misses = splitter.cache_misses
    splitter.split_region(reg_aster_v2, cfg)
    assert splitter.cache_misses > prev_misses

    # 4. Model revision change -> ZERO stale reuse
    provider._model_revision = "rev-2"
    prev_misses_rev = splitter.cache_misses
    splitter.split_region(reg_aster, cfg)
    assert splitter.cache_misses > prev_misses_rev

    # 5. Bounded LRU memory cap (max_cache_entries=4) + explicit invalidation
    for i in range(6):
        reg_i = _make_single_span_region(
            tenant_id="aster",
            document_id=f"doc_lru_{i}",
            region_signature=f"aster|pol_{i}:1",
            text=f"Clause {i} first policy sentence. Clause {i} second policy sentence.",
        )
        splitter.split_region(reg_i, cfg)
    assert splitter.cache_size() <= 4
    assert splitter.cache_stats()["evictions"] >= 2

    removed = splitter.invalidate_cache(model_revision="rev-2")
    assert removed >= 0
    splitter.invalidate_cache()
    assert splitter.cache_size() == 0

    # 6. Concurrent access across worker threads maintains bounded size cleanly
    def _worker(idx: int) -> int:
        r = _make_single_span_region(
            tenant_id=f"tenant_{idx % 2}",
            document_id=f"doc_conc_{idx % 3}",
            region_signature=f"sig_{idx % 2}",
            text=f"Parallel clause {idx} item A. Parallel clause {idx} item B.",
        )
        segs = splitter.split_region(r, cfg)
        return len(segs)

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_worker, range(24)))
    assert all(cnt >= 1 for cnt in results)
    assert splitter.cache_size() <= 4

    # 7. Confidential content never appears in logs, cache stats, or opaque cache keys
    all_log_text = " ".join(rec.getMessage() for rec in caplog.records)
    assert "SECRET_PROJECT_FALCON" not in all_log_text
    assert "CONFIDENTIAL_MERGER_TARGET" not in all_log_text
    assert "SECRET_PROJECT_FALCON" not in str(splitter.cache_stats())
    assert "SECRET_PROJECT_FALCON" not in str(list(splitter._window_cache.keys()))
