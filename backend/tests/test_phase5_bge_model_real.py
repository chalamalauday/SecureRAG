"""Real BAAI/bge-small-en-v1.5 CPU inference & neural semantic chunking integration tests.

Separated from deterministic mock/hashing tests; loads locally cached BGE weights without
network calls (`local_files_only=True`, pinned snapshot commit).
"""
import math

import pytest

from backend.app.chunking.models import ChunkingConfig
from backend.app.chunking.neural_semantic import NeuralSemanticSplitter
from backend.app.chunking.permission_aware import PermissionAwareSemanticChunker
from backend.app.embeddings.provider import (
    BGE_V15_QUERY_INSTRUCTION,
    DEFAULT_PINNED_BGE_REVISION,
    EmbeddingConfig,
    SentenceTransformerEmbeddingProvider,
)
from backend.app.ingestion.models import AuthorizedSourceSpan, SecurityRegion


def _cos(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=True))


@pytest.fixture(scope="module")
def real_bge_provider() -> SentenceTransformerEmbeddingProvider:
    return SentenceTransformerEmbeddingProvider(
        EmbeddingConfig(
            model_name="BAAI/bge-small-en-v1.5",
            model_revision=DEFAULT_PINNED_BGE_REVISION,
            device="cpu",
            local_files_only=True,
            normalize_embeddings=True,
            query_instruction=BGE_V15_QUERY_INSTRUCTION,
            reject_over_max_tokens=True,
        )
    )


@pytest.mark.real_model
def test_real_bge_inference_normalization_repeatability_and_token_limit(
    real_bge_provider: SentenceTransformerEmbeddingProvider,
) -> None:
    meta = real_bge_provider.runtime_metadata()
    assert meta["model_name"] == "BAAI/bge-small-en-v1.5"
    assert meta["resolved_snapshot_revision"] == DEFAULT_PINNED_BGE_REVISION
    assert meta["dimensions"] == 384
    assert meta["max_seq_length"] == 512
    assert "cpu" in meta["device"].lower()

    docs = [
        "Full-time staff accrue 20 days of annual paid leave and must submit requests two weeks ahead.",
        "Database roles restrict rag_runtime to read-only access under PostgreSQL forced row-level security.",
    ]
    batch_vecs = real_bge_provider.embed_texts(docs)
    single_vecs = [real_bge_provider.embed_texts([d])[0] for d in docs]
    repeat_vecs = real_bge_provider.embed_texts(docs)

    for v in batch_vecs:
        assert len(v) == 384
        assert all(math.isfinite(x) for x in v)
        assert abs(math.sqrt(sum(x * x for x in v)) - 1.0) <= 1e-4

    max_batch_diff = max(
        abs(a - b)
        for v1, v2 in zip(batch_vecs, single_vecs, strict=True)
        for a, b in zip(v1, v2, strict=True)
    )
    max_repeat_diff = max(
        abs(a - b)
        for v1, v2 in zip(batch_vecs, repeat_vecs, strict=True)
        for a, b in zip(v1, v2, strict=True)
    )
    assert max_batch_diff < 1e-5
    assert max_repeat_diff < 1e-6

    q_leave = real_bge_provider.embed_query("How many annual paid leave days do employees accrue?")
    q_db = real_bge_provider.embed_query("How does PostgreSQL row-level security restrict rag_runtime?")
    assert _cos(q_leave, batch_vecs[0]) > _cos(q_leave, batch_vecs[1])
    assert _cos(q_db, batch_vecs[1]) > _cos(q_db, batch_vecs[0])

    # Tokenizer special tokens ([CLS] ... [SEP]) must be included in count_tokens()
    tokenizer = real_bge_provider._get_model().tokenizer
    sample = "Quarterly financial compliance audit"
    raw_ids = tokenizer(sample, truncation=False, add_special_tokens=False)["input_ids"]
    with_special = tokenizer(sample, truncation=False, add_special_tokens=True)["input_ids"]
    assert real_bge_provider.count_tokens(sample) == len(with_special)
    assert len(with_special) == len(raw_ids) + 2

    # Tokenizer limit enforcement: >512 tokens must fail closed (zero silent truncation)
    over_limit = " ".join(["compliance"] * 600)
    assert real_bge_provider.count_tokens(over_limit) > 512
    with pytest.raises(ValueError, match="silent source truncation is disabled"):
        real_bge_provider.embed_texts([over_limit])


@pytest.mark.real_model
def test_real_bge_neural_semantic_splitter_splits_topic_shift_inside_single_region(
    real_bge_provider: SentenceTransformerEmbeddingProvider,
) -> None:
    travel_topic = (
        "Business travel airfare requires economy-class booking fourteen days before departure through the corporate portal. "
        "Hotel lodging reimbursement is capped at standard metropolitan per-diem schedules approved by Finance. "
        "Meal receipts above twenty-five dollars must attach itemized folios within ten business days of return. "
        "Ground transit via rail or rideshare should list client project codes on every expense voucher. "
        "International trip visas require advance manager authorization and travel insurance enrollment."
    )
    crypto_topic = (
        "Kubernetes microservice ingress enforces mutual TLS with X.509 leaf certificates rotated every twenty-four hours. "
        "PostgreSQL database connections authenticate via SCRAM-SHA-256 and seal session identities using HMAC-SHA256 nonces. "
        "Envelope encryption stores AES-256-GCM data keys inside isolated hardware security modules with strict audit trails. "
        "Memory allocators zero cryptographic key buffers immediately prior to connection teardown or failover. "
        "Automated static analysis blocks insecure cipher suites and deprecated SHA-1 digests across all backend services."
    )
    reg_common = {
        "tenant_id": "aster",
        "document_id": "doc_mixed_topic",
        "section_id": "sec_1",
        "section_title": "Handbook Policy",
        "section_ordinal": 1,
        "source_policy_id": "pol_pub",
        "primary_policy_id": "pol_pub",
        "primary_policy_version": 1,
        "effective_policy_ids": ("pol_pub",),
        "effective_policy_versions": {"pol_pub": 1},
        "classification": "internal",
        "region_signature": "aster|pol_pub:1",
    }
    region_1 = SecurityRegion(
        region_id="reg_001",
        spans=(
            AuthorizedSourceSpan(
                span_id="sp_1",
                tenant_id="aster",
                document_id="doc_mixed_topic",
                section_id="sec_1",
                section_title="Handbook Policy",
                section_ordinal=1,
                block_type="paragraph",
                text=f"{travel_topic} {crypto_topic}",
                offset_start=0,
                offset_end=len(travel_topic) + 1 + len(crypto_topic),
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
        **reg_common,
    )
    # Adjacent restricted region containing identical crypto text must NEVER merge with region_1.
    region_2 = SecurityRegion(
        region_id="reg_002",
        tenant_id="aster",
        document_id="doc_mixed_topic",
        section_id="sec_2",
        section_title="Restricted Security Appendix",
        section_ordinal=2,
        source_policy_id="pol_pub",
        primary_policy_id="pol_sec",
        primary_policy_version=2,
        effective_policy_ids=("pol_pub", "pol_sec"),
        effective_policy_versions={"pol_pub": 1, "pol_sec": 2},
        classification="restricted",
        region_signature="aster|pol_pub:1,pol_sec:2",
        spans=(
            AuthorizedSourceSpan(
                span_id="sp_2",
                tenant_id="aster",
                document_id="doc_mixed_topic",
                section_id="sec_2",
                section_title="Restricted Security Appendix",
                section_ordinal=2,
                block_type="paragraph",
                text=crypto_topic,
                offset_start=2000,
                offset_end=2000 + len(crypto_topic),
                page_number=2,
                source_policy_id="pol_pub",
                primary_policy_id="pol_sec",
                primary_policy_version=2,
                effective_policy_ids=("pol_pub", "pol_sec"),
                effective_policy_versions={"pol_pub": 1, "pol_sec": 2},
                classification="restricted",
                region_signature="aster|pol_pub:1,pol_sec:2",
            ),
        ),
    )

    chunker = PermissionAwareSemanticChunker(
        ChunkingConfig(target_chunk_tokens=384, max_chunk_tokens=512, min_chunk_tokens=50, overlap_tokens=16),
        splitter=NeuralSemanticSplitter(real_bge_provider, similarity_threshold=0.72, window_size=1, breakpoint_percentile=15.0),
    )
    chunks = chunker.chunk_regions([region_1, region_2], document_version=1)

    # First, region_1 (~148 words) split cleanly into >=2 semantic topic chunks despite being under 384 tokens!
    reg1_chunks = [c for c in chunks if c.security_region_id == "reg_001"]
    reg2_chunks = [c for c in chunks if c.security_region_id == "reg_002"]
    assert len(reg1_chunks) >= 2
    assert len(reg2_chunks) >= 1

    # Second, restricted region_2 policy/text NEVER leaked into region_1 chunks or overlap!
    for ch in reg1_chunks:
        assert ch.effective_policy_ids == ("pol_pub",)
        assert "sp_2" not in ch.source_span_ids
        assert "sp_2" not in ch.overlap_source_span_ids
    for ch in reg2_chunks:
        assert set(ch.effective_policy_ids) == {"pol_pub", "pol_sec"}
        assert "sp_1" not in ch.source_span_ids
        assert "sp_1" not in ch.overlap_source_span_ids
