"""Hypothesis property-based tests proving security boundary & overlap invariants."""
from hypothesis import given, settings, strategies as st

from backend.app.chunking.models import ChunkingConfig
from backend.app.chunking.permission_aware import PermissionAwareSemanticChunker
from backend.app.ingestion.models import ParsedBlock, ParsedDocument
from backend.app.ingestion.security_boundary import SecurityBoundaryDetector, TrustedIngestionMetadata
from research.datasets.phase4_ingestion_dataset import build_phase4_policies

_POLICIES = ["pol_aster_public", "pol_aster_hr_comp", "pol_aster_fin_table", "pol_aster_exec_strat"]


@settings(max_examples=40, deadline=None)
@given(
    span_policy_choices=st.lists(st.sampled_from(_POLICIES), min_size=2, max_size=12),
    word_counts=st.lists(st.integers(min_value=8, max_value=140), min_size=2, max_size=12),
    overlap_tokens=st.integers(min_value=0, max_value=32),
)
def test_permission_aware_chunker_never_combines_incompatible_regions(
    span_policy_choices: list[str],
    word_counts: list[int],
    overlap_tokens: int,
) -> None:
    count = min(len(span_policy_choices), len(word_counts))
    span_policy_choices = span_policy_choices[:count]
    word_counts = word_counts[:count]

    blocks = []
    span_policies = {}
    offset = 0
    for idx in range(count):
        blk_id = f"blk_{idx + 1:04d}"
        pol_id = span_policy_choices[idx]
        text = " ".join(f"s{idx}_{pol_id}_w{w}" for w in range(word_counts[idx]))
        blocks.append(
            ParsedBlock(
                block_id=blk_id,
                block_type="paragraph",
                text=text,
                section_title="Mixed Section",
                section_ordinal=1,
                heading_level=None,
                offset_start=offset,
                offset_end=offset + len(text),
            )
        )
        offset += len(text) + 1
        span_policies[blk_id] = pol_id

    parsed = ParsedDocument(
        title="PropTestDoc",
        file_format="md",
        blocks=tuple(blocks),
        raw_text_sha256="a" * 64,
        parser_name="PropTest",
        parser_version="1.0",
    )
    policies = build_phase4_policies()
    detector = SecurityBoundaryDetector()
    regions = detector.resolve_and_partition(
        parsed,
        TrustedIngestionMetadata(
            tenant_id="aster",
            document_id="doc_prop",
            department_id="hr",
            document_type="spec",
            source_policy_id="pol_aster_public",
            span_policies=span_policies,
        ),
        policies,
    )
    cfg = ChunkingConfig(
        target_chunk_tokens=64,
        max_chunk_tokens=128,
        min_chunk_tokens=16,
        overlap_tokens=overlap_tokens,
    )
    chunks = PermissionAwareSemanticChunker(cfg).chunk_regions(regions, document_version=1)

    # Map every span_id back to its exact region_signature
    span_to_region = {sp.span_id: reg.region_id for reg in regions for sp in reg.spans}
    for ch in chunks:
        # 1. Every contributing span belongs strictly to a single SecurityRegion
        contributing_regions = {span_to_region[sid] for sid in ch.source_span_ids}
        assert contributing_regions == {ch.security_region_id}
        # 2. Overlap spans belong strictly to that exact same SecurityRegion
        overlap_regions = {span_to_region[sid] for sid in ch.overlap_source_span_ids}
        assert overlap_regions.issubset({ch.security_region_id})
        # 3. Source policy always preserved in conjunction
        assert "pol_aster_public" in ch.effective_policy_ids
        assert ch.token_count <= cfg.max_chunk_tokens
