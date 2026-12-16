"""Phase 4 offline unit tests: file validation, 5-format parsing, boundaries, overlap, and research."""
from datetime import datetime, timezone
import io
import zipfile

import docx
from fpdf import FPDF
import pytest

from backend.app.chunking.models import ChunkingConfig
from backend.app.chunking.permission_aware import PermissionAwareSemanticChunker
from backend.app.ingestion.models import IngestionQuarantineError, IngestionValidationError
from backend.app.ingestion.parsers import parse_document
from backend.app.ingestion.security_boundary import SecurityBoundaryDetector, TrustedIngestionMetadata
from backend.app.ingestion.validator import UploadValidationConfig, validate_upload
from research.datasets.phase4_ingestion_dataset import build_phase4_eval_documents, build_phase4_policies
from research.experiments.run_phase4_chunking_experiment import run_chunking_experiment


def _make_pdf_bytes(pages: list[str]) -> bytes:
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    for page_text in pages:
        pdf.add_page()
        pdf.set_font("Helvetica", size=11)
        for line in page_text.splitlines():
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(pdf.epw, 6, line)
    return bytes(pdf.output())


def _make_blank_pdf_bytes() -> bytes:
    pdf = FPDF()
    pdf.add_page()
    return bytes(pdf.output())


def _make_docx_bytes(add_vba: bool = False) -> bytes:
    doc = docx.Document()
    doc.add_heading("Enterprise Compensation Policy", level=1)
    doc.add_paragraph("All salaried employees accrue 20 annual leave days per year.")
    doc.add_heading("Restricted Salary Schedule", level=2)
    tbl = doc.add_table(rows=2, cols=2)
    tbl.cell(0, 0).text = "Band"
    tbl.cell(0, 1).text = "Salary"
    tbl.cell(1, 0).text = "L7"
    tbl.cell(1, 1).text = "USD 295000 Executive Band"
    buf = io.BytesIO()
    doc.save(buf)
    raw = buf.getvalue()
    if add_vba:
        out = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw), "r") as src, zipfile.ZipFile(out, "w") as dst:
            for item in src.infolist():
                dst.writestr(item, src.read(item.filename))
            dst.writestr("word/vbaProject.bin", b"FAKE_VBA_MACRO")
        return out.getvalue()
    return raw


def _make_zip_bomb_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "A" * 200_000)
    return buf.getvalue()


def test_supported_formats_parsed_cleanly_with_structure_and_sanitization() -> None:
    cfg = UploadValidationConfig()

    # 1. TXT
    txt = b"GENERAL RULES:\nAll staff comply with password rotation.\n\nCONFIDENTIAL PAYROLL:\nExecutive cash bonus is 40%."
    v_txt = validate_upload("../../payroll_notes.txt", "text/plain", txt, cfg) if False else validate_upload("payroll_notes.txt", "text/plain", txt, cfg)
    p_txt = parse_document(v_txt.file_extension, v_txt.payload, "Payroll Notes", cfg)
    assert p_txt.file_format == "txt"
    assert len(p_txt.blocks) == 4
    assert p_txt.blocks[0].block_type == "heading"

    # 2. Markdown
    md = b"# Handbook\n\nPublic leave policy applies broadly.\n\n| Role | Comp |\n| --- | --- |\n| Exec | 300k |\n"
    v_md = validate_upload("handbook.md", "text/markdown", md, cfg)
    p_md = parse_document(v_md.file_extension, v_md.payload, "Handbook", cfg)
    assert any(b.block_type == "table" for b in p_md.blocks)

    # 3. PDF (multi-page)
    pdf_bytes = _make_pdf_bytes(
        [
            "GENERAL LEAVE POLICY\nEmployees receive 20 PTO days annually.",
            "EXECUTIVE COMPENSATION\nConfidential executive bonus pool is 1.5M.",
        ]
    )
    v_pdf = validate_upload("comp.pdf", "application/pdf", pdf_bytes, cfg)
    p_pdf = parse_document(v_pdf.file_extension, v_pdf.payload, "Comp", cfg)
    assert p_pdf.page_count == 2
    assert {b.page_number for b in p_pdf.blocks} == {1, 2}

    # 4. DOCX (headings + paragraph + table)
    docx_bytes = _make_docx_bytes()
    v_docx = validate_upload("comp.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", docx_bytes, cfg)
    p_docx = parse_document(v_docx.file_extension, v_docx.payload, "Comp", cfg)
    assert any(b.block_type == "heading" for b in p_docx.blocks)
    assert any(b.block_type == "table" and "295000" in b.text for b in p_docx.blocks)

    # 5. HTML (active scripts & event handlers stripped safely)
    html = (
        b"<html><head><title>Safe Policy</title><script>alert(1)</script></head>"
        b"<body><h1>Overview</h1><p onclick='evil()'>Allowed summary.</p>"
        b"<iframe src='http://evil.example/x'></iframe>"
        b"<table><tr><th>Dept</th><th>Budget</th></tr><tr><td>HR</td><td>900k</td></tr></table>"
        b"</body></html>"
    )
    v_html = validate_upload("policy.html", "text/html", html, cfg)
    p_html = parse_document(v_html.file_extension, v_html.payload, "Safe", cfg)
    joined = " ".join(b.text for b in p_html.blocks)
    assert "alert(1)" not in joined
    assert "evil" not in joined
    assert "900k" in joined


def test_upload_validation_rejects_bad_extensions_signatures_oversize_bombs_macros_and_scanned_pdf() -> None:
    cfg = UploadValidationConfig(max_file_size_bytes=50_000, docx_max_compression_ratio=20)

    # Path traversal / NUL bytes
    with pytest.raises(IngestionValidationError, match="Unsafe|Invalid"):
        validate_upload("../../etc/passwd.txt", "text/plain", b"hello", cfg)
    with pytest.raises(IngestionValidationError):
        validate_upload("evil\x00.txt", "text/plain", b"hello", cfg)

    # Unsupported extension
    with pytest.raises(IngestionValidationError) as exc_ext:
        validate_upload("payload.exe", "application/octet-stream", b"MZ123", cfg)
    assert exc_ext.value.error_code == "UNSUPPORTED_FILE_EXTENSION"

    # Spoofed PDF signature & binary disguised as TXT
    with pytest.raises(IngestionValidationError) as exc_sig:
        validate_upload("fake.pdf", "application/pdf", b"Not a real PDF file", cfg)
    assert exc_sig.value.error_code == "INVALID_FILE_SIGNATURE"

    with pytest.raises(IngestionValidationError):
        validate_upload("fake.txt", "text/plain", b"%PDF-1.4 disguised", cfg)

    # Oversized file
    with pytest.raises(IngestionValidationError) as exc_big:
        validate_upload("big.txt", "text/plain", b"A" * 60_000, cfg)
    assert exc_big.value.error_code == "FILE_TOO_LARGE"

    # DOCX macro rejection (normal ratio threshold) & zip-bomb expansion ratio check
    with pytest.raises(IngestionValidationError) as exc_macro:
        validate_upload(
            "macro.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            _make_docx_bytes(add_vba=True),
            UploadValidationConfig(),
        )
    assert exc_macro.value.error_code == "MACRO_CONTENT_FORBIDDEN"

    with pytest.raises(IngestionValidationError) as exc_bomb:
        validate_upload("bomb.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", _make_zip_bomb_docx(), cfg)
    assert exc_bomb.value.error_code == "DOCX_ZIP_BOMB"

    # Scanned image-only / blank PDF fails closed
    blank_pdf = _make_blank_pdf_bytes()
    v_blank = validate_upload("blank.pdf", "application/pdf", blank_pdf, UploadValidationConfig())
    with pytest.raises(IngestionValidationError) as exc_scan:
        parse_document(".pdf", v_blank.payload, "blank", UploadValidationConfig())
    assert exc_scan.value.error_code == "SCANNED_PDF_UNSUPPORTED"


def test_untrusted_text_cannot_grant_access_and_distinct_policies_never_merge() -> None:
    policies = build_phase4_policies()
    # Two distinct policies that share identical "restricted" classification!
    policies["pol_clone_a"] = {**policies["pol_aster_hr_comp"], "id": "pol_clone_a"}
    policies["pol_clone_b"] = {**policies["pol_aster_hr_comp"], "id": "pol_clone_b"}

    detector = SecurityBoundaryDetector()
    cfg = UploadValidationConfig()

    # 1. Document text tries to claim [POLICY: public] on sensitive paragraph without trusted mapping -> quarantined!
    untrusted_md = b"# Memo\n\nGeneral text.\n\n[POLICY: public]\nSecret executive payout $9M."
    parsed = parse_document(".md", untrusted_md, "Memo", cfg)
    with pytest.raises(IngestionQuarantineError) as exc_q:
        detector.resolve_and_partition(
            parsed,
            TrustedIngestionMetadata(
                tenant_id="aster",
                document_id="doc_untrusted",
                department_id="hr",
                document_type="memo",
                source_policy_id="pol_aster_public",
            ),
            policies,
        )
    assert exc_q.value.reason_code == "AMBIGUOUS_UNTRUSTED_POLICY_HINT"

    # 2. Missing source policy -> quarantined!
    with pytest.raises(IngestionQuarantineError):
        detector.resolve_and_partition(
            parsed,
            TrustedIngestionMetadata(
                tenant_id="aster",
                document_id="doc_missing",
                department_id="hr",
                document_type="memo",
                source_policy_id="pol_nonexistent",
            ),
            policies,
        )

    # 3. Adjacent spans assigned pol_clone_a vs pol_clone_b (same classification!) keep separate boundaries,
    #    AND AI restrictive suggestion tightens without replacing source policy.
    md2 = b"# Specs\n\nRegion A content.\n\nRegion B content.\n\nRegion C AI restricted."
    p2 = parse_document(".md", md2, "Specs", cfg)
    regions = detector.resolve_and_partition(
        p2,
        TrustedIngestionMetadata(
            tenant_id="aster",
            document_id="doc_distinct",
            department_id="hr",
            document_type="spec",
            source_policy_id="pol_aster_public",
            span_policies={"blk_0002": "pol_clone_a", "blk_0003": "pol_clone_b", "blk_0004": "pol_aster_public"},
            ai_restrictive_suggestions={"blk_0004": ("pol_aster_exec_strat",)},
        ),
        policies,
    )
    assert len(regions) == 4  # Heading(public), RegionA(clone_a), RegionB(clone_b), RegionC(public+exec)
    assert "pol_aster_exec_strat" in regions[-1].effective_policy_ids
    assert "pol_aster_public" in regions[-1].effective_policy_ids


def test_overlap_never_crosses_boundary_near_confidential_text() -> None:
    policies = build_phase4_policies()
    detector = SecurityBoundaryDetector()
    upload_cfg = UploadValidationConfig()

    # Large public block (>60 words) ending right before a confidential HR salary line containing a canary secret,
    # followed by another public paragraph (>60 words). Neither public chunk may ever contain canary overlap!
    canary = "CANARY_SECRET_SALARY_999444"
    md = "\n\n".join(
        [
            "# Mixed Document",
            " ".join(f"publicword{i}" for i in range(45)),
            f"{canary} Executive compensation secret bonus 250000 USD.",
            " ".join(f"trailpublic{i}" for i in range(45)),
        ]
    ).encode("utf-8")

    parsed = parse_document(".md", md, "Mixed", upload_cfg)
    regions = detector.resolve_and_partition(
        parsed,
        TrustedIngestionMetadata(
            tenant_id="aster",
            document_id="doc_overlap_guard",
            department_id="hr",
            document_type="handbook",
            source_policy_id="pol_aster_public",
            span_policies={"blk_0003": "pol_aster_hr_comp"},
        ),
        policies,
    )
    chunker = PermissionAwareSemanticChunker(
        ChunkingConfig(target_chunk_tokens=30, max_chunk_tokens=60, min_chunk_tokens=10, overlap_tokens=15)
    )
    chunks = chunker.chunk_regions(regions, document_version=1)

    for ch in chunks:
        if "pol_aster_hr_comp" not in ch.effective_policy_ids:
            assert canary not in ch.text, f"Restricted canary leaked via overlap into {ch.chunk_id}"
        if ch.effective_policy_ids == ("pol_aster_public", "pol_aster_hr_comp"):
            assert "publicword" not in ch.text
            assert "trailpublic" not in ch.text


def test_phase4_dataset_independent_ground_truth_and_experiment_metrics() -> None:
    policies = build_phase4_policies()
    docs = build_phase4_eval_documents()
    detector = SecurityBoundaryDetector()
    upload_cfg = UploadValidationConfig()

    for d in docs:
        parsed = parse_document(".md", d.content.encode("utf-8"), d.title, upload_cfg)
        meta = TrustedIngestionMetadata(
            tenant_id=d.tenant_id,
            document_id=d.document_id,
            department_id=d.department_id,
            document_type=d.document_type,
            source_policy_id=d.source_policy_id,
            section_policies=d.section_policies,
            span_policies=d.span_policies,
        )
        regions = detector.resolve_and_partition(
            parsed, meta, policies, evaluated_at=datetime(2022, 6, 1, tzinfo=timezone.utc)
        )
        # Filter to body content regions (skipping section headings or verifying non-heading regions contain expected policies)
        body_pol_sets = [r.effective_policy_ids for r in regions if any(s.block_type != "heading" for s in r.spans)]
        assert body_pol_sets == d.expected_region_policies

    report = run_chunking_experiment(export_files=False)
    res = report["results"]
    assert res["permission_aware"]["security_boundary_violations"] == 0
    assert res["permission_aware"]["unauthorized_overlap_events"] == 0
    assert res["permission_aware"]["metadata_completeness_rate"] == 1.0
    assert res["fixed_size"]["security_boundary_violations"] > 0
    assert res["structure_aware"]["security_boundary_violations"] > 0
    assert res["structure_aware"]["unauthorized_overlap_events"] > 0
    assert "security_boundary_violation_rate" in res["permission_aware"]
    assert "unauthorized_overlap_rate" in res["permission_aware"]
    assert report["benchmark_status"] == "preliminary_controlled_5doc"


def test_task2_and_task3_fail_closed_effective_policies_and_uploader_scope() -> None:
    from backend.app.auth.identity import AuthenticatedSubject
    from backend.app.authorization.engine import AuthorizationService, EvaluationContext, ResourceContext

    policies = build_phase4_policies()
    svc = AuthorizationService()
    subj = AuthenticatedSubject(
        user_id="aster-hr-manager",
        tenant_id="aster",
        department_id="hr",
        clearance=3,
        active=True,
        roles=frozenset({"employee", "hr_manager", "manager"}),
        projects=frozenset(),
        oidc_sub="aster-hr-manager",
    )
    ctx = EvaluationContext(correlation_id="t2", evaluated_at="2026-12-10T00:00:00Z", policies=policies)

    # 1. Valid multi-policy conjunction + matching version allows
    d_ok = svc.authorize(
        subj,
        "read",
        ResourceContext(
            resource_type="chunk",
            resource_id="ch_1",
            tenant_id="aster",
            source_policy_id="pol_aster_public",
            chunk_policy_id="pol_aster_hr_comp",
            effective_policy_ids=("pol_aster_public", "pol_aster_hr_comp"),
            effective_policy_versions={"pol_aster_public": 1, "pol_aster_hr_comp": 2},
            document_id="doc_1",
        ),
        ctx,
    )
    assert d_ok.allowed is True

    # 2. Fail closed for empty, malformed, missing, deleted/inactive, cross-tenant, expired, invalid versions
    bad_cases = [
        ("empty_list", (), {"pol_aster_public": 1}),
        ("malformed_ids_type", "not-a-list", {"pol_aster_public": 1}),
        ("empty_id_element", ("",), {"": 1}),
        ("missing_policy", ("pol_aster_public", "pol_does_not_exist"), {"pol_aster_public": 1, "pol_does_not_exist": 1}),
        ("cross_tenant_policy", ("pol_aster_public", "pol_birch_internal"), {"pol_aster_public": 1, "pol_birch_internal": 1}),
        ("expired_policy", ("pol_aster_public", "pol_aster_legal_expired"), {"pol_aster_public": 1, "pol_aster_legal_expired": 1}),
        ("malformed_versions", ("pol_aster_public",), ["bad"]),
        ("missing_version_key", ("pol_aster_public",), {}),
        ("zero_version", ("pol_aster_public",), {"pol_aster_public": 0}),
        ("bool_version", ("pol_aster_public",), {"pol_aster_public": True}),
        ("future_version", ("pol_aster_public",), {"pol_aster_public": 99}),
    ]
    for label, eff_ids, eff_vers in bad_cases:
        dec = svc.authorize(
            subj,
            "read",
            ResourceContext(
                resource_type="chunk",
                resource_id=f"ch_{label}",
                tenant_id="aster",
                source_policy_id="pol_aster_public",
                chunk_policy_id="pol_aster_public",
                effective_policy_ids=eff_ids,
                effective_policy_versions=eff_vers,
                document_id="doc_1",
            ),
            ctx,
        )
        assert dec.allowed is False, f"{label} unexpectedly allowed"

    # 3. Current trusted policy state overrides historical effective_policy_versions (e.g., policy bumped to v3 and deactivated)
    mutated_policies = {k: dict(v) for k, v in policies.items()}
    mutated_policies["pol_aster_hr_comp"]["version"] = 3
    mutated_policies["pol_aster_hr_comp"]["active"] = False
    dec_revoked = svc.authorize(
        subj,
        "read",
        ResourceContext(
            resource_type="chunk",
            resource_id="ch_rev",
            tenant_id="aster",
            source_policy_id="pol_aster_public",
            chunk_policy_id="pol_aster_hr_comp",
            effective_policy_ids=("pol_aster_public", "pol_aster_hr_comp"),
            effective_policy_versions={"pol_aster_public": 1, "pol_aster_hr_comp": 2},
            document_id="doc_1",
        ),
        EvaluationContext(correlation_id="t2_rev", evaluated_at="2026-12-10T00:00:00Z", policies=mutated_policies),
    )
    assert dec_revoked.allowed is False

    # 4. Expired policy rejected during ingestion & non-admin ingestor cannot expand beyond department/clearance scope
    detector = SecurityBoundaryDetector()
    parsed = parse_document(".md", b"# Doc\n\nBody text.", "Doc", UploadValidationConfig())
    with pytest.raises(IngestionQuarantineError) as exc_exp:
        detector.resolve_and_partition(
            parsed,
            TrustedIngestionMetadata(
                tenant_id="aster", document_id="d_exp", department_id="legal",
                document_type="memo", source_policy_id="pol_aster_legal_expired",
            ),
            policies,
        )
    assert exc_exp.value.reason_code == "POLICY_EXPIRED"

    ingestor_hr = AuthenticatedSubject(
        user_id="hr-ing", tenant_id="aster", department_id="hr", clearance=2,
        active=True, roles=frozenset({"ingestor", "employee"}), projects=frozenset(), oidc_sub="hr-ing",
    )
    with pytest.raises(IngestionQuarantineError) as exc_scope:
        detector.resolve_and_partition(
            parsed,
            TrustedIngestionMetadata(
                tenant_id="aster", document_id="d_scope", department_id="hr",
                document_type="memo", source_policy_id="pol_aster_public",
                span_policies={"blk_0002": "pol_aster_fin_table"},  # foreign finance dept + clearance 3 > 2
            ),
            policies,
            uploader=ingestor_hr,
        )
    assert exc_scope.value.reason_code == "UNAUTHORIZED_POLICY_SCOPE"

    # 5. Identical content under different tenants, doc IDs, or permission policies yields distinct metadata_sha256
    m1 = TrustedIngestionMetadata("aster", "doc_1", "hr", "memo", "pol_aster_public")
    m2 = TrustedIngestionMetadata("aster", "doc_1", "hr", "memo", "pol_aster_hr_comp")
    m3 = TrustedIngestionMetadata("birch", "doc_1", "hr", "memo", "pol_aster_public")
    assert len({m1.metadata_sha256(), m2.metadata_sha256(), m3.metadata_sha256()}) == 3
