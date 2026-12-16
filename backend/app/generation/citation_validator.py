"""Citation identity validation and separate evidence-support checking (§15)."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import (
    AuthorizationService,
    EvaluationContext,
    ResourceContext,
)
from backend.app.generation.models import (
    CitationValidationResult,
    TrustedContextSource,
    ValidatedCitation,
)

_INLINE_CITE_RE = re.compile(r"\[?(S\d+)\]?")
_GROUNDING_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")
_STOPWORDS = frozenset(
    {
        "the", "and", "for", "are", "with", "that", "this", "from", "have", "must", "only",
        "not", "based", "authorized", "records", "document", "documents", "source", "sources",
        "information", "found", "insufficient", "evidence", "can", "all", "per", "any", "into",
        "than", "when", "does", "what", "which", "how", "who", "its", "their", "been", "were",
        "will", "may", "also", "such", "more", "most", "within", "across", "using", "under",
    }
)


def _content_tokens(text: str) -> set[str]:
    return {
        tok
        for tok in _GROUNDING_TOKEN_RE.findall(text.lower())
        if (len(tok) >= 3 or tok.isdigit()) and tok not in _STOPWORDS
    }


def _numbers_in(text: str) -> set[str]:
    return set(re.findall(r"\b\d+(?:\.\d+)?\b", text))


def compute_evidence_support(answer_text: str, source_content: str) -> tuple[bool, float]:
    """Heuristic lexical + numeric factual grounding check separating identity validity from support (§15)."""
    ans_toks = _content_tokens(answer_text)
    src_toks = _content_tokens(source_content)
    if not ans_toks or not src_toks:
        return False, 0.0
    overlap = len(ans_toks & src_toks)
    # Require either strong token overlap against cited source or exact numeric preservation when numbers exist.
    tok_ratio = overlap / max(1, min(len(ans_toks), 12))
    src_nums = _numbers_in(source_content)
    ans_nums = _numbers_in(answer_text)
    num_bonus = 0.2 if (ans_nums and (ans_nums & src_nums)) else 0.0
    score = round(min(1.0, tok_ratio + num_bonus), 4)
    return (overlap >= 2 or (overlap >= 1 and num_bonus > 0.0)), score


class CitationValidator:
    """Validates citation identity, live authorization, context presence, and factual grounding."""

    def __init__(self, authz_service: AuthorizationService) -> None:
        self._authz = authz_service

    def validate(
        self,
        *,
        subject: AuthenticatedSubject,
        answer_text: str,
        claimed_citations: Sequence[str],
        context_sources: Sequence[TrustedContextSource],
        included_in_prompt_ids: Sequence[str],
        policies_snapshot: Mapping[str, Mapping[str, Any]] | None = None,
        evaluated_at: str | None = None,
        live_chunk_versions: Mapping[str, int] | None = None,
    ) -> CitationValidationResult:
        by_id = {s.citation_id: s for s in context_sources}
        prompt_id_set = set(included_in_prompt_ids)
        eval_ctx = EvaluationContext(
            evaluated_at=evaluated_at,
            policies=policies_snapshot,
        )

        # Merge explicit JSON citations and inline [S#] references from answer_text without duplicates
        inline_ids = re.findall(r"\[(S\d+)\]", answer_text)
        seen_raw: dict[str, None] = {}
        for raw in list(claimed_citations) + inline_ids:
            cleaned = str(raw).strip().upper()
            if cleaned.startswith("[") and cleaned.endswith("]"):
                cleaned = cleaned[1:-1].strip()
            if cleaned:
                seen_raw.setdefault(cleaned, None)

        valid: list[ValidatedCitation] = []
        invalid_ids: list[str] = []
        unsupported: list[str] = []
        all_auth = True

        for cid in seen_raw:
            src = by_id.get(cid)
            if src is None or cid not in prompt_id_set:
                invalid_ids.append(cid)
                continue
            if live_chunk_versions is not None:
                live_ver = live_chunk_versions.get(src.chunk_id)
                if live_ver is None or int(live_ver) != int(src.document_version):
                    invalid_ids.append(cid)
                    all_auth = False
                    continue

            decision = self._authz.authorize(
                subject,
                "read",
                ResourceContext(
                    resource_type="chunk",
                    resource_id=src.chunk_id,
                    tenant_id=src.tenant_id,
                    document_id=src.document_id,
                    source_policy_id=src.source_policy_id,
                    chunk_policy_id=src.chunk_policy_id,
                    effective_policy_ids=src.effective_policy_ids,
                    effective_policy_versions=src.effective_policy_versions,
                    document_active=True,
                    chunk_active=True,
                ),
                eval_ctx,
            )
            if not decision.allowed:
                invalid_ids.append(cid)
                all_auth = False
                continue

            supported, support_score = compute_evidence_support(answer_text, src.content)
            if not supported:
                unsupported.append(cid)
            valid.append(
                ValidatedCitation(
                    citation_id=src.citation_id,
                    document_id=src.document_id,
                    document_version=src.document_version,
                    section_id=src.section_id,
                    page_number=src.page_number,
                    source_offset_start=src.source_offset_start,
                    source_offset_end=src.source_offset_end,
                    supported=supported,
                    support_score=support_score,
                )
            )

        supported_cnt = sum(1 for v in valid if v.supported)
        ratio = round(supported_cnt / len(valid), 4) if valid else 0.0
        return CitationValidationResult(
            valid_citations=tuple(valid),
            invalid_citation_ids=tuple(invalid_ids),
            unsupported_citations=tuple(unsupported),
            grounded_claim_ratio=ratio,
            all_cited_sources_authorized=all_auth,
        )
