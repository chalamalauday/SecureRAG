"""Phase 8A secure conversation management, history revalidation, and citation verification routes."""
from __future__ import annotations

import uuid
from typing import Literal, cast

from fastapi import APIRouter, Depends, Query, status

from backend.app.api.deps import (
    get_audit_service,
    get_conversation_service,
    get_correlation_id,
    get_current_subject,
)
from backend.app.audit.service import AuditService
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.conversations.service import ConversationService
from backend.app.core.exceptions import VectorUnavailableError
from backend.app.generation.models import GenerationOutcome
from backend.app.llm.provider import LLMTimeoutError, LLMUnavailableError
from backend.app.retrieval.reranker import CrossEncoderUnavailableError
from backend.app.schemas.ask import AskResponse, CitationItem, GenerationSecurityMetadata
from backend.app.schemas.conversations import (
    CitationRevalidateRequest,
    CitationRevalidateResponse,
    ConversationAskRequest,
    ConversationAskResponse,
    ConversationCreateRequest,
    ConversationDetailResponse,
    ConversationListResponse,
    ConversationMemoryStatus,
    ConversationMessageResponse,
    ConversationSummaryResponse,
    ConversationUpdateRequest,
    MessageFeedbackRequest,
)

router = APIRouter(prefix="/api/v1", tags=["conversations"])


def _to_ask_response(outcome: GenerationOutcome) -> AskResponse:
    tr = outcome.trace
    return AskResponse(
        request_id=outcome.request_id,
        status=cast(Literal["answered", "insufficient_evidence", "generation_unavailable"], outcome.status),
        answer=outcome.answer,
        evidence_sufficient=outcome.evidence_sufficient,
        retrieval_mode=outcome.retrieval_mode,
        model_name=outcome.model_name,
        model_digest=outcome.model_digest,
        citations=[
            CitationItem(
                citation_id=c.citation_id,
                document_id=c.document_id,
                document_version=c.document_version,
                section_id=c.section_id,
                page_number=c.page_number,
                source_offset_start=c.source_offset_start,
                source_offset_end=c.source_offset_end,
                supported=c.supported,
                support_score=c.support_score,
            )
            for c in outcome.citations
        ],
        security=GenerationSecurityMetadata(
            actual_retrieval_mode=tr.actual_retrieval_mode,
            retrieved_authorized_candidates=tr.retrieved_authorized_candidates,
            context_source_count=tr.context_source_count,
            unauthorized_context_sources=tr.unauthorized_context_sources,
            llm_input_tokens=tr.llm_input_tokens,
            llm_output_tokens=tr.llm_output_tokens,
            invalid_citations=tr.invalid_citations,
            unsupported_claims=tr.unsupported_claims,
            final_authorization_denials=tr.final_authorization_denials,
            discarded_generations=tr.discarded_generations,
            regeneration_attempts=tr.regeneration_attempts,
            abstention_outcome=tr.abstention_outcome,
            budget_dropped_sources=tr.budget_dropped_sources,
            retrieval_latency_ms=tr.retrieval_latency_ms,
            context_build_latency_ms=tr.context_build_latency_ms,
            generation_latency_ms=tr.generation_latency_ms,
            validation_latency_ms=tr.validation_latency_ms,
            total_latency_ms=tr.total_latency_ms,
        ),
    )


@router.post("/conversations", response_model=ConversationSummaryResponse, status_code=status.HTTP_201_CREATED)
def create_conversation(
    payload: ConversationCreateRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    conv_service: ConversationService = Depends(get_conversation_service),
    correlation_id: str = Depends(get_correlation_id),
) -> ConversationSummaryResponse:
    row = conv_service.create_conversation(
        subject, title=payload.title, correlation_id=correlation_id
    )
    return ConversationSummaryResponse(**row)


@router.get("/conversations", response_model=ConversationListResponse)
def list_conversations(
    include_archived: bool = Query(default=False),
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    subject: AuthenticatedSubject = Depends(get_current_subject),
    conv_service: ConversationService = Depends(get_conversation_service),
) -> ConversationListResponse:
    res = conv_service.list_conversations(
        subject,
        include_archived=include_archived,
        search=search,
        limit=limit,
        offset=offset,
    )
    return ConversationListResponse(
        items=[ConversationSummaryResponse(**x) for x in res["items"]],
        total=res["total"],
        limit=res["limit"],
        offset=res["offset"],
    )


@router.get("/conversations/{conversation_id}", response_model=ConversationDetailResponse)
def get_conversation(
    conversation_id: uuid.UUID,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    conv_service: ConversationService = Depends(get_conversation_service),
    correlation_id: str = Depends(get_correlation_id),
) -> ConversationDetailResponse:
    res = conv_service.get_conversation(
        subject, conversation_id, correlation_id=correlation_id
    )
    return ConversationDetailResponse(
        conversation=ConversationSummaryResponse(**res["conversation"]),
        messages=[ConversationMessageResponse(**m) for m in res["messages"]],
        memory_status=ConversationMemoryStatus(**res["memory_status"]),
    )


@router.patch("/conversations/{conversation_id}", response_model=ConversationSummaryResponse)
def update_conversation(
    conversation_id: uuid.UUID,
    payload: ConversationUpdateRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    conv_service: ConversationService = Depends(get_conversation_service),
    correlation_id: str = Depends(get_correlation_id),
) -> ConversationSummaryResponse:
    row = conv_service.update_conversation(
        subject,
        conversation_id,
        title=payload.title,
        archived=payload.archived,
        correlation_id=correlation_id,
    )
    return ConversationSummaryResponse(**row)


@router.delete("/conversations/{conversation_id}")
def delete_conversation(
    conversation_id: uuid.UUID,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    conv_service: ConversationService = Depends(get_conversation_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, str]:
    return conv_service.delete_conversation(
        subject, conversation_id, correlation_id=correlation_id
    )


@router.post("/conversations/{conversation_id}/ask", response_model=ConversationAskResponse)
def ask_in_conversation(
    conversation_id: uuid.UUID,
    payload: ConversationAskRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    conv_service: ConversationService = Depends(get_conversation_service),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> ConversationAskResponse:
    try:
        persisted, outcome = conv_service.ask_in_conversation(
            subject,
            conversation_id,
            query=payload.query,
            mode=payload.mode,
            top_k=payload.top_k,
            dense_candidates=payload.dense_candidates,
            lexical_candidates=payload.lexical_candidates,
            fused_candidates=payload.fused_candidates,
            min_similarity=payload.min_similarity,
            max_output_tokens=payload.max_output_tokens,
            temperature=payload.temperature,
            allow_degraded_fallback=payload.allow_degraded_fallback,
            use_conversation_memory=payload.use_conversation_memory,
            parent_message_id=payload.parent_message_id,
            correlation_id=correlation_id,
        )
    except (
        VectorUnavailableError,
        CrossEncoderUnavailableError,
        LLMUnavailableError,
        LLMTimeoutError,
    ) as exc:
        audit_service.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="conversations:ask",
            resource_type="conversation",
            resource_id=str(conversation_id),
            decision="deny",
            reason_code=exc.error_code,
            correlation_id=correlation_id,
        )
        raise

    return ConversationAskResponse(
        conversation=ConversationSummaryResponse(**persisted["conversation"]),
        user_message=ConversationMessageResponse(**persisted["user_message"]),
        assistant_message=ConversationMessageResponse(**persisted["assistant_message"]),
        ask_response=_to_ask_response(outcome),
    )


@router.post(
    "/conversations/{conversation_id}/messages/{message_id}/feedback",
    response_model=ConversationMessageResponse,
)
def submit_message_feedback(
    conversation_id: uuid.UUID,
    message_id: uuid.UUID,
    payload: MessageFeedbackRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    conv_service: ConversationService = Depends(get_conversation_service),
    correlation_id: str = Depends(get_correlation_id),
) -> ConversationMessageResponse:
    row = conv_service.submit_feedback(
        subject,
        conversation_id,
        message_id,
        rating=payload.rating,
        note=payload.note,
        correlation_id=correlation_id,
    )
    return ConversationMessageResponse(**row)


@router.post("/citations/revalidate", response_model=CitationRevalidateResponse)
def revalidate_citation_access(
    payload: CitationRevalidateRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    conv_service: ConversationService = Depends(get_conversation_service),
    correlation_id: str = Depends(get_correlation_id),
) -> CitationRevalidateResponse:
    row = conv_service.revalidate_citation(
        subject,
        document_id=payload.document_id,
        section_id=payload.section_id,
        document_version=payload.document_version,
        citation_id=payload.citation_id,
        correlation_id=correlation_id,
    )
    return CitationRevalidateResponse(**row)
