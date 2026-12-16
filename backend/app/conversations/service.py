"""Secure permission-aware conversation persistence, dependency revalidation, and bounded memory."""
from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, func, select, text

from backend.app.audit.service import AuditService
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import (
    AuthorizationService,
    EvaluationContext,
    ResourceContext,
)
from backend.app.core.exceptions import BadRequestError, ResourceNotFoundError
from backend.app.database.session import RuntimeDatabaseBroker
from backend.app.generation.answer_generator import SAFE_ABSTENTION_ANSWER
from backend.app.generation.models import GenerationOutcome
from backend.app.generation.service import SecureRAGGenerationService
from backend.app.llm.provider import estimate_token_count
from backend.app.models.documents import Document, DocumentChunk, DocumentSection
from backend.app.models.runtime import Conversation, ConversationSummary, Message, MessageDependency
from backend.app.retrieval.authz_context import SharedAuthorizationContext

INVALIDATED_MESSAGE_NOTICE = (
    "This response is no longer available because your access permissions changed or one of its underlying source documents was updated or removed."
)


def _auto_title(query: str) -> str:
    cleaned = " ".join(query.strip().split())
    if not cleaned:
        return "New conversation"
    return cleaned[:77] + "..." if len(cleaned) > 80 else cleaned


class ConversationService:
    """Manages user-owned conversations with FORCE RLS, dependency revalidation, and bounded memory."""

    _LIVE_CHUNK_CHECK_SQL = text(
        """
        SELECT c.tenant_id,
               c.id AS chunk_id,
               c.document_id,
               c.document_version,
               c.section_id,
               c.policy_id,
               c.content,
               c.content_sha256,
               c.effective_policy_ids,
               c.effective_policy_versions,
               d.source_policy_id,
               d.current_version AS doc_current_version,
               d.active AS document_active,
               c.active AS chunk_active
        FROM rag.document_chunks c
        JOIN rag.documents d
          ON d.tenant_id = c.tenant_id
         AND d.id = c.document_id
        WHERE c.tenant_id = :tenant_id
          AND c.id = ANY(:chunk_ids)
          AND d.active
          AND c.active
          AND c.document_version = d.current_version
          AND jsonb_typeof(c.effective_policy_ids) = 'array'
          AND jsonb_array_length(c.effective_policy_ids) > 0
          AND c.effective_policy_ids ? c.policy_id
          AND d.source_policy_id IS NOT NULL
        """
    )

    def __init__(
        self,
        *,
        runtime_broker: RuntimeDatabaseBroker,
        authz_service: AuthorizationService,
        audit_service: AuditService,
        generation_service: SecureRAGGenerationService,
        max_history_turns: int = 6,
        max_history_tokens: int = 800,
    ) -> None:
        self._runtime_broker = runtime_broker
        self._authz = authz_service
        self._audit = audit_service
        self._generation = generation_service
        self._max_history_turns = max(0, max_history_turns)
        self._max_history_tokens = max(0, max_history_tokens)

    def _conv_summary(
        self,
        conv: Conversation,
        msg_count: int,
        inv_count: int,
    ) -> dict[str, Any]:
        return {
            "id": conv.id,
            "tenant_id": conv.tenant_id,
            "user_id": conv.user_id,
            "title": conv.title or "New conversation",
            "archived": bool(conv.archived),
            "archived_at": conv.archived_at,
            "created_at": conv.created_at,
            "updated_at": conv.updated_at,
            "last_message_at": conv.last_message_at,
            "message_count": msg_count,
            "invalidated_message_count": inv_count,
        }

    def _msg_dict(self, msg: Message, dep_count: int) -> dict[str, Any]:
        is_inv = msg.status == "invalidated"
        return {
            "id": msg.id,
            "conversation_id": msg.conversation_id,
            "role": msg.role,
            "content": INVALIDATED_MESSAGE_NOTICE if is_inv else msg.content,
            "status": msg.status,
            "invalidation_reason": msg.invalidation_reason,
            "invalidated_at": msg.invalidated_at,
            "citations": [] if is_inv else list(msg.citations or []),
            "model_name": msg.model_name,
            "model_digest": msg.model_digest,
            "retrieval_mode": msg.retrieval_mode,
            "security_metadata": dict(msg.security_metadata or {}),
            "feedback": dict(msg.feedback) if msg.feedback is not None else None,
            "parent_message_id": msg.parent_message_id,
            "created_at": msg.created_at,
            "dependency_count": 0 if is_inv else dep_count,
        }

    def create_conversation(
        self,
        subject: AuthenticatedSubject,
        *,
        title: str = "New conversation",
        correlation_id: str = "",
    ) -> dict[str, Any]:
        clean_title = " ".join(title.strip().split())[:200] or "New conversation"
        now = datetime.now(UTC)
        conv_id = uuid.uuid4()
        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            conv = Conversation(
                id=conv_id,
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                title=clean_title,
                archived=False,
                last_message_at=now,
            )
            session.add(conv)
            session.flush()
            session.refresh(conv)
            summary = self._conv_summary(conv, 0, 0)

        self._audit.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="conversations:create",
            resource_type="conversation",
            resource_id=str(conv_id),
            decision="allow",
            reason_code="CONVERSATION_CREATED",
            correlation_id=correlation_id,
        )
        return summary

    def list_conversations(
        self,
        subject: AuthenticatedSubject,
        *,
        include_archived: bool = False,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            stmt = select(Conversation).where(
                Conversation.tenant_id == subject.tenant_id,
                Conversation.user_id == subject.user_id,
            )
            if not include_archived:
                stmt = stmt.where(Conversation.archived.is_(False))
            if search and search.strip():
                term = f"%{search.strip()}%"
                stmt = stmt.where(Conversation.title.ilike(term))
            convs = (
                session.execute(stmt.order_by(desc(Conversation.last_message_at)))
                .scalars()
                .all()
            )
            total = len(convs)
            page = convs[offset : offset + limit]
            conv_ids = [c.id for c in page]
            counts: dict[uuid.UUID, tuple[int, int]] = {}
            if conv_ids:
                rows = session.execute(
                    select(
                        Message.conversation_id,
                        func.count(Message.id),
                        func.count(Message.id).filter(Message.status == "invalidated"),
                    )
                    .where(Message.conversation_id.in_(conv_ids))
                    .group_by(Message.conversation_id)
                ).all()
                for cid, tot_m, inv_m in rows:
                    counts[cid] = (int(tot_m), int(inv_m))
            items = [
                self._conv_summary(c, *counts.get(c.id, (0, 0)))
                for c in page
            ]
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def update_conversation(
        self,
        subject: AuthenticatedSubject,
        conversation_id: uuid.UUID,
        *,
        title: str | None = None,
        archived: bool | None = None,
        correlation_id: str = "",
    ) -> dict[str, Any]:
        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            conv = session.execute(
                select(Conversation).where(
                    Conversation.id == conversation_id,
                    Conversation.tenant_id == subject.tenant_id,
                    Conversation.user_id == subject.user_id,
                )
            ).scalar_one_or_none()
            if conv is None:
                raise ResourceNotFoundError("Conversation not found")

            if title is not None:
                clean = " ".join(title.strip().split())[:200]
                if not clean:
                    raise BadRequestError("Conversation title cannot be empty", "INVALID_TITLE")
                conv.title = clean
            if archived is not None:
                conv.archived = bool(archived)
                conv.archived_at = datetime.now(UTC) if archived else None
            session.flush()
            session.refresh(conv)
            tot_m, inv_m = session.execute(
                select(
                    func.count(Message.id),
                    func.count(Message.id).filter(Message.status == "invalidated"),
                ).where(Message.conversation_id == conv.id)
            ).one()
            summary = self._conv_summary(conv, int(tot_m or 0), int(inv_m or 0))

        self._audit.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="conversations:update",
            resource_type="conversation",
            resource_id=str(conversation_id),
            decision="allow",
            reason_code="CONVERSATION_UPDATED",
            correlation_id=correlation_id,
        )
        return summary

    def delete_conversation(
        self,
        subject: AuthenticatedSubject,
        conversation_id: uuid.UUID,
        *,
        correlation_id: str = "",
    ) -> dict[str, str]:
        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            conv = session.execute(
                select(Conversation).where(
                    Conversation.id == conversation_id,
                    Conversation.tenant_id == subject.tenant_id,
                    Conversation.user_id == subject.user_id,
                )
            ).scalar_one_or_none()
            if conv is None:
                raise ResourceNotFoundError("Conversation not found")
            session.delete(conv)

        self._audit.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="conversations:delete",
            resource_type="conversation",
            resource_id=str(conversation_id),
            decision="allow",
            reason_code="CONVERSATION_DELETED",
            correlation_id=correlation_id,
        )
        return {"deleted_id": str(conversation_id)}

    def _revalidate_conversation_messages_in_session(
        self,
        session: Any,
        subject: AuthenticatedSubject,
        conversation_id: uuid.UUID,
        *,
        shared_ctx: SharedAuthorizationContext,
    ) -> tuple[list[Message], dict[uuid.UUID, int], int]:
        """Revalidate every active assistant message's dependencies against current permissions & live chunks.

        Conservative fail-closed behavior:
        - Any active assistant message lacking dependency rows is invalidated (`MISSING_SOURCE_PROVENANCE`).
        - Any dependency missing, stale-versioned, hash-mismatched, or denied invalidates the ENTIRE message.
        """
        messages = (
            session.execute(
                select(Message)
                .where(
                    Message.conversation_id == conversation_id,
                    Message.tenant_id == subject.tenant_id,
                    Message.user_id == subject.user_id,
                )
                .order_by(Message.created_at)
            )
            .scalars()
            .all()
        )
        if not messages:
            return [], {}, 0

        msg_ids = [m.id for m in messages if m.role == "assistant"]
        deps_by_msg: dict[uuid.UUID, list[MessageDependency]] = {}
        all_chunk_ids: set[str] = set()
        if msg_ids:
            dep_rows = (
                session.execute(
                    select(MessageDependency).where(
                        MessageDependency.message_id.in_(msg_ids),
                        MessageDependency.tenant_id == subject.tenant_id,
                        MessageDependency.user_id == subject.user_id,
                    )
                )
                .scalars()
                .all()
            )
            for d in dep_rows:
                deps_by_msg.setdefault(d.message_id, []).append(d)
                all_chunk_ids.add(d.chunk_id)

        live_rows: dict[str, dict[str, Any]] = {}
        if all_chunk_ids:
            rows = (
                session.execute(
                    self._LIVE_CHUNK_CHECK_SQL,
                    {"tenant_id": subject.tenant_id, "chunk_ids": sorted(all_chunk_ids)},
                )
                .mappings()
                .all()
            )
            live_rows = {str(r["chunk_id"]): dict(r) for r in rows}

        eval_ctx = shared_ctx.build_eval_context()
        subject_active = subject.active
        newly_invalidated_ids: set[str] = set()
        dep_counts: dict[uuid.UUID, int] = {}

        for m in messages:
            if m.role != "assistant":
                dep_counts[m.id] = 0
                continue
            m_deps = deps_by_msg.get(m.id, [])
            dep_counts[m.id] = len(m_deps)
            if m.status != "active":
                continue

            invalid_reason: str | None = None
            if not subject_active:
                invalid_reason = "SUBJECT_INACTIVE"
            elif not m_deps:
                # Conservative rule: historical assistant answers without provenance cannot be verified
                invalid_reason = "MISSING_SOURCE_PROVENANCE"
            else:
                for dep in m_deps:
                    row = live_rows.get(dep.chunk_id)
                    if row is None:
                        invalid_reason = "SOURCE_MISSING_OR_RLS_DENIED"
                        break
                    db_hash = hashlib.sha256(str(row["content"]).encode("utf-8")).hexdigest()
                    if (
                        db_hash != dep.content_hash
                        or int(row["document_version"]) != int(dep.document_version)
                        or int(row["document_version"]) != int(row["doc_current_version"])
                    ):
                        invalid_reason = "SOURCE_MODIFIED_OR_STALE_VERSION"
                        break
                    decision = self._authz.authorize(
                        subject,
                        "read",
                        ResourceContext(
                            resource_type="chunk",
                            resource_id=dep.chunk_id,
                            tenant_id=dep.tenant_id,
                            document_id=str(row["document_id"]),
                            source_policy_id=str(row["source_policy_id"]),
                            chunk_policy_id=str(row["policy_id"]),
                            effective_policy_ids=tuple(str(x) for x in (row["effective_policy_ids"] or ())),
                            effective_policy_versions={
                                str(k): int(v) for k, v in (row["effective_policy_versions"] or {}).items()
                            },
                            document_active=True,
                            chunk_active=True,
                        ),
                        eval_ctx,
                    )
                    if not decision.allowed:
                        invalid_reason = f"POLICY_DENIED:{decision.internal_reason}"
                        break

            if invalid_reason is not None:
                m.status = "invalidated"
                m.invalidation_reason = invalid_reason
                m.invalidated_at = datetime.now(UTC)
                m.content = INVALIDATED_MESSAGE_NOTICE
                m.citations = []
                dep_counts[m.id] = 0
                newly_invalidated_ids.add(str(m.id))

        # Also invalidate any derived conversation summary that relied on invalidated messages or chunks
        summaries = (
            session.execute(
                select(ConversationSummary).where(
                    ConversationSummary.conversation_id == conversation_id,
                    ConversationSummary.status == "active",
                )
            )
            .scalars()
            .all()
        )
        if summaries:
            invalid_msg_id_set = {str(m.id) for m in messages if m.status == "invalidated"}
            for sm in summaries:
                src_msgs = {str(x) for x in (sm.source_message_ids or [])}
                if src_msgs & invalid_msg_id_set:
                    sm.status = "invalidated"
                    sm.invalidated_at = datetime.now(UTC)
                    continue
                for dep_ref in sm.source_chunk_dependencies or []:
                    cid = str(dep_ref.get("chunk_id", ""))
                    if cid not in live_rows:
                        sm.status = "invalidated"
                        sm.invalidated_at = datetime.now(UTC)
                        break

        session.flush()
        return messages, dep_counts, len(newly_invalidated_ids)

    def _build_bounded_history(
        self,
        messages: list[Message],
    ) -> tuple[list[tuple[str, str]], int]:
        """Select bounded active, revalidated history turns for LLM memory (§8)."""
        if self._max_history_turns <= 0 or self._max_history_tokens <= 0:
            excluded = sum(1 for m in messages if m.role == "assistant" and m.status == "invalidated")
            return [], excluded

        excluded_invalidated = sum(
            1 for m in messages if m.role == "assistant" and m.status == "invalidated"
        )
        # Pair sequential user/assistant turns cleanly; exclude any turn whose assistant reply was invalidated
        eligible_turns: list[tuple[str, str]] = []
        idx = 0
        while idx < len(messages):
            cur = messages[idx]
            if (
                cur.role == "user"
                and idx + 1 < len(messages)
                and messages[idx + 1].role == "assistant"
            ):
                asst = messages[idx + 1]
                if asst.status == "active":
                    eligible_turns.append(("user", cur.content))
                    eligible_turns.append(("assistant", asst.content))
                idx += 2
                continue
            idx += 1

        # Keep most recent turns within both turn limit and token budget
        selected: list[tuple[str, str]] = []
        used_tokens = 0
        for role, text_body in reversed(eligible_turns[-self._max_history_turns :]):
            toks = estimate_token_count(text_body) + 8
            if used_tokens + toks > self._max_history_tokens:
                break
            selected.append((role, text_body))
            used_tokens += toks
        selected.reverse()
        return selected, excluded_invalidated

    def get_conversation(
        self,
        subject: AuthenticatedSubject,
        conversation_id: uuid.UUID,
        *,
        correlation_id: str = "",
    ) -> dict[str, Any]:
        shared_ctx = SharedAuthorizationContext.create(subject, self._authz, correlation_id=correlation_id)
        shared_ctx.refresh()

        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            conv = session.execute(
                select(Conversation).where(
                    Conversation.id == conversation_id,
                    Conversation.tenant_id == subject.tenant_id,
                    Conversation.user_id == subject.user_id,
                )
            ).scalar_one_or_none()
            if conv is None:
                raise ResourceNotFoundError("Conversation not found")

            messages, dep_counts, newly_inv = self._revalidate_conversation_messages_in_session(
                session, subject, conversation_id, shared_ctx=shared_ctx
            )
            history, excluded_inv = self._build_bounded_history(messages)
            inv_total = sum(1 for m in messages if m.status == "invalidated")
            summary = self._conv_summary(conv, len(messages), inv_total)
            msg_items = [self._msg_dict(m, dep_counts.get(m.id, 0)) for m in messages]

        if newly_inv > 0:
            self._audit.record_event(
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                action="conversations:history_revalidated",
                resource_type="conversation",
                resource_id=str(conversation_id),
                decision="deny",
                reason_code="STALE_MESSAGES_INVALIDATED",
                correlation_id=correlation_id,
                details={"newly_invalidated": newly_inv},
            )

        return {
            "conversation": summary,
            "messages": msg_items,
            "memory_status": {
                "max_history_turns": self._max_history_turns,
                "max_history_tokens": self._max_history_tokens,
                "active_history_turns": len(history),
                "excluded_invalidated_turns": excluded_inv,
            },
        }

    def ask_in_conversation(
        self,
        subject: AuthenticatedSubject,
        conversation_id: uuid.UUID,
        *,
        query: str,
        mode: str = "hybrid_rerank",
        top_k: int = 5,
        dense_candidates: int = 20,
        lexical_candidates: int = 20,
        fused_candidates: int = 20,
        min_similarity: float = 0.0,
        max_output_tokens: int | None = None,
        temperature: float | None = None,
        allow_degraded_fallback: bool = False,
        use_conversation_memory: bool = True,
        parent_message_id: uuid.UUID | None = None,
        correlation_id: str = "",
    ) -> tuple[dict[str, Any], GenerationOutcome]:
        if not query or not query.strip():
            raise BadRequestError("Query must not be empty", "EMPTY_QUERY")

        shared_ctx = SharedAuthorizationContext.create(subject, self._authz, correlation_id=correlation_id)
        shared_ctx.refresh()

        history_for_llm: list[tuple[str, str]] = []
        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            conv = session.execute(
                select(Conversation).where(
                    Conversation.id == conversation_id,
                    Conversation.tenant_id == subject.tenant_id,
                    Conversation.user_id == subject.user_id,
                )
            ).scalar_one_or_none()
            if conv is None:
                raise ResourceNotFoundError("Conversation not found")

            messages, _, _ = self._revalidate_conversation_messages_in_session(
                session, subject, conversation_id, shared_ctx=shared_ctx
            )
            if use_conversation_memory:
                history_for_llm, _ = self._build_bounded_history(messages)

        outcome = self._generation.ask(
            subject,
            query,
            mode=mode,
            top_k=top_k,
            dense_candidates=dense_candidates,
            lexical_candidates=lexical_candidates,
            fused_candidates=fused_candidates,
            min_similarity=min_similarity,
            max_output_tokens=max_output_tokens,
            temperature=temperature,
            allow_degraded_fallback=allow_degraded_fallback,
            correlation_id=correlation_id,
            conversation_history=history_for_llm,
        )

        # Final pre-persistence consistency gate (§9): verify context_sources remain valid right before commit
        if outcome.status == "answered" and outcome.context_sources:
            kept, post_denials, _ = self._generation._revalidate_all_context_sources(
                subject,
                outcome.context_sources,
                shared_ctx=SharedAuthorizationContext.create(subject, self._authz, correlation_id=correlation_id),
                verify_live_db=True,
                policies_override=None,
                evaluated_at=None,
            )
            if post_denials > 0 or len(kept) < len(outcome.context_sources):
                from dataclasses import replace

                new_trace = replace(
                    outcome.trace,
                    final_authorization_denials=outcome.trace.final_authorization_denials + max(1, post_denials),
                    discarded_generations=outcome.trace.discarded_generations + 1,
                    abstention_outcome=True,
                )
                outcome = replace(
                    outcome,
                    status="insufficient_evidence",
                    answer=SAFE_ABSTENTION_ANSWER,
                    evidence_sufficient=False,
                    citations=(),
                    trace=new_trace,
                    context_sources=(),
                )

        now = datetime.now(UTC)
        user_msg_id = uuid.uuid4()
        asst_msg_id = uuid.uuid4()
        citations_json = [
            {
                "citation_id": c.citation_id,
                "document_id": c.document_id,
                "document_version": c.document_version,
                "section_id": c.section_id,
                "page_number": c.page_number,
                "source_offset_start": c.source_offset_start,
                "source_offset_end": c.source_offset_end,
                "supported": c.supported,
                "support_score": c.support_score,
            }
            for c in outcome.citations
        ]
        sec_meta = {
            "actual_retrieval_mode": outcome.trace.actual_retrieval_mode,
            "retrieved_authorized_candidates": outcome.trace.retrieved_authorized_candidates,
            "context_source_count": outcome.trace.context_source_count,
            "llm_input_tokens": outcome.trace.llm_input_tokens,
            "llm_output_tokens": outcome.trace.llm_output_tokens,
            "invalid_citations": outcome.trace.invalid_citations,
            "unsupported_claims": outcome.trace.unsupported_claims,
            "final_authorization_denials": outcome.trace.final_authorization_denials,
            "discarded_generations": outcome.trace.discarded_generations,
            "regeneration_attempts": outcome.trace.regeneration_attempts,
            "abstention_outcome": outcome.trace.abstention_outcome,
            "budget_dropped_sources": outcome.trace.budget_dropped_sources,
            "retrieval_latency_ms": outcome.trace.retrieval_latency_ms,
            "context_build_latency_ms": outcome.trace.context_build_latency_ms,
            "generation_latency_ms": outcome.trace.generation_latency_ms,
            "validation_latency_ms": outcome.trace.validation_latency_ms,
            "total_latency_ms": outcome.trace.total_latency_ms,
            "history_turns_used": len(history_for_llm),
        }

        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            conv = session.execute(
                select(Conversation).where(
                    Conversation.id == conversation_id,
                    Conversation.tenant_id == subject.tenant_id,
                    Conversation.user_id == subject.user_id,
                )
            ).scalar_one_or_none()
            if conv is None:
                raise ResourceNotFoundError("Conversation not found")

            if (not conv.title or conv.title == "New conversation"):
                conv.title = _auto_title(query)
            conv.last_message_at = now
            conv.updated_at = now

            user_msg = Message(
                id=user_msg_id,
                conversation_id=conversation_id,
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                role="user",
                content=query.strip(),
                citations=[],
                status="active",
                parent_message_id=parent_message_id,
                created_at=now,
            )
            asst_status = "active" if outcome.status == "answered" else "abstained"
            asst_msg = Message(
                id=asst_msg_id,
                conversation_id=conversation_id,
                tenant_id=subject.tenant_id,
                user_id=subject.user_id,
                role="assistant",
                content=outcome.answer,
                citations=citations_json,
                status=asst_status,
                parent_message_id=user_msg_id,
                model_name=outcome.model_name,
                model_digest=outcome.model_digest,
                retrieval_mode=outcome.actual_retrieval_mode,
                security_metadata=sec_meta,
                created_at=now,
            )
            session.add(user_msg)
            session.add(asst_msg)
            session.flush()

            dep_count = 0
            if asst_status == "active":
                for src in outcome.context_sources:
                    session.add(
                        MessageDependency(
                            id=uuid.uuid4(),
                            tenant_id=subject.tenant_id,
                            user_id=subject.user_id,
                            conversation_id=conversation_id,
                            message_id=asst_msg_id,
                            citation_id=src.citation_id,
                            chunk_id=src.chunk_id,
                            document_id=src.document_id,
                            document_version=src.document_version,
                            content_hash=src.content_hash,
                            source_policy_id=src.source_policy_id,
                            chunk_policy_id=src.chunk_policy_id,
                            effective_policy_ids=list(src.effective_policy_ids),
                            effective_policy_versions=dict(src.effective_policy_versions),
                        )
                    )
                    dep_count += 1

            session.flush()
            session.refresh(conv)
            session.refresh(user_msg)
            session.refresh(asst_msg)
            tot_m, inv_m = session.execute(
                select(
                    func.count(Message.id),
                    func.count(Message.id).filter(Message.status == "invalidated"),
                ).where(Message.conversation_id == conv.id)
            ).one()
            conv_summary = self._conv_summary(conv, int(tot_m or 0), int(inv_m or 0))
            user_dict = self._msg_dict(user_msg, 0)
            asst_dict = self._msg_dict(asst_msg, dep_count)

        self._audit.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="conversations:ask",
            resource_type="conversation",
            resource_id=str(conversation_id),
            decision="allow",
            reason_code="CONVERSATION_MESSAGE_PERSISTED",
            correlation_id=correlation_id,
            details={
                "status": outcome.status,
                "dependency_count": dep_count,
                "history_turns_used": len(history_for_llm),
            },
        )
        return (
            {
                "conversation": conv_summary,
                "user_message": user_dict,
                "assistant_message": asst_dict,
            },
            outcome,
        )

    def submit_feedback(
        self,
        subject: AuthenticatedSubject,
        conversation_id: uuid.UUID,
        message_id: uuid.UUID,
        *,
        rating: str,
        note: str | None = None,
        correlation_id: str = "",
    ) -> dict[str, Any]:
        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            msg = session.execute(
                select(Message).where(
                    Message.id == message_id,
                    Message.conversation_id == conversation_id,
                    Message.tenant_id == subject.tenant_id,
                    Message.user_id == subject.user_id,
                )
            ).scalar_one_or_none()
            if msg is None:
                raise ResourceNotFoundError("Message not found")
            msg.feedback = {
                "rating": rating,
                "note": note.strip() if note else None,
                "updated_at": datetime.now(UTC).isoformat(),
            }
            session.flush()
            session.refresh(msg)
            dep_cnt = int(
                session.execute(
                    select(func.count(MessageDependency.id)).where(MessageDependency.message_id == msg.id)
                ).scalar_one()
                or 0
            )
            res = self._msg_dict(msg, dep_cnt)

        self._audit.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="conversations:feedback",
            resource_type="message",
            resource_id=str(message_id),
            decision="allow",
            reason_code="MESSAGE_FEEDBACK_RECORDED",
            correlation_id=correlation_id,
            details={"rating": rating},
        )
        return res

    def revalidate_citation(
        self,
        subject: AuthenticatedSubject,
        *,
        document_id: str,
        section_id: str,
        document_version: int,
        citation_id: str | None = None,
        correlation_id: str = "",
    ) -> dict[str, Any]:
        """Revalidate citation access against live PostgreSQL RLS + committed policies."""
        policies = self._authz.load_tenant_policies(subject.tenant_id)
        eval_ctx = EvaluationContext(correlation_id=correlation_id, policies=policies)

        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            doc = session.execute(
                select(Document).where(
                    Document.tenant_id == subject.tenant_id,
                    Document.id == document_id,
                    Document.active.is_(True),
                    Document.current_version == document_version,
                )
            ).scalar_one_or_none()
            if doc is None:
                return {
                    "authorized": False,
                    "citation_id": citation_id,
                    "unavailable_reason": "This source is no longer available under your current access permissions or document version.",
                }

            doc_decision = self._authz.authorize(
                subject,
                "read",
                ResourceContext(
                    resource_type="document",
                    resource_id=doc.id,
                    tenant_id=doc.tenant_id,
                    source_policy_id=doc.source_policy_id,
                    document_id=doc.id,
                    document_active=doc.active,
                ),
                eval_ctx,
            )
            if not doc_decision.allowed:
                return {
                    "authorized": False,
                    "citation_id": citation_id,
                    "unavailable_reason": "This source is no longer available under your current access permissions or document version.",
                }

            sec = session.execute(
                select(DocumentSection).where(
                    DocumentSection.tenant_id == subject.tenant_id,
                    DocumentSection.document_id == document_id,
                    DocumentSection.id == section_id,
                )
            ).scalar_one_or_none()
            chunks = (
                session.execute(
                    select(DocumentChunk)
                    .where(
                        DocumentChunk.tenant_id == subject.tenant_id,
                        DocumentChunk.document_id == document_id,
                        DocumentChunk.section_id == section_id,
                        DocumentChunk.document_version == document_version,
                        DocumentChunk.active.is_(True),
                    )
                    .order_by(DocumentChunk.ordinal)
                )
                .scalars()
                .all()
            )

            allowed_chunks: list[DocumentChunk] = []
            for ch in chunks:
                ch_dec = self._authz.authorize(
                    subject,
                    "read",
                    ResourceContext(
                        resource_type="chunk",
                        resource_id=ch.id,
                        tenant_id=ch.tenant_id,
                        source_policy_id=doc.source_policy_id,
                        chunk_policy_id=ch.policy_id,
                        effective_policy_ids=tuple(ch.effective_policy_ids or ()),
                        effective_policy_versions=dict(ch.effective_policy_versions or {}),
                        document_id=doc.id,
                        document_active=doc.active,
                        chunk_active=ch.active,
                    ),
                    eval_ctx,
                )
                if ch_dec.allowed:
                    allowed_chunks.append(ch)

            if not allowed_chunks:
                return {
                    "authorized": False,
                    "citation_id": citation_id,
                    "unavailable_reason": "This source is no longer available under your current access permissions or document version.",
                }

            combined_text = "\n\n".join(c.content for c in allowed_chunks)
            first = allowed_chunks[0]
            return {
                "authorized": True,
                "citation_id": citation_id,
                "document_id": doc.id,
                "document_title": doc.title,
                "section_id": section_id,
                "section_title": sec.title if sec else section_id,
                "document_version": doc.current_version,
                "classification": first.classification,
                "content": combined_text,
                "page_number": first.page_number,
                "source_offset_start": first.source_offset_start,
                "source_offset_end": allowed_chunks[-1].source_offset_end,
                "unavailable_reason": None,
            }
