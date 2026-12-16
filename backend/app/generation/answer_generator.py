"""Grounded structured answer parsing and bounded validation (§13, §14)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from backend.app.core.exceptions import SecureRAGError
from backend.app.generation.prompt_builder import ANSWER_JSON_SCHEMA, BuiltPrompt
from backend.app.llm.provider import LLMGenerationResponse, LLMProvider

SAFE_ABSTENTION_ANSWER = (
    "Sufficient authorized information was not found in the accessible enterprise records to answer this question."
)


@dataclass(frozen=True)
class ParsedModelAnswer:
    evidence_sufficient: bool
    answer: str
    citations: tuple[str, ...]
    raw_llm_response: LLMGenerationResponse
    repair_attempts: int = 0


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("No JSON object boundaries found in LLM response")
    parsed = json.loads(cleaned[start : end + 1])
    if not isinstance(parsed, dict):
        raise TypeError("LLM response JSON root must be an object")
    ev_ok_val = parsed.get("evidence_sufficient")
    if not isinstance(ev_ok_val, bool):
        raise TypeError("Missing boolean 'evidence_sufficient'")
    ans = parsed.get("answer")
    if not isinstance(ans, str) or (ev_ok_val and not ans.strip()):
        raise ValueError("Missing non-empty string 'answer'")
    cites = parsed.get("citations")
    if not isinstance(cites, list) or not all(isinstance(c, str) for c in cites):
        raise ValueError("'citations' must be a list of strings")
    return parsed


class GroundedAnswerGenerator:
    """Invokes local LLMProvider and validates structured JSON output with bounded repair."""

    def __init__(self, llm_provider: LLMProvider, *, max_repair_attempts: int = 1) -> None:
        self._llm = llm_provider
        self._max_repairs = max(0, min(max_repair_attempts, 2))

    @property
    def provider(self) -> LLMProvider:
        return self._llm

    def generate(self, prompt: BuiltPrompt) -> ParsedModelAnswer:
        resp = self._llm.generate(
            system_prompt=prompt.system_prompt,
            user_prompt=prompt.user_prompt,
            json_schema=ANSWER_JSON_SCHEMA,
        )
        total_in = resp.input_tokens
        total_out = resp.output_tokens
        total_ms = resp.total_duration_ms
        repairs = 0

        last_err: Exception | None = None
        current_resp = resp
        for attempt in range(self._max_repairs + 1):
            try:
                data = _extract_json_object(current_resp.text)
                cites = tuple(c.strip() for c in data["citations"] if c.strip())
                ans_text = str(data["answer"]).strip()
                ev_ok = bool(data["evidence_sufficient"])
                if not ev_ok and not ans_text:
                    ans_text = SAFE_ABSTENTION_ANSWER
                if not prompt.included_citation_ids and ev_ok:
                    # Safety guard: cannot claim sufficient evidence when zero authorized sources existed.
                    ev_ok = False
                    ans_text = SAFE_ABSTENTION_ANSWER
                    cites = ()
                agg_resp = LLMGenerationResponse(
                    text=current_resp.text,
                    model_name=current_resp.model_name,
                    model_digest=current_resp.model_digest,
                    input_tokens=total_in,
                    output_tokens=total_out,
                    load_duration_ms=current_resp.load_duration_ms,
                    eval_duration_ms=current_resp.eval_duration_ms,
                    total_duration_ms=round(total_ms, 3),
                    tokens_per_second=current_resp.tokens_per_second,
                    ttft_ms=current_resp.ttft_ms,
                    done_reason=current_resp.done_reason,
                )
                return ParsedModelAnswer(
                    evidence_sufficient=ev_ok,
                    answer=ans_text,
                    citations=cites,
                    raw_llm_response=agg_resp,
                    repair_attempts=repairs,
                )
            except (ValueError, TypeError, json.JSONDecodeError, SecureRAGError) as exc:
                last_err = exc
                if attempt >= self._max_repairs:
                    break
                repairs += 1
                repair_user = (
                    f"{prompt.user_prompt}\n\n"
                    "REPAIR_INSTRUCTION: Your previous output was invalid JSON. "
                    "Return ONLY valid JSON: "
                    '{"evidence_sufficient": true|false, "answer": "...", "citations": ["S1"]}.'
                )
                current_resp = self._llm.generate(
                    system_prompt=prompt.system_prompt,
                    user_prompt=repair_user,
                    json_schema=ANSWER_JSON_SCHEMA,
                )
                total_in += current_resp.input_tokens
                total_out += current_resp.output_tokens
                total_ms += current_resp.total_duration_ms

        raise ValueError(f"LLM failed structured output validation: {last_err}")
