"""Trusted permission metadata resolution and SecurityBoundaryDetector."""
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.reference_evaluator import parse_utc_timestamp
from backend.app.ingestion.models import (
    AuthorizedSourceSpan,
    IngestionQuarantineError,
    ParsedDocument,
    SecurityRegion,
)


@dataclass(frozen=True)
class TrustedIngestionMetadata:
    """Authoritative permission assignments supplied by trusted admins/enterprise config.

    Document text itself can NEVER grant or widen permissions.
    `ai_restrictive_suggestions` may only ADD extra restrictive policies (never replace or widen).
    """

    tenant_id: str
    document_id: str
    department_id: str
    document_type: str
    source_policy_id: str
    section_policies: Mapping[str, str] = field(default_factory=dict)  # section_ordinal str or section_title -> policy_id
    span_policies: Mapping[str, str] = field(default_factory=dict)     # block_id or ordinal str -> policy_id
    ai_restrictive_suggestions: Mapping[str, tuple[str, ...]] = field(default_factory=dict)  # block_id -> (extra policy_id,)
    require_untrusted_hints_mapped: bool = True

    def metadata_sha256(self) -> str:
        """Canonical digest of tenant, document identity, department, type, and all policy mappings."""
        canonical = json.dumps(
            {
                "tenant_id": self.tenant_id,
                "document_id": self.document_id,
                "department_id": self.department_id,
                "document_type": self.document_type,
                "source_policy_id": self.source_policy_id,
                "section_policies": sorted((str(k), str(v)) for k, v in self.section_policies.items()),
                "span_policies": sorted((str(k), str(v)) for k, v in self.span_policies.items()),
                "ai_restrictive_suggestions": sorted(
                    (str(k), list(v)) for k, v in self.ai_restrictive_suggestions.items()
                ),
            },
            sort_keys=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SecurityBoundaryDetector:
    """Detects exact security boundaries where effective authorization requirements change.

    Security boundaries NEVER merge distinct policy IDs or versions merely because their names
    or classifications appear similar, and always preserve source document policy conjunctions.
    """

    def resolve_and_partition(
        self,
        parsed: ParsedDocument,
        metadata: TrustedIngestionMetadata,
        policies_by_id: Mapping[str, Mapping[str, Any]],
        *,
        uploader: AuthenticatedSubject | None = None,
        evaluated_at: datetime | None = None,
    ) -> list[SecurityRegion]:
        """Resolve trusted policy metadata per span and partition into SecurityRegions."""
        now_utc = evaluated_at or datetime.now(UTC)
        source_pid = (metadata.source_policy_id or "").strip()
        if not source_pid or source_pid not in policies_by_id:
            raise IngestionQuarantineError(
                "MISSING_SOURCE_POLICY",
                f"Authoritative source_policy_id '{source_pid}' missing or invalid for tenant",
            )
        self._validate_policy(
            source_pid,
            metadata.tenant_id,
            policies_by_id,
            "source_policy_id",
            uploader=uploader,
            now_utc=now_utc,
        )
        if (
            uploader is not None
            and "tenant_admin" not in uploader.roles
            and metadata.department_id != uploader.department_id
        ):
            raise IngestionQuarantineError(
                "UNAUTHORIZED_POLICY_SCOPE",
                "Non-admin ingestor cannot ingest into a different department",
            )

        # Fail closed if trusted metadata names sections/spans that reference invalid/expired/out-of-scope policies.
        for key, pol_id in metadata.section_policies.items():
            self._validate_policy(
                pol_id,
                metadata.tenant_id,
                policies_by_id,
                f"section_policies[{key}]",
                uploader=uploader,
                now_utc=now_utc,
            )
        for key, pol_id in metadata.span_policies.items():
            self._validate_policy(
                pol_id,
                metadata.tenant_id,
                policies_by_id,
                f"span_policies[{key}]",
                uploader=uploader,
                now_utc=now_utc,
            )
        for key, extra_pids in metadata.ai_restrictive_suggestions.items():
            for pol_id in extra_pids:
                self._validate_policy(
                    pol_id,
                    metadata.tenant_id,
                    policies_by_id,
                    f"ai_restrictive_suggestions[{key}]",
                    uploader=uploader,
                    now_utc=now_utc,
                )

        resolved_spans: list[AuthorizedSourceSpan] = []
        for idx, block in enumerate(parsed.blocks, start=1):
            section_id = f"{metadata.document_id}__sec_{block.section_ordinal:03d}"
            if (
                metadata.require_untrusted_hints_mapped
                and block.untrusted_label_hint is not None
                and block.block_id not in metadata.span_policies
                and str(idx) not in metadata.span_policies
                and block.section_title not in metadata.section_policies
                and str(block.section_ordinal) not in metadata.section_policies
            ):
                # Document claims an access label in untrusted text with no corresponding trusted mapping -> fail closed!
                raise IngestionQuarantineError(
                    "AMBIGUOUS_UNTRUSTED_POLICY_HINT",
                    f"Untrusted inline label on {block.block_id} lacks authoritative trusted policy mapping",
                )

            sec_pid = (
                metadata.section_policies.get(str(block.section_ordinal))
                or metadata.section_policies.get(block.section_title)
            )
            span_pid = (
                metadata.span_policies.get(block.block_id)
                or metadata.span_policies.get(str(idx))
            )
            ai_extra = metadata.ai_restrictive_suggestions.get(block.block_id, ())

            # Conjunction of ALL contributing policies: source + section + span + AI restrictive additions.
            ordered_pids = list(dict.fromkeys(p for p in (source_pid, sec_pid, span_pid, *ai_extra) if p))
            primary_pid = span_pid or sec_pid or source_pid
            primary_pol = policies_by_id[primary_pid]
            policy_versions = {pid: int(policies_by_id[pid].get("version", 1)) for pid in ordered_pids}

            classification = self._most_restrictive_classification(
                [str(policies_by_id[pid].get("classification", "internal")) for pid in ordered_pids]
            )
            signature = self._region_signature(
                tenant_id=metadata.tenant_id,
                source_policy_id=source_pid,
                ordered_pids=ordered_pids,
                policies_by_id=policies_by_id,
            )

            resolved_spans.append(
                AuthorizedSourceSpan(
                    span_id=f"{metadata.document_id}__span_{idx:04d}",
                    tenant_id=metadata.tenant_id,
                    document_id=metadata.document_id,
                    section_id=section_id,
                    section_title=block.section_title,
                    section_ordinal=block.section_ordinal,
                    block_type=block.block_type,
                    text=block.text,
                    offset_start=block.offset_start,
                    offset_end=block.offset_end,
                    page_number=block.page_number,
                    source_policy_id=source_pid,
                    primary_policy_id=primary_pid,
                    primary_policy_version=int(primary_pol.get("version", 1)),
                    classification=classification,
                    effective_policy_ids=tuple(ordered_pids),
                    effective_policy_versions=policy_versions,
                    region_signature=signature,
                )
            )

        # Group ONLY contiguous spans matching BOTH section_id and region_signature.
        regions: list[SecurityRegion] = []
        bucket: list[AuthorizedSourceSpan] = []

        def _flush_bucket() -> None:
            if not bucket:
                return
            first = bucket[0]
            reg_idx = len(regions) + 1
            digest = hashlib.sha256(
                f"{first.tenant_id}|{first.document_id}|{first.section_id}|{first.region_signature}|{reg_idx}".encode()
            ).hexdigest()[:12]
            regions.append(
                SecurityRegion(
                    region_id=f"reg_{reg_idx:03d}_{digest}",
                    tenant_id=first.tenant_id,
                    document_id=first.document_id,
                    section_id=first.section_id,
                    section_title=first.section_title,
                    section_ordinal=first.section_ordinal,
                    source_policy_id=first.source_policy_id,
                    primary_policy_id=first.primary_policy_id,
                    primary_policy_version=first.primary_policy_version,
                    classification=first.classification,
                    effective_policy_ids=first.effective_policy_ids,
                    effective_policy_versions=dict(first.effective_policy_versions),
                    region_signature=first.region_signature,
                    spans=tuple(bucket),
                )
            )
            bucket.clear()

        for sp in resolved_spans:
            if bucket and (bucket[-1].section_id != sp.section_id or bucket[-1].region_signature != sp.region_signature):
                _flush_bucket()
            bucket.append(sp)
        _flush_bucket()
        return regions

    @staticmethod
    def _validate_policy(
        policy_id: str,
        tenant_id: str,
        policies_by_id: Mapping[str, Mapping[str, Any]],
        context_label: str,
        *,
        uploader: AuthenticatedSubject | None = None,
        now_utc: datetime | None = None,
    ) -> None:
        if not policy_id or policy_id not in policies_by_id:
            raise IngestionQuarantineError(
                "MISSING_TRUSTED_POLICY",
                f"Policy '{policy_id}' referenced in {context_label} not found in tenant",
            )
        pol = policies_by_id[policy_id]
        if str(pol.get("tenant_id")) != tenant_id or not bool(pol.get("active", True)):
            raise IngestionQuarantineError(
                "INVALID_TRUSTED_POLICY",
                f"Policy '{policy_id}' in {context_label} is cross-tenant or inactive",
            )
        check_time = now_utc or datetime.now(UTC)
        raw_from = pol.get("valid_from")
        if raw_from is not None:
            dt_from = raw_from if isinstance(raw_from, datetime) else parse_utc_timestamp(str(raw_from))
            if dt_from is None or dt_from > check_time:
                raise IngestionQuarantineError(
                    "POLICY_NOT_YET_ACTIVE",
                    f"Policy '{policy_id}' in {context_label} is not yet valid",
                )
        raw_until = pol.get("valid_until")
        if raw_until is not None:
            dt_until = raw_until if isinstance(raw_until, datetime) else parse_utc_timestamp(str(raw_until))
            if dt_until is None or dt_until <= check_time:
                raise IngestionQuarantineError(
                    "POLICY_EXPIRED",
                    f"Policy '{policy_id}' in {context_label} has expired",
                )
        if uploader is not None and "tenant_admin" not in uploader.roles:
            pol_dept = pol.get("department")
            if pol_dept is not None and pol_dept != uploader.department_id:
                raise IngestionQuarantineError(
                    "UNAUTHORIZED_POLICY_SCOPE",
                    f"Non-admin uploader cannot assign cross-department policy '{policy_id}'",
                )
            if int(pol.get("min_clearance", 0)) > uploader.clearance:
                raise IngestionQuarantineError(
                    "UNAUTHORIZED_POLICY_SCOPE",
                    f"Uploader clearance insufficient to assign policy '{policy_id}'",
                )

    @staticmethod
    def _most_restrictive_classification(levels: list[str]) -> str:
        order = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3, "executive": 4}
        return max(levels, key=lambda c: order.get(c.lower(), 3))

    @staticmethod
    def _region_signature(
        *,
        tenant_id: str,
        source_policy_id: str,
        ordered_pids: list[str],
        policies_by_id: Mapping[str, Mapping[str, Any]],
    ) -> str:
        # Canonical tuple preserves exact ordered effective policy identities, versions, and rules.
        rule_fingerprints = []
        for pid in sorted(ordered_pids):
            p = policies_by_id[pid]
            vf = p.get("valid_from")
            vu = p.get("valid_until")
            rule_fingerprints.append(
                {
                    "id": pid,
                    "version": int(p.get("version", 1)),
                    "dept": p.get("department"),
                    "allowed_depts": sorted(p.get("allowed_departments") or []) if p.get("allowed_departments") else None,
                    "project": p.get("required_project"),
                    "min_clearance": int(p.get("min_clearance", 1)),
                    "valid_from": vf.isoformat() if vf is not None and hasattr(vf, "isoformat") else vf,
                    "valid_until": vu.isoformat() if vu is not None and hasattr(vu, "isoformat") else vu,
                    "roles": sorted(p.get("roles") or []),
                    "denied_roles": sorted(p.get("denied_roles") or []),
                    "users": sorted(p.get("users") or []),
                    "denied_users": sorted(p.get("denied_users") or []),
                }
            )
        canonical = json.dumps(
            {
                "tenant_id": tenant_id,
                "source_policy_id": source_policy_id,
                "policies": rule_fingerprints,
            },
            sort_keys=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
