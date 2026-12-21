"""Shared helpers for rules: stable finding ids and evidence construction."""

from __future__ import annotations

import hashlib

from ad_attack_path_analyzer.ingest.models import Relationship
from ad_attack_path_analyzer.rules.base import EvidenceRef


def finding_id(rule_id: str, key_parts: list[str]) -> str:
    """Deterministic per-instance id: ``<rule-id>:<8 hex of sha256>``.

    The hash is over the rule id plus the finding's identity parts (sorted,
    joined with NUL), so ids survive dataset reordering but change if the
    finding's substance changes.
    """
    digest = hashlib.sha256("\0".join([rule_id, *sorted(key_parts)]).encode()).hexdigest()
    return f"{rule_id}:{digest[:8]}"


def evidence_from_relationship(rel: Relationship) -> EvidenceRef:
    p = rel.provenance
    return EvidenceRef(
        source_name=p.source_name,
        source_format=p.source_format.value,
        record_index=p.record_index,
        original_id=p.original_id,
        object_id=rel.target_id,
        relationship=f"{rel.source_id} {rel.rel_type.value} {rel.target_id}",
    )


def evidence_from_object(source_name: str, source_format: str, record_index: int,
                         original_id: str, object_id: str) -> EvidenceRef:
    return EvidenceRef(
        source_name=source_name,
        source_format=source_format,
        record_index=record_index,
        original_id=original_id,
        object_id=object_id,
    )
