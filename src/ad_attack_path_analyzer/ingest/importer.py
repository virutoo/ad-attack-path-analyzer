"""Dataset import orchestration: parse files, merge, validate, summarize.

Both adapters produce per-file outcomes; the merge step here enforces
cross-file invariants (duplicate ids, dangling references, limits) and
builds the final :class:`ParsedDataset`. Import is fail-closed: any error
means ``dataset is None``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Protocol

from ad_attack_path_analyzer.ingest import limits as limits_mod
from ad_attack_path_analyzer.ingest.bloodhound import (
    RelationshipDraft,
    parse_legacy_bloodhound,
)
from ad_attack_path_analyzer.ingest.errors import ErrorCode, IngestIssue, Severity, issue
from ad_attack_path_analyzer.ingest.models import (
    ComputerObject,
    DomainObject,
    GroupObject,
    ObjectKind,
    ParsedDataset,
    Relationship,
    SourceFormat,
    UserObject,
)
from ad_attack_path_analyzer.ingest.synthetic import parse_synthetic


class _FileOutcome(Protocol):
    """Common shape of one adapter's per-file result."""

    @property
    def domains(self) -> list[DomainObject]: ...
    @property
    def users(self) -> list[UserObject]: ...
    @property
    def groups(self) -> list[GroupObject]: ...
    @property
    def computers(self) -> list[ComputerObject]: ...
    @property
    def relationships(self) -> list[RelationshipDraft]: ...
    @property
    def issues(self) -> list[IngestIssue]: ...


@dataclass
class InventorySummary:
    """Counts of what an import produced (metadata only, no content)."""

    domains: int = 0
    users: int = 0
    groups: int = 0
    computers: int = 0
    relationships: int = 0
    relationships_by_type: dict[str, int] = field(default_factory=dict)
    source_files: list[str] = field(default_factory=list)
    source_format: str | None = None

    @property
    def total_objects(self) -> int:
        return self.domains + self.users + self.groups + self.computers

    def model_dump(self) -> dict:
        return {
            "domains": self.domains, "users": self.users,
            "groups": self.groups, "computers": self.computers,
            "relationships": self.relationships,
            "relationships_by_type": self.relationships_by_type,
            "source_files": self.source_files,
            "source_format": self.source_format,
            "total_objects": self.total_objects,
        }


@dataclass
class ImportResult:
    dataset: ParsedDataset | None
    errors: list[IngestIssue]
    warnings: list[IngestIssue]
    summary: InventorySummary | None

    @property
    def valid(self) -> bool:
        return self.dataset is not None and not self.errors


def import_files(
    files: Iterable[tuple[str, bytes]],
    limits: limits_mod.IngestLimits = limits_mod.DEFAULT_LIMITS,
) -> ImportResult:
    """Validate and import one or more dataset files.

    ``files`` yields ``(source_name, raw_bytes)`` pairs. All files in one
    call must belong to the same format family; references are resolved
    across the whole call. Import is fail-closed: any error yields
    ``dataset=None``.
    """
    errors: list[IngestIssue] = []
    warnings: list[IngestIssue] = []
    outcomes: list[tuple[str, _FileOutcome]] = []
    formats: set[SourceFormat] = set()

    for source_name, raw in files:
        if len(raw) > limits.max_file_bytes:
            errors.append(issue(
                ErrorCode.LIMIT_EXCEEDED,
                f"file is {len(raw)} bytes, limit is {limits.max_file_bytes}",
                source=source_name,
            ))
            continue
        if not raw.strip():
            errors.append(issue(ErrorCode.MALFORMED_JSON, "file is empty", source=source_name))
            continue
        fmt = _sniff_format(raw)
        if fmt is None:
            code = (ErrorCode.MALFORMED_JSON if not _is_json(raw)
                    else ErrorCode.UNSUPPORTED_FORMAT)
            errors.append(issue(
                code,
                ("file is not valid JSON" if code is ErrorCode.MALFORMED_JSON else
                 "file matches no supported format (expected synthetic-ad/v1 or "
                 "BloodHound legacy structure)"),
                source=source_name,
            ))
            continue
        formats.add(fmt)
        if fmt is SourceFormat.SYNTHETIC_JSON:
            outcomes.append((source_name, parse_synthetic(raw, source_name, limits)))
        else:
            outcomes.append((source_name, parse_legacy_bloodhound(raw, source_name, limits)))

    if len(formats) > 1:
        names = ", ".join(sorted(f.value for f in formats))
        errors.insert(0, issue(
            ErrorCode.UNSUPPORTED_FORMAT,
            f"mixed formats in one import ({names}); import each format separately",
            source="<import>",
        ))

    for _, o in outcomes:
        for iss in o.issues:
            (warnings if _is_warning(iss) else errors).append(iss)

    if errors:
        return ImportResult(dataset=None, errors=errors, warnings=warnings, summary=None)

    return _merge(outcomes, warnings, formats, limits)


def _sniff_format(raw: bytes) -> SourceFormat | None:
    head = raw[:8192].decode("utf-8", errors="replace")
    if '"synthetic-ad/v1"' in head:
        return SourceFormat.SYNTHETIC_JSON
    if '"data"' in head or '"meta"' in head or '"Properties"' in head:
        return SourceFormat.BLOODHOUND_LEGACY
    return None


def _is_warning(iss: IngestIssue) -> bool:
    return iss.severity is Severity.WARNING


def _is_json(raw: bytes) -> bool:
    import json
    try:
        json.loads(raw)
    except (ValueError, RecursionError):
        return False
    return True


def _merge(
    outcomes: list[tuple[str, _FileOutcome]],
    warnings: list[IngestIssue],
    formats: set[SourceFormat],
    limits: limits_mod.IngestLimits,
) -> ImportResult:
    domains: list[DomainObject] = []
    users: list[UserObject] = []
    groups: list[GroupObject] = []
    computers: list[ComputerObject] = []
    rels: list[Relationship] = []
    errors: list[IngestIssue] = []

    seen_ids: dict[str, str] = {}  # canonical id -> source that declared it
    known_ids: set[str] = set()

    def register(object_id: str, name: str, source_name: str, record_index: int) -> None:
        prev = seen_ids.get(object_id)
        if prev is not None:
            errors.append(issue(
                ErrorCode.DUPLICATE_OBJECT_ID,
                f"'{name}' is declared more than once (first declared in {prev})",
                source=source_name, record_index=record_index, object_id=object_id,
            ))
            return
        seen_ids[object_id] = source_name
        known_ids.add(object_id)

    def register_all(kind: ObjectKind, objs: Iterable[UserObject]) -> None:
        for o in objs:
            register(o.id, o.name, o.provenance.source_name, o.provenance.record_index)

    for _, o in outcomes:
        register_all(ObjectKind.DOMAIN, o.domains)
        register_all(ObjectKind.USER, o.users)
        register_all(ObjectKind.GROUP, o.groups)
        register_all(ObjectKind.COMPUTER, o.computers)
        domains.extend(o.domains)
        users.extend(o.users)
        groups.extend(o.groups)
        computers.extend(o.computers)

    if errors:
        return ImportResult(dataset=None, errors=errors, warnings=warnings, summary=None)

    for _, o in outcomes:
        for draft in o.relationships:
            if len(rels) >= limits.max_relationships:
                errors.append(issue(
                    ErrorCode.LIMIT_EXCEEDED,
                    f"relationship count exceeds {limits.max_relationships}",
                    source=draft.provenance.source_name,
                ))
                break
            src_id = draft.source_id
            if draft.raw_source is not None:
                # Legacy ACE principal: resolve by name across all kinds.
                resolved = _resolve_principal(draft.raw_source, known_ids)
                if resolved is None:
                    errors.append(issue(
                        ErrorCode.DANGLING_REFERENCE,
                        f"ACE principal '{draft.raw_source[:64]}' does not match any "
                        "object in the import",
                        source=draft.provenance.source_name,
                        record_index=draft.provenance.record_index,
                        object_id=draft.raw_source[:64],
                    ))
                    continue
                src_id = resolved
            for endpoint, endpoint_id in (("source", src_id), ("target", draft.target_id)):
                if endpoint_id not in known_ids:
                    errors.append(issue(
                        ErrorCode.DANGLING_REFERENCE,
                        f"relationship {endpoint} is not present in the import",
                        source=draft.provenance.source_name,
                        record_index=draft.provenance.record_index,
                        object_id=endpoint_id,
                    ))
            rels.append(Relationship(
                source_id=src_id, target_id=draft.target_id,
                rel_type=draft.rel_type, provenance=draft.provenance,
            ))

    if errors:
        return ImportResult(dataset=None, errors=errors, warnings=warnings, summary=None)

    if not domains and not users and not groups and not computers:
        errors.append(issue(ErrorCode.EMPTY_DATASET, "import contains no objects",
                            source="<import>"))
        return ImportResult(dataset=None, errors=errors, warnings=warnings, summary=None)

    dataset = ParsedDataset(
        domains=domains, users=users, groups=groups,
        computers=computers, relationships=rels,
    )
    by_type: dict[str, int] = {}
    for r in rels:
        by_type[r.rel_type.value] = by_type.get(r.rel_type.value, 0) + 1
    summary = InventorySummary(
        domains=len(domains), users=len(users), groups=len(groups),
        computers=len(computers), relationships=len(rels),
        relationships_by_type=by_type,
        source_files=[name for name, _ in outcomes],
        source_format=min(f.value for f in formats) if len(formats) == 1 else None,
    )
    return ImportResult(dataset=dataset, errors=[], warnings=warnings, summary=summary)


def _resolve_principal(raw_name: str, known_ids: set[str]) -> str | None:
    """Resolve a legacy ACE principal to a canonical id across all kinds."""
    matches = [oid for oid in known_ids if oid.partition(":")[2] == raw_name.casefold()]
    if len(matches) == 1:
        return matches[0]
    return None
