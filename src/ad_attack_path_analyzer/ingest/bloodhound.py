"""Adapter for the original BloodHound 3.x JSON export format.

**Scope (narrow by design).** This adapter supports the classic ``*.json``
export structure produced by the SharpHound 2.x collector and read by
BloodHound 3.x, in both shapes seen in sanitized exports:

- **Per-type file** (e.g. ``users.json``):
  ``{"data": [ <record>, ... ], "meta": {"type": "users", ...}}``
- **Combined file**: ``{"data": [ {"type": "<section-type>",
  "Results": [ <record>, ... ]}, ... ], "meta": {...}}``

This is *not* the BloodHound 4.x / SharpHound 2.x collection-zip format
(``aXX_2023xxxx_*`` prefixed files) and not the newer graph-schema format.
Compatibility is claimed **only** for sanitized fixtures matching the
documented subset in ``docs/ingest-format.md``. Anything else is rejected
with ``unsupported_format``.

Supported fields per record (everything else is ignored, never inferred):

- every record requires ``Properties`` with ``PrincipalName`` or ``Name``
- users: ``Enabled``, ``AdminCount``, ``ServicePrincipalNames``, ``MemberOf``,
  ``Aces``
- groups: ``AdminCount``, ``MemberOf``, ``Members``, ``Aces``
- computers: ``Enabled``, ``IsDC``, ``Aces``
- domains: nothing beyond the name
- ``Aces`` entries: ``RightName`` in {GenericAll, WriteDacl, Owns, DCSync},
  ``AceType`` in {0, 3}, ``PrincipalName``. Any other right is skipped with
  a warning — no permission is ever inferred.

ACE principal kinds are not recoverable from the legacy format; edges are
emitted with an unresolved principal reference that the merge step resolves
against objects of every kind (ambiguous or unknown → error).
"""

from __future__ import annotations

import json
from typing import Any

from ad_attack_path_analyzer.ingest import limits as limits_mod
from ad_attack_path_analyzer.ingest.errors import ErrorCode, IngestIssue, Severity, issue
from ad_attack_path_analyzer.ingest.models import (
    ComputerObject,
    DomainObject,
    GroupObject,
    ObjectKind,
    RelType,
    SourceFormat,
    SourceRef,
    UserObject,
)
from ad_attack_path_analyzer.ingest.normalize import canonical_object_id

_ACE_RIGHTS: dict[str, RelType] = {
    "GenericAll": RelType.GENERIC_ALL,
    "WriteDacl": RelType.WRITE_DAC,
    "Owns": RelType.OWNERS,
    "DCSync": RelType.DCSYNC,
}

_SECTION_TYPES = {"users", "groups", "computers", "domains"}


class LegacyOutcome:
    """Collects parsed objects and issues from one legacy file."""

    def __init__(self, source_name: str) -> None:
        self.source_name = source_name
        self.domains: list[DomainObject] = []
        self.users: list[UserObject] = []
        self.groups: list[GroupObject] = []
        self.computers: list[ComputerObject] = []
        self.relationships: list[RelationshipDraft] = []
        self.issues: list[IngestIssue] = []
        self._warned_rights: set[str] = set()

    def error(self, code: ErrorCode, message: str, *, record_index: int | None = None,
              object_id: str | None = None, field: str | None = None) -> None:
        self.issues.append(issue(code, message, source=self.source_name,
                                 record_index=record_index, object_id=object_id, field=field))

    def warning(self, code: ErrorCode, message: str, *, record_index: int | None = None,
                object_id: str | None = None, field: str | None = None) -> None:
        self.issues.append(issue(code, message, source=self.source_name, severity=Severity.WARNING,
                                 record_index=record_index, object_id=object_id, field=field))


class RelationshipDraft:
    """An edge whose endpoints may still need merge-step resolution.

    ``resolved`` edges carry canonical ids. Draft edges (legacy ACEs) carry
    ``raw_source`` and keep a provisional ``source_id`` that the merge step
    must replace or reject.
    """

    __slots__ = ("provenance", "raw_source", "rel_type", "source_id", "target_id")

    def __init__(self, source_id: str, target_id: str, rel_type: RelType,
                 provenance: SourceRef, raw_source: str | None = None) -> None:
        self.source_id = source_id
        self.target_id = target_id
        self.rel_type = rel_type
        self.provenance = provenance
        self.raw_source = raw_source


def parse_legacy_bloodhound(raw: bytes, source_name: str,
                            limits: limits_mod.IngestLimits) -> LegacyOutcome:
    """Parse one BloodHound 3.x-style file. Never raises; returns issues."""
    out = LegacyOutcome(source_name)

    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        out.error(ErrorCode.MALFORMED_JSON, "file is not valid JSON")
        return out
    if not isinstance(value, dict):
        out.error(ErrorCode.UNSUPPORTED_FORMAT, "top-level JSON value must be an object")
        return out
    data = value.get("data")
    meta = value.get("meta") if isinstance(value.get("meta"), dict) else {}
    file_type = meta.get("type") if isinstance(meta.get("type"), str) else None

    if not isinstance(data, list) or not data:
        out.error(ErrorCode.UNSUPPORTED_FORMAT,
                  "missing or empty 'data' array — not a BloodHound legacy export")
        return out

    seen_types: list[str] = []
    for section_idx, section in enumerate(data):
        if not isinstance(section, dict):
            out.error(ErrorCode.UNSUPPORTED_FORMAT, "data entry must be an object",
                      record_index=section_idx)
            continue
        if "type" in section:
            # Combined-file shape: a section naming its own record type.
            sec_type = section.get("type")
            if not isinstance(sec_type, str) or sec_type not in _SECTION_TYPES:
                out.warning(ErrorCode.UNSUPPORTED_ENTITY_TYPE,
                            "section type is missing or unsupported; section skipped",
                            record_index=section_idx)
                continue
            recs = section.get("Results") or section.get("data") or []
            seen_types.append(sec_type)
            _dispatch_records(sec_type, recs, out, limits)
        elif "Properties" in section or file_type in _SECTION_TYPES:
            # Per-type-file shape: top-level records typed by meta.type.
            if file_type not in _SECTION_TYPES:
                out.error(ErrorCode.UNSUPPORTED_FORMAT,
                          "records found but meta.type is missing or unsupported")
                return out
            if not seen_types:
                seen_types.append(file_type)
            recs = [s for s in data[section_idx:] if isinstance(s, dict)]
            _dispatch_records(file_type, recs, out, limits, index_base=section_idx)
            break
        else:
            out.warning(ErrorCode.UNSUPPORTED_ENTITY_TYPE,
                        "data entry is neither a typed section nor a record; skipped",
                        record_index=section_idx)

    if not seen_types:
        out.error(ErrorCode.EMPTY_DATASET, "no supported records found in file")
    return out


def _dispatch_records(sec_type: str, recs: Any, out: LegacyOutcome,
                      limits: limits_mod.IngestLimits,
                      index_base: int = 0) -> None:
    if not isinstance(recs, list):
        out.error(ErrorCode.UNSUPPORTED_FORMAT, f"records for '{sec_type}' must be an array")
        return
    if len(recs) > limits.max_records_per_type:
        out.error(ErrorCode.LIMIT_EXCEEDED,
                  f"'{sec_type}' has {len(recs)} records, limit is "
                  f"{limits.max_records_per_type}")
        return
    parsers = {
        "users": _parse_users,
        "groups": _parse_groups,
        "computers": _parse_computers,
        "domains": _parse_domains,
    }
    parsers[sec_type](recs, out, index_base)


def _name(props: dict[str, Any]) -> str | None:
    for key in ("PrincipalName", "Name"):
        v = props.get(key)
        if isinstance(v, str) and v.strip():
            return v
    return None


def _domain_of(name: str) -> str:
    """Derive the domain suffix from ``name@domain``; falls back to the name."""
    if "@" in name:
        return name.split("@", 1)[1]
    return name


def _prov(out: LegacyOutcome, idx: int, original_id: str) -> SourceRef:
    return SourceRef(source_name=out.source_name, source_format=SourceFormat.BLOODHOUND_LEGACY,
                     record_index=idx, original_id=original_id)


# ---------------------------------------------------------------- users ----
def _parse_users(recs: list[Any], out: LegacyOutcome, index_base: int) -> None:
    for i, rec in enumerate(recs):
        idx = index_base + i
        if not isinstance(rec, dict) or not isinstance(rec.get("Properties"), dict):
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "user record is missing 'Properties'", record_index=idx)
            continue
        props = rec["Properties"]
        name = _name(props)
        if name is None:
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "user record has neither 'PrincipalName' nor 'Name'", record_index=idx)
            continue
        spn_raw = props.get("ServicePrincipalNames")
        out.users.append(UserObject(
            id=canonical_object_id(ObjectKind.USER, name),
            name=name,
            domain_id=canonical_object_id(ObjectKind.DOMAIN, _domain_of(name)),
            enabled=bool(props.get("Enabled", True)),
            admin_count=bool(props.get("AdminCount", False)),
            spn=[s for s in spn_raw if isinstance(s, str)] if isinstance(spn_raw, list) else [],
            provenance=_prov(out, idx, name),
        ))
        _member_of_edges(rec, idx, ObjectKind.USER, name, out)
        _parse_aces(rec, idx, ObjectKind.USER, name, out)


# --------------------------------------------------------------- groups ----
def _parse_groups(recs: list[Any], out: LegacyOutcome, index_base: int) -> None:
    for i, rec in enumerate(recs):
        idx = index_base + i
        if not isinstance(rec, dict) or not isinstance(rec.get("Properties"), dict):
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "group record is missing 'Properties'", record_index=idx)
            continue
        props = rec["Properties"]
        name = _name(props)
        if name is None:
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "group record has neither 'PrincipalName' nor 'Name'", record_index=idx)
            continue
        out.groups.append(GroupObject(
            id=canonical_object_id(ObjectKind.GROUP, name),
            name=name,
            domain_id=canonical_object_id(ObjectKind.DOMAIN, _domain_of(name)),
            admin_count=bool(props.get("AdminCount", False)),
            provenance=_prov(out, idx, name),
        ))
        _member_of_edges(rec, idx, ObjectKind.GROUP, name, out)
        _members_edges(rec, idx, name, out)
        _parse_aces(rec, idx, ObjectKind.GROUP, name, out)


def _members_edges(rec: dict[str, Any], idx: int, group_name: str,
                   out: LegacyOutcome) -> None:
    members = rec.get("Members")
    if not isinstance(members, list):
        return
    for m in members:
        if isinstance(m, dict):
            props = m.get("Properties") or {}
            mname = _name(props) if isinstance(props, dict) else None
            mname = mname or (m.get("Name") if isinstance(m.get("Name"), str) else None)
            mtype = m.get("type") or (props.get("type") if isinstance(props, dict) else None)
        elif isinstance(m, str):
            mname, mtype = m, None
        else:
            out.warning(ErrorCode.INVALID_FIELD_VALUE,
                        "Members entry is neither an object nor a string", record_index=idx)
            continue
        if not isinstance(mname, str) or not mname:
            out.warning(ErrorCode.INVALID_FIELD_VALUE,
                        "Members entry has no usable name", record_index=idx)
            continue
        kind_by_type = {"user": ObjectKind.USER, "group": ObjectKind.GROUP,
                        "computer": ObjectKind.COMPUTER}
        kind = kind_by_type.get(mtype) if isinstance(mtype, str) else None
        if kind is None:
            out.warning(ErrorCode.INVALID_FIELD_VALUE,
                        "Members entry type is missing or unsupported; member skipped",
                        record_index=idx)
            continue
        out.relationships.append(RelationshipDraft(
            source_id=canonical_object_id(kind, mname),
            target_id=canonical_object_id(ObjectKind.GROUP, group_name),
            rel_type=RelType.MEMBER_OF,
            provenance=_prov(out, idx, f"{mname} MemberOf {group_name}"),
        ))


# ------------------------------------------------------------ computers ----
def _parse_computers(recs: list[Any], out: LegacyOutcome, index_base: int) -> None:
    for i, rec in enumerate(recs):
        idx = index_base + i
        if not isinstance(rec, dict) or not isinstance(rec.get("Properties"), dict):
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "computer record is missing 'Properties'", record_index=idx)
            continue
        props = rec["Properties"]
        name = _name(props)
        if name is None:
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "computer record has neither 'PrincipalName' nor 'Name'",
                      record_index=idx)
            continue
        out.computers.append(ComputerObject(
            id=canonical_object_id(ObjectKind.COMPUTER, name),
            name=name,
            domain_id=canonical_object_id(ObjectKind.DOMAIN, _domain_of(name)),
            enabled=bool(props.get("Enabled", True)),
            is_dc=bool(props.get("IsDC", False)),
            provenance=_prov(out, idx, name),
        ))
        _parse_aces(rec, idx, ObjectKind.COMPUTER, name, out)


# --------------------------------------------------------------- domains ----
def _parse_domains(recs: list[Any], out: LegacyOutcome, index_base: int) -> None:
    for i, rec in enumerate(recs):
        idx = index_base + i
        if not isinstance(rec, dict) or not isinstance(rec.get("Properties"), dict):
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "domain record is missing 'Properties'", record_index=idx)
            continue
        name = _name(rec["Properties"])
        if name is None:
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "domain record has neither 'PrincipalName' nor 'Name'",
                      record_index=idx)
            continue
        out.domains.append(DomainObject(
            id=canonical_object_id(ObjectKind.DOMAIN, name), name=name,
            provenance=_prov(out, idx, name),
        ))


def _member_of_edges(rec: dict[str, Any], idx: int, kind: ObjectKind, name: str,
                     out: LegacyOutcome) -> None:
    """Create member_of edges from ``MemberOf`` arrays.

    Group references are raw names; the merge step resolves them against
    known groups.
    """
    groups = rec.get("MemberOf")
    if not isinstance(groups, list):
        return
    for g in groups:
        if isinstance(g, dict):
            props = g.get("Properties") or {}
            gname = _name(props) if isinstance(props, dict) else None
            gname = gname or (g.get("Name") if isinstance(g.get("Name"), str) else None)
        elif isinstance(g, str):
            gname = g
        else:
            out.warning(ErrorCode.INVALID_FIELD_VALUE,
                        "MemberOf entry is neither an object nor a string", record_index=idx)
            continue
        if not isinstance(gname, str) or not gname:
            out.warning(ErrorCode.INVALID_FIELD_VALUE,
                        "MemberOf entry has no usable group name", record_index=idx)
            continue
        out.relationships.append(RelationshipDraft(
            source_id=canonical_object_id(kind, name),
            target_id=canonical_object_id(ObjectKind.GROUP, gname),
            rel_type=RelType.MEMBER_OF,
            provenance=_prov(out, idx, f"{name} MemberOf {gname}"),
        ))


# ---------------------------------------------------------------- ACLs ----
def _parse_aces(rec: dict[str, Any], idx: int, kind: ObjectKind, name: str,
                out: LegacyOutcome) -> None:
    aces = rec.get("Aces")
    if not isinstance(aces, list):
        return
    for ace in aces:
        if not isinstance(ace, dict):
            out.warning(ErrorCode.INVALID_FIELD_VALUE,
                        "Aces entry is not an object", record_index=idx)
            continue
        right = ace.get("RightName")
        if not isinstance(right, str) or right not in _ACE_RIGHTS:
            key = str(right)[:64]
            if key not in out._warned_rights:
                out.warning(ErrorCode.UNKNOWN_RELATIONSHIP_TYPE,
                            f"ACE right '{key}' is not in the supported vocabulary; "
                            "ACE skipped (no permission inferred)")
                out._warned_rights.add(key)
            continue
        # AceType 0 = access-allowed, 3 = access-allowed-object — both grant.
        if ace.get("AceType") not in (0, 3):
            continue
        principal = ace.get("PrincipalName")
        if not isinstance(principal, str) or not principal:
            out.warning(ErrorCode.INVALID_FIELD_VALUE,
                        "ACE has no usable PrincipalName", record_index=idx)
            continue
        # Legacy ACEs do not state the principal's kind. A raw reference is
        # carried for the merge step to resolve against every kind; if it
        # cannot be resolved unambiguously the edge is rejected there.
        out.relationships.append(RelationshipDraft(
            source_id=canonical_object_id(ObjectKind.USER, principal),
            target_id=canonical_object_id(kind, name),
            rel_type=_ACE_RIGHTS[right],
            provenance=_prov(out, idx, f"{principal} {right} {name}"),
            raw_source=principal,
        ))
