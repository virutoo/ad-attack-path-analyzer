"""Parser for the documented synthetic JSON format (``synthetic-ad/v1``).

The format is specified in ``docs/ingest-format.md``. Summary:

- Top level: ``{"format": "synthetic-ad/v1", "domains": [...], "users": [...],
  "groups": [...], "computers": [...], "relationships": [...]}``
- Objects: ``name`` (required, unique within the import); ``domain``
  (required except for domains) naming a declared domain.
- Users additionally: ``enabled`` (default true), ``admin_count`` (default
  false), ``spn`` (array of strings, default []).
- Groups: ``admin_count``. Computers: ``enabled``, ``is_dc``.
- Relationships: ``{"source": "<kind>:<name>", "target": "<kind>:<name>",
  "rel_type": "<vocabulary term>"}``.

All fields are untrusted input; nothing is inferred, executed, or fetched.
"""

from __future__ import annotations

import json
from typing import Any

from ad_attack_path_analyzer.ingest import limits as limits_mod
from ad_attack_path_analyzer.ingest.bloodhound import RelationshipDraft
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
from ad_attack_path_analyzer.ingest.normalize import (
    REL_KIND_CONSTRAINTS,
    canonical_object_id,
    parse_reference,
)

SYNTHETIC_FORMAT_ID = "synthetic-ad/v1"

_NAME_MAX = 256


class SyntheticOutcome:
    """Objects/relationships collected from one file plus its issues."""

    def __init__(self, source_name: str) -> None:
        self.source_name = source_name
        self.domains: list[DomainObject] = []
        self.users: list[UserObject] = []
        self.groups: list[GroupObject] = []
        self.computers: list[ComputerObject] = []
        self.relationships: list[RelationshipDraft] = []
        self.issues: list[IngestIssue] = []

    def error(self, code: ErrorCode, message: str, *, record_index: int | None = None,
              object_id: str | None = None, field: str | None = None) -> None:
        self.issues.append(issue(code, message, source=self.source_name,
                                 record_index=record_index, object_id=object_id, field=field))

    def warning(self, code: ErrorCode, message: str, *, record_index: int | None = None,
                object_id: str | None = None, field: str | None = None) -> None:
        self.issues.append(issue(code, message, source=self.source_name, severity=Severity.WARNING,
                                 record_index=record_index, object_id=object_id, field=field))


def _prov(out: SyntheticOutcome, idx: int, original_id: str) -> SourceRef:
    return SourceRef(source_name=out.source_name, source_format=SourceFormat.SYNTHETIC_JSON,
                     record_index=idx, original_id=original_id)


def _parse_name(rec: dict[str, Any], out: SyntheticOutcome, idx: int,
                label: str) -> str | None:
    name = rec.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > _NAME_MAX:
        out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                  f"{label} record requires a non-empty 'name' string (max {_NAME_MAX})",
                  record_index=idx, field="name")
        return None
    return name


def _check_str_list(rec: dict[str, Any], key: str, out: SyntheticOutcome,
                    idx: int) -> list[str] | None:
    val = rec.get(key, [])
    if not isinstance(val, list) or not all(isinstance(s, str) for s in val):
        out.error(ErrorCode.INVALID_FIELD_VALUE,
                  f"'{key}' must be an array of strings", record_index=idx, field=key)
        return None
    return val


def _check_bool(rec: dict[str, Any], key: str, out: SyntheticOutcome,
                idx: int, default: bool = False) -> bool | None:
    val = rec.get(key, default)
    if not isinstance(val, bool):
        out.error(ErrorCode.INVALID_FIELD_VALUE,
                  f"'{key}' must be a boolean", record_index=idx, field=key)
        return None
    return val


_MISSING = object()


def _check_bool_opt(rec: dict[str, Any], key: str, out: SyntheticOutcome,
                    idx: int) -> bool | object | None:
    """Optional boolean.

    Returns the value when present, ``_MISSING`` when absent (kept distinct
    from ``None`` so callers can tell "not reported" from "invalid"), or
    ``None`` after recording an error when present but not a boolean.
    """
    if key not in rec or rec[key] is None:
        return _MISSING
    if not isinstance(rec[key], bool):
        out.error(ErrorCode.INVALID_FIELD_VALUE,
                  f"'{key}' must be a boolean when present", record_index=idx, field=key)
        return None
    return rec[key]


def parse_synthetic(raw: bytes, source_name: str,
                    limits: limits_mod.IngestLimits) -> SyntheticOutcome:
    """Parse one ``synthetic-ad/v1`` file. Never raises; returns issues instead."""
    out = SyntheticOutcome(source_name)

    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        out.error(ErrorCode.MALFORMED_JSON, "file is not valid JSON")
        return out
    if not isinstance(value, dict):
        out.error(ErrorCode.UNSUPPORTED_FORMAT, "top-level JSON value must be an object")
        return out
    if value.get("format") != SYNTHETIC_FORMAT_ID:
        out.error(ErrorCode.UNSUPPORTED_FORMAT,
                  f"'format' must be \"{SYNTHETIC_FORMAT_ID}\"", field="format")
        return out

    def rows(key: str, cap: int) -> list[Any]:
        raw_rows = value.get(key, [])
        if not isinstance(raw_rows, list):
            out.error(ErrorCode.UNSUPPORTED_FORMAT, f"field '{key}' must be an array",
                      field=key)
            return []
        if len(raw_rows) > cap:
            out.error(ErrorCode.LIMIT_EXCEEDED,
                      f"array '{key}' has {len(raw_rows)} records, limit is {cap}",
                      field=key)
            return []
        return raw_rows

    # --- domains -----------------------------------------------------------
    for idx, rec in enumerate(rows("domains", limits.max_records_per_type)):
        if not isinstance(rec, dict):
            out.error(ErrorCode.INVALID_FIELD_VALUE, "record must be an object",
                      record_index=idx, field="domains")
            continue
        name = _parse_name(rec, out, idx, "domain")
        if name is None:
            continue
        out.domains.append(DomainObject(
            id=canonical_object_id(ObjectKind.DOMAIN, name), name=name,
            provenance=_prov(out, idx, name),
        ))
    domain_names = {d.name.casefold() for d in out.domains}

    # --- users -------------------------------------------------------------
    for idx, rec in enumerate(rows("users", limits.max_records_per_type)):
        if not isinstance(rec, dict):
            out.error(ErrorCode.INVALID_FIELD_VALUE, "record must be an object",
                      record_index=idx, field="users")
            continue
        name = _parse_name(rec, out, idx, "user")
        if name is None:
            continue
        dom = rec.get("domain")
        if not isinstance(dom, str) or not dom:
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "user record requires a 'domain' string", record_index=idx,
                      field="domain")
            continue
        enabled = _check_bool(rec, "enabled", out, idx, default=True)
        admin = _check_bool(rec, "admin_count", out, idx)
        spn = _check_str_list(rec, "spn", out, idx)
        unconstrained = _check_bool_opt(rec, "unconstrained_delegation", out, idx)
        proto_transition = _check_bool_opt(rec, "trusted_to_authenticate", out, idx)
        if (enabled is None or admin is None or spn is None
                or unconstrained is None or proto_transition is None):
            continue
        if unconstrained is _MISSING:
            unconstrained = None
        if proto_transition is _MISSING:
            proto_transition = None
        if dom.casefold() not in domain_names:
            out.error(ErrorCode.DANGLING_REFERENCE,
                      "user references an undeclared domain", record_index=idx,
                      object_id=canonical_object_id(ObjectKind.USER, name), field="domain")
            continue
        out.users.append(UserObject(
            id=canonical_object_id(ObjectKind.USER, name), name=name,
            domain_id=canonical_object_id(ObjectKind.DOMAIN, dom),
            enabled=enabled, admin_count=admin, spn=spn,
            unconstrained_delegation=unconstrained,
            trusted_to_authenticate=proto_transition,
            provenance=_prov(out, idx, name),
        ))

    # --- groups ------------------------------------------------------------
    for idx, rec in enumerate(rows("groups", limits.max_records_per_type)):
        if not isinstance(rec, dict):
            out.error(ErrorCode.INVALID_FIELD_VALUE, "record must be an object",
                      record_index=idx, field="groups")
            continue
        name = _parse_name(rec, out, idx, "group")
        if name is None:
            continue
        dom = rec.get("domain")
        if not isinstance(dom, str) or not dom:
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "group record requires a 'domain' string", record_index=idx,
                      field="domain")
            continue
        admin = _check_bool(rec, "admin_count", out, idx)
        if admin is None:
            continue
        if dom.casefold() not in domain_names:
            out.error(ErrorCode.DANGLING_REFERENCE,
                      "group references an undeclared domain", record_index=idx,
                      object_id=canonical_object_id(ObjectKind.GROUP, name), field="domain")
            continue
        out.groups.append(GroupObject(
            id=canonical_object_id(ObjectKind.GROUP, name), name=name,
            domain_id=canonical_object_id(ObjectKind.DOMAIN, dom),
            admin_count=admin, provenance=_prov(out, idx, name),
        ))

    # --- computers ---------------------------------------------------------
    for idx, rec in enumerate(rows("computers", limits.max_records_per_type)):
        if not isinstance(rec, dict):
            out.error(ErrorCode.INVALID_FIELD_VALUE, "record must be an object",
                      record_index=idx, field="computers")
            continue
        name = _parse_name(rec, out, idx, "computer")
        if name is None:
            continue
        dom = rec.get("domain")
        if not isinstance(dom, str) or not dom:
            out.error(ErrorCode.MISSING_REQUIRED_FIELD,
                      "computer record requires a 'domain' string", record_index=idx,
                      field="domain")
            continue
        enabled = _check_bool(rec, "enabled", out, idx, default=True)
        is_dc = _check_bool(rec, "is_dc", out, idx)
        if enabled is None or is_dc is None:
            continue
        if dom.casefold() not in domain_names:
            out.error(ErrorCode.DANGLING_REFERENCE,
                      "computer references an undeclared domain", record_index=idx,
                      object_id=canonical_object_id(ObjectKind.COMPUTER, name),
                      field="domain")
            continue
        out.computers.append(ComputerObject(
            id=canonical_object_id(ObjectKind.COMPUTER, name), name=name,
            domain_id=canonical_object_id(ObjectKind.DOMAIN, dom),
            enabled=enabled, is_dc=is_dc, provenance=_prov(out, idx, name),
        ))

    # --- relationships -----------------------------------------------------
    for idx, rec in enumerate(rows("relationships", limits.max_relationships)):
        if not isinstance(rec, dict):
            out.error(ErrorCode.INVALID_FIELD_VALUE, "record must be an object",
                      record_index=idx, field="relationships")
            continue
        src_ref = rec.get("source")
        tgt_ref = rec.get("target")
        rel_type_val = rec.get("rel_type")
        if not isinstance(src_ref, str) or not isinstance(tgt_ref, str):
            out.error(ErrorCode.INVALID_RELATIONSHIP_ENDPOINT,
                      "'source' and 'target' must be '<kind>:<name>' strings",
                      record_index=idx, field="relationships")
            continue
        if not isinstance(rel_type_val, str):
            out.error(ErrorCode.INVALID_FIELD_VALUE, "'rel_type' must be a string",
                      record_index=idx, field="rel_type")
            continue
        try:
            rel_type = RelType(rel_type_val)
        except ValueError:
            out.error(ErrorCode.UNKNOWN_RELATIONSHIP_TYPE,
                      f"rel_type '{rel_type_val[:64]}' is not in the supported vocabulary",
                      record_index=idx, field="rel_type")
            continue
        src = parse_reference(src_ref)
        tgt = parse_reference(tgt_ref)
        if src is None or tgt is None:
            out.error(ErrorCode.INVALID_RELATIONSHIP_ENDPOINT,
                      "endpoints must be '<kind>:<name>' references",
                      record_index=idx, field="relationships")
            continue
        if (src[0] not in REL_KIND_CONSTRAINTS[rel_type][0]
                or tgt[0] not in REL_KIND_CONSTRAINTS[rel_type][1]):
            out.error(ErrorCode.INVALID_RELATIONSHIP_ENDPOINT,
                      f"kind combination {src[0].value}->{tgt[0].value} is not allowed "
                      f"for rel_type '{rel_type.value}'", record_index=idx,
                      field="relationships")
            continue
        out.relationships.append(RelationshipDraft(
            source_id=canonical_object_id(src[0], src[1]),
            target_id=canonical_object_id(tgt[0], tgt[1]),
            rel_type=rel_type,
            provenance=_prov(out, idx, f"{src_ref} {rel_type_val} {tgt_ref}"),
        ))

    return out
