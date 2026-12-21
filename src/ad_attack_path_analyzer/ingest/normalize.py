"""Identifier and relationship-name normalization.

Canonical object identifiers are ``<kind>:<lowercased name>``, e.g.
``user:jdoe@corp.local``. Names are matched case-insensitively because
Active Directory sAMAccountNames are, but the original casing is preserved
on each record for display and evidence purposes.
"""

from __future__ import annotations

from ad_attack_path_analyzer.ingest.models import ObjectKind, RelType


def canonical_object_id(kind: ObjectKind, name: str) -> str:
    """Build the canonical id ``<kind>:<name>`` from an object's name."""
    return f"{kind.value}:{name.casefold()}"


# Allowed endpoint kinds per relationship type: rel_type -> (source kinds, target kinds).
REL_KIND_CONSTRAINTS: dict[RelType, tuple[frozenset[ObjectKind], frozenset[ObjectKind]]] = {
    RelType.MEMBER_OF: (
        frozenset({ObjectKind.USER, ObjectKind.GROUP, ObjectKind.COMPUTER}),
        frozenset({ObjectKind.GROUP}),
    ),
    RelType.GENERIC_ALL: (
        frozenset({ObjectKind.USER, ObjectKind.GROUP, ObjectKind.COMPUTER}),
        frozenset(ObjectKind),
    ),
    RelType.WRITE_DAC: (
        frozenset({ObjectKind.USER, ObjectKind.GROUP, ObjectKind.COMPUTER}),
        frozenset(ObjectKind),
    ),
    RelType.OWNERS: (
        frozenset({ObjectKind.USER, ObjectKind.GROUP, ObjectKind.COMPUTER}),
        frozenset(ObjectKind),
    ),
    RelType.DCSYNC: (
        frozenset({ObjectKind.USER, ObjectKind.GROUP, ObjectKind.COMPUTER}),
        frozenset({ObjectKind.DOMAIN}),
    ),
    RelType.ADD_MEMBER: (
        frozenset({ObjectKind.USER, ObjectKind.GROUP}),
        frozenset({ObjectKind.GROUP}),
    ),
    RelType.HAS_SID_HISTORY: (
        frozenset({ObjectKind.USER, ObjectKind.GROUP}),
        frozenset({ObjectKind.USER, ObjectKind.GROUP}),
    ),
}


def parse_reference(ref: str) -> tuple[ObjectKind, str] | None:
    """Parse a ``"<kind>:<name>"`` endpoint reference.

    Returns (kind, name) with the name *not* casefolded (canonicalization
    happens in :func:`canonical_object_id`), or None if malformed. Colons
    inside names are rejected so ids stay round-trippable.
    """
    kind_str, sep, name = ref.partition(":")
    if not sep or not name or ":" in name:
        return None
    try:
        kind = ObjectKind(kind_str)
    except ValueError:
        return None
    return kind, name


def split_object_id(object_id: str) -> tuple[ObjectKind, str] | None:
    """Parse a canonical id back into (kind, name), or None if malformed.

    Accepts only ids that were produced by :func:`canonical_object_id`.
    """
    kind_str, sep, name = object_id.partition(":")
    if not sep or not name:
        return None
    try:
        kind = ObjectKind(kind_str)
    except ValueError:
        return None
    if kind.value + ":" + name != object_id:
        return None
    return kind, name
