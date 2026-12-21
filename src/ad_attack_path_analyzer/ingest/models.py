"""Normalized dataset models.

Every object gets a canonical identifier ``<type>:<name>`` so records from
different source files can reference each other, while the original
(identifier as the source format encoded it) is preserved on the record for
evidence provenance. Relationship types use a small closed vocabulary; the
source's original edge label is kept on the edge.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ObjectKind(StrEnum):
    DOMAIN = "domain"
    USER = "user"
    GROUP = "group"
    COMPUTER = "computer"


class RelType(StrEnum):
    MEMBER_OF = "member_of"          # principal -> group
    GENERIC_ALL = "generic_all"      # principal -> target
    WRITE_DAC = "write_dacl"         # principal -> target
    OWNERS = "owners"                # principal -> target
    DCSYNC = "dcsync"                # principal -> domain
    ADD_MEMBER = "add_member"        # principal -> group
    HAS_SID_HISTORY = "has_sid_history"  # principal -> principal


class SourceFormat(StrEnum):
    SYNTHETIC_JSON = "synthetic-json"
    BLOODHOUND_LEGACY = "bloodhound-legacy"


class SourceRef(BaseModel):
    """Provenance of one imported record."""

    source_name: str = Field(min_length=1)
    source_format: SourceFormat
    record_index: int = Field(ge=0)
    original_id: str = Field(min_length=1)


class _Trusted(BaseModel):
    """Base for records whose fields we construct ourselves."""

    model_config = ConfigDict(extra="forbid")


class DomainObject(_Trusted):
    kind: ObjectKind = ObjectKind.DOMAIN
    id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=256)
    provenance: SourceRef


class UserObject(_Trusted):
    kind: ObjectKind = ObjectKind.USER
    id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=256)
    domain_id: str = Field(min_length=1)
    enabled: bool = True
    admin_count: bool = False
    spn: list[str] = Field(default_factory=list)
    # Optional delegation flags; None = not reported by the dataset (no
    # inference is made from absence).
    unconstrained_delegation: bool | None = None
    trusted_to_authenticate: bool | None = None
    provenance: SourceRef


class GroupObject(_Trusted):
    kind: ObjectKind = ObjectKind.GROUP
    id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=256)
    domain_id: str = Field(min_length=1)
    admin_count: bool = False
    provenance: SourceRef


class ComputerObject(_Trusted):
    kind: ObjectKind = ObjectKind.COMPUTER
    id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=256)
    domain_id: str = Field(min_length=1)
    enabled: bool = True
    is_dc: bool = False
    unconstrained_delegation: bool | None = None
    trusted_to_authenticate: bool | None = None
    provenance: SourceRef


class Relationship(_Trusted):
    """A normalized edge between two objects in the dataset."""

    source_id: str = Field(min_length=1)
    target_id: str = Field(min_length=1)
    rel_type: RelType
    provenance: SourceRef


class ParsedDataset(BaseModel):
    """A fully validated, normalized import result."""

    model_config = ConfigDict(extra="forbid")

    domains: list[DomainObject]
    users: list[UserObject]
    groups: list[GroupObject]
    computers: list[ComputerObject]
    relationships: list[Relationship]

    def object_count(self) -> int:
        return len(self.domains) + len(self.users) + len(self.groups) + len(self.computers)
