"""Analysis configuration: high-value targets and rule toggles.

Defaults are conservative glob patterns covering the usual privileged
groups. Operators override via ``AnalysisConfig``; patterns are matched
case-insensitively against group names.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

DEFAULT_PRIVILEGED_GROUP_PATTERNS = [
    "domain admins@*",
    "enterprise admins@*",
    "administrators@*",
    "*\\domain admins",
    "schema admins@*",
    "account operators@*",
    "backup operators@*",
]

PRIVILEGED_GROUP_PATTERNS_HELP = (
    "Case-insensitive glob patterns ('*' and '?' wildcards) matched against "
    "group names, e.g. 'domain admins@corp.example'."
)


class AnalysisConfig(BaseModel):
    """Deterministic inputs for the rules engine."""

    privileged_group_patterns: list[str] = Field(
        default_factory=lambda: list(DEFAULT_PRIVILEGED_GROUP_PATTERNS),
        min_length=1,
    )
    max_group_members_flagged: int = Field(default=25, ge=1)
    max_paths_per_source: int = Field(default=20, ge=1)
    max_hops: int = Field(default=6, ge=1)
    # Rule toggles — all on by default; disable a noisy rule explicitly.
    disabled_rules: set[str] = Field(default_factory=set)
