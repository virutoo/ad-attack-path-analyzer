"""RULE ADAPA-003: excessive or unexpected membership in privileged groups."""

from __future__ import annotations

from ad_attack_path_analyzer.ingest.models import ObjectKind, Relationship, RelType
from ad_attack_path_analyzer.rules.base import (
    AffectedObject,
    Confidence,
    Exploitability,
    Finding,
    Rule,
    RuleContext,
    Severity,
)
from ad_attack_path_analyzer.rules.helpers import evidence_from_relationship, finding_id

RULE_ID = "ADAPA-003"

_DESCRIPTION = (
    "A configured privileged group has more direct members than the "
    "configured threshold, or contains members of unexpected kinds (e.g. "
    "computers). Large or heterogeneous privileged-group membership expands "
    "the attack surface around tier-0 privileges: every member is a "
    "potential entry point. This is a hygiene signal, not a demonstrated "
    "compromise path."
)


class PrivilegedGroupMembersRule(Rule):
    """Hygiene review of direct membership in configured privileged groups.

    Severity: medium when the count exceeds the threshold (exposure, not
    compromise); high when computers are direct members (unusual, often
    unintended). Confidence: confirmed (counts are facts). Exploitability:
    unknown — whether any member is itself compromisable cannot be judged
    from this rule's scope alone.
    """

    rule_id = RULE_ID
    title = "Privileged group membership exceeds expected shape"
    description = _DESCRIPTION

    def analyze(self, ctx: RuleContext) -> list[Finding]:
        engine = ctx.engine
        config = ctx.config
        privileged = engine.match_groups(config.privileged_group_patterns)
        if not privileged:
            return []

        direct_members: dict[str, list[tuple[Relationship, ObjectKind]]] = {
            g: [] for g in privileged
        }
        for rel in engine.dataset.relationships:
            if rel.rel_type is not RelType.MEMBER_OF or rel.target_id not in direct_members:
                continue
            kind = engine.kind_of(rel.source_id)
            if kind is not None:
                direct_members[rel.target_id].append((rel, kind))

        findings: list[Finding] = []
        for group_id in privileged:  # sorted by match_groups
            members = direct_members[group_id]
            if not members:
                continue
            computers = [m for m in members if m[1] is ObjectKind.COMPUTER]
            if computers:
                observed = (f"{len(computers)} computer account(s) are direct members "
                            "of the group")
                sev = Severity.HIGH
            elif len(members) > config.max_group_members_flagged:
                observed = (f"{len(members)} direct members exceed the configured "
                            f"threshold of {config.max_group_members_flagged}")
                sev = Severity.MEDIUM
            else:
                continue
            findings.append(self._finding(engine, group_id, members, sev, observed, config))
        return findings

    def _finding(self, engine, group_id: str,
                 members: list[tuple[Relationship, ObjectKind]],
                 severity: Severity, observed: str, config) -> Finding:
        group_name = engine.graph.nodes[group_id]["name"]
        sorted_members = sorted(members, key=lambda m: m[0].source_id)
        evidence = [evidence_from_relationship(rel)
                    for rel, _ in sorted_members[: config.max_group_members_flagged]]
        member_summary = ", ".join(
            f"{engine.graph.nodes[rel.source_id]['name']} ({kind.value})"
            for rel, kind in sorted_members[:5]
        )
        return Finding(
            finding_id=finding_id(RULE_ID, [group_id, observed]),
            rule_id=RULE_ID,
            title=self.title,
            description=self.description,
            severity=severity,
            confidence=Confidence.CONFIRMED,
            exploitability=Exploitability.UNKNOWN,
            affected_objects=[AffectedObject(object_id=group_id, name=group_name,
                                             kind=ObjectKind.GROUP.value)],
            evidence=evidence,
            observed=[f"{group_name}: {observed} (e.g. {member_summary})"],
            assumptions=[
                ("The configured threshold matches the organization's intent "
                "for this group's size."),
            ],
            prerequisites=[
                ("At least one member must be compromisable for the exposure "
                "to become an attack path."),
            ],
            impact=(
                "Each additional privileged member widens the set of "
                "credentials that grant tier-0 access; compromise of any "
                "member yields the group's privileges."
            ),
            remediation=(
                "Reduce permanent membership; use time-bound or just-in-time "
                "elevation, and audit why computers (if any) are members."
            ),
        )
