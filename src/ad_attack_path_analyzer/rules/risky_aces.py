"""RULE ADAPA-002: risky modeled ACL relationships affecting sensitive objects."""

from __future__ import annotations

from ad_attack_path_analyzer.ingest.models import ObjectKind, RelType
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

RULE_ID = "ADAPA-002"

# Which ACL rel types are considered risky and why (documented rationale).
_RIGHTS = {
    RelType.GENERIC_ALL: "Full control over the target object",
    RelType.WRITE_DAC: "Ability to modify the target object's security descriptor",
    RelType.OWNERS: "Ownership of the target object (owner can rewrite its DACL)",
    RelType.DCSYNC: "Directory replication rights over the target domain",
}

_SENSITIVE_KINDS = (ObjectKind.DOMAIN, ObjectKind.USER, ObjectKind.GROUP)

_DESCRIPTION = (
    "A principal holds a modeled ACL right (GenericAll, WriteDacl, Owns, or "
    "DCSync) over an object classified as sensitive — a domain, a privileged "
    "group, or a user account. An ACL grant is a *configuration fact*; it is "
    "reported as risky because of what the right enables in principle, not "
    "because exploitation has been demonstrated."
)


class RiskyAclRule(Rule):
    """Risky ACL edges whose target is a sensitive object.

    Severity per right: DCSync over a domain and GenericAll over a user or
    privileged group are critical; WriteDacl and Owns are high (they enable
    rewriting the DACL, which typically leads to control but requires an
    extra step). Confidence: confirmed for the grant itself — but the
    *impact path* is an assumption, so exploitability is reachable at best
    and unknown where the target's sensitivity cannot be judged.
    """

    rule_id = RULE_ID
    title = "Risky ACL grant on a sensitive object"
    description = _DESCRIPTION

    def analyze(self, ctx: RuleContext) -> list[Finding]:
        engine = ctx.engine
        privileged = set(engine.match_groups(ctx.config.privileged_group_patterns))
        findings: list[Finding] = []

        for rel in engine.dataset.relationships:
            if rel.rel_type not in _RIGHTS:
                continue
            target_kind = engine.kind_of(rel.target_id)
            if target_kind not in _SENSITIVE_KINDS:
                continue
            is_privileged_target = rel.target_id in privileged
            source_kind = engine.kind_of(rel.source_id)
            if source_kind is ObjectKind.DOMAIN:
                # A domain "granting" is not a principal risk.
                continue

            severity, exploitability = self._grade(rel.rel_type, target_kind,
                                                   is_privileged_target)
            target_name = engine.graph.nodes[rel.target_id]["name"]
            source_name = engine.graph.nodes[rel.source_id]["name"]
            findings.append(Finding(
                finding_id=finding_id(RULE_ID, [rel.source_id, rel.target_id,
                                                rel.rel_type.value]),
                rule_id=RULE_ID,
                title=self.title,
                description=self.description,
                severity=severity,
                confidence=Confidence.CONFIRMED,
                exploitability=exploitability,
                affected_objects=[
                    AffectedObject(object_id=rel.source_id, name=source_name,
                                   kind=source_kind.value),
                    AffectedObject(object_id=rel.target_id, name=target_name,
                                   kind=target_kind.value),
                ],
                evidence=[evidence_from_relationship(rel)],
                observed=[
                    (f"{source_name} holds {_RIGHTS[rel.rel_type].lower()} "
                    f"over {target_name} ({rel.rel_type.value})"),
                ],
                assumptions=[
                    ("The ACL grant in the dataset reflects the live object's "
                    "security descriptor."),
                    ("The granted right is effective for the principal "
                    "(no blocking SIDs, deny ACEs, or sandboxing are modeled)."),
                ],
                prerequisites=[
                    "The source principal must be able to authenticate.",
                    ("No compensating control (deny ACE, tiering) prevents "
                    "exercising the right."),
                ],
                impact=(
                    f"{_RIGHTS[rel.rel_type]}: "
                    + ("directory replication against the domain exposes "
                       "credential material for all replicated accounts"
                       if rel.rel_type is RelType.DCSYNC else
                       "control over the target object, typically leading to "
                       "credential exposure or privilege escalation")
                ),
                remediation=(
                    "Verify the grant is intended; remove or constrain it. "
                    "Apply tiered administration and audit ACL changes on "
                    "sensitive objects."
                ),
            ))
        return findings

    def _grade(self, rel_type: RelType, target_kind: ObjectKind,
               is_privileged_target: bool) -> tuple[Severity, Exploitability]:
        if rel_type is RelType.DCSYNC:
            # DCSync over a domain = read any replicated credential.
            return Severity.CRITICAL, Exploitability.DIRECT
        if rel_type is RelType.GENERIC_ALL:
            sev = Severity.CRITICAL if is_privileged_target else Severity.HIGH
            return sev, Exploitability.DIRECT
        # WriteDacl / Owns: control requires an extra step (rewrite DACL,
        # then read secrets or add self to group).
        sev = Severity.HIGH if is_privileged_target else Severity.MEDIUM
        return sev, Exploitability.CHAINED
