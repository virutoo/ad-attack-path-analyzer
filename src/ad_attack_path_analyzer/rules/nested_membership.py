"""RULE ADAPA-001: nested membership reaching configured privileged groups."""

from __future__ import annotations

from ad_attack_path_analyzer.ingest.models import ObjectKind, RelType
from ad_attack_path_analyzer.rules.base import (
    AffectedObject,
    Confidence,
    EvidenceRef,
    Exploitability,
    Finding,
    Rule,
    RuleContext,
    Severity,
)
from ad_attack_path_analyzer.rules.helpers import finding_id

RULE_ID = "ADAPA-001"

_DESCRIPTION = (
    "A principal reaches a configured privileged group through one or more "
    "member_of edges, possibly via intermediate groups (nesting). Membership "
    "is a modeled fact of the imported dataset; whether the principal can "
    "act on the privilege depends on prerequisites not visible in the data."
)


def _affected(engine, path: list[str]) -> list[AffectedObject]:
    out = []
    for nid in (path[0], path[-1]):
        data = engine.graph.nodes[nid]
        out.append(AffectedObject(object_id=nid, name=data["name"], kind=data["kind"].value))
    return out


def _evidence(engine, path: list[str]) -> list[EvidenceRef]:
    member_only = lambda rt: rt is RelType.MEMBER_OF
    return [
        EvidenceRef(
            source_name=p.source_name,
            source_format=p.source_format.value,
            record_index=p.record_index,
            original_id=p.original_id,
            object_id=path[-1],
            relationship=f"{s} {rt.value} {t}",
        )
        for p, s, rt, t in zip(
            engine.edge_provenance(path, member_only), path,
            engine.path_edge_types(path, member_only), path[1:]
        )
    ]


class NestedMembershipRule(Rule):
    """Path of member_of edges from any principal to a privileged group.

    Severity: critical for direct membership, high for nested reach.
    Confidence: confirmed — membership edges are dataset facts.
    Exploitability: direct at 1 hop; chained beyond that.
    """

    rule_id = RULE_ID
    title = "Principal can reach a privileged group via group nesting"
    description = _DESCRIPTION

    def analyze(self, ctx: RuleContext) -> list[Finding]:
        engine = ctx.engine
        privileged = engine.match_groups(ctx.config.privileged_group_patterns)
        if not privileged:
            return []
        principals: list[str] = []
        for kind in (ObjectKind.USER, ObjectKind.COMPUTER, ObjectKind.GROUP):
            principals.extend(nid for nid, _ in engine.objects_by_kind(kind))

        member_only = lambda rt: rt is RelType.MEMBER_OF
        paths = engine.shortest_paths(
            sources=principals, targets=privileged,
            edge_filter=member_only, max_hops=ctx.config.max_hops,
            max_paths=ctx.config.max_paths_per_source,
        )
        findings = []
        for path in paths:
            source, target = path[0], path[-1]
            hops = len(path) - 1
            evidence = _evidence(engine, path)
            if not evidence:
                continue
            findings.append(Finding(
                finding_id=finding_id(RULE_ID, [source, target, str(hops)]),
                rule_id=RULE_ID,
                title=self.title,
                description=self.description,
                severity=Severity.CRITICAL if hops == 1 else Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                exploitability=Exploitability.DIRECT if hops == 1 else Exploitability.CHAINED,
                affected_objects=_affected(engine, path),
                evidence=evidence,
                observed=[f"{source} reaches {target} via {hops} member_of edge(s)"],
                assumptions=[
                    "Group membership in the dataset reflects live directory membership.",
                ],
                prerequisites=[
                    ("The source principal must be able to authenticate for the "
                    "membership to be usable."),
                ],
                impact=(
                    "The principal inherits the privileges of the target group. "
                    "For privileged groups this typically means administrative "
                    "control over the domain or forest."
                ),
                remediation=(
                    "Review the nested chain; remove unneeded intermediate "
                    "memberships and apply tiered administration so that "
                    "lower-tier principals cannot reach tier-0 groups."
                ),
            ))
        return findings
