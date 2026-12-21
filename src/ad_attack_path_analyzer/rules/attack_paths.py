"""RULE ADAPA-006: potential attack paths from the graph engine.

Finds shortest modeled-edge paths from any principal (user, group,
computer) to a configured privileged group, using *all* relationship
types — unlike ADAPA-001, which restricts itself to member_of nesting.
A path is a chain of modeled facts; each step is only as good as its
ingest mapping, and a path does not assert that the sequence was or
could be executed in the live domain.
"""

from __future__ import annotations

from ad_attack_path_analyzer.ingest.models import ObjectKind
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

RULE_ID = "ADAPA-006"

_DESCRIPTION = (
    "A chain of modeled relationships connects a principal to a configured "
    "privileged group. Each edge is a fact from the imported dataset; the "
    "chain is a potential path because every step's exploitability in the "
    "live domain is not established here. Paths are the shortest ones the "
    "graph engine finds per (source, target) pair under the configured hop "
    "limit."
)


class AttackPathRule(Rule):
    """Generic shortest paths from principals to privileged groups.

    Severity: critical for 1-hop paths, high for 2-3 hops, medium beyond.
    Confidence: probable — the edges are facts but the composed chain is
    an interpretation. Exploitability: direct at 1 hop, reachable at 2,
    chained beyond.
    """

    rule_id = RULE_ID
    title = "Modeled attack path reaches a privileged group"
    description = _DESCRIPTION

    def analyze(self, ctx: RuleContext) -> list[Finding]:
        engine = ctx.engine
        privileged = engine.match_groups(ctx.config.privileged_group_patterns)
        if not privileged:
            return []
        sources: list[str] = []
        for kind in (ObjectKind.USER, ObjectKind.GROUP, ObjectKind.COMPUTER):
            sources.extend(nid for nid, _ in engine.objects_by_kind(kind))
        # Skip sources that are themselves privileged targets: their path
        # is trivial (they are already there).
        sources = [s for s in sources if s not in set(privileged)]
        paths = engine.shortest_paths(
            sources=sources,
            targets=privileged,
            edge_filter=None,
            max_hops=ctx.config.max_hops,
            max_paths=ctx.config.max_paths_per_source,
        )
        findings: list[Finding] = []
        for path in paths:
            source, target = path[0], path[-1]
            hops = len(path) - 1
            evidence = [
                EvidenceRef(
                    source_name=p.source_name,
                    source_format=p.source_format.value,
                    record_index=p.record_index,
                    original_id=p.original_id,
                    object_id=target,
                    relationship=f"{s} {rt.value} {t}",
                )
                for p, s, rt, t in zip(
                    engine.edge_provenance(path), path,
                    engine.path_edge_types(path), path[1:],
                )
            ]
            if not evidence:
                continue
            severity, exploitability = self._grade(hops)
            findings.append(Finding(
                finding_id=finding_id(RULE_ID, [source, target, str(hops)]),
                rule_id=RULE_ID,
                title=self.title,
                description=self.description,
                severity=severity,
                confidence=Confidence.PROBABLE,
                exploitability=exploitability,
                affected_objects=[
                    AffectedObject(object_id=source,
                                   name=engine.graph.nodes[source]["name"],
                                   kind=engine.kind_of(source).value),
                    AffectedObject(object_id=target,
                                   name=engine.graph.nodes[target]["name"],
                                   kind=engine.kind_of(target).value),
                ],
                evidence=evidence,
                observed=[
                    f"{source} reaches {target} in {hops} hop(s) via: "
                    + " -> ".join(rt.value for rt in engine.path_edge_types(path)),
                ],
                assumptions=[
                    ("Each relationship in the chain is exploitable in the direction "
                    "modeled by the ingest mapping."),
                ],
                prerequisites=[
                    ("Every intermediate step must be exploitable by the attacking "
                    "principal at the time of the attempt."),
                    ("The source principal must be able to start from a position of "
                    "authenticated access."),
                ],
                impact=(
                    "If the chain holds, the source principal can obtain the "
                    "privileges of the target group, typically administrative "
                    "control of the domain."
                ),
                remediation=(
                    "Break the chain at its weakest modeled edge: verify each "
                    "relationship is real and intended, then remove or constrain "
                    "the grants along the shortest path."
                ),
            ))
        return findings

    @staticmethod
    def _grade(hops: int) -> tuple[Severity, Exploitability]:
        if hops == 1:
            return Severity.CRITICAL, Exploitability.DIRECT
        if hops <= 3:
            return Severity.HIGH, Exploitability.REACHABLE
        return Severity.MEDIUM, Exploitability.CHAINED
