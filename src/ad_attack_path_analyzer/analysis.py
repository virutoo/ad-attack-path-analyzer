"""Analysis service: dataset -> graph -> deterministic findings and paths.

The single orchestrator for the rules engine. It reuses the ingest
pipeline's :class:`ParsedDataset` and the graph engine's queries; rules
themselves contain the only domain logic, and this module adds no
graph logic of its own.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ad_attack_path_analyzer.graph.engine import GraphEngine
from ad_attack_path_analyzer.ingest.importer import ImportResult, import_files
from ad_attack_path_analyzer.ingest.models import ObjectKind
from ad_attack_path_analyzer.rules import ALL_RULES, AnalysisConfig
from ad_attack_path_analyzer.rules.base import Finding, RuleContext
from ad_attack_path_analyzer.rules.risk import sort_key


@dataclass
class AnalysisReport:
    """Full result of one deterministic analysis run."""

    dataset: object  # ParsedDataset (kept loose to avoid an import cycle)
    summary: object  # InventorySummary
    findings: list[Finding] = field(default_factory=list)
    paths: list[dict] = field(default_factory=list)
    disabled_rules: list[str] = field(default_factory=list)

    @property
    def findings_sorted(self) -> list[Finding]:
        return sorted(self.findings, key=sort_key)


def compute_paths(engine: GraphEngine, config: AnalysisConfig) -> list[dict]:
    """Deterministic path inventory: shortest modeled paths from every
    principal to the configured privileged groups (all edge types).

    Reuses the engine's BFS exactly as ADAPA-006 does; this is a listing
    for the UI, not new analysis logic. Each entry carries per-edge
    evidence (provenance of the underlying relationship record).
    """
    privileged = engine.match_groups(config.privileged_group_patterns)
    if not privileged:
        return []
    sources: list[str] = []
    for kind in (ObjectKind.USER, ObjectKind.GROUP, ObjectKind.COMPUTER):
        sources.extend(nid for nid, _ in engine.objects_by_kind(kind))
    sources = [s for s in sources if s not in set(privileged)]
    out: list[dict] = []
    for path in engine.shortest_paths(
        sources=sources, targets=privileged, edge_filter=None,
        max_hops=config.max_hops, max_paths=config.max_paths_per_source,
    ):
        types = [rt.value for rt in engine.path_edge_types(path)]
        evidence = []
        for prov, s, rt, t in zip(engine.edge_provenance(path), path,
                                  engine.path_edge_types(path), path[1:]):
            evidence.append({
                "source_name": prov.source_name,
                "source_format": prov.source_format.value,
                "record_index": prov.record_index,
                "original_id": prov.original_id,
                "relationship": f"{s} {rt.value} {t}",
            })
        out.append({
            "source_id": path[0],
            "target_id": path[-1],
            "hops": len(path) - 1,
            "edge_types": types,
            "node_ids": list(path),
            "evidence": evidence,
        })
    # Cap the inventory deterministically: the rule cap applies per source,
    # the listing cap bounds the whole response.
    return out[: config.max_paths_per_source * 10]


def analyze_files(
    files: list[tuple[str, bytes]],
    config: AnalysisConfig | None = None,
    limits=None,
) -> AnalysisReport:
    """Import files, build the graph, run all enabled rules, rank findings.

    Raises ``ValueError`` when the import is invalid — callers should
    validate first (the API does, via ``import_files``).
    """
    config = config or AnalysisConfig()
    result: ImportResult = import_files(files, limits) if limits else import_files(files)
    if not result.valid:
        raise ValueError("dataset import failed; validate the files first")
    engine = GraphEngine(result.dataset)
    ctx = RuleContext(engine, config)
    findings: list[Finding] = []
    disabled: list[str] = []
    for rule in ALL_RULES:
        if rule.rule_id in config.disabled_rules:
            disabled.append(rule.rule_id)
            continue
        findings.extend(rule.analyze(ctx))
    return AnalysisReport(
        dataset=result.dataset,
        summary=result.summary,
        findings=findings,
        paths=compute_paths(engine, config),
        disabled_rules=disabled,
    )
