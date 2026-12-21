"""Graph traversal tests for cycles and parallel relationship facts."""

from __future__ import annotations

from ad_attack_path_analyzer.analysis import analyze_files
from ad_attack_path_analyzer.graph.engine import GraphEngine
from ad_attack_path_analyzer.ingest.importer import import_files
from ad_attack_path_analyzer.ingest.models import RelType
from tests.rules_helpers import BASE_DOC, synth


def test_parallel_relationship_types_are_preserved_and_filterable() -> None:
    doc = {
        **BASE_DOC,
        "relationships": [
            {
                "source": "user:alice@corp.example",
                "target": "group:Domain Admins@corp.example",
                "rel_type": "generic_all",
            },
            {
                "source": "user:alice@corp.example",
                "target": "group:Domain Admins@corp.example",
                "rel_type": "member_of",
            },
        ],
    }
    imported = import_files([synth(doc)])
    assert imported.valid and imported.dataset is not None
    engine = GraphEngine(imported.dataset)
    source = "user:alice@corp.example"
    target = "group:domain admins@corp.example"

    all_path = engine.shortest_paths([source], [target])[0]
    assert engine.path_edge_types(all_path) == [RelType.GENERIC_ALL]

    member_only = lambda rel_type: rel_type is RelType.MEMBER_OF
    member_path = engine.shortest_paths([source], [target], edge_filter=member_only)[0]
    assert member_path == all_path
    assert engine.path_edge_types(member_path, member_only) == [RelType.MEMBER_OF]
    assert engine.edge_provenance(member_path, member_only)[0].record_index == 1

    report = analyze_files([synth(doc)])
    nested = [finding for finding in report.findings if finding.rule_id == "ADAPA-001"]
    assert len(nested) == 1
    assert nested[0].evidence[0].relationship.endswith(" member_of group:domain admins@corp.example")


def test_shortest_path_avoids_cycles_and_obeys_hop_limit() -> None:
    doc = {
        **BASE_DOC,
        "groups": [
            {"name": "Role@corp.example", "domain": "corp.example"},
            {"name": "Domain Admins@corp.example", "domain": "corp.example"},
        ],
        "relationships": [
            {
                "source": "user:alice@corp.example",
                "target": "group:Role@corp.example",
                "rel_type": "generic_all",
            },
            {
                "source": "group:Role@corp.example",
                "target": "user:alice@corp.example",
                "rel_type": "has_sid_history",
            },
            {
                "source": "group:Role@corp.example",
                "target": "group:Domain Admins@corp.example",
                "rel_type": "member_of",
            },
        ],
    }
    imported = import_files([synth(doc)])
    assert imported.valid and imported.dataset is not None
    engine = GraphEngine(imported.dataset)
    source = "user:alice@corp.example"
    target = "group:domain admins@corp.example"

    assert engine.shortest_paths([source], [target], max_hops=1) == []
    paths = engine.shortest_paths([source], [target], max_hops=2)
    assert paths == [[source, "group:role@corp.example", target]]
    assert len(paths[0]) == len(set(paths[0]))
