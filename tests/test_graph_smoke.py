"""Smoke test that the NetworkX dependency is usable for the graph engine."""

from __future__ import annotations

import networkx as nx


def test_networkx_digraph_available() -> None:
    g = nx.DiGraph()
    g.add_edge("user@corp.local", "group@corp.local", reltype="MemberOf")
    assert nx.has_path(g, "user@corp.local", "group@corp.local") is True
    assert len(g.edges) == 1
