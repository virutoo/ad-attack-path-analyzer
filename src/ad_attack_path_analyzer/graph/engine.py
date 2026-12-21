"""NetworkX graph construction and deterministic path queries.

The engine is a thin, deterministic view over a validated
:class:`ParsedDataset`. Nodes are canonical object ids; edges carry the
normalized ``rel_type``. No heuristic weights: path queries use BFS
shortest paths, and node/edge iteration order is derived from the (already
deterministic) dataset ordering.
"""

from __future__ import annotations

import itertools
from collections import deque
from collections.abc import Callable, Iterable
from fnmatch import fnmatchcase

import networkx as nx

from ad_attack_path_analyzer.ingest.models import (
    ObjectKind,
    ParsedDataset,
    RelType,
)


class GraphEngine:
    """Directed graph over a parsed dataset with query helpers for rules."""

    def __init__(self, dataset: ParsedDataset) -> None:
        self.dataset = dataset
        self.graph = nx.DiGraph()
        for obj in dataset.domains:
            self.graph.add_node(obj.id, kind=ObjectKind.DOMAIN, name=obj.name)
        for obj in dataset.users:
            self.graph.add_node(obj.id, kind=ObjectKind.USER, name=obj.name)
        for obj in dataset.groups:
            self.graph.add_node(obj.id, kind=ObjectKind.GROUP, name=obj.name)
        for obj in dataset.computers:
            self.graph.add_node(obj.id, kind=ObjectKind.COMPUTER, name=obj.name)
        for rel in dataset.relationships:
            if self.graph.has_node(rel.source_id) and self.graph.has_node(rel.target_id):
                data = self.graph.get_edge_data(rel.source_id, rel.target_id)
                if data is None:
                    data = {"rel_types": {}}
                    self.graph.add_edge(rel.source_id, rel.target_id, **data)
                data["rel_types"].setdefault(rel.rel_type, []).append(rel.provenance)

    # ------------------------------------------------------------- lookups --
    def kind_of(self, object_id: str) -> ObjectKind | None:
        attrs = self.graph.nodes.get(object_id)
        return attrs["kind"] if attrs else None

    def objects_by_kind(self, kind: ObjectKind) -> Iterable[tuple[str, str]]:
        """Yield (id, name) for all objects of ``kind`` in sorted order."""
        return sorted(
            (nid, data["name"])
            for nid, data in self.graph.nodes(data=True)
            if data["kind"] is kind
        )

    def match_groups(self, patterns: list[str]) -> list[str]:
        """Group ids whose name matches any casefolded glob pattern."""
        folded = [p.casefold() for p in patterns]
        return sorted(
            nid for nid, data in self.graph.nodes(data=True)
            if data["kind"] is ObjectKind.GROUP
            and any(fnmatchcase(data["name"].casefold(), p) for p in folded)
        )

    # ------------------------------------------------------ path queries ----
    def shortest_paths(
        self,
        sources: Iterable[str],
        targets: Iterable[str],
        edge_filter: Callable[[RelType], bool] | None = None,
        max_hops: int = 10,
        max_paths: int = 100,
    ) -> list[list[str]]:
        """Deterministic BFS shortest paths from any source to any target.

        Sources and targets are expanded in sorted order; each (source,
        target) pair contributes at most one shortest path. Paths must be
        at least 2 nodes (i.e. a real edge). Results are capped.
        """
        results: list[list[str]] = []
        target_set = set(targets)
        for source in sorted(set(sources)):
            if source not in self.graph:
                continue
            for target in sorted(target_set):
                if target == source or target not in self.graph:
                    continue
                if len(results) >= max_paths:
                    return results
                path = self._bfs_path(source, target, edge_filter, max_hops)
                if path is not None and len(path) >= 2:
                    results.append(path)
        return results

    def _bfs_path(
        self,
        source: str,
        target: str,
        edge_filter: Callable[[RelType], bool] | None,
        max_hops: int,
    ) -> list[str] | None:
        queue: deque[list[str]] = deque([[source]])
        while queue:
            path = queue.popleft()
            if len(path) - 1 >= max_hops:
                continue
            node = path[-1]
            for nxt in sorted(self.graph.successors(node)):
                data = self.graph.get_edge_data(node, nxt) or {}
                rel_types = data.get("rel_types", {})
                if edge_filter is not None and not any(edge_filter(rt) for rt in rel_types):
                    continue
                if nxt in path:
                    continue
                new_path = [*path, nxt]
                if nxt == target:
                    return new_path
                queue.append(new_path)
        return None

    @staticmethod
    def _selected_relationship(data: dict, edge_filter: Callable[[RelType], bool] | None):
        rel_types = data.get("rel_types", {})
        eligible = sorted(
            (rt for rt in rel_types if edge_filter is None or edge_filter(rt)),
            key=lambda rt: rt.value,
        )
        if not eligible:
            return None
        rel_type = eligible[0]
        provenance = sorted(
            rel_types[rel_type],
            key=lambda p: (p.source_name.casefold(), p.source_format.value,
                           p.record_index, p.original_id),
        )
        return rel_type, provenance[0] if provenance else None

    def edge_provenance(
        self, path: list[str], edge_filter: Callable[[RelType], bool] | None = None,
    ) -> list:
        """One stable evidence reference for every selected path edge."""
        provs = []
        for src, dst in itertools.pairwise(path):
            data = self.graph.get_edge_data(src, dst)
            selected = self._selected_relationship(data or {}, edge_filter)
            if selected is not None and selected[1] is not None:
                provs.append(selected[1])
        return provs

    def path_edge_types(
        self, path: list[str], edge_filter: Callable[[RelType], bool] | None = None,
    ) -> list[RelType]:
        types = []
        for src, dst in itertools.pairwise(path):
            data = self.graph.get_edge_data(src, dst)
            selected = self._selected_relationship(data or {}, edge_filter)
            if selected is not None:
                types.append(selected[0])
        return types
