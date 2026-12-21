"""Shared helpers for rules tests: build datasets and run analyses."""

from __future__ import annotations

import json
from typing import Any

from ad_attack_path_analyzer.analysis import analyze_files
from ad_attack_path_analyzer.rules.base import Finding


def synth(doc: dict[str, Any], name: str = "test.json") -> tuple[str, bytes]:
    return (name, json.dumps(doc).encode("utf-8"))


def run_analysis(*docs: dict[str, Any]) -> list[Finding]:
    files = [synth(d, f"doc{i}.json") for i, d in enumerate(docs)]
    return analyze_files(files).findings_sorted


BASE_DOC = {
    "format": "synthetic-ad/v1",
    "domains": [{"name": "corp.example"}],
    "users": [{"name": "alice@corp.example", "domain": "corp.example"}],
    "groups": [{"name": "Domain Admins@corp.example", "domain": "corp.example",
                "admin_count": True}],
    "computers": [],
    "relationships": [],
}
