"""Shared helpers for ingest tests."""

from __future__ import annotations

import json
from typing import Any


def synth(doc: dict[str, Any], name: str = "test.json") -> tuple[str, bytes]:
    return (name, json.dumps(doc).encode("utf-8"))
