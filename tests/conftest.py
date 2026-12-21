"""Shared pytest fixtures."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Make src/ importable without installing the package (fallback for CI).
SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

EXAMPLES = Path(__file__).resolve().parents[1] / "data" / "examples"


@pytest.fixture()
def api_client():
    from ad_attack_path_analyzer.api.main import create_app
    from tests.asgi_client import ASGIClient

    return ASGIClient(create_app())


@pytest.fixture()
def normal_domain() -> tuple[str, bytes]:
    return ("normal-domain.synthetic.json",
            (EXAMPLES / "normal-domain.synthetic.json").read_bytes())


@pytest.fixture()
def risky_domain() -> tuple[str, bytes]:
    return ("risky-domain.synthetic.json",
            (EXAMPLES / "risky-domain.synthetic.json").read_bytes())


@pytest.fixture()
def invalid_domain() -> tuple[str, bytes]:
    return ("invalid-domain.synthetic.json",
            (EXAMPLES / "invalid-domain.synthetic.json").read_bytes())
