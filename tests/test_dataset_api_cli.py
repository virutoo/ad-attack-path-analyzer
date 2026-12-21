"""Tests for the dataset validation API endpoint and CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from ad_attack_path_analyzer.ingest.importer import import_files
from tests.asgi_client import ASGIClient
from tests.conftest import EXAMPLES

ROOT = Path(__file__).resolve().parents[1]


def test_api_validate_valid_file(api_client: ASGIClient) -> None:
    content = (EXAMPLES / "normal-domain.synthetic.json").read_bytes()
    resp = api_client.post(
        "/api/datasets/validate",
        files=[("files", ("normal.json", content, "application/json"))],
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["valid"] is True
    assert body["summary"]["users"] == 3
    assert body["errors"] == []


def test_api_validate_invalid_file_reports_errors(api_client: ASGIClient) -> None:
    content = (EXAMPLES / "invalid-domain.synthetic.json").read_bytes()
    resp = api_client.post(
        "/api/datasets/validate",
        files=[("files", ("invalid.json", content, "application/json"))],
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["valid"] is False
    assert len(body["errors"]) > 0


def test_api_validate_malformed_json(api_client: ASGIClient) -> None:
    resp = api_client.post(
        "/api/datasets/validate",
        files=[("files", ("bad.json", b"{nope", "application/json"))],
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["valid"] is False
    assert body["errors"][0]["code"] == "malformed_json"


def test_api_validate_empty_upload_rejected(api_client: ASGIClient) -> None:
    resp = api_client.post(
        "/api/datasets/validate",
        files=[("files", ("empty.json", b"", "application/json"))],
    )
    assert resp.status_code == 200
    assert resp.json()["valid"] is False


def test_cli_valid_file_exits_zero(tmp_path: Path) -> None:
    target = tmp_path / "normal.json"
    target.write_bytes((EXAMPLES / "normal-domain.synthetic.json").read_bytes())
    proc = subprocess.run(
        [sys.executable, "-I", "-m", "ad_attack_path_analyzer.dataset_cli",
         str(target)],
        capture_output=True, text=True, cwd=ROOT, check=False,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src")},
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    assert report["valid"] is True
    assert report["summary"]["relationships"] == 4


def test_cli_invalid_file_exits_one(tmp_path: Path) -> None:
    target = tmp_path / "invalid.json"
    target.write_bytes((EXAMPLES / "invalid-domain.synthetic.json").read_bytes())
    proc = subprocess.run(
        [sys.executable, "-I", "-m", "ad_attack_path_analyzer.dataset_cli",
         str(target)],
        capture_output=True, text=True, cwd=ROOT, check=False,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src")},
    )
    assert proc.returncode == 1
    report = json.loads(proc.stdout)
    assert report["valid"] is False
    assert len(report["errors"]) > 0


def test_cli_missing_file_exits_one() -> None:
    proc = subprocess.run(
        [sys.executable, "-I", "-m", "ad_attack_path_analyzer.dataset_cli",
         "/nonexistent/dataset.json"],
        capture_output=True, text=True, cwd=ROOT, check=False,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src")},
    )
    assert proc.returncode == 1
    report = json.loads(proc.stdout)
    assert report["valid"] is False


def test_importer_rejects_non_json_garbage() -> None:
    r = import_files([("x.json", b"\x00\x01\x02\x03")])
    assert not r.valid
