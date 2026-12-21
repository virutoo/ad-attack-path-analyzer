"""Tests for health/meta endpoints."""

from __future__ import annotations

from ad_attack_path_analyzer import __version__
from tests.asgi_client import ASGIClient


def test_health_ok(api_client: ASGIClient) -> None:
    resp = api_client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["version"] == __version__
    assert "timestamp" in body


def test_meta_lists_existing_capabilities_only(api_client: ASGIClient) -> None:
    resp = api_client.get("/api/meta")
    assert resp.status_code == 200
    body = resp.json()
    assert body["version"] == __version__
    # Only capabilities that exist today.
    assert set(body["capabilities"]) == {
        "health", "meta", "dataset-validate", "dataset-list",
        "analysis-create", "analysis-list", "analysis-detail",
        "analysis-findings", "analysis-paths", "analysis-reports",
    }


def test_openapi_schema_available(api_client: ASGIClient) -> None:
    resp = api_client.get("/openapi.json")
    assert resp.status_code == 200
    assert "/api/health" in resp.json()["paths"]
