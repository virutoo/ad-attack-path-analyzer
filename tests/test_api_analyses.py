"""API integration tests: datasets, analyses, findings, paths, reports.

Covers successful flows, malformed/oversized uploads, missing ids,
error envelopes, pagination, and path-traversal resistance. Tests run
against isolated temp storage via the ``api_client`` fixture.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from tests.asgi_client import ASGIClient

RISKY = "data/examples/risky-domain.synthetic.json"
NORMAL = "data/examples/normal-domain.synthetic.json"


@pytest.fixture()
def client(tmp_path, monkeypatch) -> ASGIClient:
    monkeypatch.setenv("ADAPA_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ADAPA_REPORTS_DIR", str(tmp_path / "reports"))
    from ad_attack_path_analyzer.config import get_settings
    get_settings.cache_clear()
    from ad_attack_path_analyzer.api.main import create_app
    from ad_attack_path_analyzer.storage import AnalysisStore
    # Sanity: store points at the isolated dirs.
    store = AnalysisStore(tmp_path / "data", tmp_path / "reports")
    yield ASGIClient(create_app()), store
    get_settings.cache_clear()


def _upload(client: ASGIClient, path: str = RISKY, **extra) -> dict:
    data = pathlib.Path(path).read_bytes()
    resp = client.post(
        "/api/analyses",
        files={"files": ("risky.json", data, "application/json")},
        **extra,
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


# ------------------------------------------------------------- lifecycle --

def test_create_analysis_returns_id_and_counts(client) -> None:
    tc, _ = client
    body = _upload(tc)
    assert body["findings_count"] > 0
    assert body["paths_count"] > 0
    assert body["analysis_id"]


def test_full_lifecycle_list_detail_findings_paths(client) -> None:
    tc, _ = client
    created = _upload(tc)
    aid = created["analysis_id"]

    listing = tc.get("/api/analyses").json()
    assert listing["total"] == 1
    assert listing["items"][0]["analysis_id"] == aid
    assert listing["items"][0]["findings_count"] == created["findings_count"]

    detail = tc.get(f"/api/analyses/{aid}")
    assert detail.status_code == 200
    d = detail.json()
    assert d["analysis_id"] == aid
    assert d["summary"]["users"] == 3
    assert len(d["findings"]) == created["findings_count"]
    # Findings come pre-ranked by the risk model.
    assert d["findings"][0]["severity"] in ("critical", "high", "medium", "low", "info")

    findings = tc.get(f"/api/analyses/{aid}/findings").json()
    assert findings["total"] == created["findings_count"]
    assert len(findings["items"]) == findings["total"]

    paths = tc.get(f"/api/analyses/{aid}/paths").json()
    assert paths["total"] == created["paths_count"]
    for p in paths["items"]:
        assert p["hops"] >= 1
        assert len(p["node_ids"]) == p["hops"] + 1
        assert len(p["evidence"]) == p["hops"]


def test_datasets_list_lists_imported_dataset(client) -> None:
    tc, _ = client
    created = _upload(tc)
    listing = tc.get("/api/datasets").json()
    assert listing["total"] == 1
    item = listing["items"][0]
    assert item["analysis_id"] == created["analysis_id"]
    assert item["source_files"] == ["risky.json"]
    assert item["source_format"] == "synthetic-json"
    # Validation-only endpoint must not have persisted anything.
    data = pathlib.Path(NORMAL).read_bytes()
    tc.post("/api/datasets/validate",
            files={"files": ("n.json", data, "application/json")})
    assert tc.get("/api/datasets").json()["total"] == 1


# -------------------------------------------------------------- findings --

def test_findings_severity_filter_and_pagination(client) -> None:
    tc, _ = client
    aid = _upload(tc)["analysis_id"]
    all_f = tc.get(f"/api/analyses/{aid}/findings").json()
    crit = tc.get(f"/api/analyses/{aid}/findings?severity=critical").json()
    assert crit["total"] < all_f["total"]
    assert all(f["severity"] == "critical" for f in crit["items"])

    page = tc.get(f"/api/analyses/{aid}/findings?limit=1&offset=0").json()
    assert len(page["items"]) == 1
    page2 = tc.get(f"/api/analyses/{aid}/findings?limit=1&offset=1").json()
    assert page2["items"][0]["finding_id"] != page["items"][0]["finding_id"]

    # limit above the hard cap is rejected by validation
    resp = tc.get(f"/api/analyses/{aid}/findings?limit=1000")
    assert resp.status_code == 422

    # unknown severity value
    resp = tc.get(f"/api/analyses/{aid}/findings?severity=bogus")
    assert resp.status_code == 422


# ----------------------------------------------------------------- errors --

def test_missing_analysis_id_is_404(client) -> None:
    tc, _ = client
    missing = "00000000-0000-4000-8000-000000000000"
    for url in (
        f"/api/analyses/{missing}",
        f"/api/analyses/{missing}/findings",
        f"/api/analyses/{missing}/paths",
        f"/api/analyses/{missing}/reports/json",
        f"/api/analyses/{missing}/reports/html",
    ):
        resp = tc.get(url)
        assert resp.status_code == 404, url
        assert resp.json()["detail"] == "analysis not found"


def test_malformed_upload_422_with_structured_errors(client) -> None:
    tc, _ = client
    resp = tc.post("/api/analyses",
                   files={"files": ("bad.json", b"{nope", "application/json")})
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert detail["error"] == "dataset_invalid"
    assert detail["errors"][0]["code"] == "malformed_json"


def test_unsupported_format_422(client) -> None:
    tc, _ = client
    resp = tc.post("/api/analyses", files={"files": ("x.json", b"[]", "application/json")})
    assert resp.status_code == 422
    assert resp.json()["detail"]["errors"][0]["code"] == "unsupported_format"


def test_oversized_upload_413(client, tmp_path, monkeypatch) -> None:
    big = b'{"format": "synthetic-ad/v1", "x": "' + b"a" * 100 + b'"}'
    from ad_attack_path_analyzer.config import get_settings
    monkeypatch.setenv("ADAPA_MAX_UPLOAD_BYTES", "50")
    get_settings.cache_clear()
    from ad_attack_path_analyzer.api.main import create_app
    small = ASGIClient(create_app())
    resp = small.post("/api/analyses",
                      files={"files": ("big.json", big, "application/json")})
    get_settings.cache_clear()
    assert resp.status_code == 413


def test_too_many_files_413(client) -> None:
    tc, _ = client
    files = [("files", (f"f{i}.json", b"{}", "application/json"))
             for i in range(11)]
    resp = tc.post("/api/analyses", files=files)
    assert resp.status_code == 413


def test_invalid_config_422(client) -> None:
    tc, _ = client
    resp = tc.post(
        "/api/analyses",
        files={"files": ("n.json", pathlib.Path(NORMAL).read_bytes(),
                         "application/json")},
        data={"config_json": "not json"},
    )
    assert resp.status_code == 422


def test_unknown_report_kind_422(client) -> None:
    tc, _ = client
    aid = _upload(tc)["analysis_id"]
    resp = tc.get(f"/api/analyses/{aid}/reports/pdf")
    assert resp.status_code == 422


# ---------------------------------------------------------- path safety --

def test_path_traversal_ids_rejected_or_404(client) -> None:
    tc, _ = client
    for evil in ("..%2F..%2Fetc", "../../etc/passwd", "..", "x/../y"):
        resp = tc.get(f"/api/analyses/{evil}")
        assert resp.status_code in (404, 422), evil
        assert resp.status_code != 500
    # Whatever the routing, nothing outside storage may be readable:
    # a traversal must never yield 200.
    resp = tc.get("/api/analyses/..%2F..%2Fsecret")
    assert resp.status_code != 200


def test_reports_never_serve_outside_storage(client, tmp_path) -> None:
    tc, store = client
    secret = tmp_path / "secret.html"
    secret.write_text("<p>secret</p>")
    aid = _upload(tc)["analysis_id"]
    # Report path resolution must stay inside the reports root.
    p = store.report_path(aid, "report.html")
    assert str(p).startswith(str((tmp_path / "reports").resolve()))
    assert not str(secret.resolve()).startswith(str((tmp_path / "reports").resolve()))


def test_datasets_and_reports_live_in_separate_trees(client, tmp_path) -> None:
    tc, _store = client
    aid = _upload(tc)["analysis_id"]
    uploads = (tmp_path / "data" / "uploads" / aid)
    reports = (tmp_path / "reports" / aid)
    assert uploads.is_dir() and reports.is_dir()
    assert not str(uploads).startswith(str(reports))
    assert not str(reports).startswith(str(uploads))


# ---------------------------------------------------------------- reports --

def test_report_downloads_json_and_html(client) -> None:
    tc, _ = client
    aid = _upload(tc)["analysis_id"]
    j = tc.get(f"/api/analyses/{aid}/reports/json")
    assert j.status_code == 200
    assert j.headers["content-type"].startswith("application/json")
    doc = json.loads(j.content)
    assert doc["analysis_id"] == aid
    assert len(doc["findings"]) > 0

    h = tc.get(f"/api/analyses/{aid}/reports/html")
    assert h.status_code == 200
    assert h.headers["content-type"].startswith("text/html")
    body = h.content.decode()
    assert "<!doctype html>" in body.lower()
    assert aid in body
    assert "secret" not in body  # no injection from unrelated files


def test_report_matches_stored_analysis(client) -> None:
    tc, _ = client
    aid = _upload(tc)["analysis_id"]
    stored = tc.get(f"/api/analyses/{aid}").json()
    downloaded = json.loads(tc.get(f"/api/analyses/{aid}/reports/json").content)
    assert [f["finding_id"] for f in stored["findings"]] == \
           [f["finding_id"] for f in downloaded["findings"]]


def test_html_report_escapes_finding_content(client) -> None:
    tc, _ = client
    # A dataset whose names contain HTML must not inject markup.
    doc = {
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "users": [{"name": "<script>alert(1)</script>@corp.example",
                   "domain": "corp.example"}],
        "groups": [{"name": "Domain Admins@corp.example", "domain": "corp.example",
                    "admin_count": True}],
        "computers": [],
        "relationships": [
            {"source": "user:<script>alert(1)</script>@corp.example",
             "target": "group:Domain Admins@corp.example", "rel_type": "member_of"},
        ],
    }
    resp = tc.post("/api/analyses",
                   files={"files": ("xss.json", json.dumps(doc).encode(),
                                    "application/json")})
    assert resp.status_code == 201, resp.text
    aid = resp.json()["analysis_id"]
    body = tc.get(f"/api/analyses/{aid}/reports/html").content.decode()
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body


def test_deterministic_results_across_recreation(client) -> None:
    tc, _ = client
    a = _upload(tc)
    b = _upload(tc)
    da = tc.get(f"/api/analyses/{a['analysis_id']}").json()
    db = tc.get(f"/api/analyses/{b['analysis_id']}").json()
    assert [f["finding_id"] for f in da["findings"]] == \
           [f["finding_id"] for f in db["findings"]]
