"""Risk model, service, and determinism tests."""

from __future__ import annotations

import copy
import json
import pathlib

from ad_attack_path_analyzer.analysis import analyze_files
from ad_attack_path_analyzer.graph.engine import GraphEngine
from ad_attack_path_analyzer.ingest.importer import import_files
from ad_attack_path_analyzer.rules import ALL_RULES, AnalysisConfig
from ad_attack_path_analyzer.rules.base import Confidence, Exploitability, Severity
from ad_attack_path_analyzer.rules.risk import priority_of, sort_key
from tests.rules_helpers import BASE_DOC, synth


def _doc() -> dict:
    doc = copy.deepcopy(BASE_DOC)
    doc["users"].append({"name": "svc-sql@corp.example", "domain": "corp.example",
                         "spn": ["MSSQLSvc/db.corp.example"],
                         "unconstrained_delegation": True})
    doc["groups"].append({"name": "SQL Admins@corp.example", "domain": "corp.example"})
    for rel in [
        ("user:alice@corp.example", "group:SQL Admins@corp.example", "member_of"),
        ("group:SQL Admins@corp.example", "group:Domain Admins@corp.example",
         "generic_all"),
    ]:
        doc["relationships"].append({"source": rel[0], "target": rel[1],
                                     "rel_type": rel[2]})
    return doc


def _result():
    return analyze_files([synth(_doc())])


# ------------------------------------------------------------ risk model --

def test_priority_axis_ordering() -> None:
    f = _result().findings_sorted[0]
    # Same finding with worse confidence must not score higher.
    weaker = f.model_copy(update={"confidence": Confidence.SPECULATIVE})
    assert priority_of(weaker) < priority_of(f)
    weaker_sev = f.model_copy(update={"severity": Severity.MEDIUM})
    assert priority_of(weaker_sev) < priority_of(f)
    weaker_expl = f.model_copy(update={"exploitability": Exploitability.UNKNOWN})
    assert priority_of(weaker_expl) < priority_of(f)


def test_priority_bounds() -> None:
    for finding in _result().findings:
        assert 0 <= priority_of(finding) <= 65


def test_axes_are_independent_fields() -> None:
    for finding in _result().findings:
        assert isinstance(finding.severity, Severity)
        assert isinstance(finding.confidence, Confidence)
        assert isinstance(finding.exploitability, Exploitability)


def test_finding_structure_complete() -> None:
    for finding in _result().findings:
        assert finding.finding_id.startswith(finding.rule_id + ":")
        assert finding.title and finding.description
        assert finding.affected_objects
        assert finding.evidence
        assert finding.observed
        assert finding.impact and finding.remediation


# ----------------------------------------------------------- determinism --

def test_identical_inputs_identical_outputs() -> None:
    a = analyze_files([synth(_doc())])
    b = analyze_files([synth(_doc())])
    assert a.findings == b.findings
    assert [f.finding_id for f in a.findings_sorted] == \
           [f.finding_id for f in b.findings_sorted]


def test_finding_ids_stable_under_record_reordering() -> None:
    doc = _doc()
    doc2 = copy.deepcopy(doc)
    # Reverse relationship order; identity of findings must not change.
    doc2["relationships"].reverse()
    ids_a = sorted(f.finding_id for f in analyze_files([synth(doc)]).findings)
    ids_b = sorted(f.finding_id for f in analyze_files([synth(doc2)]).findings)
    assert ids_a == ids_b


def test_sorted_output_is_deterministic() -> None:
    findings = _result().findings_sorted
    keys = [sort_key(f) for f in findings]
    assert keys == sorted(keys)


# ---------------------------------------------------------------- service --

def test_service_integrates_all_rules() -> None:
    doc = _doc()
    # Give Domain Admins oversized direct membership so ADAPA-003 fires too.
    for i in range(30):
        uname = f"user{i:02d}@corp.example"
        doc["users"].append({"name": uname, "domain": "corp.example"})
        doc["relationships"].append({
            "source": f"user:{uname}", "target": "group:Domain Admins@corp.example",
            "rel_type": "member_of"})
    report = analyze_files([synth(doc)])
    rules_seen = {f.rule_id for f in report.findings}
    assert rules_seen <= {r.rule_id for r in ALL_RULES}
    assert {"ADAPA-001", "ADAPA-002", "ADAPA-003", "ADAPA-004", "ADAPA-005",
            "ADAPA-006"} <= rules_seen


def test_disabled_rule_produces_no_findings() -> None:
    config = AnalysisConfig(disabled_rules={"ADAPA-005"})
    report = analyze_files([synth(_doc())], config)
    assert "ADAPA-005" in report.disabled_rules
    assert all(f.rule_id != "ADAPA-005" for f in report.findings)


def test_secure_dataset_yields_no_findings() -> None:
    # A genuinely clean dataset: membership only in non-privileged
    # groups, no ACL grants, no SPNs, no delegation flags.
    doc = {
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "users": [{"name": "alice@corp.example", "domain": "corp.example"}],
        "groups": [{"name": "Staff@corp.example", "domain": "corp.example"}],
        "computers": [],
        "relationships": [
            {"source": "user:alice@corp.example", "target": "group:Staff@corp.example",
             "rel_type": "member_of"},
        ],
    }
    report = analyze_files([synth(doc)])
    assert report.findings == []

    # The shipped "normal" example is *not* clean: Backup Operators is a
    # privileged group by the default patterns and is nested into Domain
    # Admins — the rules are expected to flag exactly that.
    raw = pathlib.Path("data/examples/normal-domain.synthetic.json").read_bytes()
    files = [("normal.json", raw)]
    report = analyze_files(files)
    assert any(f.rule_id == "ADAPA-001" for f in report.findings)
    assert any("backup operators" in f.observed[0] for f in report.findings)


def test_invalid_dataset_raises() -> None:
    bad = synth({"format": "synthetic-ad/v1", "domains": []})
    try:
        analyze_files([bad])
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for empty dataset")


# -------------------------------------------------------------------- API --

def test_analysis_endpoint_run_and_rank(api_client) -> None:
    data = pathlib.Path("data/examples/risky-domain.synthetic.json").read_bytes()
    resp = api_client.post(
        "/api/analyses",
        files={"files": ("risky.json", data, "application/json")},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["findings_count"] > 0
    assert body["analysis_id"]


def test_analysis_endpoint_invalid_dataset_reports_errors(api_client) -> None:
    bad = json.dumps({"format": "synthetic-ad/v1", "domains": []}).encode()
    resp = api_client.post(
        "/api/analyses",
        files={"files": ("bad.json", bad, "application/json")},
    )
    assert resp.status_code == 422
    body = resp.json()
    detail = body["detail"]
    assert detail["error"] == "dataset_invalid"
    assert detail["errors"]


def test_analysis_endpoint_bad_config_422(api_client) -> None:
    data = pathlib.Path("data/examples/normal-domain.synthetic.json").read_bytes()
    resp = api_client.post(
        "/api/analyses",
        files={"files": ("n.json", data, "application/json")},
        data={"config_json": "{\"privileged_group_patterns\": []}"},
    )
    assert resp.status_code == 422


def test_graph_engine_unchanged_inputs_same_paths() -> None:
    r = import_files([synth(_doc())])
    e1 = GraphEngine(r.dataset)
    e2 = GraphEngine(r.dataset)
    p1 = e1.shortest_paths(["user:alice@corp.example"],
                           e1.match_groups(["domain admins@*"]), None, 6, 20)
    p2 = e2.shortest_paths(["user:alice@corp.example"],
                           e2.match_groups(["domain admins@*"]), None, 6, 20)
    assert p1 == p2 and p1
