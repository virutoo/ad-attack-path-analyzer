"""Tests for ADAPA-001 (nested membership) and ADAPA-003 (privileged members)."""

from __future__ import annotations

import copy

from tests.rules_helpers import BASE_DOC, run_analysis


def _with(**overrides) -> dict:
    doc = copy.deepcopy(BASE_DOC)
    doc.update(overrides)
    return doc


def _add_user(doc: dict, name: str, **fields) -> None:
    user = {"name": name, "domain": "corp.example", **fields}
    doc["users"].append(user)


def _add_rel(doc: dict, source: str, target: str, rel_type: str) -> None:
    doc["relationships"].append({"source": source, "target": target,
                                 "rel_type": rel_type})


# ------------------------------------------------------------- ADAPA-001 --

def test_nested_membership_direct_is_critical() -> None:
    doc = _with()
    _add_rel(doc, "user:alice@corp.example", "group:Domain Admins@corp.example",
             "member_of")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-001"]
    assert len(findings) == 1
    f = findings[0]
    assert f.severity.value == "critical"
    assert f.exploitability.value == "direct"
    assert f.confidence.value == "confirmed"
    assert f.affected_objects[0].object_id == "user:alice@corp.example"


def test_nested_membership_via_intermediate_group_is_high() -> None:
    doc = _with(groups=doc_groups_with_helper())
    _add_rel(doc, "user:alice@corp.example", "group:Helpers@corp.example", "member_of")
    _add_rel(doc, "group:Helpers@corp.example", "group:Domain Admins@corp.example",
             "member_of")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-001"]
    # Two findings: the user's 2-hop nested path AND the intermediate
    # group's own 1-hop membership (groups are principals too).
    by_source = {f.affected_objects[0].object_id: f for f in findings}
    assert set(by_source) == {"user:alice@corp.example", "group:helpers@corp.example"}
    assert by_source["user:alice@corp.example"].severity.value == "high"
    assert by_source["user:alice@corp.example"].exploitability.value == "chained"
    assert by_source["group:helpers@corp.example"].severity.value == "critical"


def doc_groups_with_helper():
    return [
        {"name": "Domain Admins@corp.example", "domain": "corp.example",
         "admin_count": True},
        {"name": "Helpers@corp.example", "domain": "corp.example",
         "admin_count": False},
    ]


def test_nested_membership_negative_no_privileged_match() -> None:
    doc = _with()
    doc["groups"] = [{"name": "Ordinary@corp.example", "domain": "corp.example"}]
    _add_rel(doc, "user:alice@corp.example", "group:Ordinary@corp.example",
             "member_of")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-001"]
    assert findings == []


def test_nested_membership_negative_wrong_edge_type() -> None:
    doc = _with()
    _add_rel(doc, "user:alice@corp.example", "group:Domain Admins@corp.example",
             "write_dacl")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-001"]
    assert findings == []


def test_nested_membership_evidence_points_at_real_records() -> None:
    doc = _with(groups=doc_groups_with_helper())
    _add_rel(doc, "user:alice@corp.example", "group:Helpers@corp.example", "member_of")
    _add_rel(doc, "group:Helpers@corp.example", "group:Domain Admins@corp.example",
             "member_of")
    findings = [x for x in run_analysis(doc) if x.rule_id == "ADAPA-001"]
    f = next(x for x in findings
             if x.affected_objects[0].object_id == "user:alice@corp.example")
    assert len(f.evidence) == 2
    for ev in f.evidence:
        assert ev.source_name == "doc0.json"
        assert ev.source_format == "synthetic-json"
        assert ev.record_index in (0, 1)


# ------------------------------------------------------------- ADAPA-003 --

def test_privileged_members_exceeds_threshold() -> None:
    doc = _with()
    for i in range(30):
        uname = f"user{i:02d}@corp.example"
        _add_user(doc, uname)
        _add_rel(doc, f"user:{uname}", "group:Domain Admins@corp.example",
                 "member_of")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-003"]
    assert len(findings) == 1
    assert findings[0].severity.value == "medium"
    assert "exceed" in findings[0].observed[0]


def test_privileged_members_computer_is_high() -> None:
    doc = _with()
    doc["computers"] = [{"name": "ws01.corp.example", "domain": "corp.example"}]
    _add_rel(doc, "computer:ws01.corp.example", "group:Domain Admins@corp.example",
             "member_of")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-003"]
    assert len(findings) == 1
    assert findings[0].severity.value == "high"


def test_privileged_members_negative_small_human_membership() -> None:
    doc = _with()
    _add_rel(doc, "user:alice@corp.example", "group:Domain Admins@corp.example",
             "member_of")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-003"]
    # Small, human-only membership is ADAPA-001's business, not the
    # hygiene rule's.
    assert findings == []


def test_privileged_members_evidence_capped_and_real() -> None:
    doc = _with()
    for i in range(30):
        uname = f"user{i:02d}@corp.example"
        _add_user(doc, uname)
        _add_rel(doc, f"user:{uname}", "group:Domain Admins@corp.example",
                 "member_of")
    f = next(x for x in run_analysis(doc) if x.rule_id == "ADAPA-003")
    assert len(f.evidence) == 25  # default max_group_members_flagged
    assert all(ev.source_name == "doc0.json" for ev in f.evidence)
