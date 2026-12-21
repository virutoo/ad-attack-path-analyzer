"""Tests for ADAPA-002 (risky ACLs), ADAPA-004 (delegation), ADAPA-005
(Kerberos), and ADAPA-006 (attack paths)."""

from __future__ import annotations

import copy

from tests.rules_helpers import BASE_DOC, run_analysis


def _with(**overrides) -> dict:
    doc = copy.deepcopy(BASE_DOC)
    doc.update(overrides)
    return doc


def _add_rel(doc: dict, source: str, target: str, rel_type: str) -> None:
    doc["relationships"].append({"source": source, "target": target,
                                 "rel_type": rel_type})


# ------------------------------------------------------------- ADAPA-002 --

def test_acl_dcsync_on_domain_is_critical_direct() -> None:
    doc = _with()
    _add_rel(doc, "user:alice@corp.example", "domain:corp.example", "dcsync")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-002"]
    assert len(findings) == 1
    assert findings[0].severity.value == "critical"
    assert findings[0].exploitability.value == "direct"


def test_acl_write_dacl_on_user_is_medium_chained() -> None:
    doc = _with()
    _add_rel(doc, "user:alice@corp.example", "group:Domain Admins@corp.example",
             "write_dacl")
    # Target is a privileged group -> high; non-privileged user -> medium.
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-002"]
    assert findings[0].severity.value == "high"

    doc2 = _with()
    doc2["groups"] = [{"name": "Staff@corp.example", "domain": "corp.example"}]
    _add_rel(doc2, "user:alice@corp.example", "group:Staff@corp.example",
             "write_dacl")
    f2 = [f for f in run_analysis(doc2) if f.rule_id == "ADAPA-002"]
    assert f2[0].severity.value == "medium"
    assert f2[0].exploitability.value == "chained"


def test_acl_negative_target_not_sensitive() -> None:
    doc = _with()
    doc["computers"] = [{"name": "ws01.corp.example", "domain": "corp.example"}]
    # GenericAll on a plain computer is not flagged by this rule.
    _add_rel(doc, "user:alice@corp.example", "computer:ws01.corp.example",
             "generic_all")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-002"]
    assert findings == []


def test_acl_negative_member_of_not_an_acl() -> None:
    doc = _with()
    _add_rel(doc, "user:alice@corp.example", "group:Domain Admins@corp.example",
             "member_of")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-002"]
    assert findings == []


def test_acl_evidence_references_real_relationship() -> None:
    doc = _with()
    _add_rel(doc, "user:alice@corp.example", "domain:corp.example", "dcsync")
    f = next(f for f in run_analysis(doc) if f.rule_id == "ADAPA-002")
    ev = f.evidence[0]
    assert ev.relationship == "user:alice@corp.example dcsync domain:corp.example"
    assert ev.record_index == 0
    assert ev.original_id == "user:alice@corp.example dcsync domain:corp.example"


# ------------------------------------------------------------- ADAPA-004 --

def test_delegation_unconstrained_is_high() -> None:
    doc = _with()
    doc["users"][0]["unconstrained_delegation"] = True
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-004"]
    assert len(findings) == 1
    assert findings[0].severity.value == "high"
    assert findings[0].confidence.value == "probable"


def test_delegation_protocol_transition_is_medium() -> None:
    doc = _with()
    doc["users"][0]["trusted_to_authenticate"] = True
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-004"]
    assert len(findings) == 1
    assert findings[0].severity.value == "medium"


def test_delegation_flags_false_is_clean() -> None:
    doc = _with()
    doc["users"][0]["unconstrained_delegation"] = False
    doc["users"][0]["trusted_to_authenticate"] = False
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-004"]
    assert findings == []


def test_delegation_absent_fields_skipped_not_inferred() -> None:
    doc = _with()
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-004"]
    assert findings == []


def test_delegation_invalid_type_is_ingest_error_not_finding() -> None:
    doc = _with()
    doc["users"][0]["unconstrained_delegation"] = "yes"
    from ad_attack_path_analyzer.ingest.importer import import_files
    from tests.rules_helpers import synth
    result = import_files([synth(doc)])
    assert not result.valid


# ------------------------------------------------------------- ADAPA-005 --

def test_kerberos_spn_medium_confirmed() -> None:
    doc = _with()
    doc["users"][0]["spn"] = ["MSSQLSvc/db.corp.example"]
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-005"]
    assert len(findings) == 1
    assert findings[0].severity.value == "medium"
    assert findings[0].confidence.value == "confirmed"
    assert findings[0].exploitability.value == "reachable"
    assert any("not proof" in p or "crack" in p for p in findings[0].prerequisites)


def test_kerberos_admin_count_spn_is_high() -> None:
    doc = _with()
    doc["users"][0]["spn"] = ["backup/corp.example"]
    doc["users"][0]["admin_count"] = True
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-005"]
    assert findings[0].severity.value == "high"


def test_kerberos_disabled_account_is_info() -> None:
    doc = _with()
    doc["users"][0]["spn"] = ["backup/corp.example"]
    doc["users"][0]["enabled"] = False
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-005"]
    assert findings[0].severity.value == "info"


def test_kerberos_negative_no_spn() -> None:
    findings = [f for f in run_analysis(_with()) if f.rule_id == "ADAPA-005"]
    assert findings == []


# ------------------------------------------------------------- ADAPA-006 --

def test_attack_path_uses_mixed_edge_types() -> None:
    doc = _with(groups=[
        {"name": "Domain Admins@corp.example", "domain": "corp.example",
         "admin_count": True},
        {"name": "SQL Admins@corp.example", "domain": "corp.example"},
    ])
    doc["users"].append({"name": "svc-sql@corp.example", "domain": "corp.example"})
    _add_rel(doc, "user:svc-sql@corp.example", "group:SQL Admins@corp.example",
             "member_of")
    _add_rel(doc, "group:SQL Admins@corp.example",
             "group:Domain Admins@corp.example", "generic_all")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-006"]
    # svc-sql reaches Domain Admins in 2 hops over member_of + generic_all.
    match = [f for f in findings
             if f.affected_objects[0].object_id == "user:svc-sql@corp.example"]
    assert len(match) == 1
    assert match[0].severity.value == "high"
    assert match[0].confidence.value == "probable"
    assert "generic_all" in match[0].observed[0]


def test_attack_path_one_hop_is_critical_direct() -> None:
    doc = _with()
    _add_rel(doc, "user:alice@corp.example", "group:Domain Admins@corp.example",
             "write_dacl")
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-006"]
    assert findings[0].severity.value == "critical"
    assert findings[0].exploitability.value == "direct"


def test_attack_path_negative_no_route() -> None:
    doc = _with()
    doc["users"].append({"name": "bob@corp.example", "domain": "corp.example"})
    # alice is a member of nothing reachable; no edges at all.
    findings = [f for f in run_analysis(doc) if f.rule_id == "ADAPA-006"]
    assert findings == []


def test_attack_path_evidence_covers_every_edge() -> None:
    doc = _with(groups=[
        {"name": "Domain Admins@corp.example", "domain": "corp.example",
         "admin_count": True},
        {"name": "SQL Admins@corp.example", "domain": "corp.example"},
    ])
    doc["users"].append({"name": "svc-sql@corp.example", "domain": "corp.example"})
    _add_rel(doc, "user:svc-sql@corp.example", "group:SQL Admins@corp.example",
             "member_of")
    _add_rel(doc, "group:SQL Admins@corp.example",
             "group:Domain Admins@corp.example", "generic_all")
    f = next(x for x in run_analysis(doc) if x.rule_id == "ADAPA-006"
         and x.affected_objects[0].object_id == "user:svc-sql@corp.example")
    assert len(f.evidence) == 2
    assert f.evidence[0].relationship.endswith("member_of group:sql admins@corp.example")
