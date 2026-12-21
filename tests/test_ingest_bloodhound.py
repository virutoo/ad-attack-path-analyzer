"""Tests for the BloodHound legacy adapter and cross-format behavior."""

from __future__ import annotations

import json

from ad_attack_path_analyzer.ingest.errors import ErrorCode
from ad_attack_path_analyzer.ingest.importer import import_files
from tests.ingest_helpers import synth


def legacy(meta_type: str, records: list, meta: dict | None = None) -> tuple[str, bytes]:
    m = {"type": meta_type, "version": 3}
    if meta:
        m.update(meta)
    return (f"{meta_type}.json", json.dumps({"meta": m, "data": records}).encode())


def test_legacy_users_file_imports() -> None:
    r = import_files([legacy("users", [
        {"Properties": {"PrincipalName": "CORP.LOCAL\\alice", "Enabled": True}},
    ])])
    assert r.valid, [e.message for e in r.errors]
    assert r.summary.users == 1
    assert r.dataset.users[0].name == "CORP.LOCAL\\alice"


def test_legacy_combined_file_imports() -> None:
    doc = {
        "meta": {"version": 3},
        "data": [
            {"type": "domains", "Results": [{"Properties": {"Name": "CORP.LOCAL"}}]},
            {"type": "users", "Results": [
                {"Properties": {"PrincipalName": "CORP.LOCAL\\alice"},
                 "MemberOf": [{"Properties": {"Name": "CORP.LOCAL\\Domain Admins"}}]},
            ]},
            {"type": "groups", "Results": [
                {"Properties": {"PrincipalName": "CORP.LOCAL\\Domain Admins"},
                 "AdminCount": True},
            ]},
        ],
    }
    r = import_files([("combined.json", json.dumps(doc).encode())])
    assert r.valid, [e.message for e in r.errors]
    assert (r.summary.domains, r.summary.users, r.summary.groups) == (1, 1, 1)
    assert r.summary.relationships == 1


def test_legacy_membership_and_ace_edges() -> None:
    r = import_files([
        legacy("groups", [
            {"Properties": {"PrincipalName": "CORP.LOCAL\\Domain Admins"}},
        ]),
        legacy("users", [
            {"Properties": {"PrincipalName": "CORP.LOCAL\\alice"},
             "MemberOf": [{"Properties": {"Name": "CORP.LOCAL\\Domain Admins"}}],
             "Aces": [{"RightName": "GenericAll", "AceType": 0,
                       "PrincipalName": "CORP.LOCAL\\alice"}]},
        ]),
    ])
    assert r.valid, [e.message for e in r.errors]
    types = r.summary.relationships_by_type
    assert types == {"member_of": 1, "generic_all": 1}


def test_legacy_unknown_ace_right_warns_not_fails() -> None:
    r = import_files([legacy("users", [
        {"Properties": {"PrincipalName": "CORP.LOCAL\\alice"},
         "Aces": [{"RightName": "ExtendedFast Impersonate", "AceType": 0,
                   "PrincipalName": "CORP.LOCAL\\alice"}]},
    ])])
    assert r.valid
    assert any(w.code is ErrorCode.UNKNOWN_RELATIONSHIP_TYPE for w in r.warnings)


def test_legacy_unknown_ace_principal_is_dangling_reference() -> None:
    r = import_files([legacy("users", [
        {"Properties": {"PrincipalName": "CORP.LOCAL\\alice"},
         "Aces": [{"RightName": "GenericAll", "AceType": 0,
                   "PrincipalName": "CORP.LOCAL\\ghost"}]},
    ])])
    assert not r.valid
    assert any(e.code is ErrorCode.DANGLING_REFERENCE for e in e_errors(r))


def e_errors(r):
    return r.errors


def test_legacy_member_without_type_warns_and_skips() -> None:
    r = import_files([legacy("groups", [
        {"Properties": {"PrincipalName": "CORP.LOCAL\\G"},
         "Members": [{"Properties": {"Name": "CORP.LOCAL\\x"}}]},
    ])])
    assert r.valid
    assert r.summary.relationships == 0
    assert any(w.code is ErrorCode.INVALID_FIELD_VALUE for w in r.warnings)


def test_legacy_unsupported_section_type_skipped_with_warning() -> None:
    doc = {
        "meta": {"version": 3},
        "data": [
            {"type": "gpos", "Results": [{"Properties": {"Name": "GPO1"}}]},
            {"type": "domains", "Results": [{"Properties": {"Name": "CORP.LOCAL"}}]},
        ],
    }
    r = import_files([("combined.json", json.dumps(doc).encode())])
    assert r.valid
    assert any(w.code is ErrorCode.UNSUPPORTED_ENTITY_TYPE for w in r.warnings)


def test_legacy_missing_properties_rejected() -> None:
    r = import_files([legacy("users", [{"Name": "no-properties"}])])
    assert not r.valid
    assert any(e.code is ErrorCode.MISSING_REQUIRED_FIELD for e in r.errors)


def test_legacy_missing_name_rejected() -> None:
    r = import_files([legacy("users", [{"Properties": {"Enabled": True}}])])
    assert not r.valid
    assert any(e.code is ErrorCode.MISSING_REQUIRED_FIELD for e in r.errors)


def test_legacy_without_type_rejected() -> None:
    r = import_files([("x.json", json.dumps({"data": [{"Properties": {}}]}).encode())])
    assert not r.valid
    assert any(e.code is ErrorCode.UNSUPPORTED_FORMAT for e in r.errors)


def test_mixed_formats_rejected() -> None:
    synth_file = synth({"format": "synthetic-ad/v1",
                        "domains": [{"name": "corp.example"}]})
    r = import_files([synth_file, legacy("users", [
        {"Properties": {"PrincipalName": "CORP.LOCAL\\alice"}}])])
    assert not r.valid
    assert any("mixed formats" in e.message for e in r.errors)


def test_cross_file_relationship_resolves() -> None:
    # A user file and a group file referencing each other must merge.
    r = import_files([
        legacy("groups", [{"Properties": {"PrincipalName": "CORP.LOCAL\\G"}}]),
        legacy("users", [
            {"Properties": {"PrincipalName": "CORP.LOCAL\\a"},
             "MemberOf": [{"Properties": {"Name": "CORP.LOCAL\\G"}}]},
        ]),
    ])
    assert r.valid, [e.message for e in r.errors]
    assert r.summary.relationships == 1
    rel = r.dataset.relationships[0]
    assert rel.source_id == "user:corp.local\\a"
    assert rel.target_id == "group:corp.local\\g"


def test_duplicate_across_files_rejected() -> None:
    r = import_files([
        legacy("users", [{"Properties": {"PrincipalName": "CORP.LOCAL\\a"}}]),
        legacy("users", [{"Properties": {"PrincipalName": "CORP.LOCAL\\A"}}]),
    ])
    assert not r.valid
    assert any(e.code is ErrorCode.DUPLICATE_OBJECT_ID for e in r.errors)


def test_oversized_file_rejected_before_parse() -> None:
    from ad_attack_path_analyzer.ingest.limits import IngestLimits

    r = import_files([("big.json", b"x" * 2048)],
                     limits=IngestLimits(max_file_bytes=1024))
    assert not r.valid
    assert any(e.code is ErrorCode.LIMIT_EXCEEDED for e in r.errors)


def test_invalid_fixture_reports_multiple_errors(invalid_domain) -> None:
    r = import_files([invalid_domain])
    assert not r.valid
    codes = {e.code for e in r.errors}
    assert ErrorCode.MISSING_REQUIRED_FIELD in codes      # user without name
    assert ErrorCode.DANGLING_REFERENCE in codes           # undeclared domain + ghost refs
    assert ErrorCode.INVALID_FIELD_VALUE in codes          # admin_count: "yes"
    assert ErrorCode.UNKNOWN_RELATIONSHIP_TYPE in codes    # root_dse_modify
    # ...and every error is anchored to its source record
    assert all(e.source_name == "invalid-domain.synthetic.json" for e in r.errors)
