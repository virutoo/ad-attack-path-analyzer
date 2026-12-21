"""Tests for synthetic-ad/v1 parsing — valid inputs and error cases."""

from __future__ import annotations

import pytest

from ad_attack_path_analyzer.ingest.errors import ErrorCode
from ad_attack_path_analyzer.ingest.importer import import_files
from tests.ingest_helpers import synth


def test_normal_domain_fixture_imports(normal_domain) -> None:
    r = import_files([normal_domain])
    assert r.valid
    s = r.summary
    assert (s.domains, s.users, s.groups, s.computers) == (1, 3, 3, 2)
    assert s.relationships == 4
    assert s.relationships_by_type == {"member_of": 4}


def test_risky_domain_fixture_imports_with_all_rel_types(risky_domain) -> None:
    r = import_files([risky_domain])
    assert r.valid, [e.message for e in r.errors]
    assert set(r.summary.relationships_by_type) == {
        "member_of", "generic_all", "write_dacl", "add_member", "dcsync",
        "owners", "has_sid_history",
    }


def test_relationship_provenance_preserved(normal_domain) -> None:
    r = import_files([normal_domain])
    rel = r.dataset.relationships[0]
    assert rel.provenance.source_name == "normal-domain.synthetic.json"
    assert rel.provenance.record_index == 0
    assert "member_of" in rel.provenance.original_id


def test_malformed_json_rejected() -> None:
    r = import_files([("x.json", b"{not json")])
    assert not r.valid
    assert r.errors[0].code is ErrorCode.MALFORMED_JSON


def test_empty_file_rejected() -> None:
    r = import_files([("x.json", b"")])
    assert not r.valid
    assert r.errors[0].code is ErrorCode.MALFORMED_JSON


def test_missing_format_field_rejected() -> None:
    r = import_files([synth({"domains": []})])
    assert not r.valid
    assert r.errors[0].code is ErrorCode.UNSUPPORTED_FORMAT


def test_top_level_array_rejected() -> None:
    r = import_files([("x.json", b"[]")])
    assert not r.valid
    assert any(e.code is ErrorCode.UNSUPPORTED_FORMAT for e in r.errors)


def test_missing_required_name_rejected() -> None:
    r = import_files([synth({"format": "synthetic-ad/v1",
                             "domains": [{"domain": "x"}]})])
    assert not r.valid
    assert any(e.code is ErrorCode.MISSING_REQUIRED_FIELD and e.field == "name"
               for e in r.errors)


def test_duplicate_object_id_rejected() -> None:
    r = import_files([synth({
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "users": [
            {"name": "alice@corp.example", "domain": "corp.example"},
            {"name": "ALICE@corp.example", "domain": "corp.example"},
        ],
    })])
    assert not r.valid
    assert any(e.code is ErrorCode.DUPLICATE_OBJECT_ID for e in r.errors)


def test_dangling_relationship_target_rejected() -> None:
    r = import_files([synth({
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "users": [{"name": "a@corp.example", "domain": "corp.example"}],
        "relationships": [{"source": "user:a@corp.example",
                           "target": "group:missing@corp.example",
                           "rel_type": "member_of"}],
    })])
    assert not r.valid
    assert any(e.code is ErrorCode.DANGLING_REFERENCE for e in r.errors)


def test_user_referencing_undeclared_domain_rejected() -> None:
    r = import_files([synth({
        "format": "synthetic-ad/v1",
        "domains": [],
        "users": [{"name": "a@corp.example", "domain": "corp.example"}],
    })])
    assert not r.valid
    assert any(e.code is ErrorCode.DANGLING_REFERENCE and e.field == "domain"
               for e in r.errors)


def test_unknown_rel_type_rejected() -> None:
    r = import_files([synth({
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "users": [{"name": "a@corp.example", "domain": "corp.example"}],
        "relationships": [{"source": "user:a@corp.example",
                           "target": "domain:corp.example",
                           "rel_type": "write_owner_create"}],
    })])
    assert not r.valid
    assert any(e.code is ErrorCode.UNKNOWN_RELATIONSHIP_TYPE for e in r.errors)


def test_disallowed_kind_pair_rejected() -> None:
    r = import_files([synth({
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "users": [{"name": "a@corp.example", "domain": "corp.example"}],
        "relationships": [{"source": "user:a@corp.example",
                           "target": "user:b@corp.example",
                           "rel_type": "dcsync"}],
    })])
    assert not r.valid
    assert any(e.code is ErrorCode.INVALID_RELATIONSHIP_ENDPOINT for e in r.errors)


def test_malformed_endpoint_rejected() -> None:
    r = import_files([synth({
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "users": [{"name": "a@corp.example", "domain": "corp.example"}],
        "relationships": [{"source": "a@corp.example",
                           "target": "user:b@corp.example",
                           "rel_type": "member_of"}],
    })])
    assert not r.valid
    assert any(e.code is ErrorCode.INVALID_RELATIONSHIP_ENDPOINT for e in r.errors)


def test_invalid_boolean_field_rejected() -> None:
    r = import_files([synth({
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "users": [{"name": "a@corp.example", "domain": "corp.example",
                   "admin_count": "yes"}],
    })])
    assert not r.valid
    assert any(e.code is ErrorCode.INVALID_FIELD_VALUE and e.field == "admin_count"
               for e in r.errors)


def test_non_string_spn_rejected() -> None:
    r = import_files([synth({
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "users": [{"name": "a@corp.example", "domain": "corp.example", "spn": [1]}],
    })])
    assert not r.valid
    assert any(e.code is ErrorCode.INVALID_FIELD_VALUE and e.field == "spn"
               for e in r.errors)


def test_empty_import_rejected() -> None:
    r = import_files([synth({"format": "synthetic-ad/v1"})])
    assert not r.valid
    assert any(e.code is ErrorCode.EMPTY_DATASET for e in r.errors)


def test_error_carries_record_provenance() -> None:
    r = import_files([synth({
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "users": [{"name": "", "domain": "corp.example"}],
    })])
    err = r.errors[0]
    assert err.source_name == "test.json"
    assert err.record_index == 0


def test_unsupported_sections_ignored_are_errors_not_crashes() -> None:
    # Unknown top-level keys must not break parsing of known sections.
    r = import_files([synth({
        "format": "synthetic-ad/v1",
        "domains": [{"name": "corp.example"}],
        "gpos": [{"name": "weird"}],
    })])
    # gpos is not part of the schema; unknown sections are ignored silently
    # (the dataset still has a domain, so the import is valid).
    assert r.valid


@pytest.mark.parametrize("cap_key,cap", [("users", 0)])
def test_record_cap_enforced(cap_key: str, cap: int) -> None:
    from ad_attack_path_analyzer.ingest.limits import IngestLimits

    doc = {"format": "synthetic-ad/v1", "domains": [{"name": "corp.example"}],
           cap_key: [{"name": f"u{i}@corp.example", "domain": "corp.example"}
                     for i in range(3)]}
    r = import_files([synth(doc)], limits=IngestLimits(max_records_per_type=2))
    assert not r.valid
    assert any(e.code is ErrorCode.LIMIT_EXCEEDED for e in r.errors)
