# Supported input formats

The analyzer imports **offline JSON files only**. It never connects to a
directory service, and it never executes content from an imported file —
every field is parsed as data. Two formats are supported:

1. [`synthetic-ad/v1`](#format-synthetic-adv1) — this project's own
   documented format, used by the synthetic datasets.
2. [`bloodhound-legacy`](#format-bloodhound-legacy) — a **narrow subset**
   of the original BloodHound 3.x JSON export.

Not supported (rejected with `unsupported_format`, not partially parsed):
BloodHound 4.x/SharpHound 2.x collection **zips** (`aXX_2023xxxx_*.json`
inside a `.zip`), the Azure collection files, and the newer BloodHound CE
graph-schema JSON. The project does **not** claim compatibility with every
BloodHound release — support is defined by the field lists below and by the
test fixtures in `tests/`.

Both formats share the same limits (see
[`limits`](#limits)) and produce the same normalized model; every
relationship keeps a provenance record pointing at its original file,
record index, and original edge string.

---

## Format: `synthetic-ad/v1`

A single JSON object:

```json
{
  "format": "synthetic-ad/v1",
  "domains":    [ { "name": "corp.example" } ],
  "users":      [ { "name": "alice@corp.example", "domain": "corp.example",
                    "enabled": true, "admin_count": false, "spn": [] } ],
  "groups":     [ { "name": "Domain Admins@corp.example", "domain": "corp.example",
                    "admin_count": true } ],
  "computers":  [ { "name": "dc01.corp.example", "domain": "corp.example",
                    "enabled": true, "is_dc": true } ],
  "relationships": [
    { "source": "user:alice@corp.example",
      "target": "group:Domain Admins@corp.example",
      "rel_type": "member_of" }
  ]
}
```

### Field rules

| Section | Required | Optional (with defaults) |
|---|---|---|
| `domains` | `name` | — |
| `users` | `name`, `domain` | `enabled` (true), `admin_count` (false), `spn` ([]) |
| `groups` | `name`, `domain` | `admin_count` (false) |
| `computers` | `name`, `domain` | `enabled` (true), `is_dc` (false) |
| `relationships` | `source`, `target`, `rel_type` | — |

- `name` must be unique **across the whole import** (all sections, all
  files of one import call). Names are matched case-insensitively; the
  first declaration wins and later duplicates are rejected as
  `duplicate_object_id`.
- `domain` must name a domain declared in the same import, otherwise the
  record is rejected with `dangling_reference`.
- `enabled`, `admin_count`, `is_dc` must be JSON booleans. `spn` must be an
  array of strings.
- Relationship endpoints are `"kind:name"` strings where `kind` is one of
  `domain`, `user`, `group`, `computer`. Both endpoints must reference
  objects declared in the same import.

### Relationship vocabulary (`rel_type`)

Closed vocabulary — anything else is rejected with
`unknown_relationship_type` (no permissions are inferred from unknown
values):

| `rel_type` | Allowed source kinds | Allowed target kinds |
|---|---|---|
| `member_of` | user, group, computer | group |
| `generic_all` | user, group, computer | any |
| `write_dacl` | user, group, computer | any |
| `owners` | user, group, computer | any |
| `dcsync` | user, group, computer | domain |
| `add_member` | user, group | group |
| `has_sid_history` | user, group | user, group |

Kind combinations outside this table are rejected with
`invalid_relationship_endpoint`.

---

## Format: `bloodhound-legacy`

A narrow subset of the original BloodHound 3.x export (SharpHound 2.x
collector output): one or more JSON files, each shaped like

```json
{
  "meta": { "type": "users", "version": 3 },
  "data": [ { "Properties": { "...": "..." }, "...": [] } ]
}
```

or a combined file whose `data` array holds typed sections:

```json
{
  "meta": { "version": 3 },
  "data": [
    { "type": "users",  "Results": [ ... ] },
    { "type": "groups", "Results": [ ... ] }
  ]
}
```

### Recognized fields (everything else is ignored)

- All record types require `Properties` with `PrincipalName` **or** `Name`.
- users: `Enabled`, `AdminCount`, `ServicePrincipalNames`, `MemberOf`,
  `Aces`
- groups: `AdminCount`, `MemberOf`, `Members`, `Aces`
- computers: `Enabled`, `IsDC`, `Aces`
- domains: only the name
- `Members` entries: `Properties.PrincipalName`/`Name` plus `type` in
  {`user`, `group`, `computer`}; entries without a recognized type are
  skipped with a warning.
- `Aces` entries: `RightName` in {`GenericAll`, `WriteDacl`, `Owns`,
  `DCSync`}, `AceType` in {0, 3}, `PrincipalName`. Other rights are
  skipped with a **warning** (`unknown_relationship_type`) — no permission
  is inferred.

### Limitations of the legacy adapter

- The domain is derived from the object name (`name@domain`); records
  without an `@` get the full name as their domain, so
  cross-referencing between naming conventions will not merge.
- ACE principals do not carry a type in this format; the importer resolves
  the principal by name against **all** declared objects and rejects the
  edge if the name is ambiguous (two objects of different kinds with the
  same name) or absent (`dangling_reference`).
- SID/history fields (`SIDHistory`), local group memberships
  (`LocalAdmins`, `RemoteDesktopUsers` on computers), sessions, and trust
  edges are **not** parsed.
- Section types other than the four above (e.g. `gpos`, `ous`, `containers`)
  are skipped with a warning.

---

## Validation behavior

Validation is **fail-closed**: any error means no dataset object is
produced. The report contains structured issues, each with `code`,
`message`, `source_name`, `record_index`, and (where applicable)
`object_id`/`field`. Warnings do not block the import.

| Code | Meaning |
|---|---|
| `malformed_json` | file is empty or not valid JSON |
| `limit_exceeded` | file size or record count beyond limits |
| `unsupported_format` | file structure does not match a supported format |
| `unsupported_entity_type` | skipped section/record type (warning) |
| `missing_required_field` | required field absent or of wrong type |
| `invalid_field_value` | field present but with an invalid value |
| `duplicate_object_id` | same name declared twice in one import |
| `unknown_relationship_type` | `rel_type`/`RightName` outside the vocabulary (warning for legacy ACE rights) |
| `dangling_reference` | reference to an undeclared object or domain |
| `invalid_relationship_endpoint` | malformed endpoint or disallowed kind pair |
| `empty_dataset` | no objects at all after parsing |

## Limits

Defaults (tunable via `IngestLimits`): 64 MiB per file, 100 000 records per
section, 500 000 relationships per import, 256-char names, 200-char
canonical ids. Files are size-checked **before** decoding.

## Canonical identifiers and provenance

Every normalized object id is `kind:lowercased-name` (e.g.
`user:alice@corp.example`). The original name casing is preserved on the
record, and every relationship carries a `provenance` object with the
source file name, source format, record index, and the original edge
string — so any normalized edge can be traced back to the exact input
record it came from.
