# API Reference

Development API for **local use only**. The server has no authentication:
it binds to `127.0.0.1` by default and CORS is limited to the local
frontend dev origins (`http://localhost:5173`, `http://127.0.0.1:5173`).
Do not expose it to untrusted networks — any client that can reach the
API can upload data and read stored reports.

Interactive OpenAPI docs are served at `/docs` and `/openapi.json`.

All analysis runs through the deterministic Python services (ingest →
graph engine → rules); the API layer adds validation, persistence, and
pagination only. Repeated runs have distinct IDs and timestamps even
when the ranked findings match.

## Conventions

- **Errors** use a consistent envelope: `{"detail": <string or object>}`.
  HTTP codes: `400` malformed multipart upload, `404` unknown id,
  `413` upload too large / too many files, `422` validation failure
  (Pydantic request validation, invalid `AnalysisConfig`, invalid
  dataset with structured ingest errors, unknown query enum values).
- **Pagination** on list endpoints is offset-based: `?offset=&limit=`
  with `limit` capped at 200. All pages include `total` and `items`.
  Finding and path pages also include `offset` and `limit`.
- **Ids**: analysis ids are UUID4 strings. Any id that is not a UUID is
  treated as unknown (404); no filesystem path is ever accepted from a
  request, and store paths are resolved and containment-checked against
  their root (path traversal cannot escape storage).
- **CORS**: GET/POST only, origins from `ADAPA_CORS_ORIGINS`.

## Endpoints

### `GET /api/health`
Liveness probe. → `200 {status: "ok", version, timestamp}`.

### `GET /api/meta`
Lists implemented capabilities only.

### `POST /api/datasets/validate`
Validate uploaded dataset files (`multipart/form-data`, field `files`,
repeatable, max 10 files, each ≤ `ADAPA_MAX_UPLOAD_BYTES`, default
50 MiB). Parses as JSON only; never executes content; **does not
persist anything**.

Response `200`:
```json
{
  "valid": false,
  "summary": null,
  "errors": [{"code": "malformed_json", "severity": "error", "message": "...",
               "source_name": "bad.json", "record_index": null,
               "object_id": null, "field": null}],
  "warnings": []
}
```
Supported formats: `synthetic-ad/v1` and the BloodHound 3.x legacy
subset (see `docs/ingest-format.md`). Mixing formats in one upload is an
error.

### `GET /api/datasets`
List imported datasets (persisted by analysis creation).
→ `{"items": [DatasetInfo], "total": n}` where `DatasetInfo` has
`analysis_id`, `created_at`, `source_files` (original upload names, for
display only), `source_format`, `summary`.

### `POST /api/analyses`
Create an analysis: import → graph → rules → persist. Same upload
limits as validation. Optional `config_json` form field: an
`AnalysisConfig` JSON document (`privileged_group_patterns`,
`max_group_members_flagged`, `max_paths_per_source`, `max_hops`,
`disabled_rules`).

- `201` → `{"analysis_id", "created_at", "findings_count",
  "paths_count", "errors": [], "warnings": [...]}`
- `422` with `detail.error = "dataset_invalid"` and structured ingest
  `errors`/`warnings` if the dataset fails validation — **nothing is
  persisted** in that case.
- `413` / `422` (config) as above.

### `GET /api/analyses`
List stored analyses → `{"items": [AnalysisInfo], "total": n}`;
`AnalysisInfo` = `analysis_id`, `created_at`, `findings_count`,
`paths_count`, `summary`.

### `GET /api/analyses/{analysis_id}`
Full stored analysis: `analysis_id`, `created_at`, `config` (the exact
`AnalysisConfig` used), `summary`, `findings` (ranked: priority desc,
then rule id, then finding id), `paths` (modeled shortest paths to
privileged groups), `warnings`. `404` if unknown.

### `GET /api/analyses/{analysis_id}/findings`
Paginated findings of a stored analysis. Optional filter
`?severity=critical|high|medium|low|info` (unknown value → `422`).
→ `{"analysis_id", "total", "offset", "limit", "items": [Finding]}`.
Each `Finding` contains `finding_id`, `rule_id`, `title`, `description`,
`severity`, `confidence`, `exploitability`, `affected_objects`,
`evidence` (references into the original input records), `observed`,
`assumptions`, `prerequisites`, `impact`, `remediation`.

### `GET /api/analyses/{analysis_id}/paths`
Paginated modeled attack paths (the same inventory the graph engine
produces for ADAPA-006; not recomputed on read).
→ `{"analysis_id", "total", "offset", "limit", "items": [AttackPath]}`
where `AttackPath` = `source_id`, `target_id`, `hops`, `edge_types`,
`node_ids`, `evidence` (per-edge provenance into the input records).

### `GET /api/analyses/{analysis_id}/reports/json`
Download the stored JSON report (`application/json`, attachment
filename `analysis-<id8>.json`). Byte-identical to the stored analysis.

### `GET /api/analyses/{analysis_id}/reports/html`
Download the stored HTML report (`text/html`, self-contained, no
external resources, finding content HTML-escaped). `404` for unknown
ids, `422` for other kinds.

## Persistence strategy (MVP)

Local filesystem, configured via environment:

- `ADAPA_DATA_DIR` (default `data`) — imported datasets at
  `uploads/<analysis_id>/files/file<N>.json` plus `uploads/<analysis_id>/meta.json`.
  Original upload filenames are kept only as metadata; stored files are
  renamed to neutral names, so upload names never become filesystem paths.
- `ADAPA_REPORTS_DIR` (default `reports`) — analysis results and
  generated reports at `<analysis_id>/{analysis.json, report.json, report.html}`.

The two trees are separate; nothing is written outside them. Ids are
UUID-validated and every path is resolved and required to stay inside
its root. Reports and metadata use temporary files and rename. Raw uploads
are written directly. Saving a run spans several files and can partially
complete. Retention is manual and each tree holds a separate copy of sensitive data.
This strategy suits single-process local MVP use; it is not a
multi-user or multi-host store.

## Configuration

Environment variables (prefix `ADAPA_`): `HOST` (default `127.0.0.1`),
`PORT` (8000), `CORS_ORIGINS` (local frontend dev origins),
`MAX_UPLOAD_BYTES` (52428800), `DATA_DIR`, `REPORTS_DIR`. See
`config.example.toml`.

## Scope

No live domain connectors, no shell command execution, no remote
exploitation: the API only parses uploaded JSON and serves stored,
deterministic results.
