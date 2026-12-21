# AD Attack Path Analyzer

Offline-first Active Directory **attack path** analysis for defenders.

Import BloodHound-compatible JSON exports or synthetic AD datasets, build a
graph of directory objects and relationships, find privilege-escalation paths
to high-value groups, flag risky ACLs and nested memberships, rank findings,
and export JSON/HTML reports.

**Read-only by design.** The tool never connects to a live domain — no LDAP
enumeration, no scanning, no credential attacks. It analyzes data you already
exported. See [SECURITY.md](SECURITY.md) for limitations.

## Repository layout

```
src/ad_attack_path_analyzer/
  api/            FastAPI application (routers, deps)
  graph/          NetworkX graph engine
tests/            pytest suite
frontend/         React + TypeScript + Vite UI
config.example.toml
SECURITY.md
```

## Requirements

- Python >= 3.11 (tested on 3.14)
- Node.js >= 20 (tested on 24) — only needed for the frontend

Local analysis works offline after installation. Run setup from the repository root.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade "pip>=26.2"
python -m pip install -c constraints.txt -e ".[dev]"
```

## Run the backend

```bash
uvicorn ad_attack_path_analyzer.api.main:app --reload --port 8000
# or: adapa-serve
```

- Health check: http://127.0.0.1:8000/api/health
- Interactive API docs: http://127.0.0.1:8000/docs
- Full API reference (endpoints, errors, persistence, security notes):
  [docs/api.md](docs/api.md)

The development API is for **local use only** (no authentication, binds
to 127.0.0.1, CORS limited to the local frontend dev origin).

## Run the frontend

```bash
cd frontend
npm ci
npm run dev
```

Open http://localhost:5173. By default Vite proxies same-origin /api requests to
`http://127.0.0.1:8000` or set `VITE_API_BASE_URL` for direct requests
(see `frontend/.env.example`).

## Try the synthetic demo

1. Open **Dataset import** and select [risky-domain.synthetic.json](data/examples/risky-domain.synthetic.json).
2. Choose **Validate only** to inspect the inventory without saving it.
3. Choose **Validate & analyze** to store the run locally. Check the analysis
   ID when switching views. Select that same run in Overview and Reports.
4. Review the evidence and assumptions in Findings. For example, ADAPA-001
   describes recorded group membership. ADAPA-006 describes a possible path.
   Neither establishes that anyone exercised the permissions.
5. Download JSON or HTML from Reports. Both files may contain identifiers.

The [invalid fixture](data/examples/invalid-domain.synthetic.json) demonstrates
validation errors. The [normal fixture](data/examples/normal-domain.synthetic.json)
also contains privileged membership and can produce findings.

## Tests

Run from the repository root after installing both sets of dependencies.
Use temporary storage because some API tests create analyses.

```bash
test_dir=$(mktemp -d)
ADAPA_DATA_DIR="$test_dir/data" ADAPA_REPORTS_DIR="$test_dir/reports" .venv/bin/python -m pytest
.venv/bin/ruff check src tests
npm --prefix frontend run build
```

[API tests](tests/asgi_client.py) use HTTPX in process and run AnyIO worker
functions inline. They do not validate production thread-pool scheduling,
concurrency or live sockets. The frontend build checks TypeScript and bundles
the UI. A manual browser check used a temporary three-node fixture to verify
that the graph displays both connecting edges and relationship labels. This
check covers rendering for that fixture. There is no automated browser suite.

## Dataset validation (implemented)

Import adapters and validation are in place. See
[docs/ingest-format.md](docs/ingest-format.md) for the exact supported
schemas (`synthetic-ad/v1` and the BloodHound 3.x legacy subset) and their
limitations.

```bash
# CLI: validate and summarize dataset files
python -m ad_attack_path_analyzer.dataset_cli data/examples/normal-domain.synthetic.json

# API: POST /api/datasets/validate (multipart file upload)
curl -F "files=@data/examples/normal-domain.synthetic.json" \
     http://127.0.0.1:8000/api/datasets/validate
```

Example datasets live in `data/examples/`: a normal domain, a domain with
deliberately seeded risky relationships, and one full of invalid records
(useful for seeing the validation report).

## Analysis (implemented)

Deterministic rules engine over the imported dataset's graph. Six rules
(ADAPA-001…006): nested membership into privileged groups, risky ACL
grants on sensitive objects, privileged-group membership hygiene,
delegation review, Kerberos exposure indicators, and modeled attack
paths. Severity, confidence, and exploitability are reported separately
and combined into a documented, reproducible priority — see
[docs/risk-model.md](docs/risk-model.md) and the rule catalog in
[docs/rule-catalog.md](docs/rule-catalog.md).

```bash
# Create an analysis (imports, analyzes, persists, generates reports):
curl -F "files=@data/examples/risky-domain.synthetic.json" \
     http://127.0.0.1:8000/api/analyses

# Enter the analysis_id returned above.
read -r analysis_id
curl http://127.0.0.1:8000/api/analyses
curl "http://127.0.0.1:8000/api/analyses/$analysis_id/findings?severity=critical"
curl "http://127.0.0.1:8000/api/analyses/$analysis_id/paths"

# Download reports:
mkdir -p reports
curl -f -o "reports/$analysis_id.json" "http://127.0.0.1:8000/api/analyses/$analysis_id/reports/json"
curl -f -o "reports/$analysis_id.html" "http://127.0.0.1:8000/api/analyses/$analysis_id/reports/html"
```

Findings are sorted by priority (desc), then rule id, then finding id;
each saved run has its own ID and timestamp. See
[docs/api.md](docs/api.md) for the full reference.

## Status

The MVP includes dataset validation and import, deterministic findings and
modeled paths, JSON/HTML report downloads, and the React dashboard with an
interactive path graph. `GET /api/meta` lists the backend capabilities that
are implemented. The graph shows modeled relationships from the imported
dataset; it does not prove that a path is exploitable in a live domain.

## Architecture and limits

The React dashboard sends JSON uploads to FastAPI. The ingest adapters validate
and normalize records. Python builds the NetworkX graph and runs the rules.
The dashboard displays stored results. The server writes original uploads
under `data/uploads/` and results under `reports/`. Validation alone saves
neither. Keep both locations private, including any custom directories set
through environment variables. [config.example.toml](config.example.toml)
documents settings and is not loaded automatically.

Use only synthetic or explicitly authorized exports. The local API has no
authentication. Keep it on loopback. The legacy adapter supports a subset of
JSON exports. Missing records, hop limits and result caps can omit paths.
The graph represents one shortest route per returned pair. An empty result
does not establish safety.

Graphify is optional for source navigation. Its index, HTML, report and caches
are generated locally with `graphify update .` in a source-only checkout.
They are excluded from Git and are unrelated to runtime analysis.

## License

[MIT](LICENSE) © 2026 Rama Krishnan
