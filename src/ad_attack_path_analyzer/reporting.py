"""Report generation: render an analysis report as JSON or HTML.

Pure formatting over an already-computed result dict; no analysis logic
and no network access. The HTML is self-contained (inline CSS, no
external resources) and intended for offline archiving.
"""

from __future__ import annotations

import html
import json

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
def render_json(report: dict) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)


def render_html(report: dict) -> str:
    esc = html.escape
    findings = sorted(
        report.get("findings", []),
        key=lambda f: (_SEVERITY_ORDER.get(f.get("severity", "info"), 9),
                       f.get("rule_id", ""), f.get("finding_id", "")),
    )
    summary = report.get("summary") or {}
    created = esc(str(report.get("created_at", "")))
    analysis_id = esc(str(report.get("analysis_id", "")))

    rows = []
    for f in findings:
        sev = esc(str(f.get("severity", "")))
        affected = ", ".join(
            esc(o.get("name", "")) for o in f.get("affected_objects", []))
        observed = "; ".join(esc(o) for o in f.get("observed", []))
        prereqs = "<ul>" + "".join(
            f"<li>{esc(p)}</li>" for p in f.get("prerequisites", [])) + "</ul>" \
            if f.get("prerequisites") else "&mdash;"
        remediation = esc(f.get("remediation", ""))
        conf = esc(str(f.get("confidence", "")))
        expl = esc(str(f.get("exploitability", "")))
        rows.append(
            f"<details><summary>"
            f"<span class='sev sev-{sev}'>{sev.upper()}</span> "
            f"<strong>{esc(f.get('title', ''))}</strong> "
            f"<span class='ids'>{esc(f.get('rule_id', ''))} · {esc(f.get('finding_id', ''))}</span>"
            f"</summary>"
            f"<table class='props'>"
            f"<tr><th>Affected</th><td>{affected}</td></tr>"
            f"<tr><th>Observed</th><td>{observed}</td></tr>"
            f"<tr><th>Confidence</th><td>{conf} · Exploitability {expl}</td></tr>"
            f"<tr><th>Prerequisites</th><td>{prereqs}</td></tr>"
            f"<tr><th>Impact</th><td>{esc(f.get('impact', ''))}</td></tr>"
            f"<tr><th>Remediation</th><td>{remediation}</td></tr>"
            f"</table></details>"
        )

    counts = summary.get("relationships_by_type") or {}
    rel_counts = ", ".join(f"{esc(k)}: {v}" for k, v in sorted(counts.items())) or "none"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AD Attack Path Analysis Report {analysis_id}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 60rem;
       padding: 0 1rem; color: #1f2733; background: #fbfcfd; }}
h1 {{ font-size: 1.4rem; }} .meta {{ color: #5f6b7a; font-size: .9rem; }}
details {{ border: 1px solid #d5dbe2; border-radius: 6px; padding: .6rem .9rem;
           margin: .5rem 0; background: #fff; }}
summary {{ cursor: pointer; display: flex; gap: .6rem; align-items: baseline; }}
.ids {{ color: #5f6b7a; font-size: .8rem; margin-left: auto; }}
.sev {{ font-size: .75rem; font-weight: 700; padding: .1rem .5rem;
        border-radius: 4px; color: #fff; background: #5f6b7a; }}
table.props {{ width: 100%; border-collapse: collapse; margin-top: .6rem;
               font-size: .9rem; }}
table.props th {{ text-align: left; vertical-align: top; padding: .25rem .6rem
                  .25rem 0; white-space: nowrap; color: #5f6b7a; }}
table.props td {{ padding: .25rem 0; }}
table.props ul {{ margin: 0; padding-left: 1.2rem; }}
</style>
</head>
<body>
<h1>AD Attack Path Analysis Report</h1>
<p class="meta">Analysis {analysis_id} · generated {created}</p>
<p class="meta">Objects: {summary.get('total_objects', 0)}
({summary.get('domains', 0)} domains, {summary.get('users', 0)} users,
{summary.get('groups', 0)} groups, {summary.get('computers', 0)} computers)
· Relationships: {summary.get('relationships', 0)} ({rel_counts})</p>
<p class="meta">Findings: {len(findings)}. Findings are ranked by the
documented risk model; severity describes impact if the prerequisites
hold and does not assert exploitation.</p>
{''.join(rows) if rows else '<p>No findings.</p>'}
</body>
</html>"""
