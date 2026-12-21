// Overview dashboard: totals, findings by severity, paths, dataset status.
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { fetchAnalysis } from '../api/client'
import { useLoad } from '../api/useAnalysis'
import type { Severity } from '../api/models'
import { AnalysisPicker, useAutoSelect } from '../components/AnalysisPicker'
import { Empty, ErrorState, Loading } from '../components/states'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

function StatTile({ label, value, hint }: { label: string; value: number | string; hint?: string }) {
  return (
    <div className="stat-tile">
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  )
}

export function Overview() {
  const [selected, setSelected] = useState<string | null>(null)
  useAutoSelect(selected, setSelected)
  const state = useLoad(
    () => (selected ? fetchAnalysis(selected) : Promise.resolve(null)),
    [selected],
  )

  if (!selected) {
    return (
      <section>
        <h2>Overview</h2>
        <AnalysisPicker selected={selected} onSelect={setSelected} />
        {state.kind === 'loading' && <Loading />}
        {state.kind === 'error' && <ErrorState message={state.message} />}
      </section>
    )
  }

  return (
    <section aria-labelledby="overview-h">
      <h2 id="overview-h">Overview</h2>
      <AnalysisPicker selected={selected} onSelect={setSelected} />

      {state.kind === 'loading' && <Loading label="Loading analysis…" />}
      {state.kind === 'error' && <ErrorState message={state.message} />}
      {state.kind === 'ok' && state.data && (
        <>
          <div className="stat-grid" role="list" aria-label="Analysis totals">
            <StatTile
              label="Objects analyzed"
              value={state.data.summary?.total_objects ?? '—'}
              hint={
                state.data.summary
                  ? `${state.data.summary.domains} domains · ${state.data.summary.users} users · ${state.data.summary.groups} groups · ${state.data.summary.computers} computers`
                  : undefined
              }
            />
            <StatTile label="Relationships" value={state.data.summary?.relationships ?? '—'} />
            <StatTile
              label="Findings"
              value={state.data.findings.length}
              hint="ranked by the risk model"
            />
            <StatTile
              label="Potential paths to high-value assets"
              value={state.data.paths.length}
              hint="shortest modeled paths to privileged groups"
            />
          </div>

          <h3>Findings by severity</h3>
          {state.data.findings.length === 0 ? (
            <Empty>No findings for this analysis.</Empty>
          ) : (
            <div className="severity-bars">
              {SEVERITIES.map((sev) => {
                const count = state.data!.findings.filter((f) => f.severity === sev).length
                const total = state.data!.findings.length
                if (count === 0) return null
                return (
                  <Link
                    key={sev}
                    to={`/findings?analysis=${encodeURIComponent(selected)}&severity=${sev}`}
                    className={`sev-row sev-${sev}`}
                  >
                    <span className="sev-name">{sev}</span>
                    <span className="sev-bar-track">
                      <span
                        className="sev-bar"
                        style={{ width: `${Math.round((count / total) * 100)}%` }}
                      />
                    </span>
                    <span className="sev-count">{count}</span>
                  </Link>
                )
              })}
            </div>
          )}

          <h3>Dataset</h3>
          {state.data.summary ? (
            <div className="dataset-status">
              <p>
                Format <span className="kind-chip">{state.data.summary.source_format ?? 'unknown'}</span>{' '}
                · files: {state.data.summary.source_files.join(', ') || '—'}
              </p>
              <p className="muted">
                Relationships by type:{' '}
                {Object.entries(state.data.summary.relationships_by_type)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join(' · ') || 'none'}
              </p>
            </div>
          ) : (
            <Empty>No dataset summary available.</Empty>
          )}

          {state.data.warnings.length > 0 && (
            <div className="warnings" role="status">
              <h3>Warnings from import</h3>
              <ul>
                {state.data.warnings.map((w, i) => (
                  <li key={i}>
                    <code>{w.code}</code> {w.message}
                    {w.source_name ? ` (${w.source_name})` : ''}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <p>
            <Link to="/findings">Browse findings</Link> ·{' '}
            <Link to="/paths">View attack paths</Link> ·{' '}
            <Link to="/reports">Download reports</Link>
          </p>
        </>
      )}
    </section>
  )
}
