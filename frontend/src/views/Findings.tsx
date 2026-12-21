// Findings browser: filter by severity, rule id, object kind, confidence.
import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { fetchAnalysis } from '../api/client'
import { useLoad } from '../api/useAnalysis'
import type { Confidence, Finding, Severity } from '../api/models'
import { AnalysisPicker, useAutoSelect } from '../components/AnalysisPicker'
import { FindingCard } from '../components/FindingCard'
import { Empty, ErrorState, Loading } from '../components/states'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const CONFIDENCES: Confidence[] = ['confirmed', 'probable', 'speculative']
const PAGE_SIZE = 50

export function Findings() {
  const [params, setParams] = useSearchParams()
  const [selected, setSelected] = useState<string | null>(() => params.get('analysis'))
  useAutoSelect(selected, setSelected)

  const severity = params.get('severity') ?? ''
  const rule = params.get('rule') ?? ''
  const kind = params.get('kind') ?? ''
  const confidence = params.get('confidence') ?? ''
  const [offset, setOffset] = useState(0)

  const detail = useLoad(
    () => (selected ? fetchAnalysis(selected) : Promise.resolve(null)),
    [selected],
  )
  const state = detail
  const findings: Finding[] = state.kind === 'ok' && state.data ? state.data.findings : []

  const ruleIds = useMemo(
    () => [...new Set((detail.kind === 'ok' && detail.data ? detail.data.findings : []).map((f) => f.rule_id))].sort(),
    [detail],
  )
  const kinds = useMemo(
    () =>
      [
        ...new Set(
          (detail.kind === 'ok' && detail.data ? detail.data.findings : []).flatMap((f) =>
            f.affected_objects.map((o) => o.kind),
          ),
        ),
      ].sort(),
    [detail],
  )

  const filtered = findings.filter((f) => {
    if (severity && f.severity !== severity) return false
    if (rule && f.rule_id !== rule) return false
    if (confidence && f.confidence !== confidence) return false
    if (kind && !f.affected_objects.some((o) => o.kind === kind)) return false
    return true
  })
  const page = filtered.slice(offset, offset + PAGE_SIZE)

  function selectAnalysis(id: string) {
    setOffset(0)
    setSelected(id)
    const next = new URLSearchParams(params)
    next.set('analysis', id)
    setParams(next, { replace: true })
  }

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    setParams(next, { replace: true })
    setOffset(0)
  }

  if (!selected) {
    return (
      <section>
        <h2>Findings</h2>
        <AnalysisPicker selected={selected} onSelect={selectAnalysis} />
        {state.kind === 'loading' && <Loading />}
        {state.kind === 'error' && <ErrorState message={state.message} />}
      </section>
    )
  }

  return (
    <section aria-labelledby="findings-h">
      <h2 id="findings-h">Findings</h2>
      <AnalysisPicker selected={selected} onSelect={selectAnalysis} />

      <div className="filters" role="group" aria-label="Finding filters">
        <label>
          <span>Severity</span>
          <select value={severity} onChange={(e) => setParam('severity', e.target.value)}>
            <option value="">All</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>Rule</span>
          <select value={rule} onChange={(e) => setParam('rule', e.target.value)}>
            <option value="">All</option>
            {ruleIds.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>Object type</span>
          <select value={kind} onChange={(e) => setParam('kind', e.target.value)}>
            <option value="">All</option>
            {kinds.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>Confidence</span>
          <select value={confidence} onChange={(e) => setParam('confidence', e.target.value)}>
            <option value="">All</option>
            {CONFIDENCES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </label>
      </div>

      {state.kind === 'loading' && <Loading label="Loading findings…" />}
      {state.kind === 'error' && <ErrorState message={state.message} />}
      {state.kind === 'ok' && filtered.length === 0 && (
        <Empty>No findings match the current filters.</Empty>
      )}
      {state.kind === 'ok' && (
        <>
          <p className="muted">
            Showing {page.length ? offset + 1 : 0}–{Math.min(offset + PAGE_SIZE, filtered.length)}
            {' '}of {filtered.length} matching findings
          </p>
          <div className="finding-list">
            {page.map((f) => (
              <FindingCard key={f.finding_id} finding={f} />
            ))}
          </div>
          <div className="btn-row">
            <button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
              Previous
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= filtered.length}
              onClick={() => setOffset(offset + PAGE_SIZE)}
            >
              Next
            </button>
          </div>
        </>
      )}
    </section>
  )
}
