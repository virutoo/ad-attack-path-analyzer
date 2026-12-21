// Shared analysis selector: lists stored analyses, remembers selection.
import { useEffect } from 'react'
import { listAnalyses } from '../api/client'
import { useLoad } from '../api/useAnalysis'
import { Empty, ErrorState, Loading } from './states'

const STORAGE_KEY = 'adapa.selected-analysis'

export function getSelectedAnalysisId(): string | null {
  return localStorage.getItem(STORAGE_KEY)
}

export function setSelectedAnalysisId(id: string | null): void {
  if (id) localStorage.setItem(STORAGE_KEY, id)
  else localStorage.removeItem(STORAGE_KEY)
}

export function AnalysisPicker({
  selected,
  onSelect,
}: {
  selected: string | null
  onSelect: (id: string) => void
}) {
  const state = useLoad(() => listAnalyses(0, 100), [])

  switch (state.kind) {
    case 'loading':
      return <Loading label="Loading analyses…" />
    case 'error':
      return <ErrorState message={state.message} />
    case 'ok': {
      if (state.data.items.length === 0) {
        return <Empty>No analyses yet — import a dataset on the Import page.</Empty>
      }
      return (
        <label className="picker">
          <span>Analysis</span>
          <select
            value={selected ?? ''}
            onChange={(e) => {
              setSelectedAnalysisId(e.target.value || null)
              onSelect(e.target.value)
            }}
          >
            <option value="" disabled>
              Select an analysis…
            </option>
            {state.data.items.map((a) => (
              <option key={a.analysis_id} value={a.analysis_id}>
                {a.analysis_id.slice(0, 8)} · {a.findings_count} findings ·{' '}
                {a.paths_count} paths
                {a.created_at ? ` · ${new Date(a.created_at).toLocaleString()}` : ''}
              </option>
            ))}
          </select>
        </label>
      )
    }
  }
}

export function useAutoSelect(
  selected: string | null,
  setSelected: (id: string) => void,
): void {
  const state = useLoad(() => listAnalyses(0, 1), [])
  useEffect(() => {
    if (!selected && state.kind === 'ok' && state.data.items.length > 0) {
      const stored = getSelectedAnalysisId()
      setSelected(stored ?? state.data.items[0].analysis_id)
    }
  }, [selected, state, setSelected])
}