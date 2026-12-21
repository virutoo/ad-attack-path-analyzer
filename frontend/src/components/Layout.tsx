// App shell: header, nav, backend status, routed content.
import type { ReactNode } from 'react'
import { NavLink } from 'react-router-dom'
import { useLoad } from '../api/useAnalysis'
import { fetchHealth } from '../api/client'
import { Loading, ErrorState } from './states'

function BackendStatus() {
  const state = useLoad(fetchHealth, [])
  switch (state.kind) {
    case 'loading':
      return <span className="backend-dot backend-loading" aria-label="checking backend" />
    case 'error':
      return (
        <span className="backend-dot backend-down" title={state.message} aria-label="backend unreachable" />
      )
    case 'ok':
      return (
        <span className="backend-dot backend-up" title={`Backend v${state.data.version}`} aria-label="backend running" />
      )
  }
}

const NAV = [
  { to: '/', label: 'Overview' },
  { to: '/import', label: 'Dataset import' },
  { to: '/findings', label: 'Findings' },
  { to: '/paths', label: 'Attack paths' },
  { to: '/reports', label: 'Reports' },
]

export function Layout({ children }: { children: ReactNode }) {
  return (
    <div className="app">
      <header className="app-header">
        <div className="app-brand">
          <h1>AD Attack Path Analyzer</h1>
          <p className="tagline">
            Offline-first analysis of imported directory data. Read-only — no live
            domain connections.
          </p>
        </div>
        <BackendStatus />
      </header>

      <nav aria-label="Main">
        <ul className="nav-tabs">
          {NAV.map((item) => (
            <li key={item.to}>
              <NavLink to={item.to} end={item.to === '/'}>
                {item.label}
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>

      <main className="app-main">{children}</main>

      <footer className="app-footer">
        Development API for local use only — no authentication. Analysis results are
        deterministic for identical inputs.
      </footer>
    </div>
  )
}

export { Loading, ErrorState }