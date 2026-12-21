// Dataset import: upload -> validation report -> optional analysis creation.
import { useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { createAnalysis, listDatasets, validateDataset } from '../api/client'
import type { IngestIssue, InventorySummary } from '../api/models'
import { useLoad } from '../api/useAnalysis'
import { Empty, ErrorState, Loading } from '../components/states'

type UploadState =
  | { kind: 'idle' }
  | { kind: 'working' }
  | { kind: 'validated'; report: Awaited<ReturnType<typeof validateDataset>> }
  | { kind: 'created'; analysisId: string; findings: number; paths: number }
  | { kind: 'error'; message: string; detail?: IngestIssue[] }

function IssueList({ issues }: { issues: IngestIssue[] }) {
  if (issues.length === 0) return null
  return (
    <ul className="issue-list">
      {issues.map((iss, i) => (
        <li key={i} className={iss.severity === 'error' ? 'issue-error' : 'issue-warning'}>
          <code>{iss.code}</code>
          <span>{iss.message}</span>
          {iss.source_name && (
            <span className="muted">
              {' '}
              — {iss.source_name}
              {iss.record_index != null ? ` record #${iss.record_index}` : ''}
              {iss.field ? `, field "${iss.field}"` : ''}
            </span>
          )}
        </li>
      ))}
    </ul>
  )
}

function Inventory({ summary }: { summary: InventorySummary }) {
  return (
    <div className="stat-grid" role="list" aria-label="Imported inventory">
      <div className="stat-tile">
        <div className="stat-value">{summary.domains}</div>
        <div className="stat-label">Domains</div>
      </div>
      <div className="stat-tile">
        <div className="stat-value">{summary.users}</div>
        <div className="stat-label">Users</div>
      </div>
      <div className="stat-tile">
        <div className="stat-value">{summary.groups}</div>
        <div className="stat-label">Groups</div>
      </div>
      <div className="stat-tile">
        <div className="stat-value">{summary.computers}</div>
        <div className="stat-label">Computers</div>
      </div>
      <div className="stat-tile">
        <div className="stat-value">{summary.relationships}</div>
        <div className="stat-label">Relationships</div>
      </div>
      <div className="stat-tile">
        <div className="stat-value">{summary.source_format ?? '?'}</div>
        <div className="stat-label">Format</div>
      </div>
    </div>
  )
}

export function DatasetImport() {
  const [files, setFiles] = useState<File[]>([])
  const [upload, setUpload] = useState<UploadState>({ kind: 'idle' })
  const [running, setRunning] = useState(false)
  const fileInput = useRef<HTMLInputElement>(null)
  const navigate = useNavigate()
  const datasets = useLoad(() => listDatasets(0, 100), [])

  const maxBytes = 50 * 1024 * 1024
  const oversize = files.some((f) => f.size > maxBytes)

  async function handleValidate() {
    if (files.length === 0 || oversize) return
    setUpload({ kind: 'working' })
    try {
      const report = await validateDataset(files)
      setUpload({ kind: 'validated', report })
    } catch (err) {
      setUpload({
        kind: 'error',
        message: err instanceof Error ? err.message : String(err),
      })
    }
  }

  async function handleRunAnalysis() {
    if (files.length === 0 || oversize) return
    setRunning(true)
    try {
      const created = await createAnalysis(files)
      setUpload({
        kind: 'created',
        analysisId: created.analysis_id,
        findings: created.findings_count,
        paths: created.paths_count,
      })
      setFiles([])
      if (fileInput.current) fileInput.current.value = ''
      navigate(`/findings?analysis=${created.analysis_id}`)
    } catch (err) {
      // 422 dataset_invalid carries structured ingest errors in detail.
      let detail: IngestIssue[] | undefined
      let message = err instanceof Error ? err.message : String(err)
      if (err && typeof err === 'object' && 'payload' in err) {
        const payload = (err as { payload?: { detail?: { errors?: IngestIssue[]; error?: string } } }).payload
        if (payload?.detail?.errors) {
          detail = payload.detail.errors
          if (payload.detail.error === 'dataset_invalid')
            message = 'Dataset validation failed'
        }
      }
      setUpload({ kind: 'error', message, detail })
    } finally {
      setRunning(false)
    }
  }

  return (
    <section aria-labelledby="import-h">
      <h2 id="import-h">Dataset import</h2>

      <div className="card">
        <h3>Upload dataset files</h3>
        <p className="muted">
          Supported formats: <code>synthetic-ad/v1</code> and the BloodHound 3.x legacy
          subset. Max 10 files, 50 MiB each. Files are parsed as JSON only — never
          executed.
        </p>
        <input
          ref={fileInput}
          type="file"
          accept="application/json,.json"
          multiple
          onChange={(e) => {
            setFiles(Array.from(e.target.files ?? []))
            setUpload({ kind: 'idle' })
          }}
          aria-label="Dataset JSON files"
        />
        {files.length > 0 && (
          <p>
            {files.length} file(s): {files.map((f) => f.name).join(', ')}
            {' '}
            ({files.reduce((n, f) => n + f.size, 0)} bytes)
          </p>
        )}
        {oversize && (
          <p className="issue-error" role="alert">
            A file exceeds the 50 MiB upload limit.
          </p>
        )}
        <div className="btn-row">
          <button type="button" onClick={handleValidate} disabled={files.length === 0 || oversize}>
            Validate only
          </button>
          <button
            type="button"
            className="primary"
            onClick={handleRunAnalysis}
            disabled={files.length === 0 || oversize || running}
          >
            {running ? 'Analyzing…' : 'Validate & analyze'}
          </button>
        </div>
      </div>

      {upload.kind === 'working' && <Loading label="Validating…" />}
      {upload.kind === 'error' && (
        <div className="card error-card" role="alert">
          <h3>Upload failed</h3>
          <p>{upload.message}</p>
          {upload.detail && <IssueList issues={upload.detail} />}
        </div>
      )}
      {upload.kind === 'validated' && (
        <div className="card">
          <h3>
            Validation report:{' '}
            {upload.report.valid ? (
              <span className="badge sev-info">valid</span>
            ) : (
              <span className="badge sev-critical">invalid</span>
            )}
          </h3>
          {upload.report.summary && <Inventory summary={upload.report.summary} />}
          <h4>Errors ({upload.report.errors.length})</h4>
          {upload.report.errors.length === 0 ? (
            <Empty>None.</Empty>
          ) : (
            <IssueList issues={upload.report.errors} />
          )}
          <h4>Warnings ({upload.report.warnings.length})</h4>
          {upload.report.warnings.length === 0 ? (
            <Empty>None.</Empty>
          ) : (
            <IssueList issues={upload.report.warnings} />
          )}
          {upload.report.valid && (
            <p>
              <button type="button" className="primary" onClick={handleRunAnalysis}>
                Run analysis on these files
              </button>
            </p>
          )}
        </div>
      )}

      <h3>Imported datasets</h3>
      {datasets.kind === 'loading' && <Loading />}
      {datasets.kind === 'error' && <ErrorState message={datasets.message} />}
      {datasets.kind === 'ok' &&
        (datasets.data.items.length === 0 ? (
          <Empty>No datasets imported yet.</Empty>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Analysis</th>
                  <th>Format</th>
                  <th>Files</th>
                  <th>Objects</th>
                  <th>Relationships</th>
                  <th>Imported</th>
                </tr>
              </thead>
              <tbody>
                {datasets.data.items.map((d) => (
                  <tr key={d.analysis_id}>
                    <td>
                      <Link to={`/findings?analysis=${d.analysis_id}`}>
                        {d.analysis_id.slice(0, 8)}
                      </Link>
                    </td>
                    <td>{d.source_format ?? '—'}</td>
                    <td>{d.source_files.join(', ')}</td>
                    <td>{d.summary?.total_objects ?? '—'}</td>
                    <td>{d.summary?.relationships ?? '—'}</td>
                    <td>{d.created_at ? new Date(d.created_at).toLocaleString() : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
    </section>
  )
}