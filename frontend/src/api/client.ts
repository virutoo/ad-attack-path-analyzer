// Typed API client for the backend (docs/api.md).
// Base URL: VITE_API_BASE_URL (set at build/dev time); empty = same-origin,
// where the Vite dev server proxies /api to the backend.

export const API_BASE_URL: string = import.meta.env.VITE_API_BASE_URL ?? ''

import type {
  AnalysisCreateResponse,
  AnalysisDetail,
  AnalysisListResponse,
  DatasetListResponse,
  DatasetValidationReport,
  FindingPage,
  HealthResponse,
  MetaResponse,
  PathPage,
} from './models'

export class ApiError extends Error {
  status: number
  payload: unknown

  constructor(status: number, payload: unknown, message: string) {
    super(message)
    this.status = status
    this.payload = payload
  }
}

const MAX_PAGE_LIMIT = 200

function url(path: string): string {
  return `${API_BASE_URL}${path}`
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url(path), {
    headers: { Accept: 'application/json', ...init?.headers },
    ...init,
  })
  if (!resp.ok) {
    let payload: unknown = null
    try {
      payload = await resp.json()
    } catch {
      payload = await resp.text().catch(() => null)
    }
    throw new ApiError(resp.status, payload, `${init?.method ?? 'GET'} ${path} failed: ${resp.status} ${resp.statusText}`)
  }
  return (await resp.json()) as T
}

export function getJson<T>(path: string): Promise<T> {
  return request<T>(path)
}

export function fetchHealth(): Promise<HealthResponse> {
  return getJson<HealthResponse>('/api/health')
}

export function fetchMeta(): Promise<MetaResponse> {
  return getJson<MetaResponse>('/api/meta')
}

// ------------------------------------------------------------- datasets --

export function validateDataset(
  files: File[],
): Promise<DatasetValidationReport> {
  const form = new FormData()
  for (const f of files) form.append('files', f)
  return request<DatasetValidationReport>('/api/datasets/validate', {
    method: 'POST',
    body: form,
  })
}

export function listDatasets(offset = 0, limit = 50): Promise<DatasetListResponse> {
  return getJson<DatasetListResponse>(
    `/api/datasets?offset=${offset}&limit=${Math.min(limit, MAX_PAGE_LIMIT)}`,
  )
}

// ------------------------------------------------------------- analyses --

export function createAnalysis(
  files: File[],
  configJson?: string,
): Promise<AnalysisCreateResponse> {
  const form = new FormData()
  for (const f of files) form.append('files', f)
  if (configJson) form.append('config_json', configJson)
  return request<AnalysisCreateResponse>('/api/analyses', {
    method: 'POST',
    body: form,
  })
}

export function listAnalyses(offset = 0, limit = 50): Promise<AnalysisListResponse> {
  return getJson<AnalysisListResponse>(
    `/api/analyses?offset=${offset}&limit=${Math.min(limit, MAX_PAGE_LIMIT)}`,
  )
}

export function fetchAnalysis(id: string): Promise<AnalysisDetail> {
  return getJson<AnalysisDetail>(`/api/analyses/${encodeURIComponent(id)}`)
}

export function fetchFindings(
  id: string,
  opts: { severity?: string; offset?: number; limit?: number } = {},
): Promise<FindingPage> {
  const params = new URLSearchParams()
  if (opts.severity) params.set('severity', opts.severity)
  params.set('offset', String(opts.offset ?? 0))
  params.set('limit', String(Math.min(opts.limit ?? 50, MAX_PAGE_LIMIT)))
  return getJson<FindingPage>(
    `/api/analyses/${encodeURIComponent(id)}/findings?${params}`,
  )
}

export function fetchPaths(
  id: string,
  opts: { offset?: number; limit?: number } = {},
): Promise<PathPage> {
  const params = new URLSearchParams()
  params.set('offset', String(opts.offset ?? 0))
  params.set('limit', String(Math.min(opts.limit ?? 50, MAX_PAGE_LIMIT)))
  return getJson<PathPage>(
    `/api/analyses/${encodeURIComponent(id)}/paths?${params}`,
  )
}

// Reports are binary downloads; the browser handles saving them.
export function reportUrl(id: string, kind: 'json' | 'html'): string {
  return url(`/api/analyses/${encodeURIComponent(id)}/reports/${kind}`)
}

export function downloadReport(id: string, kind: 'json' | 'html'): void {
  // Navigate via an anchor to trigger a download with the backend's
  // Content-Disposition filename.
  const a = document.createElement('a')
  a.href = reportUrl(id, kind)
  a.rel = 'noopener'
  document.body.appendChild(a)
  a.click()
  a.remove()
}