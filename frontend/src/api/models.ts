// Frontend types mirroring the backend API schemas (docs/api.md).
// Kept in sync by hand against src/ad_attack_path_analyzer/api/schemas.py
// and the OpenAPI schema at /openapi.json.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type Confidence = 'confirmed' | 'probable' | 'speculative'
export type Exploitability = 'direct' | 'reachable' | 'chained' | 'unknown'

export interface AffectedObject {
  object_id: string
  name: string
  kind: string
}

export interface EvidenceRef {
  source_name: string
  source_format: string
  record_index: number
  original_id: string
  object_id?: string | null
  relationship?: string | null
}

export interface Finding {
  finding_id: string
  rule_id: string
  title: string
  description: string
  severity: Severity
  confidence: Confidence
  exploitability: Exploitability
  affected_objects: AffectedObject[]
  evidence: EvidenceRef[]
  observed: string[]
  assumptions: string[]
  prerequisites: string[]
  impact: string
  remediation: string
}

export interface AttackPath {
  source_id: string
  target_id: string
  hops: number
  edge_types: string[]
  node_ids: string[]
  evidence: PathEvidence[]
}

export interface PathEvidence {
  source_name: string
  source_format: string
  record_index: number
  original_id: string
  relationship: string
}

export interface InventorySummary {
  domains: number
  users: number
  groups: number
  computers: number
  relationships: number
  relationships_by_type: Record<string, number>
  source_files: string[]
  source_format: string | null
  total_objects?: number
}

export interface AnalysisConfig {
  privileged_group_patterns: string[]
  max_group_members_flagged: number
  max_paths_per_source: number
  max_hops: number
  disabled_rules: string[]
}

export interface AnalysisCreateResponse {
  analysis_id: string
  created_at: string
  findings_count: number
  paths_count: number
  errors: IngestIssue[]
  warnings: IngestIssue[]
}

export interface AnalysisInfo {
  analysis_id: string
  created_at?: string | null
  findings_count: number
  paths_count: number
  summary?: Record<string, unknown> | null
}

export interface AnalysisListResponse {
  items: AnalysisInfo[]
  total: number
}

export interface AnalysisDetail {
  analysis_id: string
  created_at?: string | null
  config?: Record<string, unknown>
  summary?: InventorySummary | null
  findings: Finding[]
  paths: AttackPath[]
  warnings: IngestIssue[]
}

export interface FindingPage {
  analysis_id: string
  total: number
  offset: number
  limit: number
  items: Finding[]
}

export interface PathPage {
  analysis_id: string
  total: number
  offset: number
  limit: number
  items: AttackPath[]
}

export interface IngestIssue {
  code: string
  severity: 'error' | 'warning'
  message: string
  source_name?: string | null
  record_index?: number | null
  object_id?: string | null
  field?: string | null
}

export interface DatasetValidationReport {
  valid: boolean
  summary: InventorySummary | null
  errors: IngestIssue[]
  warnings: IngestIssue[]
}

export interface DatasetInfo {
  analysis_id: string
  created_at?: string | null
  source_files: string[]
  source_format?: string | null
  summary?: InventorySummary | null
}

export interface DatasetListResponse {
  items: DatasetInfo[]
  total: number
}

export interface HealthResponse {
  status: string
  version: string
  timestamp: string
}

export interface MetaResponse {
  name: string
  version: string
  capabilities: string[]
}