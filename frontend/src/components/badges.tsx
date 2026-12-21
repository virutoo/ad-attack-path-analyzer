// Severity / confidence / exploitability badges, styled per value.
import type { Confidence, Exploitability, Severity } from '../api/models'

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
}

export function SeverityBadge({ value }: { value: Severity }) {
  return (
    <span className={`badge sev-${value}`}>
      {SEVERITY_LABEL[value]}
      <span className="visually-hidden"> severity</span>
    </span>
  )
}

export function ConfidenceBadge({ value }: { value: Confidence }) {
  return <span className="badge badge-neutral">{value}</span>
}

export function ExploitabilityBadge({ value }: { value: Exploitability }) {
  return <span className="badge badge-neutral">{value}</span>
}