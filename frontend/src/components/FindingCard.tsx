// Expandable finding card: observed facts vs assumptions vs prerequisites,
// evidence table, affected objects, remediation.
import { useState } from 'react'
import type { Finding } from '../api/models'
import { ConfidenceBadge, ExploitabilityBadge, SeverityBadge } from './badges'

function ListSection({ title, items }: { title: string; items: string[] }) {
  if (items.length === 0) return null
  return (
    <div className="finding-section">
      <h4>{title}</h4>
      <ul>
        {items.map((item, i) => (
          <li key={i}>{item}</li>
        ))}
      </ul>
    </div>
  )
}

export function FindingCard({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false)

  return (
    <article className={`finding sev-border-${finding.severity}`}>
      <button
        type="button"
        className="finding-summary"
        onClick={() => setOpen(!open)}
        aria-expanded={open}
      >
        <SeverityBadge value={finding.severity} />
        <span className="finding-title">{finding.title}</span>
        <span className="finding-ids">
          {finding.rule_id} · {finding.finding_id.split(':')[1] ?? finding.finding_id}
        </span>
      </button>

      {open && (
        <div className="finding-body">
          <p className="finding-description">{finding.description}</p>

          <div className="finding-meta">
            <ConfidenceBadge value={finding.confidence} />
            <ExploitabilityBadge value={finding.exploitability} />
          </div>

          <div className="finding-section">
            <h4>Affected objects</h4>
            <ul className="affected-objects">
              {finding.affected_objects.map((o) => (
                <li key={o.object_id}>
                  <code>{o.object_id}</code> <span className="kind-chip">{o.kind}</span>
                </li>
              ))}
            </ul>
          </div>

          <ListSection title="Observed facts (from the dataset)" items={finding.observed} />
          <ListSection
            title="Potential attack path / interpretation"
            items={finding.assumptions}
          />
          <ListSection title="Prerequisites for impact" items={finding.prerequisites} />

          <div className="finding-section">
            <h4>Security impact</h4>
            <p>{finding.impact}</p>
          </div>

          <div className="finding-section">
            <h4>Remediation</h4>
            <p>{finding.remediation}</p>
          </div>

          <div className="finding-section">
            <h4>Evidence ({finding.evidence.length})</h4>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Source</th>
                    <th>Record</th>
                    <th>Original ID / relationship</th>
                  </tr>
                </thead>
                <tbody>
                  {finding.evidence.map((e, i) => (
                    <tr key={i}>
                      <td>
                        {e.source_name} <span className="kind-chip">{e.source_format}</span>
                      </td>
                      <td>#{e.record_index}</td>
                      <td>
                        <code>{e.relationship ?? e.original_id}</code>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </article>
  )
}