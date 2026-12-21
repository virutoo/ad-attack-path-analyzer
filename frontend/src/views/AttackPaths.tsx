// Attack paths: graph rendering (React Flow) + evidence inspector +
// accessible textual path listing.
//
// Graph semantics: each stored path is a directed node chain; nodes are
// styled by object kind (user/group/computer/domain); high-value
// (privileged-group targets) get a distinct accent. Edge labels are the
// modeled relationship types. Selecting a node/edge shows its evidence
// records. Nothing here is invented: nodes/edges come from the backend
// path objects only.
import { useEffect, useMemo, useState } from 'react'
import {
  Background,
  Controls,
  Handle,
  type Edge,
  type Node,
  NodeTypes,
  Position,
  ReactFlow,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { fetchPaths, fetchAnalysis } from '../api/client'
import type { AttackPath, PathEvidence } from '../api/models'
import { useLoad } from '../api/useAnalysis'
import { AnalysisPicker, useAutoSelect } from '../components/AnalysisPicker'
import { Empty, ErrorState, Loading } from '../components/states'

const PAGE_SIZE = 50

type NodeKind = 'user' | 'group' | 'computer' | 'domain' | 'unknown'

function kindOf(nodeId: string): NodeKind {
  const prefix = nodeId.split(':', 1)[0]
  switch (prefix) {
    case 'user':
      return 'user'
    case 'group':
      return 'group'
    case 'computer':
      return 'computer'
    case 'domain':
      return 'domain'
    default:
      return 'unknown'
  }
}

function displayName(nodeId: string): string {
  const idx = nodeId.indexOf(':')
  return idx === -1 ? nodeId : nodeId.slice(idx + 1)
}

function EvidencePanel({ evidence, title }: { evidence: PathEvidence[]; title: string }) {
  if (evidence.length === 0) return <Empty>No evidence records for this selection.</Empty>
  return (
    <div className="evidence-panel">
      <h4>{title}</h4>
      <ul>
        {evidence.map((e, i) => (
          <li key={i}>
            <code>{e.relationship}</code>
            <span className="muted">
              {' '}
              — {e.source_name} record #{e.record_index} ({e.source_format})
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}

export function AttackPaths() {
  const [selected, setSelected] = useState<string | null>(null)
  useAutoSelect(selected, setSelected)
  const [offset, setOffset] = useState(0)
  const [pathIndex, setPathIndex] = useState(0)
  const [selection, setSelection] = useState<
    | { type: 'node'; id: string }
    | { type: 'edge'; id: string; evidence: PathEvidence[] }
    | null
  >(null)
  useEffect(() => {
    setOffset(0)
    setPathIndex(0)
    setSelection(null)
  }, [selected])
  const state = useLoad(
    () => (selected ? fetchPaths(selected, { offset, limit: PAGE_SIZE }) : Promise.resolve(null)),
    [selected, offset],
  )
  const detail = useLoad(
    () => (selected ? fetchAnalysis(selected) : Promise.resolve(null)),
    [selected],
  )

  const paths: AttackPath[] = state.kind === 'ok' && state.data ? state.data.items : []
  const activePath = paths[pathIndex] ?? null

  const { nodes, edges } = useMemo(() => {
    if (!activePath) return { nodes: [] as Node[], edges: [] as Edge[] }
    const highValue = new Set<string>()
    // The path target is by definition the high-value asset.
    highValue.add(activePath.target_id)
    const ns: Node[] = activePath.node_ids.map((id, i) => ({
      id,
      position: { x: i * 220, y: 0 },
      data: {
        label: displayName(id),
        kind: kindOf(id),
        highValue: highValue.has(id),
      },
      type: 'adNode',
    }))
    const es: Edge[] = activePath.node_ids.slice(0, -1).map((src, i) => {
      const dst = activePath.node_ids[i + 1]
      const ev = activePath.evidence[i]
      const id = `e${i}`
      return {
        id,
        source: src,
        target: dst,
        label: activePath.edge_types[i],
        animated: false,
        data: { evidence: ev ? [ev] : [] },
      }
    })
    return { nodes: ns, edges: es }
  }, [activePath])

  if (!selected) {
    return (
      <section>
        <h2>Attack paths</h2>
        <AnalysisPicker selected={selected} onSelect={setSelected} />
        {state.kind === 'loading' && <Loading />}
        {state.kind === 'error' && <ErrorState message={state.message} />}
      </section>
    )
  }

  return (
    <section aria-labelledby="paths-h">
      <h2 id="paths-h">Attack paths</h2>
      <AnalysisPicker selected={selected} onSelect={setSelected} />

      {state.kind === 'loading' && <Loading label="Loading paths…" />}
      {state.kind === 'error' && <ErrorState message={state.message} />}

      {state.kind === 'ok' && paths.length === 0 && (
        <Empty>
          No modeled paths to privileged groups for this analysis. That is a clean
          result, not an error.
        </Empty>
      )}

      {state.kind === 'ok' && paths.length > 0 && (
        <>
          <p className="muted">
            Showing {offset + 1}–{offset + paths.length} of {state.data!.total} paths.
            Select a path, then a node or edge, to inspect its evidence.
          </p>

          <div className="path-picker" role="tablist" aria-label="Paths">
            {paths.map((p, i) => (
              <button
                key={`${p.source_id}->${p.target_id}`}
                type="button"
                role="tab"
                aria-selected={i === pathIndex}
                className={i === pathIndex ? 'active' : ''}
                onClick={() => {
                  setPathIndex(i)
                  setSelection(null)
                }}
              >
                {displayName(p.source_id)} → {displayName(p.target_id)} ({p.hops} hop
                {p.hops === 1 ? '' : 's'})
              </button>
            ))}
          </div>
          <div className="btn-row" aria-label="Attack path pages">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => {
                setOffset(Math.max(0, offset - PAGE_SIZE))
                setPathIndex(0)
                setSelection(null)
              }}
            >
              Previous paths
            </button>
            <button
              type="button"
              disabled={offset + paths.length >= state.data!.total}
              onClick={() => {
                setOffset(offset + PAGE_SIZE)
                setPathIndex(0)
                setSelection(null)
              }}
            >
              Next paths
            </button>
          </div>

          <div className="graph-layout">
            <div className="graph-canvas" data-testid="graph-canvas">
              <ReactFlow
                nodes={nodes}
                edges={edges}
                nodeTypes={AD_NODE_TYPES}
                onNodeClick={(_e, node) =>
                  setSelection({ type: 'node', id: node.id })
                }
                onEdgeClick={(_e, edge) =>
                  setSelection({
                    type: 'edge',
                    id: edge.id,
                    evidence: (edge.data?.evidence as PathEvidence[] | undefined) ?? [],
                  })
                }
                fitView
                proOptions={{ hideAttribution: true }}
                nodesDraggable={false}
                edgesFocusable
              >
                <Background />
                <Controls showInteractive={false} />
              </ReactFlow>
              <div className="graph-legend" aria-hidden="true">
                <span className="legend-chip legend-user">user</span>
                <span className="legend-chip legend-group">group</span>
                <span className="legend-chip legend-computer">computer</span>
                <span className="legend-chip legend-domain">domain</span>
                <span className="legend-chip legend-high">high-value</span>
              </div>
            </div>

            <aside className="graph-inspector">
              <h3>Inspector</h3>
              {selection === null && <Empty>Select a node or edge in the graph.</Empty>}
              {selection?.type === 'node' && (
                <>
                  <p>
                    <code>{selection.id}</code>{' '}
                    <span className="kind-chip">{kindOf(selection.id)}</span>
                  </p>
                  {(() => {
                    const ev = activePath?.evidence.filter(
                      (e) => e.relationship.startsWith(selection.id) ||
                             e.relationship.includes(` ${selection.id} `) ||
                             e.relationship.endsWith(selection.id),
                    ) ?? []
                    return <EvidencePanel evidence={ev} title="Edges touching this node" />
                  })()}
                </>
              )}
              {selection?.type === 'edge' && (
                <EvidencePanel evidence={selection.evidence} title="Edge evidence" />
              )}
            </aside>
          </div>

          <h3>Path details (textual, for accessibility)</h3>
          {activePath && (
            <div className="path-textual">
              <ol>
                {activePath.node_ids.map((id, i) => (
                  <li key={id}>
                    <code>{id}</code>
                    <span className="kind-chip">{kindOf(id)}</span>
                    {i < activePath.edge_types.length && (
                      <span className="edge-arrow">
                        {' '}
                        —[{activePath.edge_types[i]}]→{' '}
                      </span>
                    )}
                  </li>
                ))}
              </ol>
              <p className="muted">
                {activePath.hops} hop(s). Each edge cites the dataset record it was
                built from; a modeled path is a chain of facts, not a demonstrated
                compromise.
              </p>
            </div>
          )}

          {detail.kind === 'ok' && detail.data && detail.data.warnings.length > 0 && (
            <div className="warnings" role="status">
              <h3>Import warnings</h3>
              <ul>
                {detail.data.warnings.map((w, i) => (
                  <li key={i}>
                    <code>{w.code}</code> {w.message}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </section>
  )
}

// Custom node rendering: shape/color per kind, badge for high-value.
function AdNode({ data }: { data: { label: string; kind: NodeKind; highValue?: boolean } }) {
  return (
    <div className={`ad-node kind-${data.kind}${data.highValue ? ' high-value' : ''}`}>
      <Handle type="target" position={Position.Left} isConnectable={false} style={{ visibility: 'hidden' }} />
      {data.highValue && (
        <span className="hv-star" title="High-value asset" aria-hidden="true">
          ★
        </span>
      )}
      <span className="ad-node-kind">{data.kind}</span>
      <span className="ad-node-label">{data.label}</span>
      <Handle type="source" position={Position.Right} isConnectable={false} style={{ visibility: 'hidden' }} />
    </div>
  )
}

const AD_NODE_TYPES: NodeTypes = { adNode: AdNode }
