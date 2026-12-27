import { useCallback, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ReactFlow, Background, Controls, MiniMap, type Edge, type Node } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Box, Database, Network } from 'lucide-react'
import { request, type CaseListItem } from '../api'
import { EvidenceGraph3D, type Graph3DEdge, type Graph3DNode } from '../components/ForensicScene3D'
import { Badge, Button, Card, PageHeading } from '../components/ui'

type GraphResponse = {
  graph_backend: string; networkx_installed: boolean;
  node_count: number; edge_count: number; component_count: number;
  top_hubs: { node_id: string; label: string; degree: number; source_type: string }[];
  nodes: Node[]; edges: Edge[];
}

export function EvidenceGraphPage() {
  const [caseId, setCaseId] = useState('')
  const [strength, setStrength] = useState('')
  const [viewMode, setViewMode] = useState<'2d' | '3d'>('2d')
  const [selectedNode, setSelectedNode] = useState<Node | null>(null)
  const [selectedEdge, setSelectedEdge] = useState<Edge | null>(null)

  const cases = useQuery({ queryKey: ['cases', 'graph-picker'], queryFn: () => request<CaseListItem[]>('/cases') })
  const graph = useQuery({
    queryKey: ['correlation-graph', caseId, strength],
    queryFn: () => request<GraphResponse>(`/correlation/cases/${caseId}/graph${strength ? `?strength=${strength}` : ''}`),
    enabled: Boolean(caseId),
  })

  const nodes: Node[] = useMemo(
    () =>
      (graph.data?.nodes ?? []).map((n) => ({
        ...n,
        style: {
          background: '#0f172a',
          color: '#e2e8f0',
          border: `2px solid ${String((n.data as Record<string, unknown>).color ?? '#38bdf8')}`,
          borderRadius: 8,
          fontSize: 11,
          padding: 8,
          width: 210,
        },
      })),
    [graph.data],
  )
  const edges: Edge[] = useMemo(() => graph.data?.edges ?? [], [graph.data])
  const nodes3d: Graph3DNode[] = useMemo(
    () =>
      (graph.data?.nodes ?? []).map((n) => {
        const d = n.data as Record<string, unknown>
        return {
          id: n.id,
          label: String(d.label ?? n.id),
          color: String(d.color ?? '#38bdf8'),
          degree: Number(d.degree ?? 1),
          source_type: String(d.source_type ?? 'disk'),
          artifact_type: String(d.artifact_type ?? ''),
          evidence_id: String(d.evidence_id ?? ''),
          source_reference: String(d.source_reference ?? ''),
          timestamp: d.timestamp ? String(d.timestamp) : null,
        }
      }),
    [graph.data],
  )
  const edges3d: Graph3DEdge[] = useMemo(
    () =>
      edges.map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        confidence_score: Number((e.data as Record<string, unknown> | undefined)?.confidence_score ?? 0.5),
      })),
    [edges],
  )
  const select3dNode = useCallback(
    (nodeId: string) => {
      const match = nodes.find((n) => n.id === nodeId) ?? null
      setSelectedNode(match)
      setSelectedEdge(null)
    },
    [nodes],
  )

  return <div className="space-y-4">
    <PageHeading
      eyebrow="RECONSTRUCTION"
      title="Evidence Graph"
      description="Interactive 2D (React Flow) and 3D (Three.js) relationship graph derived strictly from verified cross-source correlation links."
      action={<div className="flex items-center gap-2">
        <Button variant={viewMode === '2d' ? 'primary' : 'secondary'} onClick={() => setViewMode('2d')}><Network size={14} /> 2D Graph</Button>
        <Button variant={viewMode === '3d' ? 'primary' : 'secondary'} onClick={() => setViewMode('3d')}><Box size={14} /> 3D Three.js</Button>
        {graph.data && <Badge tone="cyan">{graph.data.node_count} nodes · {graph.data.edge_count} edges · {graph.data.component_count} component(s)</Badge>}
      </div>}
    />

    <Card className="p-4">
      <div className="flex flex-wrap items-end gap-3">
        <label className="evidence-case-select min-w-[260px] flex-1">
          Investigation case
          <select value={caseId} onChange={(e) => { setCaseId(e.target.value); setSelectedNode(null); setSelectedEdge(null) }} aria-label="Select case for evidence graph">
            <option value="">Select a case…</option>
            {cases.data?.map((c) => <option key={c.id} value={c.id}>{c.case_number} · {c.title}</option>)}
          </select>
        </label>
        <label className="evidence-case-select">
          Edge strength
          <select value={strength} onChange={(e) => setStrength(e.target.value)}>
            <option value="">All strengths</option>
            <option value="direct_match">Direct match</option>
            <option value="strong_correlation">Strong correlation</option>
            <option value="weak_correlation">Weak correlation</option>
            <option value="unverified_hypothesis">Unverified hypothesis</option>
          </select>
        </label>
        <Link className="button-link button-outline" to="/correlation">Run Correlation</Link>
      </div>
    </Card>

    <div className="grid gap-4 lg:grid-cols-4">
      <Card className="graph-card lg:col-span-3">
        {nodes.length === 0 && (
          <div className="graph-honest-empty">
            <div>
              <div className="empty-icon"><Database size={19} /></div>
              <strong>{caseId ? 'No correlated graph nodes yet' : 'Select a case to view its evidence graph'}</strong>
              <span>{caseId ? 'Run Phase 3 forensic engines and Phase 5 correlation for this case first.' : 'Graph edges are created only from verified artifact relationships.'}</span>
            </div>
          </div>
        )}
        {viewMode === '3d' && nodes3d.length > 0 ? (
          <EvidenceGraph3D nodes={nodes3d} edges={edges3d} onSelectNode={select3dNode} />
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            fitView
            onNodeClick={(_, node) => { setSelectedNode(node); setSelectedEdge(null) }}
            onEdgeClick={(_, edge) => { setSelectedEdge(edge); setSelectedNode(null) }}
            proOptions={{ hideAttribution: true }}
          >
            <Background color="#253544" gap={24} size={1} />
            <Controls showInteractive={false} />
            <MiniMap pannable zoomable nodeColor="#2ab9c4" maskColor="rgba(10,17,25,.7)" />
          </ReactFlow>
        )}
      </Card>

      <Card className="p-4 space-y-3 text-xs">
        <div className="section-kicker">CORRELATION DETAILS</div>
        {selectedNode ? (
          <div className="space-y-1.5">
            <div className="font-semibold text-sm text-slate-100">{String(selectedNode.data.label)}</div>
            <div>Source: <Badge>{String(selectedNode.data.source_type)}</Badge></div>
            <div>Type: {String(selectedNode.data.artifact_type)}</div>
            <div>Degree: {String(selectedNode.data.degree)}</div>
            {Boolean(selectedNode.data.timestamp) && <div>UTC: {String(selectedNode.data.timestamp)}</div>}
            <div className="text-slate-400 break-all">Ref: {String(selectedNode.data.source_reference)}</div>
            <Link className="underline text-cyan-300" to={`/evidence/${String(selectedNode.data.evidence_id)}`}>Inspect source evidence →</Link>
          </div>
        ) : selectedEdge ? (
          <div className="space-y-1.5">
            <div className="font-semibold text-sm text-slate-100">{String(selectedEdge.data?.relationship_type ?? '').replaceAll('_', ' ')}</div>
            <div>Strength: <Badge tone="cyan">{String(selectedEdge.data?.strength_category ?? '').replaceAll('_', ' ')}</Badge></div>
            <div>Confidence: <strong>{Number(selectedEdge.data?.confidence_score ?? 0).toFixed(3)}</strong></div>
            <div className="text-slate-200">{String(selectedEdge.data?.explanation ?? '')}</div>
            <div className="text-amber-300/90">{String(selectedEdge.data?.limitations ?? '')}</div>
          </div>
        ) : (
          <div className="text-slate-400">Click any node or edge to inspect its supporting artifact, confidence score, explanation, and limitations.</div>
        )}
        {graph.data && graph.data.top_hubs.length > 0 && (
          <div className="border-t border-slate-700/70 pt-3 space-y-1">
            <div className="section-kicker">TOP HUBS</div>
            {graph.data.top_hubs.slice(0, 5).map((h) => (
              <div key={h.node_id} className="flex justify-between gap-2 text-slate-300">
                <span className="truncate">{h.label}</span>
                <span className="mono-label">{h.degree}</span>
              </div>
            ))}
          </div>
        )}
        {graph.data && <div className="border-t border-slate-700/70 pt-2 text-[11px] text-slate-500">Backend: {graph.data.graph_backend}</div>}
      </Card>
    </div>
  </div>
}
