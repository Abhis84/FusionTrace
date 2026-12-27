import { Fragment, useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, GitMerge, Play, FlaskConical } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { request, type CaseListItem } from '../api'
import { Badge, Button, Card, ErrorState, LoadingState, PageHeading } from '../components/ui'

type CorrelationLink = {
  id: string; source_artifact_id: string; target_artifact_id: string;
  source_evidence_id: string; target_evidence_id: string;
  relationship_type: string; strength_category: string; confidence_score: number;
  matching_attributes: string[];
  supporting_evidence: { source_ref: string; target_ref: string; source_type: string; target_type: string };
  explanation: string; limitations: string; method: string
}
type ReconStage = {
  order: number; stage: string; label: string; status: 'observed' | 'missing';
  artifact_count: number; correlated_count: number; gap_note: string | null;
  evidence: { artifact_id: string; evidence_id: string; artifact_type: string; summary: string; timestamp: string | null; correlated: boolean }[];
}
type Reconstruction = { stages_observed: number; stages_total: number; completeness_ratio: number; stages: ReconStage[]; disclaimer: string }
type Benchmark = {
  scenario: string; artifact_count: number; ground_truth_pairs: number; note: string;
  results: {
    mode: string; label: string; precision: number; recall: number; f1_score: number;
    false_relationship_rate: number; tp: number; fp: number; fn: number; tn: number;
    total_links_emitted: number; timeline_ordering_accurate: boolean; processing_time_ms: number;
  }[];
}

const STRENGTH_TONE: Record<string, 'green' | 'cyan' | 'amber' | 'default'> = {
  direct_match: 'green',
  strong_correlation: 'cyan',
  weak_correlation: 'amber',
  unverified_hypothesis: 'default',
}

export function CorrelationPage() {
  const client = useQueryClient()
  const [caseId, setCaseId] = useState('')
  const [strength, setStrength] = useState('')
  const [mode, setMode] = useState<'multi_signal' | 'rule_based'>('multi_signal')
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')

  const cases = useQuery({ queryKey: ['cases', 'corr-picker'], queryFn: () => request<CaseListItem[]>('/cases') })
  const links = useQuery({
    queryKey: ['correlation-links', caseId, strength],
    queryFn: () => request<CorrelationLink[]>(`/correlation/cases/${caseId}/links${strength ? `?strength=${strength}` : ''}`),
    enabled: Boolean(caseId),
  })
  const recon = useQuery({
    queryKey: ['correlation-recon', caseId],
    queryFn: () => request<Reconstruction>(`/correlation/cases/${caseId}/reconstruction`),
    enabled: Boolean(caseId),
  })
  const evalQuery = useQuery({ queryKey: ['correlation-eval'], queryFn: () => request<Benchmark>('/correlation/evaluation') })

  const run = useMutation({
    mutationFn: () => request<{ links_created: number; artifacts_analyzed: number }>(`/correlation/cases/${caseId}/run?mode=${mode}`, { method: 'POST' }),
    onSuccess: (res) => {
      setErr('')
      setMsg(`Analyzed ${res.artifacts_analyzed} artifacts and produced ${res.links_created} traceable relationship(s).`)
      void client.invalidateQueries({ queryKey: ['correlation-links', caseId] })
      void client.invalidateQueries({ queryKey: ['correlation-recon', caseId] })
      void client.invalidateQueries({ queryKey: ['correlation-graph', caseId] })
      void client.invalidateQueries({ queryKey: ['dashboard'] })
    },
    onError: (error: Error) => setErr(error.message),
  })

  const chartData = (evalQuery.data?.results ?? []).map((r) => ({
    name: r.mode === 'independent' ? 'Independent' : r.mode === 'rule_based' ? 'Rule-Based' : 'Multi-Signal',
    Precision: Number((r.precision * 100).toFixed(1)),
    Recall: Number((r.recall * 100).toFixed(1)),
    F1: Number((r.f1_score * 100).toFixed(1)),
  }))

  return <div className="space-y-5">
    <PageHeading
      eyebrow="RESEARCH ENGINE"
      title="Evidence Correlation & Reconstruction"
      description="Multi-signal cross-source correlation, incident sequence reconstruction, and controlled ground-truth evaluation."
      action={<div className="flex gap-2">
        <Link className="button-link button-outline" to="/graph">Open Evidence Graph</Link>
        <Link className="button-link button-outline" to="/timeline">Open Timeline</Link>
      </div>}
    />

    <Card className="p-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <label className="evidence-case-select flex-1">
          Investigation case
          <select value={caseId} onChange={(e) => setCaseId(e.target.value)} aria-label="Select case for correlation">
            <option value="">Select a case…</option>
            {cases.data?.map((c) => <option key={c.id} value={c.id}>{c.case_number} · {c.title}</option>)}
          </select>
        </label>
        <label className="evidence-case-select">
          Method
          <select value={mode} onChange={(e) => setMode(e.target.value as 'multi_signal' | 'rule_based')}>
            <option value="multi_signal">Multi-signal (FusionTrace)</option>
            <option value="rule_based">Rule-based (hash + IP)</option>
          </select>
        </label>
        <Button disabled={!caseId || run.isPending} onClick={() => run.mutate()}><Play size={14} />{run.isPending ? 'Correlating…' : 'Run Correlation'}</Button>
      </div>
      {msg && <div className="evidence-message mt-3" role="status">{msg}</div>}
      {err && <div className="inline-error mt-3" role="alert">{err}</div>}
    </Card>

    {caseId && recon.data && (
      <Card className="p-4 space-y-3">
        <div className="flex items-center justify-between">
          <div className="section-kicker flex items-center gap-1.5"><GitMerge size={13} /> INCIDENT RECONSTRUCTION ({recon.data.stages_observed}/{recon.data.stages_total} STAGES OBSERVED)</div>
          <Badge tone={recon.data.completeness_ratio >= 0.8 ? 'green' : 'amber'}>{Math.round(recon.data.completeness_ratio * 100)}% observed</Badge>
        </div>
        <div className="grid gap-2 md:grid-cols-5">
          {recon.data.stages.map((s) => (
            <div key={s.stage} className={`rounded-md border p-3 text-xs ${s.status === 'observed' ? 'border-cyan-500/40 bg-slate-900/70' : 'border-slate-700/60 bg-slate-950/50 opacity-80'}`}>
              <div className="flex items-center justify-between">
                <span className="font-mono text-[10px] text-slate-400">STAGE {s.order}</span>
                {s.status === 'observed' ? <CheckCircle2 size={14} className="text-emerald-400" /> : <AlertTriangle size={14} className="text-amber-400" />}
              </div>
              <div className="mt-1 font-semibold text-slate-100">{s.label}</div>
              {s.status === 'observed' ? (
                <div className="mt-1 text-slate-300">{s.artifact_count} artifact(s) · {s.correlated_count} correlated</div>
              ) : (
                <div className="mt-1 text-amber-300/90">Missing (not invented)</div>
              )}
            </div>
          ))}
        </div>
        <p className="text-xs text-slate-400">{recon.data.disclaimer}</p>
      </Card>
    )}

    {caseId && (
      <Card className="evidence-inventory">
        <div className="evidence-list-tools">
          <div className="section-kicker">TRACEABLE CORRELATION LINKS</div>
          <select value={strength} onChange={(e) => setStrength(e.target.value)} aria-label="Filter by strength category">
            <option value="">All strengths</option>
            <option value="direct_match">Direct match</option>
            <option value="strong_correlation">Strong correlation</option>
            <option value="weak_correlation">Weak correlation</option>
            <option value="unverified_hypothesis">Unverified hypothesis</option>
          </select>
        </div>
        {links.isLoading ? <LoadingState label="Loading correlation links" /> : links.error ? <ErrorState message={links.error.message} /> : links.data?.length ? (
          <div className="table-scroll">
            <table className="data-table">
              <thead><tr><th /><th>TYPE</th><th>STRENGTH</th><th>CONFIDENCE</th><th>SOURCES</th><th>MATCHED SIGNALS</th></tr></thead>
              <tbody>
                {links.data.map((lnk) => {
                  const open = expandedId === lnk.id
                  return <Fragment key={lnk.id}>
                    <tr className="cursor-pointer" onClick={() => setExpandedId(open ? null : lnk.id)}>
                      <td>{open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</td>
                      <td>{lnk.relationship_type.replaceAll('_', ' ')}</td>
                      <td><Badge tone={STRENGTH_TONE[lnk.strength_category] ?? 'default'}>{lnk.strength_category.replaceAll('_', ' ')}</Badge></td>
                      <td className="mono-label">{lnk.confidence_score.toFixed(3)}</td>
                      <td>{lnk.supporting_evidence.source_type} ↔ {lnk.supporting_evidence.target_type}</td>
                      <td className="mono-label max-w-[260px] truncate">{lnk.matching_attributes.join(', ')}</td>
                    </tr>
                    {open && (
                      <tr>
                        <td colSpan={6} className="bg-slate-950/60 p-3 text-xs space-y-1.5">
                          <div className="text-slate-200"><strong>Explanation:</strong> {lnk.explanation}</div>
                          <div className="text-amber-300/90"><strong>Limitations:</strong> {lnk.limitations}</div>
                          <div className="text-slate-400">
                            Source: <Link className="underline" to={`/evidence/${lnk.source_evidence_id}`}>{lnk.supporting_evidence.source_ref}</Link> ·
                            Target: <Link className="underline" to={`/evidence/${lnk.target_evidence_id}`}>{lnk.supporting_evidence.target_ref}</Link>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                })}
              </tbody>
            </table>
          </div>
        ) : <div className="empty-panel"><strong>No correlation links yet</strong><span>Click "Run Correlation" after analyzing evidence in Phase 3 engines.</span></div>}
      </Card>
    )}

    <Card className="p-4 space-y-3">
      <div className="section-kicker flex items-center gap-1.5"><FlaskConical size={13} /> CONTROLLED GROUND-TRUTH RESEARCH BENCHMARK (LIVE)</div>
      {evalQuery.isLoading ? <LoadingState label="Running correlation benchmark" /> : evalQuery.data ? (
        <>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2d3d" />
                <XAxis dataKey="name" tick={{ fill: '#cbd5e1', fontSize: 12 }} />
                <YAxis domain={[0, 100]} tick={{ fill: '#94a3b8', fontSize: 11 }} unit="%" />
                <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155', color: '#e2e8f0' }} />
                <Legend />
                <Bar dataKey="Precision" fill="#38bdf8" radius={[3, 3, 0, 0]} />
                <Bar dataKey="Recall" fill="#a78bfa" radius={[3, 3, 0, 0]} />
                <Bar dataKey="F1" fill="#3dd1d2" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="table-scroll">
            <table className="data-table">
              <thead><tr><th>APPROACH</th><th>PRECISION</th><th>RECALL</th><th>F1</th><th>FALSE REL. RATE</th><th>TP/FP/FN</th><th>ORDER OK</th><th>TIME (MS)</th></tr></thead>
              <tbody>
                {evalQuery.data.results.map((r) => (
                  <tr key={r.mode}>
                    <td><strong>{r.label}</strong></td>
                    <td>{(r.precision * 100).toFixed(1)}%</td>
                    <td>{(r.recall * 100).toFixed(1)}%</td>
                    <td>{(r.f1_score * 100).toFixed(1)}%</td>
                    <td>{(r.false_relationship_rate * 100).toFixed(2)}%</td>
                    <td className="mono-label">{r.tp}/{r.fp}/{r.fn}</td>
                    <td>{r.timeline_ordering_accurate ? 'Yes' : 'No'}</td>
                    <td className="mono-label">{r.processing_time_ms}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="text-xs text-slate-400">{evalQuery.data.note}</p>
        </>
      ) : null}
    </Card>
  </div>
}
