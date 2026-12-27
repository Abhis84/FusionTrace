import { Fragment, useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, AlertTriangle, BrainCircuit, CheckCircle2, ChevronDown, ChevronRight, Layers, Play, ShieldAlert, Sparkles } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { request, type CaseListItem } from '../api'
import { Badge, Button, Card, ErrorState, LoadingState, PageHeading } from '../components/ui'
import { formatDateTime } from '../components/utils'

type MLModel = {
  id: string; name: string; model_type: 'isolation_forest' | 'random_forest' | 'xgboost';
  version: string; backend: string; dataset_name: string; dataset_version: string;
  hyperparameters: Record<string, unknown>; preprocessing_state: Record<string, unknown>;
  metrics: {
    accuracy: number; precision: number; recall: number; f1_score: number;
    false_positive_rate: number; validation_strategy: string;
    confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
    support: number; threshold?: number;
  };
  feature_importances: Record<string, number>;
  status: 'active' | 'archived';
  created_at: string
}
type MLPrediction = {
  id: string; case_id: string | null; evidence_id: string | null; artifact_id: string | null;
  model_id: string; model_name: string; model_version: string; prediction_label: string;
  model_score: number; risk_score: number; risk_category: 'Informational' | 'Low' | 'Medium' | 'High' | 'Critical';
  input_features: Record<string, number>;
  feature_contributions: { feature: string; value: number; contribution: number; description: string }[];
  explanation_method: string; explanation: string; source_reference: string; created_at: string
}
type MLStatus = {
  available_backends: Record<string, string>;
  explainability_backend: string;
  persistence_backend: string;
  optional_packages: Record<string, boolean>;
  datasets: { name: string; bundled: boolean; version: string; source: string; license: string; limitations: string }[];
  score_disclaimer: string;
  active_models: MLModel[];
}

const RISK_COLORS: Record<string, string> = {
  Informational: '#64748b',
  Low: '#38bdf8',
  Medium: '#eab308',
  High: '#f97316',
  Critical: '#ef4444',
}

export function IntelligencePage() {
  const client = useQueryClient()
  const [caseId, setCaseId] = useState('')
  const [riskFilter, setRiskFilter] = useState('')
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [actionMsg, setActionMsg] = useState('')
  const [actionErr, setActionErr] = useState('')

  const status = useQuery({ queryKey: ['ml-status'], queryFn: () => request<MLStatus>('/ml/status') })
  const models = useQuery({ queryKey: ['ml-models'], queryFn: () => request<MLModel[]>('/ml/models') })
  const cases = useQuery({ queryKey: ['cases', 'ml-picker'], queryFn: () => request<CaseListItem[]>('/cases') })
  const predParams = new URLSearchParams({
    ...(caseId ? { case_id: caseId } : {}),
    ...(riskFilter ? { risk_category: riskFilter } : {}),
  })
  const predictions = useQuery({ queryKey: ['ml-predictions', caseId, riskFilter], queryFn: () => request<MLPrediction[]>(`/ml/predictions?${predParams}`) })

  const train = useMutation({
    mutationFn: (modelType: 'isolation_forest' | 'random_forest') =>
      request<MLModel>('/ml/models/train', { method: 'POST', body: JSON.stringify({ model_type: modelType, dataset_name: 'synthetic_forensics_v1', n_samples: 600, seed: 42 }) }),
    onSuccess: (m) => {
      setActionErr('')
      setActionMsg(`Trained ${m.name} ${m.version} (${m.backend}) — F1 ${m.metrics.f1_score.toFixed(3)}, FPR ${m.metrics.false_positive_rate.toFixed(3)}.`)
      void client.invalidateQueries({ queryKey: ['ml-models'] })
      void client.invalidateQueries({ queryKey: ['ml-status'] })
    },
    onError: (err: Error) => setActionErr(err.message),
  })

  const activate = useMutation({
    mutationFn: (modelId: string) => request<MLModel>(`/ml/models/${modelId}/activate`, { method: 'POST' }),
    onSuccess: (m) => {
      setActionErr('')
      setActionMsg(`Activated ${m.name} ${m.version}.`)
      void client.invalidateQueries({ queryKey: ['ml-models'] })
      void client.invalidateQueries({ queryKey: ['ml-status'] })
    },
    onError: (err: Error) => setActionErr(err.message),
  })

  const scoreCase = useMutation({
    mutationFn: () => request<{ artifacts_scored: number; predictions_created: number; models_used: string[] }>(`/ml/predict/case/${caseId}`, { method: 'POST' }),
    onSuccess: (res) => {
      setActionErr('')
      setActionMsg(`Scored ${res.artifacts_scored} artifacts (${res.predictions_created} predictions) using ${res.models_used.join(', ')}.`)
      void client.invalidateQueries({ queryKey: ['ml-predictions'] })
    },
    onError: (err: Error) => setActionErr(err.message),
  })

  if (status.isLoading || models.isLoading) return <LoadingState label="Loading AI/ML intelligence status" />
  if (status.error || models.error) return <ErrorState message={(status.error ?? models.error)?.message ?? 'AI/ML status unavailable'} />

  const st = status.data!
  const allModels = models.data ?? []
  const activeModels = allModels.filter((m) => m.status === 'active')
  const primarySupervised = activeModels.find((m) => m.model_type === 'random_forest') ?? activeModels[0]
  const preds = predictions.data ?? []

  const riskCounts = ['Informational', 'Low', 'Medium', 'High', 'Critical'].map((cat) => ({
    name: cat,
    count: preds.filter((p) => p.risk_category === cat).length,
  }))
  const featureData = primarySupervised
    ? Object.entries(primarySupervised.feature_importances)
        .map(([feature, value]) => ({ feature, value: Number(value) }))
        .sort((a, b) => b.value - a.value)
        .slice(0, 10)
    : []

  const anomalyCount = preds.filter((p) => p.prediction_label === 'anomaly').length
  const suspiciousCount = preds.filter((p) => p.prediction_label === 'suspicious').length
  const highRiskCount = preds.filter((p) => p.risk_category === 'High' || p.risk_category === 'Critical').length

  return <div className="space-y-5">
    <PageHeading
      eyebrow="EXPLAINABLE AI/ML ENGINE"
      title="AI Intelligence"
      description="Isolation Forest anomaly detection, Random Forest classification, feature attribution, and transparent risk scoring."
      action={<div className="flex flex-wrap gap-2">
        <Button variant="secondary" disabled={train.isPending} onClick={() => train.mutate('isolation_forest')}><BrainCircuit size={14} />{train.isPending ? 'Training…' : 'Train Isolation Forest'}</Button>
        <Button disabled={train.isPending} onClick={() => train.mutate('random_forest')}><Sparkles size={14} />{train.isPending ? 'Training…' : 'Train Random Forest'}</Button>
      </div>}
    />

    <Card className="module-boundary-card">
      <AlertTriangle size={17} />
      <div>
        <strong>Model Score Disclaimer</strong>
        <span>{st.score_disclaimer} Active backend: <code>{st.available_backends.isolation_forest}</code> / <code>{st.available_backends.random_forest}</code> · XAI: <code>{st.explainability_backend}</code> · XGBoost: <code>{st.available_backends.xgboost}</code>.</span>
      </div>
    </Card>

    {actionMsg && <div className="evidence-message" role="status">{actionMsg}</div>}
    {actionErr && <div className="inline-error" role="alert">{actionErr}</div>}

    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      <Card className="p-3.5"><div className="section-kicker">PREDICTIONS STORED</div><div className="mt-1 text-2xl font-semibold text-slate-100">{preds.length}</div><span className="subtle-text">{activeModels.length} active model(s)</span></Card>
      <Card className="p-3.5"><div className="section-kicker flex items-center gap-1"><Activity size={13} /> ANOMALIES</div><div className="mt-1 text-2xl font-semibold text-amber-300">{anomalyCount}</div><span className="subtle-text">Isolation Forest flags</span></Card>
      <Card className="p-3.5"><div className="section-kicker flex items-center gap-1"><ShieldAlert size={13} /> SUSPICIOUS</div><div className="mt-1 text-2xl font-semibold text-cyan-300">{suspiciousCount}</div><span className="subtle-text">Random Forest flags</span></Card>
      <Card className="p-3.5"><div className="section-kicker">HIGH / CRITICAL RISK</div><div className="mt-1 text-2xl font-semibold text-rose-400">{highRiskCount}</div><span className="subtle-text">ML score + rule weights</span></Card>
    </div>

    <Card className="p-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <label className="evidence-case-select flex-1">
          Score extracted forensic artifacts for case
          <select value={caseId} onChange={(e) => setCaseId(e.target.value)} aria-label="Select case for ML scoring">
            <option value="">All accessible cases / select case to run…</option>
            {cases.data?.map((c) => <option key={c.id} value={c.id}>{c.case_number} · {c.title}</option>)}
          </select>
        </label>
        <Button disabled={!caseId || activeModels.length === 0 || scoreCase.isPending} onClick={() => scoreCase.mutate()}>
          <Play size={14} />{scoreCase.isPending ? 'Scoring…' : 'Analyze Case Artifacts'}
        </Button>
      </div>
    </Card>

    <div className="grid gap-4 lg:grid-cols-2">
      <Card className="p-4">
        <div className="section-kicker mb-2">RISK CATEGORY DISTRIBUTION</div>
        <div className="h-56">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={riskCounts}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e2d3d" />
              <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 11 }} />
              <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} />
              <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155', color: '#e2e8f0' }} />
              <Bar dataKey="count" radius={[4, 4, 0, 0]}>{riskCounts.map((entry) => <Cell key={entry.name} fill={RISK_COLORS[entry.name]} />)}</Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </Card>

      <Card className="p-4">
        <div className="section-kicker mb-2">FEATURE IMPORTANCE {primarySupervised ? `(${primarySupervised.name} ${primarySupervised.version})` : ''}</div>
        {featureData.length ? (
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={featureData} layout="vertical" margin={{ left: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2d3d" />
                <XAxis type="number" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                <YAxis type="category" dataKey="feature" width={155} tick={{ fill: '#cbd5e1', fontSize: 10 }} />
                <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155', color: '#e2e8f0' }} />
                <Bar dataKey="value" fill="#3dd1d2" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : <div className="empty-panel"><strong>No model trained yet</strong><span>Train Isolation Forest or Random Forest above.</span></div>}
      </Card>
    </div>

    <Card className="p-4">
      <div className="section-kicker mb-3 flex items-center gap-1.5"><Layers size={13} /> MODEL REGISTRY & EVALUATION HISTORY</div>
      {allModels.length ? (
        <div className="table-scroll">
          <table className="data-table">
            <thead><tr><th>MODEL</th><th>STATUS</th><th>DATASET</th><th>ACCURACY</th><th>PRECISION</th><th>RECALL</th><th>F1</th><th>FPR</th><th>CM (TN/FP/FN/TP)</th><th /></tr></thead>
            <tbody>
              {allModels.map((m) => (
                <tr key={m.id}>
                  <td><strong>{m.name} {m.version}</strong><br /><small className="subtle-text">{m.backend}</small></td>
                  <td><Badge tone={m.status === 'active' ? 'green' : 'default'}>{m.status.toUpperCase()}</Badge></td>
                  <td>{m.dataset_name}</td>
                  <td>{(m.metrics.accuracy * 100).toFixed(1)}%</td>
                  <td>{(m.metrics.precision * 100).toFixed(1)}%</td>
                  <td>{(m.metrics.recall * 100).toFixed(1)}%</td>
                  <td>{(m.metrics.f1_score * 100).toFixed(1)}%</td>
                  <td>{(m.metrics.false_positive_rate * 100).toFixed(1)}%</td>
                  <td className="mono-label">{m.metrics.confusion_matrix.tn}/{m.metrics.confusion_matrix.fp}/{m.metrics.confusion_matrix.fn}/{m.metrics.confusion_matrix.tp}</td>
                  <td>{m.status !== 'active' && <Button variant="secondary" onClick={() => activate.mutate(m.id)}><CheckCircle2 size={13} /> Activate</Button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <div className="empty-panel"><strong>No models trained yet</strong><span>Use the buttons above to train baseline models on the documented synthetic forensic dataset.</span></div>}
    </Card>

    <Card className="evidence-inventory">
      <div className="evidence-list-tools">
        <div className="section-kicker">PREDICTIONS & EXPLAINABLE ATTRIBUTIONS</div>
        <select value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)} aria-label="Filter by risk category">
          <option value="">All risk categories</option>
          {['Critical', 'High', 'Medium', 'Low', 'Informational'].map((r) => <option key={r}>{r}</option>)}
        </select>
      </div>
      {predictions.isLoading ? <LoadingState label="Loading predictions" /> : preds.length ? (
        <div className="table-scroll">
          <table className="data-table">
            <thead><tr><th /><th>MODEL</th><th>LABEL</th><th>MODEL SCORE</th><th>RISK</th><th>SOURCE REF</th><th>TIME</th></tr></thead>
            <tbody>
              {preds.map((p) => {
                const open = expandedId === p.id
                return <Fragment key={p.id}>
                  <tr className="cursor-pointer" onClick={() => setExpandedId(open ? null : p.id)}>
                    <td>{open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</td>
                    <td>{p.model_name} <span className="subtle-text">{p.model_version}</span></td>
                    <td><Badge tone={p.prediction_label === 'anomaly' || p.prediction_label === 'suspicious' ? 'amber' : 'default'}>{p.prediction_label}</Badge></td>
                    <td className="mono-label">{p.model_score.toFixed(4)}</td>
                    <td><Badge tone={p.risk_category === 'Critical' || p.risk_category === 'High' ? 'red' : p.risk_category === 'Medium' ? 'amber' : 'default'}>{p.risk_category} ({p.risk_score})</Badge></td>
                    <td className="mono-label max-w-[200px] truncate">{p.source_reference || 'custom'}</td>
                    <td>{formatDateTime(p.created_at)}</td>
                  </tr>
                  {open && (
                    <tr>
                      <td colSpan={7} className="bg-slate-950/60 p-3 space-y-2">
                        <p className="text-xs text-slate-200">{p.explanation}</p>
                        {p.evidence_id && <div className="text-xs text-slate-400">Supporting evidence: <Link className="underline" to={`/evidence/${p.evidence_id}`}>{p.evidence_id}</Link></div>}
                        <div className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
                          {p.feature_contributions.map((c) => (
                            <div key={c.feature} className="rounded border border-slate-700/70 bg-slate-900 p-2 text-xs">
                              <div className="font-semibold text-slate-100">{c.feature}: {c.value}</div>
                              <div className={c.contribution >= 0 ? 'text-amber-300' : 'text-cyan-300'}>Δ score {c.contribution >= 0 ? '+' : ''}{c.contribution.toFixed(4)}</div>
                            </div>
                          ))}
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              })}
            </tbody>
          </table>
        </div>
      ) : <div className="empty-panel"><strong>No predictions yet</strong><span>Train a model and run "Analyze Case Artifacts" on a case with Phase 3 extracted artifacts.</span></div>}
    </Card>

    <Card className="p-4">
      <div className="section-kicker mb-2">DOCUMENTED DATASETS & BENCHMARK COMPATIBILITY</div>
      <div className="grid gap-2 md:grid-cols-2">
        {st.datasets.map((ds) => (
          <div key={ds.name} className="rounded-md border border-slate-700/70 bg-slate-900/40 p-3 text-xs space-y-1">
            <div className="flex items-center justify-between">
              <strong className="text-sm text-slate-100">{ds.name}</strong>
              <Badge tone={ds.bundled ? 'green' : 'default'}>{ds.bundled ? 'BUNDLED' : 'EXTERNAL REF'}</Badge>
            </div>
            <div className="text-slate-400">License: {ds.license}</div>
            <div className="text-slate-300">{ds.limitations}</div>
          </div>
        ))}
      </div>
    </Card>
  </div>
}
