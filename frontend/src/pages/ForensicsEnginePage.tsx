import { Fragment, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Download, FileCode2, Play, Search, ShieldAlert, Wrench } from 'lucide-react'
import { request } from '../api'
import { Badge, Button, Card, ErrorState, LoadingState, PageHeading } from '../components/ui'
import { formatDateTime } from '../components/utils'

const API = import.meta.env.VITE_API_URL ?? 'http://127.0.0.1:8000/api/v1'

type EngineName = 'disk' | 'memory' | 'network' | 'browser' | 'mobile'
type EngineStatus = {
  engine: EngineName
  display_name: string
  description: string
  supported_types: string[]
  available: boolean
  version: string | null
  tools: Record<string, boolean | string>
  missing_required: string[]
  missing_optional: string[]
  install_hint: string
}
type EvidenceItem = { id: string; case_id: string; filename: string; evidence_type: string; size_bytes: number; verification_status: string }
type AnalysisJob = {
  id: string; case_id: string; evidence_id: string; engine: EngineName; status: string;
  progress: number; stage: string; summary: Record<string, unknown>; warnings: string[];
  plugin_runs: { plugin_name: string; execution_status: string; output_rows: number; error: string | null }[];
  has_raw_output: boolean; error: string | null; created_at: string; completed_at: string | null
}
type Artifact = {
  id: string; case_id: string; evidence_id: string; job_id: string; artifact_type: string;
  source_type: string; normalized_utc_timestamp: string | null; original_timestamp: string | null;
  file_path: string | null; hash_value: string | null; process_id: number | null; ip_address: string | null;
  extraction_tool: string; extraction_method: string; source_reference: string; raw_metadata: Record<string, unknown>
}
type ArtifactPage = { total: number; limit: number; offset: number; items: Artifact[] }
type RecoveryResult = {
  recovery_id: string; evidence_id: string; download_url: string;
  recovered_count: number; total_bytes: number; zip_size_bytes: number; zip_sha256: string;
  files: { name: string; offset_sector: number; size_bytes: number; sha256: string; signature: string }[];
  warnings: string[];
}

const EYEBROWS: Record<EngineName, string> = {
  disk: 'DISK FORENSICS ENGINE',
  memory: 'MEMORY FORENSICS ENGINE',
  network: 'NETWORK FORENSICS ENGINE',
  browser: 'BROWSER FORENSICS ENGINE',
  mobile: 'MOBILE FORENSICS ENGINE',
}

export function ForensicsEnginePage({ engine }: { engine: EngineName }) {
  const client = useQueryClient()
  const [evidenceId, setEvidenceId] = useState('')
  const [selectedJobId, setSelectedJobId] = useState('')
  const [search, setSearch] = useState('')
  const [artifactType, setArtifactType] = useState('')
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [launchError, setLaunchError] = useState('')
  const [recovery, setRecovery] = useState<RecoveryResult | null>(null)

  const engines = useQuery({ queryKey: ['forensics-engines'], queryFn: () => request<EngineStatus[]>('/forensics/engines'), staleTime: 60_000 })
  const info = engines.data?.find((item) => item.engine === engine)
  const evidence = useQuery({ queryKey: ['evidence', 'all-picker'], queryFn: () => request<EvidenceItem[]>('/evidence') })
  const compatible = (evidence.data ?? []).filter((item) => !info || info.supported_types.includes(item.evidence_type))

  const jobs = useQuery({
    queryKey: ['forensics-jobs', engine],
    queryFn: () => request<AnalysisJob[]>(`/forensics/jobs?engine=${engine}`),
    refetchInterval: (query) => (query.state.data?.some((j) => j.status === 'queued' || j.status === 'running') ? 600 : false),
  })
  const activeJob = jobs.data?.find((j) => j.id === selectedJobId) ?? jobs.data?.[0] ?? null

  useEffect(() => {
    setSelectedJobId('')
    setEvidenceId('')
    setSearch('')
    setArtifactType('')
    setLaunchError('')
    setExpandedId(null)
    setRecovery(null)
  }, [engine])

  useEffect(() => {
    if (activeJob?.status === 'completed' || activeJob?.status === 'failed') {
      void client.invalidateQueries({ queryKey: ['forensics-artifacts'] })
      void client.invalidateQueries({ queryKey: ['dashboard'] })
    }
  }, [activeJob?.status, activeJob?.id, client])

  const artifactParams = new URLSearchParams({
    source_type: engine,
    ...(activeJob ? { job_id: activeJob.id } : {}),
    ...(search ? { q: search } : {}),
    ...(artifactType ? { artifact_type: artifactType } : {}),
  })
  const artifacts = useQuery({
    queryKey: ['forensics-artifacts', engine, activeJob?.id ?? '', search, artifactType],
    queryFn: () => request<ArtifactPage>(`/forensics/artifacts?${artifactParams}`),
    enabled: Boolean(activeJob && activeJob.status === 'completed'),
  })

  const runAnalysis = useMutation({
    mutationFn: () => request<AnalysisJob>(`/forensics/${engine}/analyze`, { method: 'POST', body: JSON.stringify({ evidence_id: evidenceId }) }),
    onSuccess: (job) => {
      setLaunchError('')
      setSelectedJobId(job.id)
      void client.invalidateQueries({ queryKey: ['forensics-jobs', engine] })
      void client.invalidateQueries({ queryKey: ['evidence'] })
    },
    onError: (err: Error) => setLaunchError(err.message),
  })

  const recoverDeleted = useMutation({
    mutationFn: () => request<RecoveryResult>(`/forensics/disk/${evidenceId}/recover`, { method: 'POST' }),
    onSuccess: (res) => {
      setLaunchError('')
      setRecovery(res)
    },
    onError: (err: Error) => setLaunchError(err.message),
  })

  async function downloadFile(url: string, fallbackName: string) {
    try {
      const response = await fetch(url, { headers: { Authorization: `Bearer ${localStorage.getItem('fusiontrace_token')}` } })
      if (!response.ok) throw new Error(`Download failed (${response.status})`)
      const blob = await response.blob()
      const objUrl = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = objUrl
      anchor.download = fallbackName
      anchor.click()
      URL.revokeObjectURL(objUrl)
    } catch (err) {
      window.alert(err instanceof Error ? err.message : 'Download failed')
    }
  }

  if (engines.isLoading) return <LoadingState label="Checking forensic engine dependencies" />
  if (engines.error || !info) return <ErrorState message={engines.error?.message ?? 'Engine status unavailable'} retry={() => void engines.refetch()} />

  const summaryEntries = Object.entries(activeJob?.summary ?? {}).filter(([, value]) => typeof value === 'number' || typeof value === 'string' || typeof value === 'boolean')
  const distinctTypes = Array.from(new Set((artifacts.data?.items ?? []).map((item) => item.artifact_type))).sort()

  return <div className="space-y-5">
    <PageHeading
      eyebrow={EYEBROWS[engine]}
      title={info.display_name}
      description={info.description}
      action={<div className="flex items-center gap-2"><Badge tone={info.available ? 'green' : 'amber'}>{info.available ? 'ENGINE READY' : 'DEPENDENCY MISSING'}</Badge>{info.version && <Badge>{info.version}</Badge>}</div>}
    />

    {!info.available && (
      <Card className="module-boundary-card">
        <AlertTriangle size={18} />
        <div>
          <strong>Missing required dependency: {info.missing_required.join(', ')}</strong>
          <span>{info.install_hint} No fake analysis results will be generated.</span>
        </div>
      </Card>
    )}

    <Card className="p-4">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div className="flex flex-1 flex-col gap-2">
          <div className="section-kicker flex items-center gap-1.5"><Wrench size={13} /> ANALYZE EVIDENCE (READ-ONLY / WORKING COPY)</div>
          <div className="flex flex-wrap gap-2">
            <label className="evidence-case-select min-w-[280px] flex-1">
              Compatible evidence ({info.supported_types.join(', ').replaceAll('_', ' ')})
              <select value={evidenceId} onChange={(e) => setEvidenceId(e.target.value)} aria-label="Select evidence">
                <option value="">Select evidence from vault…</option>
                {compatible.map((item) => <option key={item.id} value={item.id}>{item.filename} · {item.evidence_type.replaceAll('_', ' ')}</option>)}
              </select>
            </label>
          </div>
          {compatible.length === 0 && <span className="subtle-text">No compatible evidence uploaded yet. <Link to="/evidence" className="underline">Import evidence in the Evidence Vault</Link>.</span>}
        </div>
        <div className="flex flex-wrap gap-2">
          {engine === 'disk' && (
            <Button variant="secondary" disabled={!evidenceId || !info.available || recoverDeleted.isPending} onClick={() => recoverDeleted.mutate()}>
              <Download size={14} />{recoverDeleted.isPending ? 'Recovering…' : 'Recover Deleted Files'}
            </Button>
          )}
          <Button disabled={!evidenceId || !info.available || runAnalysis.isPending} onClick={() => runAnalysis.mutate()}>
            <Play size={14} />{runAnalysis.isPending ? 'Starting…' : `Run ${info.display_name}`}
          </Button>
        </div>
      </div>
      {launchError && <div className="inline-error mt-3" role="alert">{launchError}</div>}
      {info.missing_optional.length > 0 && (
        <div className="mt-3 text-xs text-slate-400">
          Optional tools not detected: {info.missing_optional.join(', ')}. {info.install_hint}
        </div>
      )}
    </Card>

    {recovery && (
      <Card className="p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="section-kicker">DELETED FILE RECOVERY (TSK_RECOVER)</div>
            <div className="mt-1 text-sm text-slate-200">
              Recovered <strong>{recovery.recovered_count}</strong> deleted file(s) ({recovery.total_bytes} bytes) · ZIP SHA-256: <code className="mono-label">{recovery.zip_sha256.slice(0, 16)}…</code>
            </div>
          </div>
          <Button variant="secondary" onClick={() => void downloadFile(`${API.replace(/\/api\/v1\/?$/, '')}${recovery.download_url}`, `recovered-${recovery.recovery_id.slice(0, 8)}.zip`)}>
            <Download size={14} /> Download Recovered ZIP
          </Button>
        </div>
        {recovery.warnings.length > 0 && (
          <div className="space-y-1 text-xs text-amber-300">
            {recovery.warnings.map((w, i) => <div key={i}>• {w}</div>)}
          </div>
        )}
        {recovery.files.length > 0 ? (
          <div className="table-scroll">
            <table className="data-table">
              <thead><tr><th>FILE</th><th>SIZE (B)</th><th>SIGNATURE</th><th>SHA-256</th></tr></thead>
              <tbody>
                {recovery.files.map((f) => (
                  <tr key={f.name}>
                    <td className="mono-label">{f.name}</td>
                    <td>{f.size_bytes}</td>
                    <td>{f.signature}</td>
                    <td className="mono-label">{f.sha256.slice(0, 20)}…</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="subtle-text">No unallocated/deleted file entries were recoverable from this image.</div>
        )}
      </Card>
    )}

    {jobs.data && jobs.data.length > 0 && (
      <Card className="p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="section-kicker">ANALYSIS JOBS</div>
          <select value={activeJob?.id ?? ''} onChange={(e) => setSelectedJobId(e.target.value)} aria-label="Select analysis job" className="text-sm">
            {jobs.data.map((job) => <option key={job.id} value={job.id}>{job.id.slice(0, 8).toUpperCase()} · {job.status} · {formatDateTime(job.created_at)}</option>)}
          </select>
        </div>

        {activeJob && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {activeJob.status === 'completed' ? <CheckCircle2 size={16} className="text-emerald-400" /> : activeJob.status === 'failed' ? <ShieldAlert size={16} className="text-rose-400" /> : null}
                <strong className="text-sm uppercase">{activeJob.status}</strong>
                <span className="subtle-text">{activeJob.stage}</span>
              </div>
              <div className="flex gap-2">
                {activeJob.has_raw_output && (
                  <Button variant="secondary" onClick={() => void downloadFile(`${API}/forensics/jobs/${activeJob.id}/raw`, `${engine}-${activeJob.id.slice(0, 8)}-raw.json`)}>
                    <FileCode2 size={14} /> Raw JSON
                  </Button>
                )}
                {activeJob.status === 'completed' && (
                  <>
                    <Button variant="secondary" onClick={() => void downloadFile(`${API}/forensics/artifacts/export?format=json&job_id=${activeJob.id}`, `${engine}-artifacts.json`)}>
                      <Download size={14} /> Export JSON
                    </Button>
                    <Button variant="secondary" onClick={() => void downloadFile(`${API}/forensics/artifacts/export?format=csv&job_id=${activeJob.id}`, `${engine}-artifacts.csv`)}>
                      <Download size={14} /> Export CSV
                    </Button>
                  </>
                )}
              </div>
            </div>

            {(activeJob.status === 'queued' || activeJob.status === 'running') && (
              <div className="progress-track"><i style={{ width: `${Math.max(activeJob.progress, 4)}%` }} /></div>
            )}
            {activeJob.error && <div className="evidence-message evidence-message-error">{activeJob.error}</div>}
            {activeJob.warnings.length > 0 && (
              <div className="space-y-1 text-xs text-amber-300">
                {activeJob.warnings.map((w, i) => <div key={i}>• {w}</div>)}
              </div>
            )}
            {summaryEntries.length > 0 && (
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-6">
                {summaryEntries.map(([key, value]) => {
                  const formatted = value && typeof value === 'object'
                    ? Object.entries(value as Record<string, unknown>).slice(0, 6).map(([k, v]) => `${k}: ${String(v)}`).join(', ') || '—'
                    : String(value ?? '—')
                  return (
                    <div key={key} className="rounded-md border border-slate-700/70 bg-slate-900/50 p-2.5">
                      <div className="text-[11px] uppercase tracking-wide text-slate-400">{key.replaceAll('_', ' ')}</div>
                      <div className="mt-1 break-words text-sm font-semibold text-slate-100">{formatted}</div>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )}
      </Card>
    )}

    {activeJob?.status === 'completed' && (
      <Card className="evidence-inventory">
        <div className="evidence-list-tools">
          <label className="search-field">
            <Search size={16} />
            <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search path, IP, hash, or source ref" aria-label="Search artifacts" />
          </label>
          <select value={artifactType} onChange={(e) => setArtifactType(e.target.value)} aria-label="Filter by artifact type">
            <option value="">All artifact types</option>
            {distinctTypes.map((type) => <option key={type} value={type}>{type.replaceAll('_', ' ')}</option>)}
          </select>
          <span className="subtle-text">{artifacts.data?.total ?? 0} artifacts</span>
        </div>

        {artifacts.isLoading ? <LoadingState label="Loading normalized artifacts" /> : artifacts.error ? <ErrorState message={artifacts.error.message} /> : artifacts.data?.items.length ? (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr><th /><th>TYPE</th><th>TIMESTAMP (UTC)</th><th>PATH / TARGET</th><th>TOOL</th><th>SOURCE REF</th></tr>
              </thead>
              <tbody>
                {artifacts.data.items.map((art) => {
                  const open = expandedId === art.id
                  return <Fragment key={art.id}>
                    <tr className="cursor-pointer" onClick={() => setExpandedId(open ? null : art.id)}>
                      <td>{open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</td>
                      <td><Badge tone={art.artifact_type.startsWith('suspicious') ? 'amber' : 'cyan'}>{art.artifact_type.replaceAll('_', ' ')}</Badge></td>
                      <td className="mono-label">{art.normalized_utc_timestamp ? formatDateTime(art.normalized_utc_timestamp) : '—'}</td>
                      <td className="max-w-[320px] truncate">{art.file_path || art.ip_address || (art.process_id !== null ? `PID ${art.process_id}` : '—')}</td>
                      <td>{art.extraction_tool}</td>
                      <td className="mono-label max-w-[200px] truncate">{art.source_reference}</td>
                    </tr>
                    {open && (
                      <tr>
                        <td colSpan={6} className="bg-slate-950/60 p-3">
                          <div className="mb-1 text-xs text-slate-400">Evidence: <Link className="underline" to={`/evidence/${art.evidence_id}`}>{art.evidence_id}</Link>{art.hash_value ? ` · SHA-256: ${art.hash_value}` : ''}</div>
                          <pre className="max-h-60 overflow-auto rounded bg-slate-900 p-2 text-xs text-slate-200">{JSON.stringify(art.raw_metadata, null, 2)}</pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty-panel"><strong>No matching artifacts</strong><span>Try clearing the search or artifact type filter.</span></div>
        )}
      </Card>
    )}
  </div>
}
