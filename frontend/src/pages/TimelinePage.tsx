import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Clock } from 'lucide-react'
import { request, type CaseListItem } from '../api'
import { Badge, Card, ErrorState, LoadingState, PageHeading } from '../components/ui'
import { formatDateTime } from '../components/utils'

type TimelineEvent = {
  artifact_id: string; evidence_id: string; source_type: string; artifact_type: string;
  provenance: 'directly_observed' | 'derived' | 'inferred' | 'ai_hypothesis';
  suspicious: boolean; original_timestamp: string | null; normalized_utc_timestamp: string | null;
  timestamp_precision: string; timezone_info: string; ambiguous: boolean;
  summary: string; source_reference: string; extraction_tool: string
}
type TimelineResponse = {
  total_events: number; ambiguous_count: number; conflict_count: number;
  disclaimer: string; warnings: { artifact_id: string; type: string; detail: string }[];
  events: TimelineEvent[]
}

const PROV_TONE: Record<string, 'green' | 'cyan' | 'amber' | 'default'> = {
  directly_observed: 'green',
  derived: 'default',
  inferred: 'amber',
  ai_hypothesis: 'cyan',
}

export function TimelinePage() {
  const [caseId, setCaseId] = useState('')
  const [sourceType, setSourceType] = useState('')
  const [provenance, setProvenance] = useState('')
  const [suspiciousOnly, setSuspiciousOnly] = useState(false)

  const cases = useQuery({ queryKey: ['cases', 'timeline-picker'], queryFn: () => request<CaseListItem[]>('/cases') })
  const params = new URLSearchParams({
    ...(sourceType ? { source_type: sourceType } : {}),
    ...(provenance ? { provenance } : {}),
    ...(suspiciousOnly ? { suspicious_only: 'true' } : {}),
  })
  const timeline = useQuery({
    queryKey: ['correlation-timeline', caseId, sourceType, provenance, suspiciousOnly],
    queryFn: () => request<TimelineResponse>(`/correlation/cases/${caseId}/timeline?${params}`),
    enabled: Boolean(caseId),
  })

  return <div className="space-y-5">
    <PageHeading
      eyebrow="TEMPORAL RECONSTRUCTION"
      title="Incident Timeline"
      description="Unified chronological view across disk, memory, network, browser, and mobile evidence with timestamp uncertainty indicators."
    />

    <Card className="p-4">
      <div className="flex flex-wrap items-end gap-3">
        <label className="evidence-case-select min-w-[260px] flex-1">
          Investigation case
          <select value={caseId} onChange={(e) => setCaseId(e.target.value)} aria-label="Select case for timeline">
            <option value="">Select a case…</option>
            {cases.data?.map((c) => <option key={c.id} value={c.id}>{c.case_number} · {c.title}</option>)}
          </select>
        </label>
        <label className="evidence-case-select">
          Source
          <select value={sourceType} onChange={(e) => setSourceType(e.target.value)}>
            <option value="">All sources</option>
            {['disk', 'memory', 'network', 'browser', 'mobile'].map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label className="evidence-case-select">
          Provenance
          <select value={provenance} onChange={(e) => setProvenance(e.target.value)}>
            <option value="">All provenance classes</option>
            <option value="directly_observed">Directly observed</option>
            <option value="derived">Derived</option>
            <option value="inferred">Inferred</option>
            <option value="ai_hypothesis">AI hypothesis</option>
          </select>
        </label>
        <label className="flex items-center gap-2 pb-2 text-sm text-slate-300">
          <input type="checkbox" checked={suspiciousOnly} onChange={(e) => setSuspiciousOnly(e.target.checked)} />
          Suspicious only
        </label>
      </div>
    </Card>

    {caseId && timeline.isLoading && <LoadingState label="Building chronological timeline" />}
    {caseId && timeline.error && <ErrorState message={timeline.error.message} />}

    {caseId && timeline.data && (
      <>
        <Card className="module-boundary-card">
          <Clock size={17} />
          <div>
            <strong>{timeline.data.total_events} events · {timeline.data.ambiguous_count} ambiguous · {timeline.data.conflict_count} conflicting</strong>
            <span>{timeline.data.disclaimer}</span>
          </div>
        </Card>

        {timeline.data.warnings.length > 0 && (
          <Card className="p-3 space-y-1">
            <div className="section-kicker flex items-center gap-1 text-amber-300"><AlertTriangle size={13} /> TIMESTAMP UNCERTAINTY & CONFLICT WARNINGS</div>
            {timeline.data.warnings.slice(0, 10).map((w, i) => (
              <div key={i} className="text-xs text-amber-200/90">• [{w.type.replaceAll('_', ' ')}] {w.detail}</div>
            ))}
          </Card>
        )}

        <Card className="evidence-inventory">
          {timeline.data.events.length ? (
            <div className="table-scroll">
              <table className="data-table">
                <thead><tr><th>NORMALIZED UTC</th><th>SOURCE</th><th>EVENT</th><th>PROVENANCE</th><th>PRECISION / TZ</th><th>EVIDENCE</th></tr></thead>
                <tbody>
                  {timeline.data.events.map((ev) => (
                    <tr key={ev.artifact_id} className={ev.suspicious ? 'bg-amber-950/20' : ''}>
                      <td className="mono-label">
                        {ev.normalized_utc_timestamp ? formatDateTime(ev.normalized_utc_timestamp) : 'Unknown'}
                        {ev.ambiguous && <span className="ml-1 text-amber-400" title="Ambiguous timestamp">⚠</span>}
                      </td>
                      <td><Badge>{ev.source_type}</Badge></td>
                      <td className="max-w-[300px] truncate"><strong>{ev.artifact_type.replaceAll('_', ' ')}</strong><br /><small className="subtle-text">{ev.summary}</small></td>
                      <td><Badge tone={PROV_TONE[ev.provenance] ?? 'default'}>{ev.provenance.replaceAll('_', ' ')}</Badge></td>
                      <td className="mono-label text-xs">{ev.timestamp_precision} · {ev.timezone_info}</td>
                      <td><Link className="underline text-xs" to={`/evidence/${ev.evidence_id}`}>{ev.evidence_id.slice(0, 8)}</Link></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <div className="empty-panel"><strong>No matching events</strong><span>Analyze evidence in Phase 3 engines or clear filters.</span></div>}
        </Card>
      </>
    )}
  </div>
}
