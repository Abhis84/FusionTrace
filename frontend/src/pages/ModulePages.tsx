import { useQuery } from '@tanstack/react-query'
import { ArrowRight, Database, ShieldAlert } from 'lucide-react'
import { Link } from 'react-router-dom'
import { request, type AuditEvent } from '../api'
import { Badge, Card, ErrorState, LoadingState, PageHeading } from '../components/ui'
import { formatDateTime } from '../components/utils'

const moduleInfo: Record<string, { eyebrow: string; title: string; description: string; details: string; tool?: string }> = {
  evidence: { eyebrow: 'EVIDENCE MANAGEMENT', title: 'Evidence vault', description: 'Evidence records and integrity verification.', details: 'Evidence upload, immutable storage, hash verification, and custody event workflows are not implemented.' },
  disk: { eyebrow: 'FORENSIC MODULE', title: 'Disk forensics', description: 'Disk images, partitions, filesystems, and file metadata.', details: 'The Sleuth Kit CLI is detected on this host, but FusionTrace has no disk adapter or evidence selection workflow.', tool: 'fls' },
  memory: { eyebrow: 'FORENSIC MODULE', title: 'Memory forensics', description: 'Memory image examination and process artifacts.', details: 'Volatility 3 is not available and no memory analysis adapter is implemented.', tool: 'vol' },
  network: { eyebrow: 'FORENSIC MODULE', title: 'Network forensics', description: 'Packet captures, sessions, and network events.', details: 'The host has a TShark executable, but FusionTrace does not parse PCAP evidence or generate network findings.', tool: 'tshark' },
  browser: { eyebrow: 'FORENSIC MODULE', title: 'Browser forensics', description: 'Browser history, downloads, cookies, and related records.', details: 'No browser artifact parser or evidence import workflow is implemented.' },
  mobile: { eyebrow: 'FORENSIC MODULE', title: 'Mobile forensics', description: 'Supported mobile backup and application artifacts.', details: 'ALEAPP/iLEAPP adapters and supported mobile backup workflows are not implemented.' },
  intelligence: { eyebrow: 'ANALYTICS', title: 'AI intelligence', description: 'Evaluated anomaly detection and model explanations.', details: 'There are no models, training datasets, predictions, or anomaly findings in this build.' },
  correlation: { eyebrow: 'RESEARCH ENGINE', title: 'Evidence correlation', description: 'Source-supported relationships across artifacts.', details: 'No artifacts or correlation rules exist yet. FusionTrace will not infer relationships from missing evidence.' },
  timeline: { eyebrow: 'RECONSTRUCTION', title: 'Incident timeline', description: 'Chronological view of normalized evidence events.', details: 'Timeline reconstruction is unavailable until source-linked artifacts and timestamp normalization are implemented.' },
  copilot: { eyebrow: 'INVESTIGATION ASSISTANT', title: 'Investigation copilot', description: 'Case-scoped retrieval with source citations.', details: 'No copilot is configured. Case information is not sent to an external AI service.' },
  reports: { eyebrow: 'REPORTING', title: 'Forensic reports', description: 'Reproducible reports grounded in case evidence.', details: 'PDF report generation is not implemented. There are no report records in this build.' },
}

export function ModulePage({ module }: { module: keyof typeof moduleInfo }) {
  const info = moduleInfo[module]
  const capability = useQuery({ queryKey: ['capabilities'], queryFn: () => request<{ available_tools: Record<string, boolean>; integrated_forensics: string[] }>('/capabilities') })
  const detected = info.tool ? capability.data?.available_tools[info.tool] : undefined
  return <div><PageHeading eyebrow={info.eyebrow} title={info.title} description={info.description} />
    <Card className="module-state-card"><div className="module-state-icon"><Database size={20} /></div><div className="module-state-copy"><div className="module-state-heading"><Badge tone="amber">NOT IMPLEMENTED</Badge>{info.tool && <Badge tone={detected ? 'green' : 'default'}>{capability.isLoading ? 'Checking host tool' : detected ? 'HOST TOOL DETECTED' : 'HOST TOOL NOT DETECTED'}</Badge>}</div><h2>{info.title} is unavailable</h2><p>{info.details}</p>{info.tool && !capability.isLoading && <p className="tool-status-line">Tool availability is reported by the backend capability check. Detection alone does not mean that the tool is integrated.</p>}{capability.error && <p className="inline-error">Capability check failed: {capability.error.message}</p>}<Link className="quiet-action" to="/dashboard">Return to command center <ArrowRight size={14} /></Link></div></Card>
    <Card className="module-boundary-card"><ShieldAlert size={17} /><div><strong>No forensic result has been generated</strong><span>Analysis panels will become available after the adapter, evidence workflow, and source-linked validation are implemented.</span></div></Card>
  </div>
}

export function AuditLogsPage() {
  const query = useQuery({ queryKey: ['audit-logs'], queryFn: () => request<AuditEvent[]>('/audit-logs?limit=200') })
  return <div><PageHeading eyebrow="GOVERNANCE" title="Audit logs" description="Recorded authentication and case actions. Access is limited to administrators." />{query.isLoading ? <LoadingState label="Loading audit records" /> : query.error ? <ErrorState message={query.error.message} retry={() => void query.refetch()} /> : <Card className="audit-card">{query.data?.length ? <div className="table-scroll"><table className="data-table audit-table"><thead><tr><th>EVENT</th><th>ACTOR</th><th>CASE</th><th>OBJECT</th><th>TIME</th></tr></thead><tbody>{query.data.map((event) => <tr key={event.id}><td><span className="audit-action">{event.action}</span></td><td>{event.actor_name}</td><td>{event.case_id ? <Link to={`/investigations/${event.case_id}`}>Open case <ArrowRight size={12} /></Link> : '—'}</td><td>{event.object_type}{event.object_id ? ` · ${event.object_id.slice(0, 8)}` : ''}</td><td>{formatDateTime(event.created_at)}</td></tr>)}</tbody></table></div> : <div className="empty-panel"><div className="empty-icon"><ShieldAlert size={19} /></div><strong>No audit events yet</strong><span>Events will be recorded as users sign in and manage cases.</span></div>}</Card>}</div>
}

export function SettingsPage() {
  return <div><PageHeading eyebrow="WORKSPACE CONFIGURATION" title="Settings" description="Account and hybrid deployment information for this FusionTrace instance." /><div className="settings-grid"><Card className="settings-section"><div className="section-kicker">APPLICATION</div><Setting label="Mode" value="Hybrid desktop / local-first web" /><Setting label="API version" value="v1" /><Setting label="Evidence processing" value="Active (Phases 1–6)" /><Setting label="Investigation copilot" value="Local RAG (external LLM opt-in only)" /><Setting label="PDF reporting" value="Active (SHA-256 integrity hashed)" /></Card><Card className="settings-section"><div className="section-kicker">CONFIGURATION SOURCE</div><p className="settings-explainer">Backend settings are provided through environment variables. This page does not write configuration or secrets.</p><Setting label="Database URL" value="Backend environment (SQLite / PostgreSQL)" /><Setting label="CORS origins" value="Backend environment" /><Setting label="Desktop shell" value="Tauri v2 restricted commands (desktop/)" /><Setting label="API documentation" value="/docs" /></Card></div></div>
}

function Setting({ label, value }: { label: string; value: string }) { return <div className="setting-row"><span>{label}</span><strong>{value}</strong></div> }
