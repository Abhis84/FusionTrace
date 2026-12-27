import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRightLeft, Check, ClipboardCheck, Download, FileArchive, FileClock, FilePlus2, Fingerprint, FolderOpen, Search, ShieldAlert } from 'lucide-react'
import { ApiError, request, type CaseListItem } from '../api'
import { Button, Card, ErrorState, LoadingState, PageHeading } from '../components/ui'
import { formatDateTime } from '../components/utils'

const API = import.meta.env.VITE_API_URL ?? 'http://127.0.0.1:8000/api/v1'
const EVIDENCE_TYPES = [
  { value: 'disk_image', label: 'Disk image' },
  { value: 'e01_image', label: 'E01 image' },
  { value: 'memory_dump', label: 'Memory dump' },
  { value: 'pcap', label: 'PCAP' },
  { value: 'pcapng', label: 'PCAPNG' },
  { value: 'browser_database', label: 'Browser database' },
  { value: 'database_or_backup', label: 'Database / backup' },
  { value: 'android_backup', label: 'Android backup' },
  { value: 'ios_backup_file', label: 'iOS backup file' },
  { value: 'mobile_backup_or_archive', label: 'Mobile backup / archive' },
  { value: 'system_log', label: 'System log' },
  { value: 'log', label: 'Log' },
  { value: 'text_file', label: 'Text file' },
  { value: 'structured_file', label: 'Structured file' },
  { value: 'binary_file', label: 'Binary file' },
]

type EvidenceItem = { id: string; case_id: string; filename: string; evidence_type: string; size_bytes: number; sha256: string; sha512: string; acquired_at: string | null; imported_at: string; source_info: string; investigator_id: string; verification_status: string; analysis_status: string }
type EvidenceDetail = EvidenceItem & { custody_valid: boolean; custody_events: { id: string; action: string; user_id: string | null; created_at: string; metadata: Record<string, unknown>; event_hash: string }[]; integrity_checks: { id: string; target: string; matched: boolean; created_at: string; actual_sha256: string }[] }
type HashJob = { job_id: string; evidence_id: string; target: 'original' | 'working_copy'; status: 'queued' | 'running' | 'completed' | 'failed'; processed_bytes: number; total_bytes: number; percent: number; error: string | null; result: { target: string; matched: boolean; sha256: string; sha512: string; verification_status: string } | null }

function uploadFiles(caseId: string, files: File[], relativePaths: string[], sourceInfo: string, acquiredAt: string, onProgress: (value: number) => void) {
  return new Promise<EvidenceItem[]>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    const form = new FormData()
    files.forEach((file) => form.append('files', file, file.name))
    relativePaths.forEach((path) => form.append('relative_paths', path))
    form.append('source_info', sourceInfo.trim() || 'Evidence Vault import')
    if (acquiredAt) form.append('acquired_at', new Date(acquiredAt).toISOString())
    const token = localStorage.getItem('fusiontrace_token')
    xhr.open('POST', `${API}/cases/${caseId}/evidence`)
    if (token) xhr.setRequestHeader('Authorization', `Bearer ${token}`)
    xhr.upload.onprogress = (event) => { if (event.lengthComputable) onProgress(Math.round(event.loaded / event.total * 100)) }
    xhr.onerror = () => reject(new Error('Upload connection failed'))
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) resolve(JSON.parse(xhr.responseText) as EvidenceItem[])
      else { let message = `Upload failed (${xhr.status})`; try { message = JSON.parse(xhr.responseText).detail ?? message } catch { /* server response is not JSON */ } reject(new ApiError(message, xhr.status)) }
    }
    xhr.send(form)
  })
}
function formatBytes(value: number) { if (value < 1024) return `${value} B`; const units = ['KB', 'MB', 'GB', 'TB']; let size = value / 1024; let i = 0; while (size >= 1024 && i < units.length - 1) { size /= 1024; i++ } return `${size.toFixed(1)} ${units[i]}` }

export function EvidenceVaultPage() {
  const [search, setSearch] = useState('')
  const [caseId, setCaseId] = useState('')
  const [evidenceType, setEvidenceType] = useState('')
  const [sourceInfo, setSourceInfo] = useState('')
  const [acquiredAt, setAcquiredAt] = useState('')
  const [progress, setProgress] = useState<number | null>(null)
  const [message, setMessage] = useState('')
  const input = useRef<HTMLInputElement>(null)
  const folderInput = useRef<HTMLInputElement>(null)
  useEffect(() => { folderInput.current?.setAttribute('webkitdirectory', '') }, [])
  const cases = useQuery({ queryKey: ['cases', 'evidence-picker'], queryFn: () => request<CaseListItem[]>('/cases') })
  const client = useQueryClient()
  const params = new URLSearchParams({ ...(search ? { q: search } : {}), ...(caseId ? { case_id: caseId } : {}), ...(evidenceType ? { evidence_type: evidenceType } : {}) })
  const inventory = useQuery({ queryKey: ['evidence', search, caseId, evidenceType], queryFn: () => request<EvidenceItem[]>(`/evidence?${params}`) })
  const upload = useMutation({
    mutationFn: ({ files, paths }: { files: File[]; paths: string[] }) => uploadFiles(caseId, files, paths, sourceInfo, acquiredAt, setProgress),
    onSuccess: (items) => { setMessage(`${items.length} item${items.length === 1 ? '' : 's'} imported and hashed.`); setProgress(null); void client.invalidateQueries({ queryKey: ['evidence'] }); void client.invalidateQueries({ queryKey: ['dashboard'] }) },
    onError: (error: Error) => { setMessage(error.message); setProgress(null) },
  })
  function selectFiles(files: FileList | null) { if (!files?.length || !caseId) return; const list = Array.from(files); const paths = list.map((file) => (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name); setMessage('Uploading and hashing evidence…'); setProgress(0); upload.mutate({ files: list, paths }) }
  return <div><PageHeading eyebrow="EVIDENCE CONTROL" title="Evidence Vault" description="Import, inventory, verify, and prepare controlled evidence copies." action={<Button onClick={() => input.current?.click()} disabled={!caseId || upload.isPending}><FilePlus2 size={15} /> Import evidence</Button>} />
    <input ref={input} className="visually-hidden" type="file" multiple onChange={(event) => { selectFiles(event.currentTarget.files); event.currentTarget.value = '' }} />
    <div className="evidence-tools"><Card className="evidence-upload-card"><div className="evidence-upload-icon"><FolderOpen size={19} /></div><div><strong>Import evidence files or a folder</strong><p>Files are streamed in 1 MiB chunks, hashed with SHA-256 and SHA-512, and stored under opaque names. Browser folder selection keeps relative paths as source metadata.</p></div><label className="evidence-case-select">Investigation<select value={caseId} onChange={(event) => setCaseId(event.target.value)}><option value="">Select a case</option>{cases.data?.map((item) => <option key={item.id} value={item.id}>{item.case_number} · {item.title}</option>)}</select></label><label className="evidence-case-select">Source info<input value={sourceInfo} onChange={(event) => setSourceInfo(event.target.value)} placeholder="e.g. Workstation-01 SSD" maxLength={500} /></label><label className="evidence-case-select">Acquired at<input type="datetime-local" value={acquiredAt} onChange={(event) => setAcquiredAt(event.target.value)} /></label><Button variant="secondary" onClick={() => input.current?.click()} disabled={!caseId || upload.isPending}>Choose files</Button><Button variant="secondary" onClick={() => folderInput.current?.click()} disabled={!caseId || upload.isPending}>Choose folder</Button><input ref={folderInput} className="visually-hidden" type="file" multiple onChange={(event) => { selectFiles(event.currentTarget.files); event.currentTarget.value = '' }} /></Card></div>
    {progress !== null && <Card className="upload-progress"><div><strong>{progress < 100 ? 'Transferring evidence' : 'Hashing and validating on server'}</strong><span>{progress < 100 ? `${progress}% uploaded` : 'Upload complete · integrity hashes are being finalized'}</span></div><div className="progress-track"><i style={{ width: `${Math.max(progress, progress === 100 ? 100 : 2)}%` }} /></div></Card>}
    {message && <div className="evidence-message" role="status">{message}</div>}
    <Card className="evidence-inventory"><div className="evidence-list-tools"><label className="search-field"><Search size={16} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search evidence filenames" aria-label="Search evidence" /></label><select value={evidenceType} onChange={(event) => setEvidenceType(event.target.value)} aria-label="Filter by evidence type"><option value="">All evidence types</option>{EVIDENCE_TYPES.map((type) => <option key={type.value} value={type.value}>{type.label}</option>)}</select>{(caseId || evidenceType) && <button className="text-control" onClick={() => { setCaseId(''); setEvidenceType('') }}>Clear filters</button>}</div>
      {inventory.isLoading ? <LoadingState label="Loading evidence inventory" /> : inventory.error ? <ErrorState message={inventory.error.message} retry={() => void inventory.refetch()} /> : inventory.data?.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>EVIDENCE</th><th>TYPE</th><th>SIZE</th><th>INTEGRITY</th><th>IMPORTED</th><th /></tr></thead><tbody>{inventory.data.map((item) => <tr key={item.id}><td><Link className="table-case-link" to={`/evidence/${item.id}`}><span className="mono-label">{item.id.slice(0, 8).toUpperCase()}</span><strong>{item.filename}</strong><small>{item.case_id}</small></Link></td><td>{item.evidence_type.replaceAll('_', ' ')}</td><td>{formatBytes(item.size_bytes)}</td><td><span className={`integrity-pill ${item.verification_status === 'Verified' ? 'integrity-good' : 'integrity-alert'}`}>{item.verification_status === 'Verified' ? <Check size={12} /> : <ShieldAlert size={12} />}{item.verification_status}</span></td><td>{formatDateTime(item.imported_at)}</td><td><Link className="row-open" aria-label={`Open ${item.filename}`} to={`/evidence/${item.id}`}><ClipboardCheck size={15} /></Link></td></tr>)}</tbody></table></div> : <div className="empty-panel"><div className="empty-icon"><FileArchive size={20} /></div><strong>{search || evidenceType ? 'No matching evidence' : 'Evidence vault is empty'}</strong><span>{search || evidenceType ? 'Try another filename search or evidence type filter.' : 'Choose an investigation and import an evidence file or folder.'}</span></div>}</Card>
  </div>
}

export function EvidenceDetailPage() {
  const { evidenceId = '' } = useParams()
  const client = useQueryClient()
  const [activeJob, setActiveJob] = useState<HashJob | null>(null)
  const [jobError, setJobError] = useState('')
  const [recipient, setRecipient] = useState('')
  const [reason, setReason] = useState('')
  const query = useQuery({ queryKey: ['evidence-detail', evidenceId], queryFn: () => request<EvidenceDetail>(`/evidence/${evidenceId}`), enabled: Boolean(evidenceId) })

  useEffect(() => {
    if (!activeJob || activeJob.status === 'completed' || activeJob.status === 'failed') return
    const timer = window.setInterval(async () => {
      try {
        const next = await request<HashJob>(`/evidence/${evidenceId}/jobs/${activeJob.job_id}`)
        setActiveJob(next)
        if (next.status === 'completed' || next.status === 'failed') {
          void client.invalidateQueries({ queryKey: ['evidence-detail', evidenceId] })
          void client.invalidateQueries({ queryKey: ['evidence'] })
          void client.invalidateQueries({ queryKey: ['dashboard'] })
        }
      } catch (err) {
        setJobError(err instanceof Error ? err.message : 'Failed to poll hashing job')
        window.clearInterval(timer)
      }
    }, 250)
    return () => window.clearInterval(timer)
  }, [activeJob, client, evidenceId])

  const startVerify = useMutation({
    mutationFn: (target: 'original' | 'working_copy') => request<HashJob>(`/evidence/${evidenceId}/verify-async?target=${target}`, { method: 'POST' }),
    onSuccess: (job) => { setJobError(''); setActiveJob(job) },
    onError: (err: Error) => setJobError(err.message),
  })
  const copy = useMutation({ mutationFn: () => request(`/evidence/${evidenceId}/working-copy`, { method: 'POST' }), onSuccess: () => void client.invalidateQueries({ queryKey: ['evidence-detail', evidenceId] }) })
  const transfer = useMutation({
    mutationFn: () => request(`/evidence/${evidenceId}/transfer`, { method: 'POST', body: JSON.stringify({ recipient: recipient.trim(), reason: reason.trim() }) }),
    onSuccess: () => { setRecipient(''); setReason(''); void client.invalidateQueries({ queryKey: ['evidence-detail', evidenceId] }) },
  })
  const anchor = useMutation({
    mutationFn: () => request<{ chain_digest_sha256: string; witness_type: string }>(`/evidence/${evidenceId}/custody/anchor`, { method: 'POST' }),
    onSuccess: (res) => window.alert(`Custody chain anchored (${res.witness_type}). SHA-256: ${res.chain_digest_sha256}`),
    onError: (err: Error) => window.alert(err.message),
  })
  function submitTransfer(event: FormEvent<HTMLFormElement>) { event.preventDefault(); if (recipient.trim()) transfer.mutate() }

  if (query.isLoading) return <LoadingState label="Opening evidence record" />
  if (query.error || !query.data) return <ErrorState message={query.error?.message ?? 'Evidence not found'} retry={() => void query.refetch()} />
  const item = query.data
  const hasWorkingCopy = item.custody_events.some((event) => event.action === 'evidence.copied')
  const jobBusy = Boolean(activeJob && (activeJob.status === 'queued' || activeJob.status === 'running'))

  async function downloadObject(workingCopy: boolean) {
    try {
      // Request a short-lived signed ticket so the browser streams directly without buffering into a JS Blob.
      const ticket = await request<{ url: string }>(`/evidence/${item.id}/download-ticket?working_copy=${workingCopy ? 'true' : 'false'}`, { method: 'POST' })
      const apiBase = API.replace(/\/api\/v1\/?$/, '')
      const anchorEl = document.createElement('a')
      anchorEl.href = `${apiBase}${ticket.url}`
      anchorEl.download = item.filename
      anchorEl.click()
    } catch (error) {
      window.alert(error instanceof Error ? error.message : 'Download failed')
    }
  }

  async function exportCustodyProof() {
    try {
      const proof = await request<Record<string, unknown>>(`/evidence/${item.id}/custody/export-proof`)
      const blob = new Blob([JSON.stringify(proof, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const anchorEl = document.createElement('a')
      anchorEl.href = url
      anchorEl.download = `custody-proof-${item.id.slice(0, 8)}.json`
      anchorEl.click()
      URL.revokeObjectURL(url)
    } catch (error) {
      window.alert(error instanceof Error ? error.message : 'Proof export failed')
    }
  }

  return <div><Link className="back-link" to="/evidence">← Evidence Vault</Link><PageHeading eyebrow="EVIDENCE RECORD" title={item.filename} description={`Evidence ${item.id} · Case ${item.case_id}`} action={<div className="heading-actions"><Button variant="secondary" disabled={startVerify.isPending || jobBusy} onClick={() => startVerify.mutate('original')}><Fingerprint size={14} />{jobBusy && activeJob?.target === 'original' ? `Hashing ${activeJob.percent}%…` : 'Verify original'}</Button>{hasWorkingCopy && <Button variant="secondary" disabled={startVerify.isPending || jobBusy} onClick={() => startVerify.mutate('working_copy')}><Fingerprint size={14} />{jobBusy && activeJob?.target === 'working_copy' ? `Hashing ${activeJob.percent}%…` : 'Verify working copy'}</Button>}<Button disabled={copy.isPending || hasWorkingCopy} onClick={() => copy.mutate()}><FileArchive size={14} />{copy.isPending ? 'Preparing…' : 'Create working copy'}</Button></div>} />
    {(jobError || copy.error || transfer.error) && <div className="inline-error">{jobError || copy.error?.message || transfer.error?.message}</div>}
    {activeJob && (activeJob.status === 'queued' || activeJob.status === 'running') && <Card className="upload-progress"><div><strong>Hashing {activeJob.target.replace('_', ' ')} ({activeJob.status})</strong><span>{formatBytes(activeJob.processed_bytes)} / {formatBytes(activeJob.total_bytes)} · {activeJob.percent}%</span></div><div className="progress-track"><i style={{ width: `${Math.max(activeJob.percent, 2)}%` }} /></div></Card>}
    {activeJob?.status === 'failed' && <div className="evidence-message evidence-message-error">Verification job failed: {activeJob.error ?? 'Unknown error'}</div>}
    {activeJob?.status === 'completed' && activeJob.result && <div className={`evidence-message ${activeJob.result.matched ? '' : 'evidence-message-error'}`}>{activeJob.result.matched ? `Integrity verified (${activeJob.result.target.replace('_', ' ')}): stored bytes match both recorded hashes.` : `Integrity failure (${activeJob.result.target.replace('_', ' ')}): stored bytes differ from the import record.`}</div>}
    <div className="detail-grid evidence-detail-grid"><Card className="detail-main"><div className="detail-statusline"><span className={`integrity-pill ${item.verification_status === 'Verified' ? 'integrity-good' : 'integrity-alert'}`}>{item.verification_status === 'Verified' ? <Check size={12} /> : <ShieldAlert size={12} />}{item.verification_status}</span><span className="ft-badge">{item.evidence_type.replaceAll('_', ' ')}</span><span className="detail-date">{formatBytes(item.size_bytes)}</span></div><div className="hash-block"><label>SHA-256</label><code>{item.sha256}</code><label>SHA-512</label><code>{item.sha512}</code></div><div className="detail-section"><div className="detail-section-heading"><div><div className="section-kicker">CHAIN OF CUSTODY</div><h2>Custody history</h2></div><span className={`ft-badge ${item.custody_valid ? 'ft-badge-green' : 'ft-badge-amber'}`}>{item.custody_valid ? 'HASH CHAIN VALID' : 'CHAIN CHECK FAILED'}</span></div>{item.custody_events.length ? <div className="custody-list">{item.custody_events.map((event) => <article key={event.id} className="custody-item"><i /><div><strong>{event.action.replaceAll('.', ' ')}</strong><span>{formatDateTime(event.created_at)} · {event.user_id ?? 'System'}</span><code>{event.event_hash.slice(0, 24)}…</code></div></article>)}</div> : <div className="notes-empty">No custody events recorded.</div>}</div><div className="detail-section"><div className="section-kicker">INTEGRITY CHECKS</div>{item.integrity_checks.length ? item.integrity_checks.map((check) => <div className="integrity-history" key={check.id}><span>{check.target} · {check.matched ? 'match' : 'mismatch'}</span><time>{formatDateTime(check.created_at)}</time></div>) : <div className="notes-empty">No verification checks have been run since import.</div>}</div></Card><aside className="detail-side"><Card className="side-card"><div className="section-kicker">ACQUISITION DETAILS</div><Info label="Imported" value={formatDateTime(item.imported_at)} /><Info label="Acquisition time" value={item.acquired_at ? formatDateTime(item.acquired_at) : 'Not provided'} /><Info label="Investigator ID" value={item.investigator_id} /><Info label="Source" value={item.source_info || 'Not provided'} /><Info label="Analysis status" value={item.analysis_status} /><a className="download-evidence" href={`${API}/evidence/${item.id}/download`} onClick={(event) => { event.preventDefault(); void downloadObject(false) }}><Download size={14} /> Stream original</a>{hasWorkingCopy && <a className="download-evidence" href="#working-copy" onClick={(event) => { event.preventDefault(); void downloadObject(true) }}><Download size={14} /> Stream working copy</a>}<div className="mt-3 flex flex-col gap-2"><Button variant="secondary" disabled={anchor.isPending} onClick={() => anchor.mutate()}>Anchor custody digest</Button><Button variant="secondary" onClick={() => void exportCustodyProof()}>Export custody proof JSON</Button></div></Card><Card className="side-card"><div className="section-kicker">RECORD CUSTODY TRANSFER</div><form className="record-form" onSubmit={submitTransfer}><label>Recipient<input required maxLength={200} value={recipient} onChange={(event) => setRecipient(event.target.value)} placeholder="Lab, reviewer, or investigator" /></label><label>Reason<input maxLength={1000} value={reason} onChange={(event) => setReason(event.target.value)} placeholder="Optional transfer notes" /></label><Button variant="secondary" type="submit" disabled={transfer.isPending || !recipient.trim()}><ArrowRightLeft size={14} />{transfer.isPending ? 'Recording…' : 'Record transfer'}</Button></form></Card><Card className="side-card"><div className="evidence-unavailable"><FileClock size={16} /><div><strong>Analysis adapters are not enabled</strong><span>Imported evidence is stored and hash verified. The forensic parsers remain outside this phase.</span></div></div></Card></aside></div>
  </div>
}
function Info({ label, value }: { label: string; value: string }) { return <div className="info-row"><span>{label}</span><strong>{value}</strong></div> }
