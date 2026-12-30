import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRightLeft, Check, ClipboardCheck, Download, FileArchive, FileClock, FilePlus2, Fingerprint, Folder, FolderOpen, HardDrive, RefreshCw, Search, ShieldAlert, ShieldCheck } from 'lucide-react'
import { ApiError, request, type CaseListItem } from '../api'
import { HelpTooltip, TableSkeleton, useConfirm, useToast } from '../components/feedback'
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
  { value: 'external_drive', label: 'External drive (in-place)' },
]

type EvidenceItem = { id: string; case_id: string; filename: string; evidence_type: string; size_bytes: number; sha256: string; sha512: string; acquired_at: string | null; imported_at: string; source_info: string; investigator_id: string; verification_status: string; analysis_status: string }
type EvidenceDetail = EvidenceItem & { custody_valid: boolean; custody_events: { id: string; action: string; user_id: string | null; created_at: string; metadata: Record<string, unknown>; event_hash: string }[]; integrity_checks: { id: string; target: string; matched: boolean; created_at: string; actual_sha256: string }[] }
type HashJob = { job_id: string; evidence_id: string; target: 'original' | 'working_copy'; status: 'queued' | 'running' | 'completed' | 'failed' | 'interrupted'; processed_bytes: number; total_bytes: number; percent: number; error: string | null; result: { target: string; matched: boolean; sha256: string; sha512: string; verification_status: string } | null }

function uploadFiles(caseId: string, files: File[], relativePaths: string[], sourceInfo: string, acquiredAt: string, isFolder: boolean, onProgress: (value: number) => void) {
  return new Promise<{ items: EvidenceItem[]; skippedCount: number; skippedFiles: string }>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    const form = new FormData()
    files.forEach((file) => form.append('files', file, file.name))
    relativePaths.forEach((path) => form.append('relative_paths', path))
    form.append('source_info', sourceInfo.trim() || 'Evidence Vault import')
    if (isFolder) form.append('skip_unsupported', 'true')
    if (acquiredAt) form.append('acquired_at', new Date(acquiredAt).toISOString())
    const token = localStorage.getItem('fusiontrace_token')
    xhr.open('POST', `${API}/cases/${caseId}/evidence`)
    if (token) xhr.setRequestHeader('Authorization', `Bearer ${token}`)
    xhr.upload.onprogress = (event) => { if (event.lengthComputable) onProgress(Math.round(event.loaded / event.total * 100)) }
    xhr.onerror = () => reject(new Error('Upload connection failed'))
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        const items = JSON.parse(xhr.responseText) as EvidenceItem[]
        const skippedCount = Number(xhr.getResponseHeader('X-Skipped-Count') || '0')
        const skippedFiles = decodeURIComponent(xhr.getResponseHeader('X-Skipped-Files') || '')
        resolve({ items, skippedCount, skippedFiles })
      }
      else { let message = `Upload failed (${xhr.status})`; try { message = JSON.parse(xhr.responseText).detail ?? message } catch { /* server response is not JSON */ } reject(new ApiError(message, xhr.status)) }
    }
    xhr.send(form)
  })
}
function formatBytes(value: number) { if (value < 1024) return `${value} B`; const units = ['KB', 'MB', 'GB', 'TB']; let size = value / 1024; let i = 0; while (size >= 1024 && i < units.length - 1) { size /= 1024; i++ } return `${size.toFixed(1)} ${units[i]}` }

export function EvidenceVaultPage() {
  const [searchParams] = useSearchParams()
  const [search, setSearch] = useState('')
  const [caseId, setCaseId] = useState(() => searchParams.get('case_id') ?? '')
  const [evidenceType, setEvidenceType] = useState('')
  const [sourceInfo, setSourceInfo] = useState('')
  const [acquiredAt, setAcquiredAt] = useState('')
  const [progress, setProgress] = useState<number | null>(null)
  const [message, setMessage] = useState('')
  const input = useRef<HTMLInputElement>(null)
  const folderInput = useRef<HTMLInputElement>(null)
  useEffect(() => {
    folderInput.current?.setAttribute('webkitdirectory', '')
    folderInput.current?.setAttribute('directory', '')
  }, [])
  const cases = useQuery({ queryKey: ['cases', 'evidence-picker'], queryFn: () => request<CaseListItem[]>('/cases') })
  const client = useQueryClient()
  const params = new URLSearchParams({ ...(search ? { q: search } : {}), ...(caseId ? { case_id: caseId } : {}), ...(evidenceType ? { evidence_type: evidenceType } : {}) })
  const inventory = useQuery({ queryKey: ['evidence', search, caseId, evidenceType], queryFn: () => request<EvidenceItem[]>(`/evidence?${params}`) })
  const upload = useMutation({
    mutationFn: ({ files, paths, isFolder }: { files: File[]; paths: string[]; isFolder: boolean }) => uploadFiles(caseId, files, paths, sourceInfo, acquiredAt, isFolder, setProgress),
    onSuccess: ({ items, skippedCount, skippedFiles }) => {
      const skipNote = skippedCount > 0 ? ` Skipped ${skippedCount} unsupported file(s): ${skippedFiles}.` : ''
      setMessage(`${items.length} item${items.length === 1 ? '' : 's'} imported and hashed.${skipNote}`)
      setProgress(null)
      void client.invalidateQueries({ queryKey: ['evidence'] })
      void client.invalidateQueries({ queryKey: ['dashboard'] })
    },
    onError: (error: Error) => { setMessage(error.message); setProgress(null) },
  })
  function selectFiles(files: FileList | null, isFolder: boolean) {
    if (!files?.length || !caseId) return
    const list = Array.from(files)
    const paths = list.map((file) => (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name)
    setMessage(isFolder ? `Uploading folder (${list.length} files, skipping unsupported)…` : 'Uploading and hashing evidence…')
    setProgress(0)
    upload.mutate({ files: list, paths, isFolder })
  }
  return <div><PageHeading eyebrow="EVIDENCE CONTROL" title="Evidence Vault" description="Import files/folders or access local external hard drives directly in read-only mode without uploading." action={<Button onClick={() => input.current?.click()} disabled={!caseId || upload.isPending}><FilePlus2 size={15} /> Import evidence</Button>} />
    <input ref={input} className="visually-hidden" type="file" multiple onChange={(event) => { selectFiles(event.currentTarget.files, false); event.currentTarget.value = '' }} />
    <div className="evidence-tools"><Card className="evidence-upload-card"><div className="evidence-upload-icon"><FolderOpen size={19} /></div><div><strong>Import evidence files or a folder</strong><p>Files are streamed in 1 MiB chunks, hashed with SHA-256 and SHA-512, and stored under opaque names. Folder uploads preserve relative paths and automatically skip unsupported file types.</p></div><label className="evidence-case-select">Investigation<select value={caseId} onChange={(event) => setCaseId(event.target.value)}><option value="">Select a case</option>{cases.data?.map((item) => <option key={item.id} value={item.id}>{item.case_number} · {item.title}</option>)}</select></label><label className="evidence-case-select">Source info<input value={sourceInfo} onChange={(event) => setSourceInfo(event.target.value)} placeholder="e.g. Workstation-01 SSD" maxLength={500} /></label><label className="evidence-case-select">Acquired at<input type="datetime-local" value={acquiredAt} onChange={(event) => setAcquiredAt(event.target.value)} /></label><Button variant="secondary" onClick={() => input.current?.click()} disabled={!caseId || upload.isPending}>Choose files</Button><Button variant="secondary" onClick={() => folderInput.current?.click()} disabled={!caseId || upload.isPending}>Choose folder</Button><input ref={folderInput} className="visually-hidden" type="file" multiple onChange={(event) => { selectFiles(event.currentTarget.files, true); event.currentTarget.value = '' }} /></Card></div>
    <ExternalDrivesPanel caseId={caseId} onRegistered={() => { void client.invalidateQueries({ queryKey: ['evidence'] }); void client.invalidateQueries({ queryKey: ['dashboard'] }) }} />
    {progress !== null && <Card className="upload-progress"><div><strong>{progress < 100 ? 'Transferring evidence' : 'Hashing and validating on server'}</strong><span>{progress < 100 ? `${progress}% uploaded` : 'Upload complete · integrity hashes are being finalized'}</span></div><div className="progress-track"><i style={{ width: `${Math.max(progress, progress === 100 ? 100 : 2)}%` }} /></div></Card>}
    {message && <div className="evidence-message" role="status">{message}</div>}
    <Card className="evidence-inventory"><div className="evidence-list-tools"><label className="search-field"><Search size={16} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search evidence filenames" aria-label="Search evidence" /></label><select value={evidenceType} onChange={(event) => setEvidenceType(event.target.value)} aria-label="Filter by evidence type"><option value="">All evidence types</option>{EVIDENCE_TYPES.map((type) => <option key={type.value} value={type.value}>{type.label}</option>)}</select>{(caseId || evidenceType) && <button className="text-control" onClick={() => { setCaseId(''); setEvidenceType('') }}>Clear filters</button>}</div>
      {inventory.isLoading ? <TableSkeleton rows={5} /> : inventory.error ? <ErrorState message={inventory.error.message} retry={() => void inventory.refetch()} /> : inventory.data?.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>EVIDENCE</th><th>TYPE</th><th>SIZE</th><th>INTEGRITY</th><th>IMPORTED</th><th /></tr></thead><tbody>{inventory.data.map((item) => <tr key={item.id}><td><Link className="table-case-link" to={`/evidence/${item.id}`}><span className="mono-label">{item.id.slice(0, 8).toUpperCase()}</span><strong>{item.filename}</strong><small>{item.case_id}</small></Link></td><td>{item.evidence_type.replaceAll('_', ' ')}</td><td>{formatBytes(item.size_bytes)}</td><td><span className={`integrity-pill ${item.verification_status === 'Verified' ? 'integrity-good' : 'integrity-alert'}`}>{item.verification_status === 'Verified' ? <Check size={12} /> : <ShieldAlert size={12} />}{item.verification_status}</span></td><td>{formatDateTime(item.imported_at)}</td><td><Link className="row-open" aria-label={`Open ${item.filename}`} to={`/evidence/${item.id}`}><ClipboardCheck size={15} /></Link></td></tr>)}</tbody></table></div> : <div className="empty-panel"><div className="empty-icon"><FileArchive size={20} /></div><strong>{search || evidenceType ? 'No matching evidence' : 'Evidence vault is empty'}</strong><span>{search || evidenceType ? 'Try another filename search or evidence type filter.' : 'Choose an investigation and import an evidence file or folder.'}</span></div>}</Card>
  </div>
}

export function EvidenceDetailPage() {
  const { evidenceId = '' } = useParams()
  const client = useQueryClient()
  const toast = useToast()
  const [activeJob, setActiveJob] = useState<HashJob | null>(null)
  const [jobError, setJobError] = useState('')
  const [recipient, setRecipient] = useState('')
  const [reason, setReason] = useState('')
  const query = useQuery({ queryKey: ['evidence-detail', evidenceId], queryFn: () => request<EvidenceDetail>(`/evidence/${evidenceId}`), enabled: Boolean(evidenceId) })

  useEffect(() => {
    if (!activeJob || activeJob.status === 'completed' || activeJob.status === 'failed' || activeJob.status === 'interrupted') return
    const timer = window.setInterval(async () => {
      try {
        const next = await request<HashJob>(`/evidence/${evidenceId}/jobs/${activeJob.job_id}`)
        setActiveJob(next)
        if (next.status === 'completed' || next.status === 'failed' || next.status === 'interrupted') {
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
    onSuccess: (res) => toast.success(`Custody chain anchored (${res.witness_type}). SHA-256: ${res.chain_digest_sha256.slice(0, 20)}…`),
    onError: (err: Error) => toast.error(err.message),
  })
  function submitTransfer(event: FormEvent<HTMLFormElement>) { event.preventDefault(); if (recipient.trim()) transfer.mutate() }

  if (query.isLoading) return <LoadingState label="Opening evidence record" />
  if (query.error || !query.data) return <ErrorState message={query.error?.message ?? 'Evidence not found'} retry={() => void query.refetch()} />
  const item = query.data
  const isDriveRef = item.evidence_type === 'external_drive'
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
      toast.error(error instanceof Error ? error.message : 'Download failed')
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
      toast.success('Custody proof JSON exported.')
    } catch (error) {
      toast.error(error instanceof Error ? error.message : 'Proof export failed')
    }
  }

  return <div><Link className="back-link" to="/evidence">← Evidence Vault</Link><PageHeading eyebrow="EVIDENCE RECORD" title={item.filename} description={`Evidence ${item.id} · Case ${item.case_id}`} action={!isDriveRef ? <div className="heading-actions"><Button variant="secondary" disabled={startVerify.isPending || jobBusy} onClick={() => startVerify.mutate('original')}><Fingerprint size={14} />{jobBusy && activeJob?.target === 'original' ? `Hashing ${activeJob.percent}%…` : 'Verify original'}</Button>{hasWorkingCopy && <Button variant="secondary" disabled={startVerify.isPending || jobBusy} onClick={() => startVerify.mutate('working_copy')}><Fingerprint size={14} />{jobBusy && activeJob?.target === 'working_copy' ? `Hashing ${activeJob.percent}%…` : 'Verify working copy'}</Button>}<Button disabled={copy.isPending || hasWorkingCopy} onClick={() => copy.mutate()}><FileArchive size={14} />{copy.isPending ? 'Preparing…' : 'Create working copy'}</Button></div> : undefined} />
    {(jobError || copy.error || transfer.error) && <div className="inline-error">{jobError || copy.error?.message || transfer.error?.message}</div>}
    {isDriveRef && <div className="evidence-message">In-place external drive directory reference (no uploaded file). Re-run <strong>Run HDD Forensics (No Upload)</strong> in the Evidence Vault to refresh artifacts.</div>}
    {activeJob && (activeJob.status === 'queued' || activeJob.status === 'running') && <Card className="upload-progress"><div><strong>Hashing {activeJob.target.replace('_', ' ')} ({activeJob.status})</strong><span>{formatBytes(activeJob.processed_bytes)} / {formatBytes(activeJob.total_bytes)} · {activeJob.percent}%</span></div><div className="progress-track"><i style={{ width: `${Math.max(activeJob.percent, 2)}%` }} /></div></Card>}
    {(activeJob?.status === 'failed' || activeJob?.status === 'interrupted') && <div className="evidence-message evidence-message-error">Verification job {activeJob.status}: {activeJob.error ?? 'Unknown error'}</div>}
    {activeJob?.status === 'completed' && activeJob.result && <div className={`evidence-message ${activeJob.result.matched ? '' : 'evidence-message-error'}`}>{activeJob.result.matched ? `Integrity verified (${activeJob.result.target.replace('_', ' ')}): stored bytes match both recorded hashes.` : `Integrity failure (${activeJob.result.target.replace('_', ' ')}): stored bytes differ from the import record.`}</div>}
    <div className="detail-grid evidence-detail-grid"><Card className="detail-main"><div className="detail-statusline"><span className={`integrity-pill ${item.verification_status === 'Verified' ? 'integrity-good' : 'integrity-alert'}`}>{item.verification_status === 'Verified' ? <Check size={12} /> : <ShieldAlert size={12} />}{item.verification_status}</span><span className="ft-badge">{item.evidence_type.replaceAll('_', ' ')}</span><span className="detail-date">{formatBytes(item.size_bytes)}</span></div><div className="hash-block"><label>SHA-256</label><code>{item.sha256}</code><label>SHA-512</label><code>{item.sha512}</code></div><div className="detail-section"><div className="detail-section-heading"><div><div className="section-kicker">CHAIN OF CUSTODY</div><h2>Custody history</h2></div><span className={`ft-badge ${item.custody_valid ? 'ft-badge-green' : 'ft-badge-amber'}`}>{item.custody_valid ? 'HASH CHAIN VALID' : 'CHAIN CHECK FAILED'}</span></div>{item.custody_events.length ? <div className="custody-list">{item.custody_events.map((event) => <article key={event.id} className="custody-item"><i /><div><strong>{event.action.replaceAll('.', ' ')}</strong><span>{formatDateTime(event.created_at)} · {event.user_id ?? 'System'}</span><code>{event.event_hash.slice(0, 24)}…</code></div></article>)}</div> : <div className="notes-empty">No custody events recorded.</div>}</div><div className="detail-section"><div className="section-kicker">INTEGRITY CHECKS</div>{item.integrity_checks.length ? item.integrity_checks.map((check) => <div className="integrity-history" key={check.id}><span>{check.target} · {check.matched ? 'match' : 'mismatch'}</span><time>{formatDateTime(check.created_at)}</time></div>) : <div className="notes-empty">No verification checks have been run since import.</div>}</div></Card><aside className="detail-side"><Card className="side-card"><div className="section-kicker">ACQUISITION DETAILS</div><Info label="Imported" value={formatDateTime(item.imported_at)} /><Info label="Acquisition time" value={item.acquired_at ? formatDateTime(item.acquired_at) : 'Not provided'} /><Info label="Investigator ID" value={item.investigator_id} /><Info label="Source" value={item.source_info || 'Not provided'} /><Info label="Analysis status" value={item.analysis_status} />{!isDriveRef && <a className="download-evidence" href={`${API}/evidence/${item.id}/download`} onClick={(event) => { event.preventDefault(); void downloadObject(false) }}><Download size={14} /> Stream original</a>}{hasWorkingCopy && <a className="download-evidence" href="#working-copy" onClick={(event) => { event.preventDefault(); void downloadObject(true) }}><Download size={14} /> Stream working copy</a>}<div className="mt-3 flex flex-col gap-2"><Button variant="secondary" disabled={anchor.isPending} onClick={() => anchor.mutate()}>Anchor custody digest</Button><Button variant="secondary" onClick={() => void exportCustodyProof()}>Export custody proof JSON</Button></div></Card><Card className="side-card"><div className="section-kicker">RECORD CUSTODY TRANSFER</div><form className="record-form" onSubmit={submitTransfer}><label>Recipient<input required maxLength={200} value={recipient} onChange={(event) => setRecipient(event.target.value)} placeholder="Lab, reviewer, or investigator" /></label><label>Reason<input maxLength={1000} value={reason} onChange={(event) => setReason(event.target.value)} placeholder="Optional transfer notes" /></label><Button variant="secondary" type="submit" disabled={transfer.isPending || !recipient.trim()}><ArrowRightLeft size={14} />{transfer.isPending ? 'Recording…' : 'Record transfer'}</Button></form></Card><Card className="side-card"><div className="evidence-unavailable"><FileClock size={16} /><div><strong>Forensic analysis engines</strong><span className="block">Open this evidence in the dedicated engine workspaces:</span><div className="mt-2 flex flex-wrap gap-x-2.5 gap-y-1 text-xs"><Link to="/forensics/disk" className="text-cyan-300 underline">Disk</Link><Link to="/forensics/memory" className="text-cyan-300 underline">Memory</Link><Link to="/forensics/network" className="text-cyan-300 underline">Network</Link><Link to="/forensics/browser" className="text-cyan-300 underline">Browser</Link><Link to="/forensics/mobile" className="text-cyan-300 underline">Mobile</Link></div></div></div></Card></aside></div>
  </div>
}
function Info({ label, value }: { label: string; value: string }) { return <div className="info-row"><span>{label}</span><strong>{value}</strong></div> }

type DrivePartition = { name: string; path: string; size: string; fstype: string | null; label: string | null; mountpoint: string | null; mounted: boolean; readable: boolean }
type ExternalDrive = { name: string; path: string; size: string; model: string; transport: string; removable: boolean; hotplug: boolean; mountpoint: string | null; mounted: boolean; readable: boolean; partitions: DrivePartition[] }
type DriveGrant = { root_path: string; label: string; granted_at: string; mode: string }
type BrowseEntry = { name: string; rel_path: string; full_path: string; is_dir: boolean; size_bytes: number; modified_at: string; extension: string; supported_evidence: boolean }

function ExternalDrivesPanel({ caseId, onRegistered }: { caseId: string; onRegistered: () => void }) {
  const client = useQueryClient()
  const confirm = useConfirm()
  const toast = useToast()
  const [customPath, setCustomPath] = useState('')
  const [activeRoot, setActiveRoot] = useState('')
  const [subpath, setSubpath] = useState('')
  const [driveMsg, setDriveMsg] = useState('')
  const [driveErr, setDriveErr] = useState('')

  const drives = useQuery({
    queryKey: ['local-drives'],
    queryFn: () => request<{ drives: ExternalDrive[]; grants: DriveGrant[] }>('/local-drives'),
  })
  const browse = useQuery({
    queryKey: ['local-drive-browse', activeRoot, subpath],
    queryFn: () => request<{ root_path: string; current_subpath: string; entries: BrowseEntry[] }>(`/local-drives/browse?${new URLSearchParams({ root_path: activeRoot, subpath })}`),
    enabled: Boolean(activeRoot),
  })

  const grant = useMutation({
    mutationFn: ({ path, label }: { path: string; label: string }) => request<DriveGrant>('/local-drives/grant', { method: 'POST', body: JSON.stringify({ path, label }) }),
    onSuccess: (g) => {
      setDriveErr('')
      setDriveMsg(`Read-only in-place access granted to ${g.root_path} (no data will be uploaded).`)
      setActiveRoot(g.root_path)
      setSubpath('')
      void client.invalidateQueries({ queryKey: ['local-drives'] })
    },
    onError: (err: Error) => setDriveErr(err.message),
  })

  const mountDrive = useMutation({
    mutationFn: (device: string) => request<{ device: string; mountpoint: string | null }>('/local-drives/mount', { method: 'POST', body: JSON.stringify({ device }) }),
    onSuccess: (res) => {
      setDriveErr('')
      setDriveMsg(`Mounted ${res.device} read-only${res.mountpoint ? ` at ${res.mountpoint}` : ''}.`)
      void client.invalidateQueries({ queryKey: ['local-drives'] })
      if (res.mountpoint) {
        grant.mutate({ path: res.mountpoint, label: res.device })
      }
    },
    onError: (err: Error) => setDriveErr(err.message),
  })

  const unmountDrive = useMutation({
    mutationFn: (device: string) => request<{ device: string }>('/local-drives/unmount', { method: 'POST', body: JSON.stringify({ device }) }),
    onSuccess: (res) => {
      setDriveErr('')
      setDriveMsg(`Safely unmounted ${res.device}.`)
      setActiveRoot('')
      setSubpath('')
      void client.invalidateQueries({ queryKey: ['local-drives'] })
    },
    onError: (err: Error) => setDriveErr(err.message),
  })

  const revoke = useMutation({
    mutationFn: (path: string) => request('/local-drives/revoke', { method: 'POST', body: JSON.stringify({ path }) }),
    onSuccess: (_, path) => {
      if (activeRoot === path) { setActiveRoot(''); setSubpath('') }
      setDriveMsg(`Access revoked for ${path}.`)
      void client.invalidateQueries({ queryKey: ['local-drives'] })
    },
  })

  const hashFileLocal = useMutation({
    mutationFn: (file_path: string) => request<{ filename: string; size_bytes: number; sha256: string }>('/local-drives/hash', { method: 'POST', body: JSON.stringify({ file_path }) }),
    onSuccess: (res) => { setDriveErr(''); setDriveMsg(`Hashed in place (no upload): ${res.filename} (${formatBytes(res.size_bytes)}) — SHA-256: ${res.sha256}`) },
    onError: (err: Error) => setDriveErr(err.message),
  })

  const registerLocal = useMutation({
    mutationFn: (file_path: string) => request<{ filename: string; sha256: string }>('/local-drives/register', { method: 'POST', body: JSON.stringify({ case_id: caseId, file_path }) }),
    onSuccess: (res) => {
      setDriveErr('')
      setDriveMsg(`Registered zero-copy reference (no upload): ${res.filename} — SHA-256: ${res.sha256.slice(0, 20)}…`)
      onRegistered()
    },
    onError: (err: Error) => setDriveErr(err.message),
  })

  const analyzeDrive = useMutation({
    mutationFn: (root_path: string) => request<{ job_id: string; evidence_id: string; artifacts_created: number; summary: { files_scanned: number; files_hashed: number; suspicious_files: number; total_bytes: number }; warnings: string[] }>('/local-drives/analyze', { method: 'POST', body: JSON.stringify({ case_id: caseId, root_path }) }),
    onSuccess: (res) => {
      setDriveErr('')
      setDriveMsg(`HDD forensic scan complete (no upload): ${res.summary.files_scanned} files scanned, ${res.summary.files_hashed} hashed, ${res.summary.suspicious_files} suspicious, ${res.artifacts_created} artifacts saved.`)
      onRegistered()
      void client.invalidateQueries({ queryKey: ['forensics-jobs'] })
      void client.invalidateQueries({ queryKey: ['forensics-artifacts'] })
    },
    onError: (err: Error) => setDriveErr(err.message),
  })

  async function requestAccess(path: string, label: string) {
    const ok = await confirm({
      title: 'Allow read-only access?',
      message: `Allow FusionTrace read-only, in-place access to "${path}"?\n\nNo files will be uploaded or modified.`,
      confirmLabel: 'Allow read-only access',
    })
    if (ok) grant.mutate({ path, label })
  }

  async function requestMount(devicePath: string) {
    const ok = await confirm({
      title: 'Mount drive read-only?',
      message: `Mount ${devicePath} in read-only mode and grant FusionTrace in-place access?\n\nNo data will be modified or uploaded.`,
      confirmLabel: 'Mount read-only',
    })
    if (ok) mountDrive.mutate(devicePath)
  }

  async function requestRevoke(rootPath: string) {
    const ok = await confirm({
      title: 'Revoke drive access?',
      message: `Revoke read-only access to "${rootPath}"? Active references to this drive will be blocked until you re-grant access.`,
      confirmLabel: 'Revoke access',
      tone: 'danger',
    })
    if (ok) {
      revoke.mutate(rootPath)
      toast.info(`Access revoked for ${rootPath}.`)
    }
  }

  return <Card className="mb-3 p-4 space-y-3">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex items-center gap-2">
        <HardDrive size={18} className="text-cyan-400" />
        <div>
          <strong className="text-xs font-semibold text-slate-100 inline-flex items-center gap-1.5">External Hard Drives (Direct Read-Only — No Upload) <HelpTooltip text="Read-only mode lets you browse, hash, and scan files straight from a USB/external hard drive without modifying it or copying data into the vault." /></strong>
          <p className="text-[11px] text-slate-400">Dynamically detects attached USB/external drives. Access files in place to browse, hash, and register zero-copy references into a case without uploading data.</p>
        </div>
      </div>
      <Button variant="secondary" onClick={() => void drives.refetch()}><RefreshCw size={13} /> Scan drives</Button>
    </div>

    {drives.data?.drives.length ? (
      <div className="grid gap-2 md:grid-cols-2">
        {drives.data.drives.map((d) => (
          <div key={d.path} className="rounded border border-slate-700/80 bg-slate-900/50 p-3 text-xs space-y-1.5">
            <div className="flex items-center justify-between">
              <strong className="text-slate-100">{d.model} ({d.size})</strong>
              <span className="mono-label">{d.path} · {d.transport}</span>
            </div>
            {d.mountpoint && (
              <div className="flex items-center justify-between gap-2">
                <span className="text-emerald-300">Mounted: {d.mountpoint}</span>
                <Button variant="secondary" onClick={() => requestAccess(d.mountpoint!, d.model)}><ShieldCheck size={12} /> Allow Access</Button>
              </div>
            )}
            {d.partitions.map((p) => (
              <div key={p.path} className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-1.5">
                <span className="mono-label text-slate-300">{p.path} ({p.size}){p.mountpoint ? ` → ${p.mountpoint}` : ' — unmounted'}</span>
                {p.mountpoint ? (
                  <div className="flex gap-1.5">
                    <Button variant="secondary" onClick={() => requestAccess(p.mountpoint!, p.label || p.name)}><ShieldCheck size={12} /> Allow Access</Button>
                    <Button variant="secondary" disabled={unmountDrive.isPending} onClick={() => unmountDrive.mutate(p.path)}>Unmount</Button>
                  </div>
                ) : (
                  <Button variant="secondary" disabled={mountDrive.isPending} onClick={() => void requestMount(p.path)}>
                    {mountDrive.isPending ? 'Mounting…' : 'Mount Read-Only'}
                  </Button>
                )}
              </div>
            ))}
          </div>
        ))}
      </div>
    ) : (
      <div className="text-xs text-slate-400">No USB/external block devices detected.</div>
    )}

    <div className="flex flex-wrap items-end gap-2 border-t border-slate-800 pt-3">
      <label className="evidence-case-select flex-1 min-w-[260px]">
        Or grant access to a mounted external drive folder path
        <input value={customPath} onChange={(e) => setCustomPath(e.target.value)} placeholder="/media/abhishek/MYDRIVE or /mnt/usb" />
      </label>
      <Button variant="secondary" disabled={!customPath.trim()} onClick={() => requestAccess(customPath.trim(), 'Custom mounted folder')}>
        <ShieldCheck size={13} /> Allow Access
      </Button>
    </div>

    {drives.data && drives.data.grants.length > 0 && (
      <div className="flex flex-wrap gap-2">
        {drives.data.grants.map((g) => (
          <div key={g.root_path} className="flex items-center gap-2 rounded border border-cyan-700/50 bg-slate-900 px-2.5 py-1 text-xs">
            <button type="button" className="text-cyan-300 underline" onClick={() => { setActiveRoot(g.root_path); setSubpath('') }}>{g.root_path}</button>
            <button type="button" className="text-slate-400 hover:text-rose-300" onClick={() => void requestRevoke(g.root_path)}>Revoke</button>
          </div>
        ))}
      </div>
    )}

    {driveMsg && <div className="evidence-message" role="status">{driveMsg}</div>}
    {driveErr && <div className="inline-error" role="alert">{driveErr}</div>}

    {activeRoot && (
      <div className="rounded border border-slate-700/80 bg-slate-950/50 p-3 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="mono-label">Browsing: {activeRoot}{subpath ? `/${subpath}` : ''}</span>
          <div className="flex flex-wrap items-center gap-2">
            {subpath && <button type="button" className="text-cyan-300 underline" onClick={() => setSubpath(subpath.split('/').slice(0, -1).join('/'))}>← Parent folder</button>}
            <Button disabled={!caseId || analyzeDrive.isPending} onClick={() => analyzeDrive.mutate(activeRoot)}>
              <Search size={13} /> {analyzeDrive.isPending ? 'Scanning HDD…' : caseId ? 'Run HDD Forensics (No Upload)' : 'Select a case above'}
            </Button>
          </div>
        </div>
        {analyzeDrive.data && (
          <div className="flex flex-wrap items-center gap-3 rounded border border-emerald-700/50 bg-emerald-950/30 px-3 py-1.5 text-[11px] text-emerald-200">
            <span>Findings saved to case ({analyzeDrive.data.artifacts_created} artifacts). Open:</span>
            <Link to="/forensics/disk" className="text-cyan-300 underline">Disk Forensics</Link>
            <Link to="/intelligence" className="text-cyan-300 underline">AI Intelligence</Link>
            <Link to="/correlation" className="text-cyan-300 underline">Correlation</Link>
          </div>
        )}
        {browse.isLoading ? <LoadingState label="Reading external drive directory" /> : browse.error ? <div className="inline-error" role="alert">{browse.error.message}</div> : browse.data?.entries.length ? (
          <div className="table-scroll">
            <table className="data-table">
              <thead><tr><th>NAME</th><th>SIZE</th><th>SUPPORTED</th><th>IN-PLACE ACTIONS (NO UPLOAD)</th></tr></thead>
              <tbody>
                {browse.data.entries.map((entry) => (
                  <tr key={entry.rel_path}>
                    <td>
                      {entry.is_dir ? (
                        <button type="button" className="flex items-center gap-1.5 text-cyan-300 underline" onClick={() => setSubpath(entry.rel_path)}>
                          <Folder size={13} /> {entry.name}
                        </button>
                      ) : (
                        <span className="mono-label">{entry.name}</span>
                      )}
                    </td>
                    <td>{entry.is_dir ? '—' : formatBytes(entry.size_bytes)}</td>
                    <td>{entry.is_dir ? 'Folder' : entry.supported_evidence ? 'Yes' : 'Hash only'}</td>
                    <td>
                      {!entry.is_dir && (
                        <div className="flex gap-1.5">
                          <Button variant="secondary" disabled={hashFileLocal.isPending} onClick={() => hashFileLocal.mutate(entry.full_path)}>Hash</Button>
                          {entry.supported_evidence && (
                            <Button disabled={!caseId || registerLocal.isPending} onClick={() => registerLocal.mutate(entry.full_path)}>
                              {caseId ? 'Add to Case (No Upload)' : 'Select Case First'}
                            </Button>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <div className="subtle-text">Directory is empty.</div>}
      </div>
    )}
  </Card>
}
