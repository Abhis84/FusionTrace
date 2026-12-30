import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, ArrowRight, CalendarDays, FileClock, MessageSquareText, Plus, Search, UserRoundPlus } from 'lucide-react'
import { request, type CaseInput, type CaseListItem, type CaseRecord, type CaseUpdate, type User } from '../api'
import { TableSkeleton, useConfirm, useToast } from '../components/feedback'
import { Button, Card, ErrorState, LoadingState, PageHeading } from '../components/ui'
import { formatDate, formatDateTime } from '../components/utils'
import { useSession } from '../session'

const statuses = ['New', 'In Progress', 'Under Analysis', 'Review Required', 'Completed', 'Archived']
const priorities = ['Low', 'Medium', 'High', 'Critical']

export function InvestigationsPage() {
  const [search, setSearch] = useState('')
  const [status, setStatus] = useState('')
  const query = useQuery({ queryKey: ['cases', search, status], queryFn: () => request<CaseListItem[]>(`/cases${search || status ? `?${new URLSearchParams({ ...(search ? { q: search } : {}), ...(status ? { status } : {}) })}` : ''}`) })
  return <div><PageHeading eyebrow="CASE REGISTER" title="Investigations" description="Search and manage the cases assigned to your account." action={<Link to="/investigations/new" className="button-link"><Plus size={16} /> New investigation</Link>} />
    <Card className="case-list-card"><div className="case-filters"><label className="search-field"><Search size={16} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search case ID, title, or description" aria-label="Search investigations" /></label><select value={status} onChange={(event) => setStatus(event.target.value)} aria-label="Filter by status"><option value="">All statuses</option>{statuses.map((item) => <option key={item}>{item}</option>)}</select></div>
      {query.isLoading ? <TableSkeleton rows={5} /> : query.error ? <ErrorState message={query.error.message} retry={() => void query.refetch()} /> : query.data?.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>INVESTIGATION</th><th>STATUS</th><th>PRIORITY</th><th>LEAD</th><th>UPDATED</th><th /></tr></thead><tbody>{query.data.map((item) => <tr key={item.id}><td><Link className="table-case-link" to={`/investigations/${item.id}`}><span className="mono-label">{item.case_number}</span><strong>{item.title}</strong><small>{item.description || 'No description added'}</small></Link></td><td><span className={`status-pill status-${item.status.toLowerCase().replaceAll(' ', '-')}`}>{item.status}</span></td><td><span className={`priority-label priority-${item.priority.toLowerCase()}`}><i />{item.priority}</span></td><td>{item.creator_name}</td><td>{formatDate(item.updated_at)}</td><td><Link className="row-open" aria-label={`Open ${item.case_number}`} to={`/investigations/${item.id}`}><ArrowRight size={15} /></Link></td></tr>)}</tbody></table></div> : <div className="empty-panel"><div className="empty-icon"><Search size={20} /></div><strong>{search || status ? 'No matching cases' : 'No investigations yet'}</strong><span>{search || status ? 'Try another search or status filter.' : 'Create an investigation to start a case workspace.'}</span>{!search && !status && <Link className="quiet-action" to="/investigations/new">Create investigation <ArrowRight size={14} /></Link>}</div>}
    </Card></div>
}

export function NewInvestigationPage() {
  const navigate = useNavigate()
  const client = useQueryClient()
  const create = useMutation({ mutationFn: (input: CaseInput) => request<CaseRecord>('/cases', { method: 'POST', body: JSON.stringify(input) }), onSuccess: (caseRecord) => { void client.invalidateQueries({ queryKey: ['cases'] }); void client.invalidateQueries({ queryKey: ['dashboard'] }); navigate(`/investigations/${caseRecord.id}`) } })
  return <div><Link className="back-link" to="/investigations"><ArrowLeft size={15} /> Back to investigations</Link><PageHeading eyebrow="CASE MANAGEMENT" title="New investigation" description="Create a case to organize evidence, forensic analyses, AI findings, timeline events, and PDF reports." /><Card className="form-card"><CaseForm onSubmit={(values) => create.mutate(values)} pending={create.isPending} error={create.error?.message} submitLabel="Create investigation" /></Card></div>
}

function CaseForm({ initial, onSubmit, pending, error, submitLabel }: { initial?: CaseRecord; onSubmit: (input: CaseInput) => void; pending: boolean; error?: string; submitLabel: string }) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const incident = String(form.get('incident_date') ?? '')
    onSubmit({ title: String(form.get('title') ?? '').trim(), description: String(form.get('description') ?? '').trim(), status: String(form.get('status') ?? 'New'), priority: String(form.get('priority') ?? 'Medium'), incident_date: incident ? `${incident}T00:00:00.000Z` : null })
  }
  return <form className="record-form" onSubmit={submit}><div className="form-grid"><label>Investigation title<input name="title" required minLength={1} maxLength={200} defaultValue={initial?.title} placeholder="Investigation title" /></label><div className="form-two"><label>Case status<select name="status" defaultValue={initial?.status ?? 'New'}>{statuses.filter((item) => item !== 'Archived' || initial?.status === 'Archived').map((item) => <option key={item}>{item}</option>)}</select></label><label>Priority<select name="priority" defaultValue={initial?.priority ?? 'Medium'}>{priorities.map((item) => <option key={item}>{item}</option>)}</select></label></div><label>Description<textarea name="description" rows={5} maxLength={10000} defaultValue={initial?.description} placeholder="Scope, known context, and investigative objectives" /></label><label>Incident date <span className="subtle-text">Optional</span><input name="incident_date" type="date" defaultValue={initial?.incident_date?.slice(0, 10)} /></label></div>{error && <div className="inline-error" role="alert">{error}</div>}<div className="form-actions"><Link className="button-link button-outline" to={initial ? `/investigations/${initial.id}` : '/investigations'}>Cancel</Link><Button disabled={pending}>{pending ? 'Saving…' : submitLabel}<ArrowRight size={15} /></Button></div></form>
}

export function CaseDetailPage() {
  const { caseId = '' } = useParams()
  const { user } = useSession()
  const client = useQueryClient()
  const toast = useToast()
  const confirm = useConfirm()
  const [editing, setEditing] = useState(false)
  const query = useQuery({ queryKey: ['case', caseId], queryFn: () => request<CaseRecord>(`/cases/${caseId}`), enabled: Boolean(caseId) })
  const update = useMutation({ mutationFn: (input: CaseUpdate) => request<CaseRecord>(`/cases/${caseId}`, { method: 'PATCH', body: JSON.stringify(input) }), onSuccess: (value) => { client.setQueryData(['case', caseId], value); void client.invalidateQueries({ queryKey: ['cases'] }); void client.invalidateQueries({ queryKey: ['dashboard'] }); setEditing(false); toast.success('Case updated.') }, onError: (e: Error) => toast.error(e.message) })
  const archive = useMutation({ mutationFn: () => request<CaseRecord>(`/cases/${caseId}`, { method: 'DELETE' }), onSuccess: (value) => { client.setQueryData(['case', caseId], value); void client.invalidateQueries({ queryKey: ['cases'] }); void client.invalidateQueries({ queryKey: ['dashboard'] }); toast.info('Case archived.') }, onError: (e: Error) => toast.error(e.message) })
  const addNote = useMutation({ mutationFn: (body: string) => request(`/cases/${caseId}/notes`, { method: 'POST', body: JSON.stringify({ body }) }), onSuccess: () => { void client.invalidateQueries({ queryKey: ['case', caseId] }); toast.success('Note added to case journal.') } })
  async function handleArchive(title: string) {
    const ok = await confirm({
      title: 'Archive investigation?',
      message: `Archive "${title}"? Its evidence, notes, and custody history will be preserved read-only.`,
      confirmLabel: 'Archive case',
      tone: 'danger',
    })
    if (ok) archive.mutate()
  }
  if (query.isLoading) return <LoadingState label="Opening investigation record" />
  if (query.error || !query.data) return <ErrorState message={query.error?.message ?? 'Case not found'} retry={() => void query.refetch()} />
  const record = query.data
  const canEdit = user?.role === 'administrator' || record.created_by === user?.id
  return <div><Link className="back-link" to="/investigations"><ArrowLeft size={15} /> Investigations</Link><PageHeading eyebrow={record.case_number} title={record.title} description={`Created by ${record.creator_name} · ${formatDate(record.created_at)}`} action={<div className="heading-actions"><Link className="button-link button-outline" to={`/evidence?case_id=${encodeURIComponent(record.id)}`}>Add evidence</Link>{canEdit && record.status !== 'Archived' && <Button variant="secondary" onClick={() => setEditing(!editing)}>{editing ? 'Close editor' : 'Edit case'}</Button>}{canEdit && record.status !== 'Archived' && <Button variant="danger" disabled={archive.isPending} onClick={() => void handleArchive(record.title)}>{archive.isPending ? 'Archiving…' : 'Archive case'}</Button>}</div>} />
    {editing && <Card className="form-card case-edit-card"><div className="section-kicker">UPDATE CASE RECORD</div><CaseForm initial={record} onSubmit={(input) => update.mutate(input)} pending={update.isPending} error={update.error?.message} submitLabel="Save changes" /></Card>}
    <div className="detail-grid"><Card className="detail-main"><div className="detail-statusline"><span className={`status-pill status-${record.status.toLowerCase().replaceAll(' ', '-')}`}>{record.status}</span><span className={`priority-label priority-${record.priority.toLowerCase()}`}><i />{record.priority} priority</span><span className="detail-date"><CalendarDays size={14} /> Incident date {formatDate(record.incident_date)}</span></div><div className="detail-section"><div className="section-kicker">CASE DESCRIPTION</div><p className="case-description">{record.description || 'No description has been recorded for this investigation.'}</p></div><div className="detail-section"><div className="detail-section-heading"><div><div className="section-kicker">INVESTIGATION NOTES</div><h2>Case journal</h2></div><MessageSquareText size={17} className="heading-icon" /></div><NoteComposer pending={addNote.isPending} error={addNote.error?.message} onAdd={(value) => addNote.mutate(value)} />{record.notes.length ? <div className="note-list">{record.notes.map((note) => <article key={note.id} className="note-item"><div className="note-avatar">{note.author_name.slice(0, 1).toUpperCase()}</div><div><div className="note-head"><strong>{note.author_name}</strong><time>{formatDateTime(note.created_at)}</time></div><p>{note.body}</p></div></article>)}</div> : <div className="notes-empty">No notes have been added to this case.</div>}</div></Card>
      <aside className="detail-side"><Card className="side-card"><div className="section-kicker">CASE INFORMATION</div><Info label="Case number" value={record.case_number} mono /><Info label="Created" value={formatDateTime(record.created_at)} /><Info label="Last updated" value={formatDateTime(record.updated_at)} /><Info label="Investigator lead" value={record.creator_name} /></Card><AssignmentCard caseId={record.id} members={record.members} canAssign={user?.role === 'administrator'} /><EvidenceSummaryCard caseId={record.id} /></aside>
    </div></div>
}

function Info({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) { return <div className="info-row"><span>{label}</span><strong className={mono ? 'mono-label' : ''}>{value}</strong></div> }

function EvidenceSummaryCard({ caseId }: { caseId: string }) {
  const query = useQuery({ queryKey: ['evidence', '', caseId], queryFn: () => request<{ id: string; filename: string; verification_status: string }[]>(`/evidence?case_id=${encodeURIComponent(caseId)}`) })
  const items = query.data ?? []
  return <Card className="side-card"><div className="section-kicker">EVIDENCE SUMMARY</div>{query.isLoading ? <span className="subtle-text">Loading evidence…</span> : query.error ? <span className="inline-error">{query.error.message}</span> : items.length ? <div className="member-list">{items.slice(0, 5).map((item) => <Link className="member-row" key={item.id} to={`/evidence/${item.id}`}><FileClock size={15} /><div><strong>{item.filename}</strong><span>{item.verification_status}</span></div></Link>)}<Link className="quiet-action" to={`/evidence?case_id=${encodeURIComponent(caseId)}`}>Open Evidence Vault <ArrowRight size={14} /></Link></div> : <div className="evidence-unavailable"><FileClock size={17} /><div><strong>No evidence imported</strong><span>Import files for this case from the Evidence Vault.</span></div></div>}{items.length === 0 && !query.isLoading && !query.error && <Link className="quiet-action" to={`/evidence?case_id=${encodeURIComponent(caseId)}`}>Open Evidence Vault <ArrowRight size={14} /></Link>}</Card>
}

function NoteComposer({ onAdd, pending, error }: { onAdd: (value: string) => void; pending: boolean; error?: string }) {
  const [text, setText] = useState('')
  function submit(event: FormEvent<HTMLFormElement>) { event.preventDefault(); if (text.trim()) { onAdd(text.trim()); setText('') } }
  return <form className="note-composer" onSubmit={submit}><textarea aria-label="Add an investigation note" value={text} onChange={(event) => setText(event.target.value)} maxLength={10000} rows={3} placeholder="Add a case note…" /><div className="note-submit-row">{error && <span className="inline-error">{error}</span>}<Button variant="secondary" disabled={pending || !text.trim()}><Plus size={14} /> Add note</Button></div></form>
}

function AssignmentCard({ caseId, members, canAssign }: { caseId: string; members: CaseRecord['members']; canAssign: boolean }) {
  const client = useQueryClient()
  const users = useQuery({ queryKey: ['users'], queryFn: () => request<User[]>('/users'), enabled: canAssign })
  const [userId, setUserId] = useState('')
  const assign = useMutation({ mutationFn: () => request(`/cases/${caseId}/members`, { method: 'POST', body: JSON.stringify({ user_id: userId, member_role: 'investigator' }) }), onSuccess: () => { void client.invalidateQueries({ queryKey: ['case', caseId] }); setUserId('') } })
  return <Card className="side-card"><div className="detail-section-heading"><div className="section-kicker">ASSIGNED INVESTIGATORS</div><UserRoundPlus size={16} className="heading-icon" /></div><div className="member-list">{members.length ? members.map((member) => <div className="member-row" key={member.user_id}><div className="member-avatar">{member.full_name.slice(0, 1).toUpperCase()}</div><div><strong>{member.full_name}</strong><span>{member.member_role}</span></div></div>) : <span className="subtle-text">No investigators assigned</span>}</div>{canAssign && <div className="assign-control">{users.isLoading ? <span className="subtle-text">Loading users…</span> : users.data?.length ? <><select aria-label="Select investigator" value={userId} onChange={(event) => setUserId(event.target.value)}><option value="">Assign investigator…</option>{users.data.filter((candidate) => !members.some((member) => member.user_id === candidate.id)).map((candidate) => <option key={candidate.id} value={candidate.id}>{candidate.full_name}</option>)}</select><Button variant="secondary" className="assign-button" disabled={!userId || assign.isPending} onClick={() => assign.mutate()}>{assign.isPending ? 'Assigning…' : <><Plus size={14} /> Assign</>}</Button></> : <span className="subtle-text">No other active accounts.</span>}{assign.error && <span className="inline-error">{assign.error.message}</span>}</div>}</Card>
}
