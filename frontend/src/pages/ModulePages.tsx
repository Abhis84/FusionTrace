import { useState, type FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ArrowRight, CheckCircle2, CircleHelp, KeyRound, Monitor, Moon, Search, ShieldAlert, Sun, UserRound } from 'lucide-react'
import { Link } from 'react-router-dom'
import { request, type AuditEvent, type User } from '../api'
import { TableSkeleton, useToast } from '../components/feedback'
import { Badge, Button, Card, ErrorState, PageHeading } from '../components/ui'
import { formatDateTime } from '../components/utils'
import { usePreferences } from '../preferences'
import { useSession } from '../session'

export function AuditLogsPage() {
  const [search, setSearch] = useState('')
  const query = useQuery({ queryKey: ['audit-logs'], queryFn: () => request<AuditEvent[]>('/audit-logs?limit=200') })
  const filtered = (query.data ?? []).filter((event) => {
    const q = search.trim().toLowerCase()
    if (!q) return true
    return (
      event.action.toLowerCase().includes(q) ||
      event.actor_name.toLowerCase().includes(q) ||
      event.object_type.toLowerCase().includes(q) ||
      (event.object_id ?? '').toLowerCase().includes(q)
    )
  })

  return (
    <div>
      <PageHeading
        eyebrow="GOVERNANCE"
        title="Audit logs"
        description="Chronological security and case events across the workspace. Access is restricted to administrators."
      />
      <Card className="audit-card">
        <div className="case-filters">
          <label className="search-field">
            <Search size={16} />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by action, user, object, or ID"
              aria-label="Filter audit logs"
            />
          </label>
          <span className="subtle-text">{filtered.length} event{filtered.length === 1 ? '' : 's'}</span>
        </div>
        {query.isLoading ? (
          <TableSkeleton rows={6} />
        ) : query.error ? (
          <div className="p-4"><ErrorState message={query.error.message} retry={() => void query.refetch()} /></div>
        ) : filtered.length ? (
          <div className="table-scroll">
            <table className="data-table audit-table">
              <thead><tr><th>EVENT</th><th>ACTOR</th><th>CASE</th><th>OBJECT</th><th>TIME</th></tr></thead>
              <tbody>
                {filtered.map((event) => (
                  <tr key={event.id}>
                    <td><span className="audit-action">{event.action}</span></td>
                    <td>{event.actor_name}</td>
                    <td>{event.case_id ? <Link to={`/investigations/${event.case_id}`}>Open case <ArrowRight size={12} /></Link> : '—'}</td>
                    <td>{event.object_type}{event.object_id ? ` · ${event.object_id.slice(0, 8)}` : ''}</td>
                    <td>{formatDateTime(event.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty-panel">
            <div className="empty-icon"><ShieldAlert size={19} /></div>
            <strong>{search ? 'No matching audit events' : 'No audit events yet'}</strong>
            <span>{search ? 'Try clearing or changing your search filter.' : 'Events will be recorded as users sign in and manage cases.'}</span>
          </div>
        )}
      </Card>
    </div>
  )
}

export function SettingsPage() {
  const { user, setUser } = useSession()
  const { theme, setTheme, density, setDensity, reduceMotion, setReduceMotion, resetOnboarding } = usePreferences()
  const toast = useToast()

  const [fullName, setFullName] = useState(user?.full_name ?? '')
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [pwError, setPwError] = useState('')

  const capabilities = useQuery({
    queryKey: ['capabilities'],
    queryFn: () => request<{ available_tools: Record<string, boolean>; integrated_forensics: string[] }>('/capabilities'),
    staleTime: 60_000,
  })

  const saveProfile = useMutation({
    mutationFn: () => request<User>('/auth/profile', { method: 'PATCH', body: JSON.stringify({ full_name: fullName.trim() }) }),
    onSuccess: (updated) => {
      setUser(updated)
      toast.success('Profile updated.')
    },
    onError: (err: Error) => toast.error(err.message),
  })

  const changePassword = useMutation({
    mutationFn: () => request<{ changed: boolean; other_sessions_revoked: number }>('/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    }),
    onSuccess: (res) => {
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      setPwError('')
      toast.success(`Password updated.${res.other_sessions_revoked ? ` Signed out ${res.other_sessions_revoked} other session(s).` : ''}`)
    },
    onError: (err: Error) => {
      setPwError(err.message)
      toast.error(err.message)
    },
  })

  function submitProfile(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (!fullName.trim()) return
    saveProfile.mutate()
  }

  function submitPassword(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    setPwError('')
    if (newPassword.length < 12) {
      setPwError('New password must be at least 12 characters long.')
      return
    }
    if (newPassword !== confirmPassword) {
      setPwError('New password and confirmation do not match.')
      return
    }
    changePassword.mutate()
  }

  return (
    <div className="space-y-4">
      <PageHeading
        eyebrow="WORKSPACE CONFIGURATION"
        title="Settings & preferences"
        description="Manage appearance, accessibility, your account profile, password, and installed forensic tool status."
      />

      <div className="settings-grid">
        <Card className="settings-section">
          <div className="section-kicker">APPEARANCE & ACCESSIBILITY</div>
          <div className="setting-row">
            <span>Color theme</span>
            <div className="segmented-control" role="group" aria-label="Color theme">
              <button type="button" aria-pressed={theme === 'system'} onClick={() => setTheme('system')}><Monitor size={14} /> System</button>
              <button type="button" aria-pressed={theme === 'light'} onClick={() => setTheme('light')}><Sun size={14} /> Light</button>
              <button type="button" aria-pressed={theme === 'dark'} onClick={() => setTheme('dark')}><Moon size={14} /> Dark</button>
            </div>
          </div>
          <div className="setting-row">
            <span>Layout density</span>
            <div className="segmented-control" role="group" aria-label="Layout density">
              <button type="button" aria-pressed={density === 'comfortable'} onClick={() => setDensity('comfortable')}>Comfortable</button>
              <button type="button" aria-pressed={density === 'compact'} onClick={() => setDensity('compact')}>Compact</button>
            </div>
          </div>
          <div className="setting-row">
            <span>Reduce animations</span>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={reduceMotion} onChange={(e) => setReduceMotion(e.target.checked)} />
              <strong>{reduceMotion ? 'On' : 'Off'}</strong>
            </label>
          </div>
          <div className="setting-row">
            <span>Interactive walkthrough</span>
            <Button variant="secondary" onClick={resetOnboarding}><CircleHelp size={14} /> Restart tour</Button>
          </div>
        </Card>

        <Card className="settings-section">
          <div className="flex items-center gap-2 mb-3">
            <UserRound size={16} className="heading-icon" />
            <div className="section-kicker">ACCOUNT PROFILE</div>
          </div>
          <form className="record-form" onSubmit={submitProfile}>
            <div className="form-grid">
              <label>
                Full name
                <input value={fullName} onChange={(e) => setFullName(e.target.value)} required maxLength={160} />
              </label>
              <label>
                Email address
                <input value={user?.email ?? ''} disabled aria-readonly="true" />
              </label>
              <label>
                Role
                <input value={user?.role ?? 'investigator'} disabled aria-readonly="true" className="capitalize" />
              </label>
            </div>
            <div className="form-actions">
              <Button type="submit" disabled={saveProfile.isPending || !fullName.trim() || fullName.trim() === user?.full_name}>
                {saveProfile.isPending ? 'Saving…' : 'Save profile'}
              </Button>
            </div>
          </form>
        </Card>

        <Card className="settings-section">
          <div className="flex items-center gap-2 mb-3">
            <KeyRound size={16} className="heading-icon" />
            <div className="section-kicker">SECURITY & PASSWORD</div>
          </div>
          <form className="record-form" onSubmit={submitPassword}>
            <div className="form-grid">
              <label>
                Current password
                <input type="password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} required autoComplete="current-password" />
              </label>
              <label>
                New password (min 12 characters)
                <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required minLength={12} maxLength={256} autoComplete="new-password" />
              </label>
              <label>
                Confirm new password
                <input type="password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} required minLength={12} maxLength={256} autoComplete="new-password" />
              </label>
            </div>
            {pwError && <div className="inline-error" role="alert">{pwError}</div>}
            <p className="subtle-text m-0">Changing your password automatically signs out all other active sessions.</p>
            <div className="form-actions">
              <Button type="submit" disabled={changePassword.isPending}>
                {changePassword.isPending ? 'Updating…' : 'Update password'}
              </Button>
            </div>
          </form>
        </Card>

        <Card className="settings-section">
          <div className="section-kicker">SYSTEM & FORENSIC TOOLS</div>
          <p className="settings-explainer">Live status reported by the backend API. Backend secrets and database settings remain controlled through environment variables.</p>
          <Setting label="Mode" value="Local-first web / optional Tauri desktop" />
          <Setting label="API version" value="v1" />
          <Setting label="Investigation copilot" value="Local RAG (no external AI required)" />
          <Setting label="API docs" value="/docs" />
          {capabilities.data && (
            <div className="pt-3 border-t border-slate-700/70 mt-2">
              <div className="subtle-text mb-2">Detected host forensic engines:</div>
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(capabilities.data.available_tools).map(([tool, ok]) => (
                  <Badge key={tool} tone={ok ? 'green' : 'amber'}>
                    {ok && <CheckCircle2 size={11} />}
                    {tool}: {ok ? 'ready' : 'missing'}
                  </Badge>
                ))}
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  )
}

function Setting({ label, value }: { label: string; value: string }) {
  return <div className="setting-row"><span>{label}</span><strong>{value}</strong></div>
}
