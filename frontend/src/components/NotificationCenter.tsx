import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Bell, CheckCheck } from 'lucide-react'
import { request } from '../api'
import { formatDateTime } from './utils'

export type ActivityItem = {
  id: string
  action: string
  actor_name: string
  case_id: string | null
  object_type: string
  object_id: string | null
  created_at: string | null
}

export function describeAction(action: string): string {
  const labels: Record<string, string> = {
    'auth.login': 'Signed in to workspace',
    'auth.login_failed': 'Failed sign-in attempt',
    'auth.logout': 'Signed out',
    'auth.register': 'New investigator account created',
    'auth.profile_updated': 'Profile name updated',
    'auth.password_changed': 'Account password changed',
    'case.created': 'Created a new investigation',
    'case.updated': 'Updated investigation details',
    'case.archived': 'Archived an investigation',
    'evidence.imported': 'Imported and hashed evidence',
    'evidence.verified': 'Verified evidence integrity',
    'evidence.integrity_failure': 'Evidence integrity mismatch detected',
    'evidence.registered_local': 'Linked external drive file (no upload)',
    'evidence.deleted_files_recovered': 'Recovered deleted files from disk image',
    'evidence.exported': 'Exported evidence archive',
    'analysis.initiated': 'Started forensic analysis',
    'analysis.completed': 'Completed forensic analysis',
    'analysis.failed': 'Forensic analysis failed',
    'hdd_forensics.completed': 'Completed external HDD scan',
    'local_drive.mounted_readonly': 'Mounted external drive read-only',
    'local_drive.unmounted': 'Unmounted external drive',
    'ml.model_trained': 'Trained AI/ML model',
    'ml.case_analyzed': 'Scored case artifacts with ML',
    'correlation.run': 'Ran cross-source correlation',
    'report.generated': 'Generated forensic PDF report',
    'report.downloaded': 'Downloaded forensic PDF report',
  }
  return labels[action] ?? action.replaceAll('.', ' ').replaceAll('_', ' ')
}

export function NotificationCenter() {
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [lastSeen, setLastSeen] = useState<string>(() => {
    try {
      return localStorage.getItem('fusiontrace_activity_seen') || ''
    } catch {
      return ''
    }
  })
  const wrapRef = useRef<HTMLDivElement>(null)

  const activity = useQuery({
    queryKey: ['activity'],
    queryFn: () => request<ActivityItem[]>('/activity?limit=20'),
    staleTime: 25_000,
  })

  useEffect(() => {
    if (!open) return
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', onDocClick)
    window.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDocClick)
      window.removeEventListener('keydown', onKey)
    }
  }, [open])

  const items = activity.data ?? []
  const unreadCount = lastSeen
    ? items.filter((item) => item.created_at && item.created_at > lastSeen).length
    : items.length > 0 ? 1 : 0

  function markAllRead() {
    const stamp = items[0]?.created_at ?? new Date().toISOString()
    setLastSeen(stamp)
    try {
      localStorage.setItem('fusiontrace_activity_seen', stamp)
    } catch {
      // ignore
    }
  }

  return (
    <div ref={wrapRef} className="popover-anchor">
      <button
        type="button"
        className="icon-button notif-trigger"
        aria-label="Recent activity notifications"
        aria-expanded={open}
        title="Activity notifications"
        onClick={() => setOpen((v) => !v)}
      >
        <Bell size={17} />
        {unreadCount > 0 && <span className="notif-badge" aria-hidden="true" />}
      </button>

      {open && (
        <div className="notif-popover" role="region" aria-label="Recent activity">
          <div className="notif-head">
            <strong>Recent activity</strong>
            <button type="button" className="subtle-link" onClick={markAllRead}>
              <CheckCheck size={14} /> Mark read
            </button>
          </div>
          <div className="notif-list">
            {activity.isLoading ? (
              <div className="subtle-text p-4 text-center">Loading activity…</div>
            ) : items.length ? (
              items.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className="notif-item text-left"
                  onClick={() => {
                    setOpen(false)
                    if (item.case_id) navigate(`/investigations/${item.case_id}`)
                  }}
                >
                  <strong>{describeAction(item.action)}</strong>
                  <span>{item.actor_name} · {formatDateTime(item.created_at)}</span>
                </button>
              ))
            ) : (
              <div className="subtle-text p-4 text-center">No recent activity yet.</div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
