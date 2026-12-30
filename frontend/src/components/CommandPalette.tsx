import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ArrowRight, BriefcaseBusiness, FileSearch, Search, Sparkles, X } from 'lucide-react'
import { request } from '../api'

type SearchResult = {
  query: string
  cases: { id: string; case_number: string; title: string; status: string; priority: string }[]
  evidence: { id: string; case_id: string; filename: string; evidence_type: string; verification_status: string }[]
  artifacts: { id: string; case_id: string; evidence_id: string; artifact_type: string; source_type: string; label: string }[]
}

const QUICK_ROUTES = [
  { to: '/dashboard', label: 'Command Center', desc: 'Overview of cases, evidence, and activity' },
  { to: '/investigations', label: 'Investigations', desc: 'Browse, filter, and manage cases' },
  { to: '/investigations/new', label: 'New Investigation', desc: 'Start a fresh forensic case' },
  { to: '/evidence', label: 'Evidence Vault', desc: 'Upload files, folders, or mount external drives' },
  { to: '/forensics/disk', label: 'Disk Forensics', desc: 'Partitions, filesystems, and deleted-file recovery' },
  { to: '/forensics/memory', label: 'Memory Forensics', desc: 'RAM image process and network analysis' },
  { to: '/forensics/network', label: 'Network Forensics', desc: 'PCAP traffic, DNS, HTTP, and TLS metadata' },
  { to: '/forensics/browser', label: 'Browser Forensics', desc: 'Chrome and Firefox history, downloads, cookies' },
  { to: '/forensics/mobile', label: 'Mobile Forensics', desc: 'Android/iOS backup inspection (ALEAPP/iLEAPP)' },
  { to: '/intelligence', label: 'AI Intelligence', desc: 'Anomaly detection and explainable risk scoring' },
  { to: '/correlation', label: 'Evidence Correlation', desc: 'Link findings across multiple evidence sources' },
  { to: '/timeline', label: 'Incident Timeline', desc: 'Unified chronological event reconstruction' },
  { to: '/graph', label: 'Evidence Graph', desc: 'Interactive 2D & 3D relationship explorer' },
  { to: '/copilot', label: 'Investigation Copilot', desc: 'Ask evidence-grounded questions about a case' },
  { to: '/reports', label: 'Reports', desc: 'Generate integrity-hashed PDF reports' },
  { to: '/settings', label: 'Settings & Preferences', desc: 'Theme, profile, password, and tool status' },
]

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate()
  const inputRef = useRef<HTMLInputElement>(null)
  const [term, setTerm] = useState('')
  const [debounced, setDebounced] = useState('')

  useEffect(() => {
    if (!open) return
    setTerm('')
    setDebounced('')
    const focusTimer = window.setTimeout(() => inputRef.current?.focus(), 20)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.clearTimeout(focusTimer)
      window.removeEventListener('keydown', onKey)
    }
  }, [open, onClose])

  useEffect(() => {
    const t = window.setTimeout(() => setDebounced(term.trim()), 180)
    return () => window.clearTimeout(t)
  }, [term])

  const search = useQuery({
    queryKey: ['global-search', debounced],
    queryFn: () => request<SearchResult>(`/search?q=${encodeURIComponent(debounced)}&limit=6`),
    enabled: open && debounced.length >= 2,
    staleTime: 10_000,
  })

  if (!open) return null

  const lower = term.trim().toLowerCase()
  const matchingRoutes = lower
    ? QUICK_ROUTES.filter((r) => r.label.toLowerCase().includes(lower) || r.desc.toLowerCase().includes(lower)).slice(0, 6)
    : QUICK_ROUTES.slice(0, 6)

  function go(to: string) {
    onClose()
    navigate(to)
  }

  const hasLiveResults = Boolean(
    search.data && (search.data.cases.length || search.data.evidence.length || search.data.artifacts.length),
  )

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="palette-card" role="dialog" aria-modal="true" aria-label="Global search" onClick={(e) => e.stopPropagation()}>
        <div className="palette-input-row">
          <Search size={18} className="text-slate-400" />
          <input
            ref={inputRef}
            value={term}
            onChange={(e) => setTerm(e.target.value)}
            placeholder="Search cases, evidence, hashes, IPs, or jump to a page…"
            aria-label="Search workspace"
          />
          <button type="button" className="toast-close" aria-label="Close search" onClick={onClose}>
            <X size={17} />
          </button>
        </div>

        <div className="palette-results">
          {debounced.length >= 2 && search.isFetching && (
            <div className="subtle-text px-2 py-1">Searching your authorized cases…</div>
          )}

          {search.data && search.data.cases.length > 0 && (
            <div>
              <div className="palette-group-label">Investigations</div>
              {search.data.cases.map((c) => (
                <button key={c.id} type="button" className="palette-item" onClick={() => go(`/investigations/${c.id}`)}>
                  <BriefcaseBusiness size={16} />
                  <span><strong>{c.title}</strong><small>{c.case_number} · {c.status}</small></span>
                  <span className="palette-item-meta">{c.priority}</span>
                </button>
              ))}
            </div>
          )}

          {search.data && search.data.evidence.length > 0 && (
            <div>
              <div className="palette-group-label">Evidence</div>
              {search.data.evidence.map((ev) => (
                <button key={ev.id} type="button" className="palette-item" onClick={() => go(`/evidence/${ev.id}`)}>
                  <FileSearch size={16} />
                  <span><strong>{ev.filename}</strong><small>{ev.evidence_type.replaceAll('_', ' ')}</small></span>
                  <span className="palette-item-meta">{ev.verification_status}</span>
                </button>
              ))}
            </div>
          )}

          {search.data && search.data.artifacts.length > 0 && (
            <div>
              <div className="palette-group-label">Artifacts</div>
              {search.data.artifacts.map((art) => (
                <button key={art.id} type="button" className="palette-item" onClick={() => go(`/forensics/${art.source_type}`)}>
                  <Sparkles size={16} />
                  <span><strong>{art.label}</strong><small>{art.artifact_type.replaceAll('_', ' ')}</small></span>
                  <span className="palette-item-meta">{art.source_type}</span>
                </button>
              ))}
            </div>
          )}

          {debounced.length >= 2 && !search.isFetching && !hasLiveResults && matchingRoutes.length === 0 && (
            <div className="subtle-text px-2 py-4 text-center">No matching cases, evidence, artifacts, or pages found.</div>
          )}

          {matchingRoutes.length > 0 && (
            <div>
              <div className="palette-group-label">{lower ? 'Matching pages' : 'Quick navigation'}</div>
              {matchingRoutes.map((route) => (
                <button key={route.to} type="button" className="palette-item" onClick={() => go(route.to)}>
                  <ArrowRight size={15} />
                  <span><strong>{route.label}</strong><small>{route.desc}</small></span>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="palette-foot">
          <span>Case-scoped search · zero cross-case exposure</span>
          <span>Press Esc to close</span>
        </div>
      </div>
    </div>
  )
}
