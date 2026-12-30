import { useEffect, useState } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  Activity, Archive, BrainCircuit, BriefcaseBusiness, ChartNoAxesCombined, ChevronRight, CircleHelp,
  FileBarChart, FileClock, FileSearch, Fingerprint, GitMerge, LayoutDashboard, LogOut, Menu,
  Monitor, Moon, Network, Search, Settings2, ShieldCheck, Smartphone, Sun, Waypoints, X,
} from 'lucide-react'
import { request, type DashboardData } from '../api'
import { CommandPalette } from './CommandPalette'
import { NotificationCenter } from './NotificationCenter'
import { OnboardingTour } from './OnboardingTour'
import { useLocomotiveScroll } from '../hooks/useMotion'
import { usePreferences } from '../preferences'
import { useSession } from '../session'

const navigation = [
  { label: 'OVERVIEW', items: [{ to: '/dashboard', name: 'Dashboard', icon: LayoutDashboard }] },
  { label: 'INVESTIGATION', items: [
    { to: '/investigations', name: 'Investigations', icon: BriefcaseBusiness },
    { to: '/evidence', name: 'Evidence vault', icon: FileSearch },
  ] },
  { label: 'FORENSIC MODULES', items: [
    { to: '/forensics/disk', name: 'Disk forensics', icon: Archive },
    { to: '/forensics/memory', name: 'Memory forensics', icon: Activity },
    { to: '/forensics/network', name: 'Network forensics', icon: Network },
    { to: '/forensics/browser', name: 'Browser forensics', icon: Search },
    { to: '/forensics/mobile', name: 'Mobile forensics', icon: Smartphone },
  ] },
  { label: 'INTELLIGENCE', items: [
    { to: '/intelligence', name: 'AI intelligence', icon: BrainCircuit },
    { to: '/correlation', name: 'Evidence correlation', icon: GitMerge },
    { to: '/timeline', name: 'Incident timeline', icon: ChartNoAxesCombined },
    { to: '/graph', name: 'Evidence graph', icon: Waypoints },
    { to: '/copilot', name: 'Investigation copilot', icon: CircleHelp },
  ] },
  { label: 'OUTPUT & CONTROL', items: [
    { to: '/reports', name: 'Reports', icon: FileBarChart },
    { to: '/audit', name: 'Audit logs', icon: FileClock },
    { to: '/settings', name: 'Settings', icon: Settings2 },
  ] },
]

function getBreadcrumbs(pathname: string): { label: string; to?: string }[] {
  if (pathname === '/dashboard') return [{ label: 'Dashboard' }]
  if (pathname === '/investigations') return [{ label: 'Investigations' }]
  if (pathname === '/investigations/new') return [{ label: 'Investigations', to: '/investigations' }, { label: 'New investigation' }]
  if (pathname.startsWith('/investigations/')) return [{ label: 'Investigations', to: '/investigations' }, { label: 'Case details' }]
  if (pathname === '/evidence') return [{ label: 'Evidence vault' }]
  if (pathname.startsWith('/evidence/')) return [{ label: 'Evidence vault', to: '/evidence' }, { label: 'Evidence details' }]
  if (pathname.startsWith('/forensics/')) {
    const seg = pathname.split('/')[2] || ''
    const label = seg ? `${seg.charAt(0).toUpperCase()}${seg.slice(1)} forensics` : 'Forensics'
    return [{ label: 'Forensic modules' }, { label }]
  }
  const map: Record<string, string> = {
    '/intelligence': 'AI intelligence',
    '/correlation': 'Evidence correlation',
    '/timeline': 'Incident timeline',
    '/graph': 'Evidence graph',
    '/copilot': 'Investigation copilot',
    '/reports': 'Reports',
    '/audit': 'Audit logs',
    '/settings': 'Settings',
  }
  return [{ label: map[pathname] ?? 'Not found' }]
}

export function Shell() {
  const { user, signOut } = useSession()
  const { theme, resolvedTheme, cycleTheme, openOnboarding, onboardingDone } = usePreferences()
  const navigate = useNavigate()
  const location = useLocation()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  useLocomotiveScroll(location.pathname)

  const logout = useMutation({
    mutationFn: () => request<void>('/auth/logout', { method: 'POST' }),
    onSettled: () => { signOut(); navigate('/login') },
  })
  const dashboard = useQuery({ queryKey: ['dashboard'], queryFn: () => request<DashboardData>('/dashboard'), staleTime: 30_000 })
  const evidenceCount = dashboard.data?.evidence_files
  const crumbs = getBreadcrumbs(location.pathname)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  // Gently auto-open the welcome tour once for first-time users on the dashboard.
  useEffect(() => {
    if (!onboardingDone && location.pathname === '/dashboard') {
      const t = window.setTimeout(() => openOnboarding(), 450)
      return () => window.clearTimeout(t)
    }
  }, [onboardingDone, location.pathname, openOnboarding])

  const ThemeIcon = theme === 'system' ? Monitor : resolvedTheme === 'light' ? Sun : Moon
  const themeLabel = `Theme: ${theme} (click to switch)`

  return (
    <div className="workspace">
      <a href="#main-content" className="skip-link">Skip to main content</a>

      <aside className={`sidebar ${mobileOpen ? 'sidebar-open' : ''}`} aria-label="Workspace sidebar">
        <div className="brand-lockup">
          <div className="brand-symbol"><Fingerprint size={21} strokeWidth={1.7} /></div>
          <div><span>FUSIONTRACE</span><small>FORENSIC WORKSPACE</small></div>
          <button type="button" className="mobile-close" onClick={() => setMobileOpen(false)} aria-label="Close navigation"><X size={18} /></button>
        </div>
        <div className="workspace-switch"><span className="workspace-dot" />Local investigation workspace<ChevronRight size={14} /></div>
        <nav className="side-nav" aria-label="Main navigation">
          {navigation.map((section) => (
            <div key={section.label} className="nav-section">
              <div className="nav-section-label">{section.label}</div>
              {section.items.map((item) => {
                const Icon = item.icon
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={() => setMobileOpen(false)}
                    className={({ isActive }) => `nav-item ${isActive ? 'nav-item-active' : ''}`}
                  >
                    <Icon size={16} strokeWidth={1.8} />
                    <span>{item.name}</span>
                    {item.to === '/evidence' && evidenceCount !== undefined && <span className="nav-status" aria-label={`${evidenceCount} evidence items`}>{evidenceCount}</span>}
                  </NavLink>
                )
              })}
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="service-status"><span className="live-dot" />API workspace online</div>
          <div className="profile-row">
            <div className="profile-avatar" aria-hidden="true">{user?.full_name.trim().slice(0, 1).toUpperCase() || 'I'}</div>
            <div className="profile-meta">
              <strong>{user?.full_name ?? 'Investigator'}</strong>
              <span>{user?.role ?? 'investigator'}</span>
            </div>
            <button type="button" className="icon-button" aria-label="Sign out" title="Sign out" disabled={logout.isPending} onClick={() => logout.mutate()}>
              <LogOut size={16} />
            </button>
          </div>
        </div>
      </aside>

      {mobileOpen && <button type="button" className="mobile-scrim" onClick={() => setMobileOpen(false)} aria-label="Close navigation overlay" />}

      <div className="main-area">
        <header className="topbar">
          <button type="button" className="mobile-menu" aria-label="Open navigation" onClick={() => setMobileOpen(true)}><Menu size={20} /></button>
          <nav className="topbar-context" aria-label="Breadcrumb">
            <Link to="/dashboard">FusionTrace</Link>
            {crumbs.map((c, idx) => (
              <span key={idx} className="inline-flex items-center gap-1.5 min-w-0">
                <ChevronRight size={13} aria-hidden="true" />
                {c.to ? <Link to={c.to}>{c.label}</Link> : <strong>{c.label}</strong>}
              </span>
            ))}
          </nav>
          <div className="topbar-right">
            <button type="button" className="topbar-search-trigger" onClick={() => setPaletteOpen(true)} aria-label="Open global search (Ctrl+K)">
              <Search size={15} />
              <span>Search…</span>
              <kbd>Ctrl K</kbd>
            </button>
            <button type="button" className="icon-button" onClick={cycleTheme} aria-label={themeLabel} title={themeLabel}>
              <ThemeIcon size={17} />
            </button>
            <button type="button" className="icon-button" onClick={openOnboarding} aria-label="Start guided tour" title="Quick start guide">
              <CircleHelp size={17} />
            </button>
            <NotificationCenter />
            <div className="topbar-divider" />
            <div className="secure-label"><ShieldCheck size={14} /> Local-first</div>
          </div>
        </header>
        <main id="main-content" className="page-content" tabIndex={-1}>
          <Outlet />
        </main>
      </div>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
      <OnboardingTour />
    </div>
  )
}
