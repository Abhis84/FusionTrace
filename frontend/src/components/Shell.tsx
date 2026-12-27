import { useState } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  Activity, Archive, BrainCircuit, BriefcaseBusiness, ChartNoAxesCombined, ChevronRight, CircleHelp,
  FileBarChart, FileClock, FileSearch, Fingerprint, GitMerge, LayoutDashboard, LogOut, Menu,
  Network, Search, Settings2, ShieldCheck, Smartphone, Waypoints, X,
} from 'lucide-react'
import { request, type DashboardData } from '../api'
import { useLocomotiveScroll } from '../hooks/useMotion'
import { useSession } from '../session'

const navigation = [
  { label: 'OVERVIEW', items: [{ to: '/dashboard', name: 'Dashboard', icon: LayoutDashboard }] },
  { label: 'INVESTIGATION', items: [{ to: '/investigations', name: 'Investigations', icon: BriefcaseBusiness }, { to: '/evidence', name: 'Evidence vault', icon: FileSearch }] },
  { label: 'FORENSIC MODULES', items: [
    { to: '/forensics/disk', name: 'Disk forensics', icon: Archive }, { to: '/forensics/memory', name: 'Memory forensics', icon: Activity },
    { to: '/forensics/network', name: 'Network forensics', icon: Network }, { to: '/forensics/browser', name: 'Browser forensics', icon: Search },
    { to: '/forensics/mobile', name: 'Mobile forensics', icon: Smartphone },
  ] },
  { label: 'INTELLIGENCE', items: [
    { to: '/intelligence', name: 'AI intelligence', icon: BrainCircuit }, { to: '/correlation', name: 'Evidence correlation', icon: GitMerge },
    { to: '/timeline', name: 'Incident timeline', icon: ChartNoAxesCombined }, { to: '/graph', name: 'Evidence graph', icon: Waypoints },
    { to: '/copilot', name: 'Investigation copilot', icon: CircleHelp },
  ] },
  { label: 'OUTPUT & CONTROL', items: [{ to: '/reports', name: 'Reports', icon: FileBarChart }, { to: '/audit', name: 'Audit logs', icon: FileClock }, { to: '/settings', name: 'Settings', icon: Settings2 }] },
]

export function Shell() {
  const { user, signOut } = useSession()
  const navigate = useNavigate()
  const location = useLocation()
  const [mobileOpen, setMobileOpen] = useState(false)
  useLocomotiveScroll(location.pathname)
  const logout = useMutation({ mutationFn: () => request<void>('/auth/logout', { method: 'POST' }), onSettled: () => { signOut(); navigate('/login') } })
  const dashboard = useQuery({ queryKey: ['dashboard'], queryFn: () => request<DashboardData>('/dashboard'), staleTime: 30_000 })
  const evidenceCount = dashboard.data?.evidence_files
  return <div className="workspace">
    <aside className={`sidebar ${mobileOpen ? 'sidebar-open' : ''}`}>
      <div className="brand-lockup"><div className="brand-symbol"><Fingerprint size={21} strokeWidth={1.7} /></div><div><span>FUSIONTRACE</span><small>FORENSIC WORKSPACE</small></div><button className="mobile-close" onClick={() => setMobileOpen(false)} aria-label="Close navigation"><X size={17} /></button></div>
      <div className="workspace-switch"><span className="workspace-dot" />Local investigation workspace<ChevronRight size={14} /></div>
      <nav className="side-nav" aria-label="Main navigation">{navigation.map((section) => <div key={section.label} className="nav-section"><div className="nav-section-label">{section.label}</div>{section.items.map((item) => { const Icon = item.icon; return <NavLink key={item.to} to={item.to} onClick={() => setMobileOpen(false)} className={({ isActive }) => `nav-item ${isActive ? 'nav-item-active' : ''}`}><Icon size={16} strokeWidth={1.8} /><span>{item.name}</span>{item.to === '/evidence' && evidenceCount !== undefined && <span className="nav-status">{evidenceCount}</span>}</NavLink> })}</div>)}</nav>
      <div className="sidebar-footer"><div className="service-status"><span className="live-dot" />API workspace online</div><div className="profile-row"><div className="profile-avatar">{user?.full_name.trim().slice(0, 1).toUpperCase() || 'I'}</div><div className="profile-meta"><strong>{user?.full_name ?? 'Investigator'}</strong><span>{user?.role ?? 'investigator'}</span></div><button className="icon-button" aria-label="Sign out" title="Sign out" disabled={logout.isPending} onClick={() => logout.mutate()}><LogOut size={16} /></button></div></div>
    </aside>
    {mobileOpen && <button className="mobile-scrim" onClick={() => setMobileOpen(false)} aria-label="Close navigation overlay" />}
    <main className="main-area"><header className="topbar"><button className="mobile-menu" aria-label="Open navigation" onClick={() => setMobileOpen(true)}><Menu size={19} /></button><div className="topbar-context"><span>FusionTrace</span><ChevronRight size={13} /><strong>Case workspace</strong></div><div className="topbar-right"><div className="secure-label"><ShieldCheck size={14} /> Local access</div><div className="topbar-divider" /><div className="topbar-user">{user?.full_name}</div></div></header><div className="page-content"><Outlet /></div></main>
  </div>
}
