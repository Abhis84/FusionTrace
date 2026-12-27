import { useRef } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Archive, ArrowRight, BadgeCheck, BarChart3, BriefcaseBusiness, CircleAlert, FileClock, FileSearch, GitMerge, Plus, Sparkles } from 'lucide-react'
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts'
import { request, type CaseListItem, type DashboardData } from '../api'
import { ForensicAmbient3D } from '../components/ForensicScene3D'
import { Card, ErrorState, LoadingState, PageHeading } from '../components/ui'
import { formatDate } from '../components/utils'
import { useGsapReveal } from '../hooks/useMotion'

const palette = ['#3dd1d2', '#4c94f0', '#8b7ce6', '#f2b766', '#788797', '#438f78']

function MetricCard({ icon: Icon, label, value, note, accent = false }: { icon: typeof BriefcaseBusiness; label: string; value: number | null; note: string; accent?: boolean }) {
  return <Card className="metric-card gsap-reveal"><div className="metric-label"><span>{label}</span><span className={`metric-icon ${accent ? 'metric-icon-accent' : ''}`}><Icon size={17} strokeWidth={1.8} /></span></div><div className="metric-value">{value === null ? '—' : value.toLocaleString()}</div><div className={`metric-note ${value === null ? 'metric-note-muted' : ''}`}>{note}</div></Card>
}

export function DashboardPage() {
  const rootRef = useRef<HTMLDivElement>(null)
  const dashboard = useQuery({ queryKey: ['dashboard'], queryFn: () => request<DashboardData>('/dashboard') })
  const cases = useQuery({ queryKey: ['cases'], queryFn: () => request<CaseListItem[]>('/cases') })
  useGsapReveal(rootRef, [dashboard.isSuccess, cases.isSuccess])
  if (dashboard.isLoading || cases.isLoading) return <LoadingState label="Loading dashboard from the case database" />
  if (dashboard.error || cases.error) return <ErrorState message={(dashboard.error ?? cases.error)?.message ?? 'Dashboard data is unavailable'} retry={() => { void dashboard.refetch(); void cases.refetch() }} />
  const data = dashboard.data!
  const recent = cases.data!.slice(0, 5)
  const chartData = Object.entries(data.cases_by_status).map(([name, value]) => ({ name, value }))
  const metrics = [
    { label: 'Total investigations', value: data.total_investigations, note: 'Cases you can access', icon: BriefcaseBusiness, accent: true },
    { label: 'Active cases', value: data.active_cases, note: 'Open investigation statuses', icon: CircleAlert },
    { label: 'Evidence files', value: data.evidence_files, note: 'Registered evidence records', icon: FileSearch },
    { label: 'Verified evidence', value: data.verified_evidence, note: 'Verified against recorded hash', icon: BadgeCheck },
    { label: 'Extracted artifacts', value: data.extracted_artifacts, note: 'Normalized across forensic engines', icon: Archive },
    { label: 'Suspicious findings', value: data.suspicious_findings, note: 'Flagged engine indicators', icon: Sparkles },
    { label: 'Correlated artifacts', value: data.correlated_artifacts, note: 'Verified cross-source links', icon: GitMerge },
    { label: 'Reports generated', value: data.reports_generated, note: 'Integrity-hashed forensic PDFs', icon: FileClock },
  ]
  return <div ref={rootRef} className="dashboard-page">
    <PageHeading eyebrow="INVESTIGATION OVERVIEW" title="Command center" description="A live summary of cases and evidence records available to your account." action={<Link to="/investigations/new" className="button-link"><Plus size={16} /> New investigation</Link>} />
    <div className="metric-grid" data-scroll data-scroll-speed="0.04">{metrics.map((metric) => <MetricCard key={metric.label} {...metric} />)}</div>
    <div className="dashboard-grid" data-scroll data-scroll-speed="0.02">
      <Card className="chart-card gsap-reveal"><div className="card-heading"><div><div className="section-kicker">CASE DISTRIBUTION</div><h2>Investigation status</h2><p>Counts returned by the case service</p></div><BarChart3 size={18} className="heading-icon" /></div>{chartData.length ? <div className="chart-content"><div className="chart-wrap"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={chartData} dataKey="value" nameKey="name" innerRadius={61} outerRadius={88} paddingAngle={3} stroke="none">{chartData.map((entry, index) => <Cell key={entry.name} fill={palette[index % palette.length]} />)}</Pie><Tooltip contentStyle={{ background: '#121c27', border: '1px solid #263748', borderRadius: 8, color: '#eaf1f7' }} itemStyle={{ color: '#c9d5df' }} /></PieChart></ResponsiveContainer><div className="chart-center"><strong>{data.total_investigations}</strong><span>CASES</span></div></div><div className="chart-legend">{chartData.map((item, index) => <div key={item.name}><i style={{ background: palette[index % palette.length] }} /><span>{item.name}</span><strong>{item.value}</strong></div>)}</div></div> : <div className="chart-empty"><div className="empty-icon"><BarChart3 size={20} /></div><strong>No investigation data yet</strong><span>Create a case and its status will appear here.</span></div>}</Card>
      <Card className="recent-card gsap-reveal"><div className="card-heading"><div><div className="section-kicker">CASE REGISTER</div><h2>Recent investigations</h2><p>Latest records from your workspace</p></div><Link className="subtle-link" to="/investigations">All cases <ArrowRight size={14} /></Link></div>{recent.length ? <div className="recent-list">{recent.map((item) => <Link className="recent-row" to={`/investigations/${item.id}`} key={item.id}><div className="case-mark"><BriefcaseBusiness size={16} /></div><div className="recent-main"><strong>{item.title}</strong><span>{item.case_number} · Updated {formatDate(item.updated_at)}</span></div><span className={`status-pill status-${item.status.toLowerCase().replaceAll(' ', '-')}`}>{item.status}</span><ArrowRight size={15} className="recent-arrow" /></Link>)}</div> : <div className="recent-empty"><div className="empty-icon"><BriefcaseBusiness size={19} /></div><strong>Your case register is clear</strong><span>No cases have been created or assigned to this account.</span><Link to="/investigations/new" className="quiet-action">Create first investigation <ArrowRight size={14} /></Link></div>}</Card>
    </div>
    <Card className="gsap-reveal relative mt-3 overflow-hidden p-4">
      <ForensicAmbient3D className="pointer-events-none absolute inset-y-0 right-0 w-72 opacity-55" />
      <div className="relative z-10 max-w-xl space-y-1.5">
        <div className="section-kicker">3D EVIDENCE TOPOLOGY</div>
        <h2 className="text-sm font-semibold text-slate-100">Interactive WebGL Correlation View</h2>
        <p className="text-xs text-slate-400">Explore verified cross-source artifact relationships in 2D (React Flow) or interactive 3D (Three.js).</p>
        <Link to="/graph" className="quiet-action pt-1">Open Evidence Graph <ArrowRight size={14} /></Link>
      </div>
    </Card>
    <div className="foundation-banner gsap-reveal"><div className="foundation-symbol"><FileSearch size={18} /></div><div><strong>Full Hybrid Forensic Platform Active (Phases 1–6)</strong><p>Evidence Vault, 5 forensic engines, Explainable AI/ML, Cross-Source Correlation, Graph, Timeline, Local RAG Copilot, and PDF Reporting are active.</p></div><Link to="/copilot">Open Investigation Copilot <ArrowRight size={14} /></Link></div>
  </div>
}
