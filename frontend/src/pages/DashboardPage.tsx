import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Archive, ArrowRight, BadgeCheck, BarChart3, BriefcaseBusiness, CircleAlert, FileClock,
  FileSearch, GitMerge, History, Plus, SlidersHorizontal, Sparkles,
} from 'lucide-react'
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts'
import { request, type CaseListItem, type DashboardData } from '../api'
import { ForensicAmbient3D } from '../components/ForensicScene3D'
import { DashboardSkeleton, HelpTooltip } from '../components/feedback'
import { describeAction, type ActivityItem } from '../components/NotificationCenter'
import { Button, Card, ErrorState, PageHeading } from '../components/ui'
import { formatDate, formatDateTime } from '../components/utils'
import { useGsapReveal } from '../hooks/useMotion'
import { usePreferences, type DashboardWidgets } from '../preferences'

const palette = ['#2ec4c6', '#3b82f6', '#8b5cf6', '#f59e0b', '#64748b', '#10b981']

const WIDGET_LABELS: { key: keyof DashboardWidgets; label: string }[] = [
  { key: 'quickStart', label: 'Quick start guide' },
  { key: 'metrics', label: 'Summary metrics' },
  { key: 'statusChart', label: 'Status breakdown chart' },
  { key: 'recentCases', label: 'Recent investigations' },
  { key: 'recentActivity', label: 'Recent activity feed' },
  { key: 'topology', label: '3D topology preview' },
]

function MetricCard({ icon: Icon, label, value, note, help, accent = false }: {
  icon: typeof BriefcaseBusiness; label: string; value: number | null; note: string; help?: string; accent?: boolean
}) {
  return (
    <Card className="metric-card gsap-reveal">
      <div className="metric-label">
        <span className="inline-flex items-center gap-1">{label}{help && <HelpTooltip text={help} />}</span>
        <span className={`metric-icon ${accent ? 'metric-icon-accent' : ''}`}><Icon size={16} strokeWidth={1.8} /></span>
      </div>
      <div className="metric-value">{value === null ? '—' : value.toLocaleString()}</div>
      <div className="metric-note">{note}</div>
    </Card>
  )
}

export function DashboardPage() {
  const rootRef = useRef<HTMLDivElement>(null)
  const [customizeOpen, setCustomizeOpen] = useState(false)
  const { resolvedTheme, widgets, toggleWidget, resetWidgets, openOnboarding } = usePreferences()
  const dashboard = useQuery({ queryKey: ['dashboard'], queryFn: () => request<DashboardData>('/dashboard') })
  const cases = useQuery({ queryKey: ['cases'], queryFn: () => request<CaseListItem[]>('/cases') })
  const activity = useQuery({ queryKey: ['activity'], queryFn: () => request<ActivityItem[]>('/activity?limit=8'), staleTime: 25_000 })
  useGsapReveal(rootRef, [dashboard.isSuccess, cases.isSuccess])

  if (dashboard.isLoading || cases.isLoading) return <DashboardSkeleton />
  if (dashboard.error || cases.error) {
    return (
      <ErrorState
        message={(dashboard.error ?? cases.error)?.message ?? 'Dashboard data is unavailable'}
        retry={() => { void dashboard.refetch(); void cases.refetch() }}
      />
    )
  }

  const data = dashboard.data!
  const recent = cases.data!.slice(0, 5)
  const chartData = Object.entries(data.cases_by_status).map(([name, value]) => ({ name, value }))
  const isLight = resolvedTheme === 'light'

  const metrics = [
    { label: 'Total investigations', value: data.total_investigations, note: 'Cases you can access', icon: BriefcaseBusiness, accent: true },
    { label: 'Active cases', value: data.active_cases, note: 'Open investigation statuses', icon: CircleAlert },
    { label: 'Evidence files', value: data.evidence_files, note: 'Uploads & external drive refs', icon: FileSearch },
    { label: 'Verified evidence', value: data.verified_evidence, note: 'Matched SHA-256 & SHA-512', help: 'Files whose current bytes still match the cryptographic fingerprint recorded at import.', icon: BadgeCheck },
    { label: 'Extracted artifacts', value: data.extracted_artifacts, note: 'Across all 5 forensic engines', icon: Archive },
    { label: 'Suspicious findings', value: data.suspicious_findings, note: 'Flagged heuristic indicators', help: 'Items flagged for review—always inspect supporting evidence before drawing conclusions.', icon: Sparkles },
    { label: 'Correlated links', value: data.correlated_artifacts, note: 'Cross-source relationships', icon: GitMerge },
    { label: 'Reports generated', value: data.reports_generated, note: 'Integrity-hashed PDF exports', icon: FileClock },
  ]

  return (
    <div ref={rootRef} className="dashboard-page">
      <PageHeading
        eyebrow="INVESTIGATION OVERVIEW"
        title="Command center"
        description="Live summary of your cases, verified evidence, forensic findings, and recent activity."
        action={
          <div className="heading-actions">
            <Button variant="secondary" onClick={() => setCustomizeOpen((v) => !v)} aria-expanded={customizeOpen}>
              <SlidersHorizontal size={15} /> Customize
            </Button>
            <Link to="/investigations/new" className="button-link"><Plus size={16} /> New investigation</Link>
          </div>
        }
      />

      {customizeOpen && (
        <Card className="mb-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div>
              <div className="section-kicker">DASHBOARD WIDGETS</div>
              <p className="subtle-text m-0">Show or hide sections to match how you work. Saved automatically in this browser.</p>
            </div>
            <Button variant="ghost" onClick={resetWidgets}>Reset defaults</Button>
          </div>
          <div className="flex flex-wrap gap-2">
            {WIDGET_LABELS.map((w) => (
              <label key={w.key} className="inline-flex items-center gap-2 rounded-lg border border-slate-700/70 bg-slate-900/50 px-3 py-1.5 text-xs cursor-pointer">
                <input type="checkbox" checked={widgets[w.key]} onChange={() => toggleWidget(w.key)} />
                <span>{w.label}</span>
              </label>
            ))}
          </div>
        </Card>
      )}

      {widgets.quickStart && (
        <Card className="quick-start-card gsap-reveal">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="section-kicker">GETTING STARTED</div>
              <h2 className="m-0 mt-1 text-base font-semibold text-slate-100">How to run an investigation in 4 simple steps</h2>
            </div>
            <Button variant="secondary" onClick={openOnboarding}>Start interactive tour</Button>
          </div>
          <div className="quick-start-steps">
            <Link to="/investigations/new" className="quick-step">
              <span className="quick-step-num">STEP 1</span>
              <strong>Create a case</strong>
              <span>Give your investigation a name, priority, and scope.</span>
            </Link>
            <Link to="/evidence" className="quick-step">
              <span className="quick-step-num">STEP 2</span>
              <strong>Add evidence safely</strong>
              <span>Upload files/folders or mount a USB drive read-only with no upload.</span>
            </Link>
            <Link to="/forensics/disk" className="quick-step">
              <span className="quick-step-num">STEP 3</span>
              <strong>Run analysis & AI</strong>
              <span>Scan disks, memory, network, browser, or mobile backups and review anomalies.</span>
            </Link>
            <Link to="/reports" className="quick-step">
              <span className="quick-step-num">STEP 4</span>
              <strong>Ask Copilot & export PDF</strong>
              <span>Summarize findings with citations and download a shareable report.</span>
            </Link>
          </div>
        </Card>
      )}

      {widgets.metrics && (
        <div className="metric-grid" data-scroll data-scroll-speed="0.03">
          {metrics.map((metric) => <MetricCard key={metric.label} {...metric} />)}
        </div>
      )}

      {(widgets.statusChart || widgets.recentCases) && (
        <div className="dashboard-grid" data-scroll data-scroll-speed="0.02">
          {widgets.statusChart && (
            <Card className="chart-card gsap-reveal">
              <div className="card-heading">
                <div><div className="section-kicker">CASE DISTRIBUTION</div><h2>Investigation status</h2><p>Live counts from the database</p></div>
                <BarChart3 size={18} className="heading-icon" />
              </div>
              {chartData.length ? (
                <div className="chart-content">
                  <div className="chart-wrap">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie data={chartData} dataKey="value" nameKey="name" innerRadius={60} outerRadius={86} paddingAngle={3} stroke="none">
                          {chartData.map((entry, index) => <Cell key={entry.name} fill={palette[index % palette.length]} />)}
                        </Pie>
                        <Tooltip
                          contentStyle={{
                            background: isLight ? '#ffffff' : '#121c27',
                            border: `1px solid ${isLight ? '#d1dbe6' : '#2b4054'}`,
                            borderRadius: 9,
                            color: isLight ? '#0f172a' : '#eaf1f7',
                            fontSize: 12,
                          }}
                          itemStyle={{ color: isLight ? '#334155' : '#cbd5e1' }}
                        />
                      </PieChart>
                    </ResponsiveContainer>
                    <div className="chart-center"><strong>{data.total_investigations}</strong><span>CASES</span></div>
                  </div>
                  <div className="chart-legend">
                    {chartData.map((item, index) => (
                      <div key={item.name}><i style={{ background: palette[index % palette.length] }} /><span>{item.name}</span><strong>{item.value}</strong></div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="chart-empty">
                  <div className="empty-icon"><BarChart3 size={20} /></div>
                  <strong>No investigation data yet</strong>
                  <span>Create a case and its status will appear here.</span>
                </div>
              )}
            </Card>
          )}

          {widgets.recentCases && (
            <Card className="recent-card gsap-reveal">
              <div className="card-heading">
                <div><div className="section-kicker">CASE REGISTER</div><h2>Recent investigations</h2><p>Latest cases in your workspace</p></div>
                <Link className="subtle-link" to="/investigations">All cases <ArrowRight size={14} /></Link>
              </div>
              {recent.length ? (
                <div className="recent-list">
                  {recent.map((item) => (
                    <Link className="recent-row" to={`/investigations/${item.id}`} key={item.id}>
                      <div className="case-mark"><BriefcaseBusiness size={16} /></div>
                      <div className="recent-main"><strong>{item.title}</strong><span>{item.case_number} · Updated {formatDate(item.updated_at)}</span></div>
                      <span className={`status-pill status-${item.status.toLowerCase().replaceAll(' ', '-')}`}>{item.status}</span>
                      <ArrowRight size={15} className="recent-arrow" />
                    </Link>
                  ))}
                </div>
              ) : (
                <div className="recent-empty">
                  <div className="empty-icon"><BriefcaseBusiness size={19} /></div>
                  <strong>No cases yet</strong>
                  <span>Start your first investigation to unlock evidence tracking and analysis.</span>
                  <Link to="/investigations/new" className="quiet-action">Create first investigation <ArrowRight size={14} /></Link>
                </div>
              )}
            </Card>
          )}
        </div>
      )}

      {widgets.recentActivity && (
        <Card className="mt-4 p-5 gsap-reveal">
          <div className="card-heading mb-2">
            <div><div className="section-kicker">WORKSPACE ACTIVITY</div><h2>Recent activity</h2><p>Latest recorded actions across your authorized cases</p></div>
            <History size={18} className="heading-icon" />
          </div>
          {activity.data && activity.data.length > 0 ? (
            <div className="recent-list">
              {activity.data.map((ev) => (
                <div key={ev.id} className="recent-row">
                  <div className="case-mark"><History size={15} /></div>
                  <div className="recent-main">
                    <strong>{describeAction(ev.action)}</strong>
                    <span>{ev.actor_name} · {formatDateTime(ev.created_at)}</span>
                  </div>
                  {ev.case_id && <Link className="subtle-link" to={`/investigations/${ev.case_id}`}>View case <ArrowRight size={13} /></Link>}
                </div>
              ))}
            </div>
          ) : (
            <div className="subtle-text py-3">Activity will appear here as you create cases, import evidence, and run analyses.</div>
          )}
        </Card>
      )}

      {widgets.topology && (
        <Card className="gsap-reveal relative mt-4 overflow-hidden p-5">
          <ForensicAmbient3D className="pointer-events-none absolute inset-y-0 right-0 w-72 opacity-50" />
          <div className="relative z-10 max-w-xl space-y-1.5">
            <div className="section-kicker">EVIDENCE TOPOLOGY</div>
            <h2 className="m-0 text-base font-semibold text-slate-100">Interactive 2D & 3D Relationship Graph</h2>
            <p className="m-0 text-xs text-slate-400">Visually trace how files, processes, IP addresses, and browser events connect across your evidence sources.</p>
            <Link to="/graph" className="quiet-action pt-1">Open Evidence Graph <ArrowRight size={14} /></Link>
          </div>
        </Card>
      )}

      <div className="foundation-banner gsap-reveal">
        <div className="foundation-symbol"><FileSearch size={18} /></div>
        <div>
          <strong>All Core Investigation Modules Active</strong>
          <p>Evidence Vault, External Drive Mode, 5 forensic engines (incl. ALEAPP/iLEAPP), Explainable AI, Correlation, Graph, Timeline, Local RAG Copilot, and PDF Reports.</p>
        </div>
        <Link to="/copilot">Open Investigation Copilot <ArrowRight size={14} /></Link>
      </div>
    </div>
  )
}
