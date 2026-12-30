import { Suspense, lazy, useEffect } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Fingerprint } from 'lucide-react'
import { ApiError, request, type User } from './api'
import { NotFoundPage } from './components/ErrorBoundary'
import { ErrorState, LoadingState } from './components/ui'
import { AuthPage } from './pages/AuthPages'
import { useSession } from './session'

const Shell = lazy(() => import('./components/Shell').then((module) => ({ default: module.Shell })))
const DashboardPage = lazy(() => import('./pages/DashboardPage').then((module) => ({ default: module.DashboardPage })))
const InvestigationsPage = lazy(() => import('./pages/CasesPage').then((module) => ({ default: module.InvestigationsPage })))
const NewInvestigationPage = lazy(() => import('./pages/CasesPage').then((module) => ({ default: module.NewInvestigationPage })))
const CaseDetailPage = lazy(() => import('./pages/CasesPage').then((module) => ({ default: module.CaseDetailPage })))
const AuditLogsPage = lazy(() => import('./pages/ModulePages').then((module) => ({ default: module.AuditLogsPage })))
const SettingsPage = lazy(() => import('./pages/ModulePages').then((module) => ({ default: module.SettingsPage })))
const EvidenceVaultPage = lazy(() => import('./pages/EvidencePage').then((module) => ({ default: module.EvidenceVaultPage })))
const EvidenceDetailPage = lazy(() => import('./pages/EvidencePage').then((module) => ({ default: module.EvidenceDetailPage })))
const EvidenceGraphPage = lazy(() => import('./pages/GraphPage').then((module) => ({ default: module.EvidenceGraphPage })))
const CorrelationPage = lazy(() => import('./pages/CorrelationPage').then((module) => ({ default: module.CorrelationPage })))
const TimelinePage = lazy(() => import('./pages/TimelinePage').then((module) => ({ default: module.TimelinePage })))
const CopilotPage = lazy(() => import('./pages/CopilotPage').then((module) => ({ default: module.CopilotPage })))
const ReportsPage = lazy(() => import('./pages/ReportsPage').then((module) => ({ default: module.ReportsPage })))
const ForensicsEnginePage = lazy(() => import('./pages/ForensicsEnginePage').then((module) => ({ default: module.ForensicsEnginePage })))
const IntelligencePage = lazy(() => import('./pages/IntelligencePage').then((module) => ({ default: module.IntelligencePage })))

function ProtectedWorkspace() {
  const { token, signOut, setUser } = useSession()
  const session = useQuery({ queryKey: ['session', token], queryFn: () => request<User>('/auth/me'), enabled: Boolean(token), retry: false, staleTime: 5 * 60 * 1000 })
  useEffect(() => { if (session.data) setUser(session.data) }, [session.data, setUser])
  if (!token) return <Navigate to="/login" replace />
  if (session.isLoading) return <div className="boot-screen"><div className="boot-brand"><Fingerprint size={22} /> FUSIONTRACE</div><LoadingState label="Validating investigator session" /></div>
  if (session.error instanceof ApiError && session.error.status === 401) { signOut(); return <Navigate to="/login" replace /> }
  if (session.error) return <div className="boot-screen"><ErrorState message={`Could not validate the API session: ${session.error.message}`} retry={() => void session.refetch()} /></div>
  return <Suspense fallback={<div className="boot-screen"><LoadingState label="Opening workspace" /></div>}><Routes><Route element={<Shell />}>
    <Route index element={<Navigate to="/dashboard" replace />} />
    <Route path="dashboard" element={<DashboardPage />} />
    <Route path="investigations" element={<InvestigationsPage />} />
    <Route path="investigations/new" element={<NewInvestigationPage />} />
    <Route path="investigations/:caseId" element={<CaseDetailPage />} />
    <Route path="evidence" element={<EvidenceVaultPage />} />
    <Route path="evidence/:evidenceId" element={<EvidenceDetailPage />} />
    <Route path="forensics/disk" element={<ForensicsEnginePage engine="disk" />} />
    <Route path="forensics/memory" element={<ForensicsEnginePage engine="memory" />} />
    <Route path="forensics/network" element={<ForensicsEnginePage engine="network" />} />
    <Route path="forensics/browser" element={<ForensicsEnginePage engine="browser" />} />
    <Route path="forensics/mobile" element={<ForensicsEnginePage engine="mobile" />} />
    <Route path="intelligence" element={<IntelligencePage />} />
    <Route path="correlation" element={<CorrelationPage />} />
    <Route path="timeline" element={<TimelinePage />} />
    <Route path="graph" element={<EvidenceGraphPage />} />
    <Route path="copilot" element={<CopilotPage />} />
    <Route path="reports" element={<ReportsPage />} />
    <Route path="audit" element={<AuditLogsPage />} />
    <Route path="settings" element={<SettingsPage />} />
    <Route path="*" element={<NotFoundPage />} />
  </Route></Routes></Suspense>
}

export default function App() {
  return <Routes><Route path="/login" element={<AuthPage mode="login" />} /><Route path="/register" element={<AuthPage mode="register" />} /><Route path="/*" element={<ProtectedWorkspace />} /></Routes>
}
