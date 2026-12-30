import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, FileBarChart, FileText } from 'lucide-react'
import { request, type CaseListItem } from '../api'
import { useToast } from '../components/feedback'
import { Badge, Button, Card, ErrorState, LoadingState, PageHeading } from '../components/ui'
import { formatDateTime } from '../components/utils'

const API = import.meta.env.VITE_API_URL ?? 'http://127.0.0.1:8000/api/v1'

type ForensicReport = {
  id: string; case_id: string; title: string; report_format: string; backend: string;
  sha256: string; size_bytes: number; sections_included: string[]; created_at: string
}

function formatBytes(v: number) { return v < 1024 ? `${v} B` : `${(v / 1024).toFixed(1)} KB` }

export function ReportsPage() {
  const client = useQueryClient()
  const toast = useToast()
  const [caseId, setCaseId] = useState('')
  const [title, setTitle] = useState('')
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')

  const cases = useQuery({ queryKey: ['cases', 'reports-picker'], queryFn: () => request<CaseListItem[]>('/cases') })
  const reports = useQuery({
    queryKey: ['reports', caseId],
    queryFn: () => request<ForensicReport[]>(`/reports${caseId ? `?case_id=${caseId}` : ''}`),
  })

  const generate = useMutation({
    mutationFn: () => request<ForensicReport>(`/reports/cases/${caseId}/generate`, { method: 'POST', body: JSON.stringify({ title: title.trim() || null }) }),
    onSuccess: (rep) => {
      setErr('')
      setTitle('')
      setMsg(`Generated PDF report "${rep.title}" (${formatBytes(rep.size_bytes)}, SHA-256 ${rep.sha256.slice(0, 16)}…).`)
      void client.invalidateQueries({ queryKey: ['reports'] })
      void client.invalidateQueries({ queryKey: ['dashboard'] })
    },
    onError: (e: Error) => setErr(e.message),
  })

  async function downloadPdf(rep: ForensicReport) {
    try {
      const response = await fetch(`${API}/reports/${rep.id}/download`, {
        headers: { Authorization: `Bearer ${localStorage.getItem('fusiontrace_token')}` },
      })
      if (!response.ok) throw new Error(`Download failed (${response.status})`)
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `fusiontrace-report-${rep.id.slice(0, 8)}.pdf`
      anchor.click()
      URL.revokeObjectURL(url)
    } catch (error) {
      toast.error(error instanceof Error ? error.message : 'Download failed')
    }
  }

  return <div className="space-y-5">
    <PageHeading
      eyebrow="REPORTING"
      title="Forensic Reports"
      description="Generate integrity-hashed PDF investigation reports grounded strictly in case evidence, tool outputs, and chain-of-custody logs."
    />

    <Card className="p-4 space-y-3">
      <div className="flex flex-col gap-3 md:flex-row md:items-end">
        <label className="evidence-case-select flex-1">
          Investigation case
          <select value={caseId} onChange={(e) => setCaseId(e.target.value)} aria-label="Select case for PDF report">
            <option value="">All accessible cases / select to generate…</option>
            {cases.data?.map((c) => <option key={c.id} value={c.id}>{c.case_number} · {c.title}</option>)}
          </select>
        </label>
        <label className="evidence-case-select flex-1">
          Custom report title (optional)
          <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Forensic Examination Report" maxLength={240} />
        </label>
        <Button disabled={!caseId || generate.isPending} onClick={() => generate.mutate()}>
          <FileBarChart size={14} />{generate.isPending ? 'Generating PDF…' : 'Generate PDF Report'}
        </Button>
      </div>
      {msg && <div className="evidence-message" role="status">{msg}</div>}
      {err && <div className="inline-error" role="alert">{err}</div>}
      <div className="text-xs text-slate-400">
        Every report includes: cover page, case & investigator details, evidence inventory & SHA-256/512 hashes, acquisition info, tool versions, methodology, disk/memory/network/browser/mobile findings, AI/ML findings, correlation results, timeline, evidence graph summary, limitations, conclusions, and chain-of-custody appendix.
      </div>
    </Card>

    <Card className="evidence-inventory">
      {reports.isLoading ? <LoadingState label="Loading generated reports" /> : reports.error ? <ErrorState message={reports.error.message} /> : reports.data?.length ? (
        <div className="table-scroll">
          <table className="data-table">
            <thead><tr><th>REPORT</th><th>SECTIONS</th><th>SIZE</th><th>SHA-256</th><th>BACKEND</th><th>CREATED</th><th /></tr></thead>
            <tbody>
              {reports.data.map((rep) => (
                <tr key={rep.id}>
                  <td><strong>{rep.title}</strong><br /><small className="mono-label subtle-text">{rep.id.slice(0, 8).toUpperCase()}</small></td>
                  <td><Badge>{rep.sections_included.length}</Badge></td>
                  <td>{formatBytes(rep.size_bytes)}</td>
                  <td className="mono-label">{rep.sha256.slice(0, 16)}…</td>
                  <td>{rep.backend}</td>
                  <td>{formatDateTime(rep.created_at)}</td>
                  <td><Button variant="secondary" onClick={() => void downloadPdf(rep)}><Download size={13} /> PDF</Button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="empty-panel">
          <div className="empty-icon"><FileText size={20} /></div>
          <strong>No reports generated yet</strong>
          <span>Select a case above and generate a reproducible forensic PDF report.</span>
        </div>
      )}
    </Card>
  </div>
}
