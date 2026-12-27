import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bot, Send, ShieldCheck } from 'lucide-react'
import { request, type CaseListItem } from '../api'
import { Badge, Button, Card, ErrorState, LoadingState, PageHeading } from '../components/ui'
import { formatDateTime } from '../components/utils'

type Citation = {
  artifact_id: string; evidence_id: string; source_type: string;
  artifact_type: string; source_reference: string; timestamp: string
}
type Exchange = {
  id: string; case_id: string; query: string; answer: string; intent: string;
  citations: Citation[]; uncertainties: string[];
  retrieval_stats: Record<string, number>; provider: string; created_at: string
}

const QUICK_PROMPTS = [
  'What suspicious files were found?',
  'Which process communicated with a particular IP?',
  'What events occurred before a suspicious execution?',
  'Which artifacts support this finding?',
  'Are there conflicting timestamps?',
  'Summarize the investigation.',
  'Explain the evidence relationship graph.',
]

export function CopilotPage() {
  const client = useQueryClient()
  const [caseId, setCaseId] = useState('')
  const [queryText, setQueryText] = useState('')

  const cases = useQuery({ queryKey: ['cases', 'copilot-picker'], queryFn: () => request<CaseListItem[]>('/cases') })
  const history = useQuery({
    queryKey: ['copilot-history', caseId],
    queryFn: () => request<Exchange[]>(`/copilot/cases/${caseId}/history`),
    enabled: Boolean(caseId),
  })

  const ask = useMutation({
    mutationFn: (q: string) => request<Exchange>(`/copilot/cases/${caseId}/ask`, { method: 'POST', body: JSON.stringify({ query: q }) }),
    onSuccess: () => {
      setQueryText('')
      void client.invalidateQueries({ queryKey: ['copilot-history', caseId] })
    },
  })

  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (caseId && queryText.trim().length >= 2) ask.mutate(queryText.trim())
  }

  return <div className="space-y-5">
    <PageHeading
      eyebrow="EVIDENCE-GROUNDED RAG"
      title="Investigation Copilot"
      description="Ask case-scoped questions answered strictly from retrieved artifacts, correlations, and findings."
      action={<Badge tone="green"><ShieldCheck size={12} /> LOCAL RAG · NO EXTERNAL LLM</Badge>}
    />

    <Card className="p-4 space-y-3">
      <label className="evidence-case-select">
        Active investigation case (strictly scoped — no cross-case retrieval)
        <select value={caseId} onChange={(e) => setCaseId(e.target.value)} aria-label="Select case for copilot">
          <option value="">Select a case…</option>
          {cases.data?.map((c) => <option key={c.id} value={c.id}>{c.case_number} · {c.title}</option>)}
        </select>
      </label>

      {caseId && (
        <div className="flex flex-wrap gap-1.5">
          {QUICK_PROMPTS.map((prompt) => (
            <button
              key={prompt}
              type="button"
              disabled={ask.isPending}
              onClick={() => ask.mutate(prompt)}
              className="rounded-full border border-slate-700 bg-slate-900/70 px-3 py-1 text-xs text-slate-200 hover:border-cyan-500/60"
            >
              {prompt}
            </button>
          ))}
        </div>
      )}

      <form className="flex gap-2" onSubmit={submit}>
        <input
          className="flex-1 rounded-md border border-slate-700 bg-slate-950/70 px-3 py-2 text-sm text-slate-100"
          value={queryText}
          onChange={(e) => setQueryText(e.target.value)}
          placeholder={caseId ? 'Ask about suspicious files, an IP address, timeline conflicts, or graph links…' : 'Select a case first'}
          disabled={!caseId || ask.isPending}
          maxLength={2000}
        />
        <Button type="submit" disabled={!caseId || queryText.trim().length < 2 || ask.isPending}>
          <Send size={14} />{ask.isPending ? 'Retrieving…' : 'Ask'}
        </Button>
      </form>
      {ask.error && <div className="inline-error" role="alert">{ask.error.message}</div>}
    </Card>

    {caseId && (
      <div className="space-y-3">
        {history.isLoading ? <LoadingState label="Loading copilot history" /> : history.error ? <ErrorState message={history.error.message} /> : history.data?.length ? (
          history.data.map((ex) => (
            <Card key={ex.id} className="p-4 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  <Bot size={15} className="text-cyan-400" />
                  <span>{ex.query}</span>
                </div>
                <div className="flex items-center gap-2">
                  <Badge tone="cyan">{ex.intent.replaceAll('_', ' ')}</Badge>
                  <span className="subtle-text">{formatDateTime(ex.created_at)}</span>
                </div>
              </div>
              <pre className="whitespace-pre-wrap rounded bg-slate-950/70 p-3 font-sans text-sm leading-relaxed text-slate-200">{ex.answer}</pre>
              {ex.citations.length > 0 && (
                <div className="space-y-1">
                  <div className="section-kicker">SUPPORTING CITATIONS ({ex.citations.length})</div>
                  <div className="flex flex-wrap gap-1.5">
                    {ex.citations.map((c) => (
                      <Link key={c.artifact_id} to={`/evidence/${c.evidence_id}`} className="rounded border border-cyan-700/50 bg-slate-900 px-2 py-1 font-mono text-[11px] text-cyan-300 hover:bg-slate-800">
                        {c.artifact_id.slice(0, 8)} · {c.artifact_type} ({c.source_type})
                      </Link>
                    ))}
                  </div>
                </div>
              )}
              {ex.uncertainties.length > 0 && (
                <div className="text-xs text-amber-300/90 space-y-0.5">
                  {ex.uncertainties.map((u, idx) => <div key={idx}>• {u}</div>)}
                </div>
              )}
            </Card>
          ))
        ) : <Card className="p-6 text-center text-sm text-slate-400">Ask a question above to retrieve evidence-grounded findings for this case.</Card>}
      </div>
    )}
  </div>
}
