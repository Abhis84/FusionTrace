export type User = { id: string; email: string; full_name: string; role: string; is_active: boolean }
export type CaseListItem = {
  id: string; case_number: string; title: string; description: string; status: string; priority: string;
  incident_date: string | null; created_at: string; updated_at: string; created_by: string; creator_name: string; member_count: number
}
export type CaseMember = { user_id: string; full_name: string; email: string; member_role: string; assigned_at: string }
export type CaseNote = { id: string; author_id: string; author_name: string; body: string; created_at: string }
export type CaseRecord = Omit<CaseListItem, 'member_count'> & { members: CaseMember[]; notes: CaseNote[] }
export type CaseInput = { title: string; description: string; status: string; priority: string; incident_date: string | null }
export type CaseUpdate = Partial<CaseInput>
export type Session = { access_token: string; token_type: string; user: User }
export type DashboardData = {
  total_investigations: number; active_cases: number; evidence_files: number; verified_evidence: number;
  extracted_artifacts: number | null; suspicious_findings: number | null; correlated_artifacts: number | null;
  reports_generated: number | null; cases_by_status: Record<string, number>
}
export type AuditEvent = { id: string; actor_id: string | null; actor_name: string; case_id: string | null; action: string; object_type: string; object_id: string | null; details: Record<string, unknown>; created_at: string }
const API = import.meta.env.VITE_API_URL ?? 'http://127.0.0.1:8000/api/v1'

export class ApiError extends Error { constructor(message: string, readonly status: number) { super(message); this.name = 'ApiError' } }

export async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = localStorage.getItem('fusiontrace_token')
  const headers = new Headers(options.headers)
  if (!(options.body instanceof FormData) && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  if (token) headers.set('Authorization', `Bearer ${token}`)
  const response = await fetch(`${API}${path}`, { ...options, headers })
  if (response.status === 204) return undefined as T
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { detail?: string | { msg?: string }[] } | null
    const detail = Array.isArray(body?.detail) ? body.detail.map((item) => item.msg).filter(Boolean).join(', ') : body?.detail
    throw new ApiError(detail || `Request failed (${response.status})`, response.status)
  }
  return response.json() as Promise<T>
}
