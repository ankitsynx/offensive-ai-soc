import type {
  ActionRecord,
  AuditEntry,
  IncidentDetail,
  IncidentSummary,
  OverviewStats,
  PolicyConfigView,
  SandboxStateView,
} from './types'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  })
  if (!res.ok) {
    const text = await res.text()
    throw new Error(text || `HTTP ${res.status}`)
  }
  return res.json() as Promise<T>
}

export const api = {
  getOverview: () => request<OverviewStats>('/api/overview'),
  replayScenario: (name: string) =>
    request<Record<string, unknown>>(`/api/scenarios/${encodeURIComponent(name)}/replay`, {
      method: 'POST',
    }),
  getIncidents: () => request<IncidentSummary[]>('/api/incidents'),
  getIncident: (id: string) => request<IncidentDetail>(`/api/incidents/${encodeURIComponent(id)}`),
  submitFeedback: (
    incidentId: string,
    payload: { label: string; analyst: string; note: string },
  ) =>
    request(`/api/incidents/${encodeURIComponent(incidentId)}/feedback`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getActions: (status?: string) =>
    request<ActionRecord[]>(
      status ? `/api/actions?status=${encodeURIComponent(status)}` : '/api/actions',
    ),
  decideAction: (
    recordId: string,
    payload: { approver: string; approved: boolean; note: string },
  ) =>
    request<ActionRecord>(`/api/actions/${encodeURIComponent(recordId)}/decision`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  rollbackAction: (recordId: string, actor: string) =>
    request<ActionRecord>(`/api/actions/${encodeURIComponent(recordId)}/rollback`, {
      method: 'POST',
      body: JSON.stringify({ actor }),
    }),
  getAudit: () => request<AuditEntry[]>('/api/audit'),
  getPolicy: () => request<PolicyConfigView>('/api/policy'),
  getSandbox: () => request<SandboxStateView>('/api/sandbox'),
  getIocs: () => request<Record<string, unknown>>('/api/iocs'),
}
