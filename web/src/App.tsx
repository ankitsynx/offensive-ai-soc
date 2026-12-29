import { Play, RefreshCw, ShieldCheck } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { api } from './api'
import { ActionsQueue } from './components/ActionsQueue'
import { IncidentView } from './components/IncidentView'
import { PolicyAndAudit } from './components/PolicyAndAudit'
import type {
  ActionRecord,
  AuditEntry,
  IncidentDetail,
  IncidentSummary,
  OverviewStats,
  PolicyConfigView,
  SandboxStateView,
} from './types'

type Tab = 'incidents' | 'actions' | 'policy'

export function App() {
  const [tab, setTab] = useState<Tab>('incidents')
  const [analyst, setAnalyst] = useState('secops-lead')
  const [overview, setOverview] = useState<OverviewStats | null>(null)
  const [incidents, setIncidents] = useState<IncidentSummary[]>([])
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [detail, setDetail] = useState<IncidentDetail | null>(null)
  const [actions, setActions] = useState<ActionRecord[]>([])
  const [audit, setAudit] = useState<AuditEntry[]>([])
  const [policy, setPolicy] = useState<PolicyConfigView | null>(null)
  const [sandbox, setSandbox] = useState<SandboxStateView | null>(null)
  const [iocs, setIocs] = useState<Record<string, unknown> | null>(null)
  const [scenario, setScenario] = useState('multi_stage_replay.jsonl')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const refreshAll = useCallback(async (keepSelectedId?: string | null) => {
    try {
      setError(null)
      const [ov, incs, acts, aud, pol, sbx, iocBundle] = await Promise.all([
        api.getOverview(),
        api.getIncidents(),
        api.getActions(),
        api.getAudit(),
        api.getPolicy(),
        api.getSandbox(),
        api.getIocs(),
      ])
      setOverview(ov)
      setIncidents(incs)
      setActions(acts)
      setAudit(aud)
      setPolicy(pol)
      setSandbox(sbx)
      setIocs(iocBundle)

      const nextId =
        keepSelectedId && incs.some((i) => i.incident_id === keepSelectedId)
          ? keepSelectedId
          : (incs[0]?.incident_id ?? null)
      setSelectedId(nextId)
      if (nextId) {
        const det = await api.getIncident(nextId)
        setDetail(det)
      } else {
        setDetail(null)
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load SOC data')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refreshAll()
  }, [refreshAll])

  const handleSelectIncident = async (id: string) => {
    setSelectedId(id)
    const det = await api.getIncident(id)
    setDetail(det)
  }

  const handleReplay = async () => {
    setLoading(true)
    await api.replayScenario(scenario)
    await refreshAll(null)
  }

  const handleDecide = async (recordId: string, approved: boolean, note: string) => {
    await api.decideAction(recordId, { approver: analyst, approved, note })
    await refreshAll(selectedId)
  }

  const handleRollback = async (recordId: string) => {
    await api.rollbackAction(recordId, analyst)
    await refreshAll(selectedId)
  }

  const handleFeedback = async (incidentId: string, label: string, note: string) => {
    await api.submitFeedback(incidentId, { label, analyst, note })
    await refreshAll(selectedId)
  }

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 py-5 space-y-5">
        {/* Top Bar */}
        <header className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-zinc-800 pb-4">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-lg border border-zinc-800 bg-zinc-900">
              <ShieldCheck className="w-5 h-5 text-emerald-400" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-lg font-semibold tracking-tight text-zinc-100">
                  offensive-ai-soc
                </h1>
                <span className="px-2 py-0.5 rounded border border-zinc-800 bg-zinc-900 text-xs font-mono text-zinc-300">
                  {overview?.dry_run ? 'sandbox dry-run' : 'live'}
                </span>
                {overview && (
                  <span className="px-2 py-0.5 rounded border border-zinc-800 bg-zinc-900 text-xs font-mono text-zinc-400">
                    llm:{overview.llm_provider}
                  </span>
                )}
              </div>
              <p className="text-xs text-zinc-400">
                Case Management, Supreme Agent Triage &amp; T0–T3 Policy-Gated Response
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label className="flex items-center gap-1.5 text-zinc-400">
              <span>Analyst:</span>
              <input
                type="text"
                value={analyst}
                onChange={(e) => setAnalyst(e.target.value)}
                className="w-28 rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono text-zinc-100"
              />
            </label>
            <select
              value={scenario}
              onChange={(e) => setScenario(e.target.value)}
              className="rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 font-mono text-zinc-100"
            >
              {(overview?.scenarios ?? ['multi_stage_replay.jsonl']).map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={handleReplay}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 font-medium text-white transition-colors"
            >
              <Play className="w-3.5 h-3.5" />
              Replay Scenario
            </button>
            <button
              type="button"
              onClick={() => void refreshAll(selectedId)}
              aria-label="Refresh"
              className="p-1.5 rounded border border-zinc-800 bg-zinc-900 hover:border-zinc-700 text-zinc-300"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </header>

        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
            API Error: {error}. Start the backend with{' '}
            <code className="font-mono">.venv/bin/ai-soc serve</code>.
          </div>
        )}

        {/* KPI Strip */}
        {overview && (
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            {[
              { label: 'Incidents', value: overview.incidents, tone: 'text-rose-300' },
              { label: 'Alerts', value: overview.alerts, tone: 'text-amber-300' },
              {
                label: 'Awaiting Approval',
                value: overview.pending_approvals,
                tone: 'text-amber-300',
              },
              {
                label: 'Simulated / Executed',
                value: overview.executed_or_simulated,
                tone: 'text-emerald-300',
              },
              {
                label: 'Noise Dropped',
                value: overview.dropped_noise,
                tone: 'text-sky-300',
              },
            ].map((k) => (
              <div
                key={k.label}
                className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-3"
              >
                <div className="text-xs text-zinc-400">{k.label}</div>
                <div className={`text-2xl font-semibold font-mono tabular-nums mt-0.5 ${k.tone}`}>
                  {k.value}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Navigation Tabs */}
        <nav className="flex gap-2 overflow-x-auto whitespace-nowrap border-b border-zinc-800">
          {(
            [
              ['incidents', `Incidents (${incidents.length})`],
              [
                'actions',
                `Approvals & Sandbox (${overview?.pending_approvals ?? 0} pending)`,
              ],
              ['policy', `Policy & Audit (${audit.length})`],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`px-3.5 py-2 text-xs font-medium border-b-2 transition-colors ${
                tab === key
                  ? 'border-emerald-400 text-zinc-100'
                  : 'border-transparent text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {label}
            </button>
          ))}
        </nav>

        {/* Active View */}
        {tab === 'incidents' && (
          <IncidentView
            incidents={incidents}
            selectedId={selectedId}
            detail={detail}
            analyst={analyst}
            onSelect={(id) => void handleSelectIncident(id)}
            onDecide={handleDecide}
            onRollback={handleRollback}
            onFeedback={handleFeedback}
          />
        )}
        {tab === 'actions' && (
          <ActionsQueue
            actions={actions}
            sandbox={sandbox}
            iocs={iocs}
            analyst={analyst}
            onDecide={handleDecide}
            onRollback={handleRollback}
          />
        )}
        {tab === 'policy' && <PolicyAndAudit policy={policy} audit={audit} />}
      </div>
    </div>
  )
}

export default App
