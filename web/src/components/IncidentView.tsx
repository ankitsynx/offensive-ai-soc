import { AlertTriangle, CheckCircle2, RotateCcw, ShieldAlert } from 'lucide-react'
import { useState } from 'react'
import type { ActionRecord, IncidentDetail, IncidentSummary } from '../types'
import { SeverityBadge, StatusBadge, TierBadge } from './Badges'

interface IncidentViewProps {
  incidents: IncidentSummary[]
  selectedId: string | null
  detail: IncidentDetail | null
  analyst: string
  onSelect: (id: string) => void
  onDecide: (recordId: string, approved: boolean, note: string) => Promise<void>
  onRollback: (recordId: string) => Promise<void>
  onFeedback: (incidentId: string, label: string, note: string) => Promise<void>
}

export function IncidentView({
  incidents,
  selectedId,
  detail,
  analyst,
  onSelect,
  onDecide,
  onRollback,
  onFeedback,
}: IncidentViewProps) {
  const [fbLabel, setFbLabel] = useState<'true_positive' | 'false_positive' | 'benign_test'>(
    'true_positive',
  )
  const [fbNote, setFbNote] = useState('')
  const [busyId, setBusyId] = useState<string | null>(null)
  const [showEvents, setShowEvents] = useState(false)

  const handleActionDecision = async (act: ActionRecord, approved: boolean) => {
    setBusyId(act.record_id)
    try {
      await onDecide(act.record_id, approved, approved ? `Approved by ${analyst}` : `Denied by ${analyst}`)
    } finally {
      setBusyId(null)
    }
  }

  const handleActionRollback = async (act: ActionRecord) => {
    setBusyId(act.record_id)
    try {
      await onRollback(act.record_id)
    } finally {
      setBusyId(null)
    }
  }

  const handleFeedbackSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!detail) return
    setBusyId('feedback')
    try {
      await onFeedback(detail.incident.incident_id, fbLabel, fbNote)
      setFbNote('')
    } finally {
      setBusyId(null)
    }
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
      {/* Incident Queue */}
      <aside className="lg:col-span-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Incident Queue ({incidents.length})
          </h2>
        </div>
        <div className="space-y-2.5">
          {incidents.length === 0 && (
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-4 text-xs text-zinc-400">
              No incidents yet. Replay a scenario above to populate the queue.
            </div>
          )}
          {incidents.map((inc) => {
            const active = inc.incident_id === selectedId
            return (
              <button
                key={inc.incident_id}
                type="button"
                onClick={() => onSelect(inc.incident_id)}
                className={`w-full text-left rounded-lg border p-3.5 transition-colors ${
                  active
                    ? 'border-zinc-500 bg-zinc-900'
                    : 'border-zinc-800 bg-zinc-900/50 hover:border-zinc-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <SeverityBadge severity={inc.severity} />
                  <span className="text-xs font-mono text-zinc-400">{inc.incident_id}</span>
                </div>
                <div className="text-sm font-semibold text-zinc-100 leading-snug">
                  {inc.display_title}
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-zinc-400">
                  <span className="font-mono">status:{inc.status}</span>
                  <span>·</span>
                  <span>{inc.alert_ids.length} alert(s)</span>
                  {inc.pending_approvals > 0 && (
                    <span className="text-amber-300 font-medium">
                      · {inc.pending_approvals} awaiting approval
                    </span>
                  )}
                </div>
              </button>
            )
          })}
        </div>
      </aside>

      {/* Incident Detail */}
      <div className="lg:col-span-8 space-y-4 min-w-0">
        {!detail ? (
          <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-6 text-sm text-zinc-400">
            Select an incident from the queue to inspect Supreme Agent analysis, evidence, and response actions.
          </div>
        ) : (
          <>
            {/* Header & Supreme Agent Brief */}
            <section className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-4 sm:p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-800 pb-3.5">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={detail.incident.severity} />
                    <span className="text-xs font-mono text-zinc-400">
                      {detail.incident.incident_id}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-zinc-800 text-zinc-300 text-xs font-mono">
                      {detail.incident.status}
                    </span>
                  </div>
                  <h2 className="text-lg font-semibold text-zinc-100">
                    {detail.brief?.title ?? detail.incident.title}
                  </h2>
                </div>
                {detail.brief && (
                  <div className="text-right text-xs space-y-1">
                    <div className="font-mono text-zinc-300">
                      Blast radius:{' '}
                      <span className="font-semibold text-rose-300 uppercase">
                        {detail.brief.blast_radius} ({detail.brief.blast_radius_score}/100)
                      </span>
                    </div>
                    <div className="font-mono text-zinc-400">
                      Confidence: {Math.round(detail.brief.confidence * 100)}% · LLM:{' '}
                      {detail.brief.provider}
                    </div>
                  </div>
                )}
              </div>

              {detail.brief && (
                <div className="space-y-3">
                  <div className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Supreme Agent Briefing
                  </div>
                  <p className="text-sm text-zinc-200 leading-relaxed">{detail.brief.summary}</p>
                  {detail.brief.injection_findings.length > 0 && (
                    <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200 flex items-start gap-2">
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <div>
                        <span className="font-semibold">Prompt-injection attempt isolated:</span>{' '}
                        {detail.brief.injection_findings
                          .map((f) => `${f.pattern} in ${f.field}`)
                          .join(', ')}
                      </div>
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
                    <span>Cited evidence:</span>
                    <span className="font-mono text-zinc-200">
                      {detail.brief.cited_event_ids.length} event(s)
                    </span>
                    {detail.brief.similar_incidents.length > 0 && (
                      <span>
                        · {detail.brief.similar_incidents.length} similar historical incident(s) in
                        vector memory
                      </span>
                    )}
                  </div>
                </div>
              )}

              {/* Entities */}
              <div className="pt-2 border-t border-zinc-800 space-y-2">
                <div className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  Extracted Entities
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {detail.incident.entities.map((e, idx) => (
                    <span
                      key={`${e.kind}-${e.value}-${idx}`}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-zinc-800 bg-zinc-950 text-xs font-mono break-all"
                    >
                      <span className="text-zinc-500">{e.kind}:</span>
                      <span className="text-zinc-200">{e.value}</span>
                    </span>
                  ))}
                </div>
              </div>
            </section>

            {/* Policy-Gated Actions */}
            <section className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-4 sm:p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  Playbook Actions ({detail.actions.length})
                </h3>
                <span className="text-xs text-zinc-400">
                  T0/T1 auto-execute in sandbox · T2/T3 require human approval
                </span>
              </div>
              <div className="space-y-2.5">
                {detail.actions.map((act) => {
                  const isPending = act.status === 'pending_approval'
                  const canRollback =
                    (act.status === 'simulated' || act.status === 'executed') &&
                    Boolean(act.request.rollback)
                  const busy = busyId === act.record_id
                  return (
                    <div
                      key={act.record_id}
                      className="rounded-md border border-zinc-800 bg-zinc-950/70 p-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <TierBadge tier={act.decision.effective_tier} />
                          <StatusBadge status={act.status} />
                          <span className="font-mono text-xs font-semibold text-zinc-100">
                            {act.request.action}
                          </span>
                        </div>
                        <div className="text-xs font-mono text-zinc-400 break-all">
                          {act.request.playbook_id} · params={JSON.stringify(act.request.params)}
                        </div>
                        {act.approval && (
                          <div className="text-xs text-zinc-400">
                            {act.approval.approved ? 'Approved' : 'Denied'} by{' '}
                            <span className="font-mono text-zinc-200">{act.approval.approver}</span>
                            {act.approval.note ? ` — ${act.approval.note}` : ''}
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        {isPending && (
                          <>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleActionDecision(act, true)}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-medium text-white transition-colors"
                            >
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              Approve
                            </button>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleActionDecision(act, false)}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 disabled:opacity-50 text-xs font-medium text-rose-200 transition-colors"
                            >
                              <ShieldAlert className="w-3.5 h-3.5" />
                              Deny
                            </button>
                          </>
                        )}
                        {canRollback && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleActionRollback(act)}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 disabled:opacity-50 text-xs font-medium text-sky-200 transition-colors"
                          >
                            <RotateCcw className="w-3.5 h-3.5" />
                            Rollback
                          </button>
                        )}
                      </div>
                    </div>
                  )
                })}
              </div>
            </section>

            {/* Alert Timeline & Raw Normalized Events */}
            <section className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-4 sm:p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  Correlated Alerts ({detail.alerts.length})
                </h3>
                <button
                  type="button"
                  onClick={() => setShowEvents((v) => !v)}
                  className="text-xs font-medium text-sky-400 hover:text-sky-300"
                >
                  {showEvents
                    ? 'Hide normalized events'
                    : `Show ${detail.events.length} normalized events`}
                </button>
              </div>
              <div className="space-y-2">
                {detail.alerts.map((a) => (
                  <div
                    key={a.alert_id}
                    className="rounded-md border border-zinc-800 bg-zinc-950/70 p-3 space-y-1"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={a.severity} />
                        <span className="font-mono text-xs text-zinc-200">{a.rule_id}</span>
                      </div>
                      <span className="font-mono text-xs text-zinc-400">
                        {a.first_seen} → {a.last_seen}
                      </span>
                    </div>
                    <div className="text-xs text-zinc-300">{a.summary}</div>
                    {a.mitre.length > 0 && (
                      <div className="text-xs font-mono text-zinc-400">
                        MITRE: {a.mitre.map((m) => `${m.technique_id} (${m.tactic})`).join(', ')}
                      </div>
                    )}
                  </div>
                ))}
              </div>

              {showEvents && (
                <div className="pt-3 border-t border-zinc-800 space-y-2">
                  <div className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Normalized Events (Redacted)
                  </div>
                  <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1">
                    {detail.events.map((evt) => (
                      <div
                        key={evt.event_id}
                        className="rounded border border-zinc-800 bg-zinc-950 p-2.5 text-xs font-mono space-y-1"
                      >
                        <div className="flex flex-wrap justify-between gap-2 text-zinc-400">
                          <span>
                            {evt.event_id} · {evt.source_connector}
                          </span>
                          <span>{evt.timestamp}</span>
                        </div>
                        <div className="text-zinc-200">{evt.context_summary}</div>
                        {evt.message && <div className="text-zinc-400 break-all">{evt.message}</div>}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </section>

            {/* Analyst Feedback (feeds Phase 5 Response Accelerator) */}
            <section className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-4 sm:p-5 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                Analyst Disposition &amp; Feedback
              </h3>
              <form onSubmit={handleFeedbackSubmit} className="flex flex-col sm:flex-row gap-2.5">
                <select
                  value={fbLabel}
                  onChange={(e) =>
                    setFbLabel(
                      e.target.value as 'true_positive' | 'false_positive' | 'benign_test',
                    )
                  }
                  className="rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
                >
                  <option value="true_positive">True Positive</option>
                  <option value="false_positive">False Positive</option>
                  <option value="benign_test">Benign Test</option>
                </select>
                <input
                  type="text"
                  value={fbNote}
                  onChange={(e) => setFbNote(e.target.value)}
                  placeholder="Optional tuning note for Response Accelerator..."
                  className="flex-1 rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-500"
                />
                <button
                  type="submit"
                  disabled={busyId === 'feedback'}
                  className="px-3.5 py-1.5 rounded-md bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 text-xs font-semibold transition-colors"
                >
                  Save Feedback
                </button>
              </form>
              {detail.feedback.length > 0 && (
                <div className="space-y-1.5 pt-1">
                  {detail.feedback.map((f, i) => (
                    <div key={i} className="text-xs text-zinc-300 font-mono">
                      [{f.label}] by {f.analyst}
                      {f.note ? ` — ${f.note}` : ''}
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}
      </div>
    </div>
  )
}
