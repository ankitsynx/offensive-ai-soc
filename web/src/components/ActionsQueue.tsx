import { CheckCircle2, RotateCcw, ShieldAlert } from 'lucide-react'
import { useState } from 'react'
import type { ActionRecord, SandboxStateView } from '../types'
import { StatusBadge, TierBadge } from './Badges'

interface ActionsQueueProps {
  actions: ActionRecord[]
  sandbox: SandboxStateView | null
  iocs: Record<string, unknown> | null
  analyst: string
  onDecide: (recordId: string, approved: boolean, note: string) => Promise<void>
  onRollback: (recordId: string) => Promise<void>
}

export function ActionsQueue({
  actions,
  sandbox,
  iocs,
  analyst,
  onDecide,
  onRollback,
}: ActionsQueueProps) {
  const [filter, setFilter] = useState<'all' | 'pending_approval' | 'simulated' | 'rolled_back'>(
    'all',
  )
  const [busyId, setBusyId] = useState<string | null>(null)

  const filtered =
    filter === 'all' ? actions : actions.filter((a) => a.status === filter)

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
      <div className="lg:col-span-8 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Policy-Gated Actions ({filtered.length})
          </h2>
          <div className="flex flex-wrap gap-1.5">
            {(['all', 'pending_approval', 'simulated', 'rolled_back'] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setFilter(f)}
                className={`px-2.5 py-1 rounded text-xs font-mono border transition-colors ${
                  filter === f
                    ? 'bg-zinc-100 text-zinc-950 border-zinc-100'
                    : 'bg-zinc-900 text-zinc-300 border-zinc-800 hover:border-zinc-700'
                }`}
              >
                {f}
              </button>
            ))}
          </div>
        </div>

        <div className="space-y-2.5">
          {filtered.map((act) => {
            const isPending = act.status === 'pending_approval'
            const canRollback =
              (act.status === 'simulated' || act.status === 'executed') &&
              Boolean(act.request.rollback)
            const busy = busyId === act.record_id
            return (
              <div
                key={act.record_id}
                className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-3.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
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
                    {act.request.playbook_id} · scope={act.request.target_scope} · params=
                    {JSON.stringify(act.request.params)}
                  </div>
                  <div className="text-xs text-zinc-500">
                    {act.decision.reasons.join(' · ')}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {isPending && (
                    <>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={async () => {
                          setBusyId(act.record_id)
                          try {
                            await onDecide(act.record_id, true, `Approved by ${analyst}`)
                          } finally {
                            setBusyId(null)
                          }
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-medium text-white"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Approve
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={async () => {
                          setBusyId(act.record_id)
                          try {
                            await onDecide(act.record_id, false, `Denied by ${analyst}`)
                          } finally {
                            setBusyId(null)
                          }
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 disabled:opacity-50 text-xs font-medium text-rose-200"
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
                      onClick={async () => {
                        setBusyId(act.record_id)
                        try {
                          await onRollback(act.record_id)
                        } finally {
                          setBusyId(null)
                        }
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 disabled:opacity-50 text-xs font-medium text-sky-200"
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
      </div>

      {/* Live Sandbox Infrastructure State & STIX IOC Export */}
      <aside className="lg:col-span-4 space-y-4">
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Sandbox Containment State
          </h3>
          {sandbox && (
            <div className="space-y-2 text-xs font-mono">
              {(
                [
                  ['Blocked IPs', sandbox.blocked_ips],
                  ['Isolated Hosts', sandbox.isolated_hosts],
                  ['Revoked Sessions', sandbox.revoked_sessions],
                  ['Disabled Accounts', sandbox.disabled_accounts],
                  ['Segmented Subnets', sandbox.segmented_subnets],
                  ['Terminated Cloud', sandbox.terminated_resources],
                ] as const
              ).map(([label, list]) => (
                <div
                  key={label}
                  className="flex items-start justify-between gap-2 border-b border-zinc-800/80 pb-1.5"
                >
                  <span className="text-zinc-400">{label}</span>
                  <span className="text-zinc-100 text-right break-all">
                    {list.length > 0 ? list.join(', ') : '—'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-4 space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            STIX 2.1 IOC Bundle
          </h3>
          <pre className="rounded border border-zinc-800 bg-zinc-950 p-2.5 text-xs font-mono text-zinc-300 overflow-x-auto max-h-60">
            {JSON.stringify(iocs ?? {}, null, 2)}
          </pre>
        </div>
      </aside>
    </div>
  )
}
