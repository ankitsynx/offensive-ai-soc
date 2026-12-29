import type { ActionStatus, AutonomyTier, Severity } from '../types'

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  high: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  medium: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  low: 'bg-zinc-500/15 text-zinc-300 border-zinc-500/30',
}

const TIER_STYLES: Record<AutonomyTier, string> = {
  T0: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  T1: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  T2: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  T3: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
}

const STATUS_STYLES: Record<ActionStatus, string> = {
  pending_approval: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  simulated: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  executed: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  rolled_back: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  denied: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  failed: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded border text-xs font-semibold uppercase tracking-wide ${
        SEVERITY_STYLES[severity] ?? SEVERITY_STYLES.low
      }`}
    >
      {severity}
    </span>
  )
}

export function TierBadge({ tier }: { tier: AutonomyTier }) {
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded border text-xs font-mono font-semibold ${
        TIER_STYLES[tier]
      }`}
    >
      {tier}
    </span>
  )
}

export function StatusBadge({ status }: { status: ActionStatus }) {
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded border text-xs font-mono font-medium uppercase ${
        STATUS_STYLES[status]
      }`}
    >
      {status.replace('_', ' ')}
    </span>
  )
}
