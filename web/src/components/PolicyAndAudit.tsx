import { useState } from 'react'
import type { AuditEntry, PolicyConfigView } from '../types'
import { TierBadge } from './Badges'

interface PolicyAndAuditProps {
  policy: PolicyConfigView | null
  audit: AuditEntry[]
}

export function PolicyAndAudit({ policy, audit }: PolicyAndAuditProps) {
  const [query, setQuery] = useState('')
  const filteredAudit = query.trim()
    ? audit.filter((e) =>
        `${e.actor} ${e.action} ${e.target_id} ${JSON.stringify(e.details)}`
          .toLowerCase()
          .includes(query.toLowerCase()),
      )
    : audit

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
      {/* Policy Matrix & Owned Assets */}
      <div className="lg:col-span-5 space-y-4">
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-4 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Monotonic Autonomy Tier Floors
          </h2>
          {policy && (
            <>
              <div className="space-y-1.5">
                {Object.entries(policy.tier_floors).map(([action, tier]) => (
                  <div
                    key={action}
                    className="flex items-center justify-between gap-2 border-b border-zinc-800/70 pb-1.5 text-xs"
                  >
                    <span className="font-mono text-zinc-200 break-all">{action}</span>
                    <TierBadge tier={tier} />
                  </div>
                ))}
              </div>
              <div className="pt-1 text-xs font-mono text-zinc-400">
                Rate limit: {policy.rate_limit.max_actions_per_window} actions /{' '}
                {policy.rate_limit.rate_window_seconds}s
              </div>
            </>
          )}
        </div>

        {policy && (
          <div className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-4 space-y-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Owned Assets Boundary ({policy.owned_assets.organization})
            </h3>
            <div className="space-y-1.5 text-xs font-mono">
              <div>
                <span className="text-zinc-400">Hosts: </span>
                <span className="text-zinc-200">{policy.owned_assets.owned_hosts.join(', ')}</span>
              </div>
              <div>
                <span className="text-zinc-400">Subnets: </span>
                <span className="text-zinc-200">
                  {policy.owned_assets.owned_subnets.join(', ')}
                </span>
              </div>
              <div>
                <span className="text-zinc-400">Identities: </span>
                <span className="text-zinc-200">
                  {policy.owned_assets.owned_identities.join(', ')}
                </span>
              </div>
              <div>
                <span className="text-zinc-400">Cloud Prefixes: </span>
                <span className="text-zinc-200 break-all">
                  {policy.owned_assets.owned_cloud_prefixes.join(', ')}
                </span>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Append-Only Audit Log */}
      <div className="lg:col-span-7 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Append-Only Audit Log ({filteredAudit.length})
          </h2>
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter actor, action, target..."
            className="rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1 text-xs text-zinc-100 placeholder:text-zinc-500"
          />
        </div>
        <div className="space-y-2 max-h-[620px] overflow-y-auto pr-1">
          {filteredAudit.map((entry) => (
            <div
              key={entry.entry_id}
              className="rounded-md border border-zinc-800 bg-zinc-900/60 p-3 text-xs font-mono space-y-1"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-zinc-100 font-semibold">
                  {entry.actor} → {entry.action}
                </span>
                <span className="text-zinc-500">{entry.timestamp}</span>
              </div>
              <div className="text-zinc-400">target={entry.target_id}</div>
              {Object.keys(entry.details).length > 0 && (
                <div className="text-zinc-500 break-all">{JSON.stringify(entry.details)}</div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
