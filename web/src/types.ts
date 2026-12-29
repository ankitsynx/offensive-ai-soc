export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type AutonomyTier = 'T0' | 'T1' | 'T2' | 'T3'
export type ActionStatus =
  | 'pending_approval'
  | 'executed'
  | 'simulated'
  | 'denied'
  | 'rolled_back'
  | 'failed'

export interface OverviewStats {
  raw_records: number
  normalized_events: number
  dropped_noise: number
  alerts: number
  incidents: number
  pending_approvals: number
  executed_or_simulated: number
  rolled_back: number
  denied_actions: number
  audit_entries: number
  abuse_reports: number
  dry_run: boolean
  llm_provider: string
  scenarios: string[]
}

export interface EntityRef {
  kind: string
  value: string
}

export interface IncidentSummary {
  incident_id: string
  title: string
  display_title: string
  severity: Severity
  status: string
  created_at: string
  updated_at: string
  alert_ids: string[]
  event_ids: string[]
  entities: EntityRef[]
  recommended_playbooks: string[]
  summary: string
  blast_radius: string
  blast_radius_score: number
  confidence: number | null
  pending_approvals: number
  action_count: number
  feedback_count: number
}

export interface MitreMapping {
  tactic: string
  technique_id: string
  technique_name: string
}

export interface AlertItem {
  alert_id: string
  rule_id: string
  rule_title: string
  severity: Severity
  created_at: string
  first_seen: string
  last_seen: string
  match_count: number
  group_key: Record<string, string>
  event_ids: string[]
  mitre: MitreMapping[]
  recommended_playbooks: string[]
  summary: string
}

export interface NormalizedEventItem {
  event_id: string
  timestamp: string
  source_connector: string
  event_category: string
  event_action: string
  outcome: string
  severity: Severity
  src_ip?: string | null
  dst_ip?: string | null
  username?: string | null
  hostname?: string | null
  resource?: string | null
  subnet?: string | null
  message: string
  context_summary: string
  raw_digest: string
}

export interface InjectionFinding {
  event_id: string
  field: string
  pattern: string
  excerpt: string
}

export interface SimilarIncidentMatch {
  incident_id: string
  score: number
  title: string
  severity: string
}

export interface SupremeAgentBrief {
  incident_id: string
  title: string
  severity: Severity
  confidence: number
  blast_radius: string
  blast_radius_score: number
  summary: string
  cited_event_ids: string[]
  similar_incidents: SimilarIncidentMatch[]
  recommended_playbooks: string[]
  injection_findings: InjectionFinding[]
  provider: string
  generated_at: string
}

export interface ActionRecord {
  record_id: string
  status: ActionStatus
  dry_run: boolean
  result: Record<string, unknown>
  rollback_token?: string | null
  rolled_back_at?: string | null
  rollback_result?: Record<string, unknown> | null
  updated_at: string
  request: {
    request_id: string
    incident_id: string
    playbook_id: string
    step_id: string
    action: string
    requested_tier: AutonomyTier
    target_scope: string
    params: Record<string, unknown>
    approval_timeout_minutes?: number | null
    timeout_default?: string | null
    auto_rollback_window_minutes?: number | null
    rollback?: { action: string; params: Record<string, unknown> } | null
  }
  decision: {
    verdict: string
    effective_tier: AutonomyTier
    tier_upgraded: boolean
    reasons: string[]
    decided_at: string
  }
  approval?: {
    approver: string
    approved: boolean
    note: string
    decided_at: string
  } | null
}

export interface AnalystFeedback {
  incident_id: string
  label: 'true_positive' | 'false_positive' | 'benign_test'
  note: string
  analyst: string
  recorded_at: string
}

export interface IncidentDetail {
  incident: IncidentSummary
  brief: SupremeAgentBrief | null
  alerts: AlertItem[]
  events: NormalizedEventItem[]
  actions: ActionRecord[]
  feedback: AnalystFeedback[]
}

export interface AuditEntry {
  entry_id: string
  timestamp: string
  actor: string
  action: string
  target_id: string
  details: Record<string, unknown>
}

export interface PolicyConfigView {
  tier_floors: Record<string, AutonomyTier>
  rate_limit: {
    max_actions_per_window: number
    rate_window_seconds: number
  }
  owned_assets: {
    organization: string
    owned_hosts: string[]
    owned_subnets: string[]
    owned_identities: string[]
    owned_cloud_prefixes: string[]
    owned_email_domains: string[]
  }
}

export interface SandboxStateView {
  blocked_ips: string[]
  isolated_hosts: string[]
  revoked_sessions: string[]
  disabled_accounts: string[]
  segmented_subnets: string[]
  terminated_resources: string[]
  quarantined_messages: string[]
  reauth_notifications: string[]
}
