"""Deterministic T0-T3 Policy Gate enforcing tier floors, asset ownership, and rate limits."""

from __future__ import annotations

import ipaddress
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from ai_soc.policy.assets import OwnedAssets
from ai_soc.schemas import ActionRequest, AutonomyTier, PolicyDecision, PolicyVerdict
from ai_soc.schemas.actions import PlaybookRollback

TIER_RANK: dict[AutonomyTier, int] = {
    AutonomyTier.T0: 0,
    AutonomyTier.T1: 1,
    AutonomyTier.T2: 2,
    AutonomyTier.T3: 3,
}

# Monotonic minimum autonomy tiers — no playbook or AI agent may downgrade below these.
ACTION_TIER_FLOORS: dict[str, AutonomyTier] = {
    "firewall.block_ip": AutonomyTier.T0,
    "firewall.unblock_ip": AutonomyTier.T0,
    "email.quarantine_message": AutonomyTier.T0,
    "reporter.draft_abuse_report": AutonomyTier.T0,
    "identity.revoke_sessions": AutonomyTier.T1,
    "identity.notify_user_reauth": AutonomyTier.T1,
    "endpoint.isolate_host": AutonomyTier.T1,
    "endpoint.unisolate_host": AutonomyTier.T1,
    "identity.disable_privileged_account": AutonomyTier.T2,
    "identity.enable_account": AutonomyTier.T2,
    "network.segment_subnet": AutonomyTier.T2,
    "network.restore_subnet": AutonomyTier.T2,
    "reporter.submit_abuse_report": AutonomyTier.T2,
    "cloud.terminate_production_instance": AutonomyTier.T3,
}

_ALLOWED_SCOPES_BY_ACTION: dict[str, frozenset[str]] = {
    "firewall.block_ip": frozenset({"local_blocklist"}),
    "email.quarantine_message": frozenset({"owned_email"}),
    "reporter.draft_abuse_report": frozenset({"provider_report_draft"}),
    "reporter.submit_abuse_report": frozenset({"provider_report_submit"}),
    "identity.revoke_sessions": frozenset({"owned_identity"}),
    "identity.disable_privileged_account": frozenset({"owned_identity"}),
    "endpoint.isolate_host": frozenset({"owned_endpoint"}),
    "network.segment_subnet": frozenset({"owned_network"}),
    "cloud.terminate_production_instance": frozenset({"owned_cloud"}),
    "firewall.unblock_ip": frozenset({"local_blocklist"}),
    "endpoint.unisolate_host": frozenset({"owned_endpoint"}),
    "identity.notify_user_reauth": frozenset({"owned_identity"}),
    "identity.enable_account": frozenset({"owned_identity"}),
    "network.restore_subnet": frozenset({"owned_network"}),
}

# The only undo action permitted for each action, and the parameter naming its target.
ROLLBACK_PAIRS: dict[str, tuple[str, str]] = {
    "firewall.block_ip": ("firewall.unblock_ip", "ip"),
    "endpoint.isolate_host": ("endpoint.unisolate_host", "hostname"),
    "identity.revoke_sessions": ("identity.notify_user_reauth", "username"),
    "identity.disable_privileged_account": ("identity.enable_account", "username"),
    "network.segment_subnet": ("network.restore_subnet", "subnet"),
}


def rollback_error(
    action: str, params: dict[str, Any], rollback: PlaybookRollback
) -> str | None:
    """Reject any rollback that is not the paired undo of the same target."""
    pair = ROLLBACK_PAIRS.get(action)
    if pair is None or rollback.action != pair[0]:
        return f"'{rollback.action}' is not a permitted rollback for '{action}'"
    key = pair[1]
    if rollback.params and rollback.params.get(key) != params.get(key):
        return f"Rollback target '{key}' must match the original action"
    return None


@dataclass
class PolicyConfig:
    """Configurable rate limits and safety defaults for PolicyGate."""

    max_actions_per_window: int = 20
    rate_window_seconds: int = 300
    tier_floors: dict[str, AutonomyTier] = field(default_factory=lambda: dict(ACTION_TIER_FLOORS))


class PolicyGate:
    """Hard-enforced deterministic guard that evaluates every ActionRequest before execution."""

    def __init__(self, owned_assets: OwnedAssets, config: PolicyConfig | None = None) -> None:
        self.owned_assets = owned_assets
        self.config = config or PolicyConfig()
        self._history: dict[str, deque[datetime]] = defaultdict(deque)

    def evaluate(self, request: ActionRequest, now: datetime | None = None) -> PolicyDecision:
        ts = now or datetime.now(tz=UTC)
        reasons: list[str] = []

        # 1. Action must be explicitly allowlisted (fail-closed).
        floor = self.config.tier_floors.get(request.action)
        if floor is None:
            return PolicyDecision(
                request_id=request.request_id,
                verdict=PolicyVerdict.DENY,
                effective_tier=AutonomyTier.T3,
                reasons=[f"Unregistered or disallowed action '{request.action}'"],
                decided_at=ts,
            )

        # 2. Enforce monotonic tier floor — never allow downgrading.
        effective_tier = request.requested_tier
        tier_upgraded = False
        if TIER_RANK[effective_tier] < TIER_RANK[floor]:
            reasons.append(
                f"Upgraded tier from {effective_tier.value} to floor {floor.value} "
                f"for '{request.action}'"
            )
            effective_tier = floor
            tier_upgraded = True

        # 3. Validate action matches permitted target scope (prevents scope confusion).
        allowed_scopes = _ALLOWED_SCOPES_BY_ACTION.get(request.action)
        if allowed_scopes is None or request.target_scope not in allowed_scopes:
            return PolicyDecision(
                request_id=request.request_id,
                verdict=PolicyVerdict.DENY,
                effective_tier=effective_tier,
                tier_upgraded=tier_upgraded,
                reasons=[
                    f"Scope '{request.target_scope}' is not permitted for '{request.action}'"
                ],
                decided_at=ts,
            )

        # 4. Validate owned-asset / legal boundary.
        scope_error = self._check_scope_boundary(request)
        if scope_error is not None:
            return PolicyDecision(
                request_id=request.request_id,
                verdict=PolicyVerdict.DENY,
                effective_tier=effective_tier,
                tier_upgraded=tier_upgraded,
                reasons=[scope_error],
                decided_at=ts,
            )

        if request.rollback is not None:
            rb_error = rollback_error(request.action, request.params, request.rollback)
            if rb_error is not None:
                return PolicyDecision(
                    request_id=request.request_id,
                    verdict=PolicyVerdict.DENY,
                    effective_tier=effective_tier,
                    tier_upgraded=tier_upgraded,
                    reasons=[rb_error],
                    decided_at=ts,
                )

        # 5. Enforce safety invariants by tier.
        if effective_tier == AutonomyTier.T3 and request.timeout_default == "allow":
            return PolicyDecision(
                request_id=request.request_id,
                verdict=PolicyVerdict.DENY,
                effective_tier=effective_tier,
                tier_upgraded=tier_upgraded,
                reasons=["T3 actions cannot set timeout_default='allow'"],
                decided_at=ts,
            )

        if effective_tier == AutonomyTier.T1 and request.rollback is None:
            return PolicyDecision(
                request_id=request.request_id,
                verdict=PolicyVerdict.DENY,
                effective_tier=effective_tier,
                tier_upgraded=tier_upgraded,
                reasons=["T1 actions must define a rollback block"],
                decided_at=ts,
            )

        # 6. Sliding-window rate limit per action type.
        window_start = ts - timedelta(seconds=self.config.rate_window_seconds)
        bucket = self._history[request.action]
        while bucket and bucket[0] < window_start:
            bucket.popleft()
        if len(bucket) >= self.config.max_actions_per_window:
            return PolicyDecision(
                request_id=request.request_id,
                verdict=PolicyVerdict.DENY,
                effective_tier=effective_tier,
                tier_upgraded=tier_upgraded,
                reasons=[
                    f"Rate limit exceeded for '{request.action}' "
                    f"({self.config.max_actions_per_window} per "
                    f"{self.config.rate_window_seconds}s)"
                ],
                decided_at=ts,
            )
        bucket.append(ts)

        # 7. Map effective tier to deterministic execution verdict.
        if effective_tier == AutonomyTier.T0:
            verdict = PolicyVerdict.AUTO_EXECUTE
            reasons.append("T0 auto-execute permitted within policy bounds")
        elif effective_tier == AutonomyTier.T1:
            verdict = PolicyVerdict.AUTO_EXECUTE_NOTIFY
            reasons.append("T1 auto-execute + notify permitted with rollback metadata")
        else:
            verdict = PolicyVerdict.REQUIRE_APPROVAL
            default_policy = (
                "fail-closed (no timeout override)"
                if effective_tier == AutonomyTier.T3
                else f"timeout_default={request.timeout_default or 'deny'}"
            )
            reasons.append(
                f"{effective_tier.value} requires explicit human approval ({default_policy})"
            )

        return PolicyDecision(
            request_id=request.request_id,
            verdict=verdict,
            effective_tier=effective_tier,
            tier_upgraded=tier_upgraded,
            reasons=reasons,
            decided_at=ts,
        )

    def _check_scope_boundary(self, request: ActionRequest) -> str | None:
        scope = request.target_scope
        params = request.params

        if scope == "local_blocklist":
            ip_val = params.get("ip")
            if not isinstance(ip_val, str):
                return "local_blocklist requires a valid string 'ip' param"
            try:
                ipaddress.ip_address(ip_val)
            except ValueError:
                return f"Invalid IP address '{ip_val}' for local_blocklist"
            if request.action == "firewall.block_ip" and self.owned_assets.is_protected_ip(ip_val):
                return f"IP '{ip_val}' is on the never-block list"
            return None

        if scope in {"provider_report_draft", "provider_report_submit"}:
            return None

        if scope == "owned_endpoint":
            host = params.get("hostname")
            if not isinstance(host, str) or not self.owned_assets.owns_host(host):
                return f"Target host '{host}' is outside owned_hosts inventory"
            return None

        if scope == "owned_network":
            subnet = params.get("subnet")
            if not isinstance(subnet, str) or not self.owned_assets.owns_subnet(subnet):
                return f"Target subnet '{subnet}' is outside owned_subnets inventory"
            return None

        if scope == "owned_identity":
            user = params.get("username")
            if not isinstance(user, str) or not self.owned_assets.owns_identity(user):
                return f"Target identity '{user}' is outside owned_identities inventory"
            return None

        if scope == "owned_cloud":
            resource = params.get("resource")
            if not isinstance(resource, str) or not self.owned_assets.owns_cloud_resource(
                resource
            ):
                return f"Target resource '{resource}' is outside owned_cloud_prefixes inventory"
            return None

        if scope == "owned_email":
            recipient = params.get("recipient")
            if not isinstance(recipient, str) or not self.owned_assets.owns_email(recipient):
                return f"Target recipient '{recipient}' is outside owned_email_domains inventory"
            return None

        return f"Unknown or disallowed target_scope '{scope}'"
