# SOP: Autonomy Tier Classification Guide

This SOP defines how contributors and reviewers classify response actions across `T0`–`T3`.

## Tier Matrix

| Tier | Name | Default Behavior | Blast Radius | Minimum Requirements |
| --- | --- | --- | --- | --- |
| **T0** | Auto-execute | Executes immediately, logged to audit trail | Minimal / non-disruptive | High-confidence IOC or quarantine action; reversible via rollback block |
| **T1** | Auto-execute + notify | Executes immediately, pages on-call, records undo token | Single owned endpoint, session, or account | Auto-reversible window configured; one-click rollback supported |
| **T2** | Human-gated (fast-path) | Waits for one-click approval (UI/Slack/Teams/CLI) | Multi-asset, network segment, or privileged account | Timeout configured; `timeout_default: deny` recommended |
| **T3** | Human-required | Hard-blocked until explicit human sign-off | Production availability, legal/HR, external/customer systems | No timeout override; multi-step confirmation |

## Monotonic Tier Floors

Playbooks and AI agents **cannot downgrade** an action below its platform floor:

- `firewall.block_ip` (local blocklist): `>= T0`
- `reporter.draft_abuse_report`: `>= T0` (draft only; sending externally is `>= T2`)
- `email.quarantine_message`: `>= T0`
- `identity.revoke_sessions`: `>= T1`
- `endpoint.isolate_host`: `>= T1`
- `identity.disable_privileged_account`: `>= T2`
- `network.segment_subnet`: `>= T2`
- `reporter.submit_abuse_report`: `>= T2`
- `cloud.terminate_production_instance`: `>= T3`

## Reviewer Questions

1. What is the worst-case outcome if this detection fires on a false positive?
2. Could this lock out administrators or disrupt customer-facing availability?
3. Can the action be reversed automatically in under 60 seconds?
4. Does the action touch anything outside the deploying org's owned infrastructure?
