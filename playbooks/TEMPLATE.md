# Response Playbook Template

Copy this format into `playbooks/flows/<playbook-id>.yaml` and validate with `python3 scripts/validate_content.py`.

## Safety Requirements

- Every step **must** declare an explicit `tier` (`T0`, `T1`, `T2`, or `T3`).
- Every action **must** stay strictly within owned infrastructure, except passive `reporter.*` actions that draft abuse reports or IOC feeds for external service providers.
- Reversible actions (`T0`/`T1`) **must** declare a `rollback` block.
- `T2` steps default to `timeout_default: deny` unless an organization explicitly overrides policy.
- `T3` steps require explicit human sign-off with no automated timeout override.

## Example YAML

```yaml
id: pb-example-containment
name: Example Automated Containment
status: experimental
description: Template playbook illustrating T0, T1, and T2 steps with rollback.
author: your-handle
detection_ids:
  - det-example-rule
steps:
  - id: block-src-ip
    action: firewall.block_ip
    tier: T0
    target_scope: local_blocklist
    params:
      ip: "{{ incident.src_ip }}"
      ttl_minutes: 1440
    rollback:
      action: firewall.unblock_ip
      params:
        ip: "{{ incident.src_ip }}"
  - id: revoke-user-session
    action: identity.revoke_sessions
    tier: T1
    target_scope: owned_identity
    auto_rollback_window_minutes: 30
    params:
      username: "{{ incident.username }}"
    rollback:
      action: identity.notify_user_reauth
      params:
        username: "{{ incident.username }}"
  - id: segment-subnet
    action: network.segment_subnet
    tier: T2
    target_scope: owned_network
    approval_timeout_minutes: 15
    timeout_default: deny
    params:
      subnet: "{{ incident.subnet }}"
    rollback:
      action: network.restore_subnet
      params:
        subnet: "{{ incident.subnet }}"
```
