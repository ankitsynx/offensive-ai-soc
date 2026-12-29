# Detection Rule Template

Copy this format into `detections/rules/<rule-id>.yaml` and validate with `python3 scripts/validate_content.py`.

## Required Fields

| Field | Description |
| --- | --- |
| `id` | Unique kebab-case identifier (e.g. `det-ssh-bruteforce-success`) |
| `title` | Concise human-readable title |
| `status` | `experimental`, `stable`, or `deprecated` |
| `severity` | `low`, `medium`, `high`, or `critical` |
| `description` | What attacker behavior this rule detects and why it matters |
| `mitre` | List of MITRE ATT&CK tactic/technique mappings (`tactic`, `technique_id`, `technique_name`) |
| `data_sources` | Normalized event sources required (e.g. `ssh_auth`, `cloud_audit`, `canary_honeytoken`) |
| `condition` | Declarative match conditions (`event_category`, `event_action`, optional field filters, `group_by`, `threshold`, `window_seconds`) |
| `false_positives` | Known benign causes and how to tune around them |
| `recommended_playbooks` | List of playbook IDs in `playbooks/flows/` |
| `test_evidence` | Reference to a synthetic scenario file under `sample_data/` |

## Example YAML

```yaml
id: det-example-rule
title: Example Suspicious Activity
status: experimental
severity: medium
description: Detects a synthetic example pattern across normalized events.
author: your-handle
mitre:
  - tactic: initial-access
    technique_id: T1078
    technique_name: Valid Accounts
data_sources:
  - ssh_auth
condition:
  event_category: authentication
  event_action: login_failed
  fields:
    outcome: failure
  group_by:
    - src_ip
  threshold: 5
  window_seconds: 300
false_positives:
  - Automated health checks or misconfigured jump-host SSH keys.
recommended_playbooks:
  - pb-ssh-compromise-containment
test_evidence:
  sample_scenario: sample_data/ssh_bruteforce_scenario.jsonl
  expected_alerts: 1
```
