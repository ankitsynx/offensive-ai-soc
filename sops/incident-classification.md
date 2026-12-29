# SOP: Incident Classification Standards

## Severity Levels

| Severity | Criteria | Target Initial Triage | Escalation |
| --- | --- | --- | --- |
| **Critical** | Active compromise indicators, canary/honeytoken accessed from untrusted source, privileged IAM escalation, ransomware/exfil pattern | Immediate (automated T0/T1 + page on-call) | Incident Commander + SecOps lead |
| **High** | Confirmed brute-force success, suspicious lateral movement, persistent unauthorized access attempt | < 15 minutes | On-call SOC analyst |
| **Medium** | Repeated reconnaissance/failed auth bursts, anomalous but unconfirmed IAM changes | < 4 hours | Queue review / Slack digest |
| **Low** | Policy drift, isolated noisy scan blocked at edge, benign automation anomalies | Next business day | Batch review / FP tuning |

## Incident States

1. `new` — Created by detection engine grouping.
2. `triaging` — Enriched by Supreme Agent / analyst investigation.
3. `awaiting_approval` — One or more `T2`/`T3` playbook actions paused at Policy Gate.
4. `contained` — Active threat contained on owned assets; monitoring for recurrence.
5. `resolved` — Root cause remediated, verification complete, feedback recorded (`true_positive` / `false_positive` / `benign_test`).
6. `closed` — Archived with post-incident lessons fed to the Response Accelerator as draft proposals.
