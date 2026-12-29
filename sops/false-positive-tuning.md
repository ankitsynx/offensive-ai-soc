# SOP: False-Positive Tuning & Rule Evolution

## Goals

Keep alert noise low without blinding the SOC to real intrusions. Never silently suppress detections in production — all changes flow through version control and review.

## Tuning Workflow

1. **Label the incident outcome** in case management: `true_positive`, `false_positive`, or `benign_test`.
2. **Capture the distinguishing signal:** e.g., scanner IP CIDR, service account, expected IAM automation role, or maintenance window.
3. **Prefer targeted exclusions** over raising thresholds globally (e.g., exclude a specific verified health-check account rather than disabling brute-force detection).
4. **Update rule + test evidence:** Add a benign regression sample to `sample_data/` verifying the rule stays quiet on the false positive while still firing on the attack scenario.
5. **Run CI checks:** Confirm `scripts/validate_content.py` and `pytest` pass.
6. **Review cadence:** Re-audit exclusions quarterly so stale allowlists do not become attacker blind spots.
