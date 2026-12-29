# Security Policy

## Scope & Legal Boundaries

`offensive-ai-soc` is strictly a **defensive** open-source platform designed to protect infrastructure owned or explicitly authorized by the deploying operator.

**Out of scope (will not be accepted or merged):**
- Hack-back, counter-intrusion, or offensive C2 tooling.
- Automated scanning, exploitation, or disruption of third-party infrastructure.
- Retaliatory playbooks whose purpose goes beyond containment, eviction, recovery, or lawful abuse reporting.

**In scope:**
- Detection engineering, correlation, and triage across owned telemetry.
- Deception technology (honeytokens, canary credentials, honeypots) deployed **inside your own environment**.
- Automated containment and rollback on owned assets under T0–T3 governance.
- Evidence-backed abuse report generation and IOC blocklist exports for collaboration with ISPs, hosting providers, and CERTs.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities, including:
- Policy-gate or autonomy-tier bypasses (e.g., triggering T2/T3 actions without approval).
- Prompt-injection vulnerabilities leading to unauthorized tool execution or alert suppression.
- Secret/PII leakage in collector normalization or vector indexing.
- Arbitrary code execution in YAML rule evaluation or connector parsing.

Instead, please report privately via **GitHub Security Advisories** (Repository → Security → Report a vulnerability) and include:
1. Affected component / file path and commit SHA.
2. Minimal reproduction steps or synthetic payload.
3. Expected vs. actual behavior and suggested severity.

We aim to acknowledge reports within 72 hours and coordinate disclosure after a fix is available.
