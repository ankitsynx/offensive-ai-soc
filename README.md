# Offensive AI SOC

I am kick starting this initiative as on 21st Dec 2026. As we begin to dive in autonomous AI driven attacks where traditional detection and response methods barely hold a chance against what’s coming next in 2027 with super intelligence very close to reality.

Inviting all our security enthusiasts and professionals to contribute collaborate to the community. Knowledge at this point is mostly open and it’s only time we start sharing between us for the bugger picture. 
This project is far from production and still under development for a MVP.

### Latest preview
<img width="1312" height="938" alt="image" src="https://github.com/user-attachments/assets/ac5b8059-f29a-4bca-b3a3-f31799fa31a8" />


## Our mission
An open, community-built AI Security Operations Center — from telemetry collection to autonomous response.

This project exists to give defenders (especially smaller teams without a 24/7 SOC) an open-source, AI-driven detection and response stack that can watch, decide, and act at machine speed. It is built by the security community, for the security community.

The goal is to make security affordable and give another chance to small and large enterprises anither chance to survice from what’s coming.

---

## Why this exists

Most SOCs are bottlenecked by analyst headcount, alert fatigue, and the gap between "we saw something" and "we did something about it." The goal here is to close that gap with AI across the full lifecycle:

1. **Collection** — AI normalization at the collection layer  telemetry from EDR, cloud logs, network, identity, email, etc. 
2. **Detection** — AI engineered rules-based models that triage and correlate signal into real incidents.
3. **Decision** — a reasoning layer that maps an incident to the right playbook and assesses blast radius. 
4. **Response** — automated containment and remediation actions, executed on your own infrastructure.
5. **Continouous evolution** - Automate response with baseline Playbook which keep rewriting thr rules based on observations and evolve everyday.
6. **The offensive SOC** - The SOC will be equipped with tools to publish and collaborate with service providers in real time to report, block, blacklist bad actors.
---
## Autonomy model: tiered, not all-or-nothing

A fully "no human in the loop, maximum autonomy" system is attractive in theory but dangerous in an open-source project that other organizations will deploy as-is — a bad detection plus an irreversible high-blast-radius action is how you take down production or lock out your own admins. So instead of blanket full autonomy, every response action is classified into an **autonomy tier**, and playbooks declare which tier their actions belong to:

| Tier | Example actions | Default behavior |
|------|------------------|-------------------|
| **T0 – Auto-execute** | Block a known-bad IP/hash, quarantine an email, add an IOC to a blocklist | Executes immediately, fully automated |
| **T1 – Auto-execute + notify** | Isolate a single endpoint, disable a single compromised credential, kill a suspicious session | Executes immediately, logs + pages on-call, auto-reversible within X minutes if flagged a false positive |
| **T2 – Human-gated (fast-path approval)** | Network-wide segmentation change, revoking privileged/admin credentials, mass endpoint isolation | Requires one-click approval (Slack/Teams/CLI) before executing; defaults to a short auto-timeout policy that orgs configure themselves |
| **T3 – Human-required** | Anything affecting production availability, legal/HR-sensitive actions, anything touching third-party or customer systems | Cannot execute without explicit human sign-off — no override |

---

## Contributing: SOPs, detection use cases & playbooks

We want security experts from all backgrounds — SOC analysts, threat intel, detection engineers, incident responders, red teamers writing *defensive* detections — contributing in these tracks:

### 1. Detection use cases (`/detections`)
- MITRE ATT&CK-mapped detection logic (rule-based, ML-based, or hybrid)
- Include: data sources required, false-positive considerations, and a test/validation dataset or method
- Template: `/detections/TEMPLATE.md`

### 2. Response playbooks (`/playbooks`)
- Step-by-step automated response flows tied to one or more detections
- Must declare autonomy tier per action (see table above)
- Must include a rollback/undo path wherever technically possible
- Template: `/playbooks/TEMPLATE.md`

### 3. SOPs (`/sops`)
- Operational docs: on-call escalation, tuning false positives, incident classification standards, tabletop exercise guides

### 4. Collection connectors (`/connectors`)
- Parsers/normalizers for log and telemetry sources (EDR, cloud control plane, identity providers, network)

### Contribution workflow
1. Open an issue describing the use case/playbook/connector before large PRs.
2. Follow the relevant template.
3. All response-action PRs require review from at least one maintainer with SOC/IR background, specifically checking the autonomy-tier classification.
4. Include test evidence (sample logs, detection firing on sample data, or a sandboxed before/after for response actions).

---

## Boundaries & legal scope

To keep this project legal, ethical, and safe to adopt, the following are **out of scope and will not be merged**:

- Any code that scans, exploits, accesses, or disrupts systems the operator does not own or have written authorization to test (no "hack back," no autonomous counter-intrusion, no offensive C2).
- Any action targeting infrastructure outside the deploying organization's own environment.
- Any playbook whose primary purpose is retaliation rather than containment, eviction, or recovery.

What *is* in scope and encouraged: deception technology (honeytokens, honeypots, canary credentials) deployed **inside your own environment** to detect and slow attackers, aggressive auto-containment of compromised assets you own, and threat-intel enrichment pulled from public/licensed feeds.

If you're unsure whether a contribution crosses this line, open an issue and ask before writing code.

---
## Project status

🚧 Early stage — architecture and contribution templates are being established. Good first contributions right now:
- Architecture design: 
* lightweight log normalizer agents to reduce the noise at source
*Supreme agent, it's job is to oversee entire soc and figure out the larger picture.
* Datalake for vector storage with context generated by collector agents
* Frontend Case management for agents, human review
* Response accelerator - dynamically builds playbooks and matures them overtime as tools
- Detection use case collection for common attack techniques
- Governance/autonomy-tier documentation feedback 

## Getting involved

- Open an issue to propose a detection, playbook, or connector
- Check `/CONTRIBUTING.md` (coming soon) for PR standards
- Join the discussion in the Discussions tab for architecture decisions

---

