# Contributing to `offensive-ai-soc`

Thank you for helping build an open, defender-first AI Security Operations Center!

## Core Principles

1. **Defensive & Legal Scope Only:** Never submit code or playbooks that scan, exploit, disrupt, or retaliate against infrastructure outside the deploying organization's ownership. See [SECURITY.md](SECURITY.md) and the Boundaries section in [README.md](README.md).
2. **Tiered Autonomy Is Mandatory:** Every response playbook step must declare an autonomy tier (`T0`, `T1`, `T2`, or `T3`), include a rollback/undo path wherever technically possible, and respect monotonic tier floors.
3. **Evidence Over Claims:** Include sample synthetic logs, validation test output, or sandboxed before/after traces with every detection, playbook, or connector PR.
4. **Prompt-Injection Awareness:** Treat all raw telemetry (usernames, HTTP headers, emails, DNS queries, filenames) as untrusted adversarial input.

## Contribution Tracks

| Track | Directory | Template | Schema |
| --- | --- | --- | --- |
| Detection use cases | `detections/rules/` | [`detections/TEMPLATE.md`](detections/TEMPLATE.md) | [`detections/schema.json`](detections/schema.json) |
| Response playbooks | `playbooks/flows/` | [`playbooks/TEMPLATE.md`](playbooks/TEMPLATE.md) | [`playbooks/schema.json`](playbooks/schema.json) |
| Operational SOPs | `sops/` | See existing SOPs | Markdown |
| Telemetry connectors | `connectors/<name>/` | [`connectors/TEMPLATE.md`](connectors/TEMPLATE.md) | [`connectors/schema.json`](connectors/schema.json) |
| Core platform | `src/ai_soc/` | Python 3.12 + Pydantic v2 | `pytest` + `ruff` |

## Pull Request Workflow

1. **Open an issue first** for large features, new connectors, or changes to autonomy tier floors.
2. **Follow the track template** and schema for any detection, playbook, or connector.
3. **Run validation and tests locally** before opening a PR:
   ```bash
   python3 scripts/validate_content.py
   ruff check src tests scripts
   pytest
   ```
4. **Response-action review:** PRs touching `playbooks/` or action adapters require review from at least one maintainer checking:
   - Autonomy tier classification matches blast radius.
   - Rollback path is realistic and tested.
   - No external/unauthorized targeting exists.

## Autonomy-Tier PR Checklist

- [ ] Does every playbook step declare `tier` (`T0`, `T1`, `T2`, or `T3`)?
- [ ] Does the action stay strictly inside owned assets (or produce only a passive abuse-report/IOC draft for external IPs)?
- [ ] Is a `rollback` block defined for every reversible action?
- [ ] For `T2` steps, does `timeout_default` fail safe to `deny` unless explicitly justified?
- [ ] Are synthetic logs/tests included with no real secrets, tokens, or customer PII?

## Code Style

- Python 3.12+, typed with Pydantic v2 and type annotations.
- Keep detection rules and playbooks declarative in YAML.
- Zero external API keys should be required to run `pytest` (use mock providers/fakes).

## License

By contributing, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
