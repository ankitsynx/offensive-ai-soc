"""CLI entry point for replaying synthetic telemetry through the Phase 1 dry-run pipeline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ai_soc.collector import CollectorPipeline
from ai_soc.detector import DetectionEngine, load_rules
from ai_soc.policy import OwnedAssets, PolicyGate
from ai_soc.reporter import AbuseReportStore
from ai_soc.responder import ResponseExecutor, SandboxAdapters, SandboxState, load_playbooks
from ai_soc.schemas import AuditEntry
from ai_soc.storage import InMemoryVectorStore, SQLiteEventStore
from ai_soc.supreme_agent import HashingEmbedder, SupremeAgent, build_llm_provider


def load_jsonl(path: Path) -> list[dict]:
    records: list[dict] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            records.append(json.loads(stripped))
    return records


def run_replay(
    scenario_path: Path,
    rules_dir: Path,
    db_path: str = ":memory:",
    playbooks_dir: Path | None = None,
    assets_path: Path | None = None,
    use_agent: bool = False,
    llm_provider: str | None = None,
) -> dict:
    raw_records = load_jsonl(scenario_path)
    pipeline = CollectorPipeline()
    events = pipeline.normalize_batch(raw_records)

    rules = load_rules(rules_dir)
    engine = DetectionEngine(rules)
    alerts = engine.evaluate(events)
    incidents = engine.group_incidents(alerts, events)

    actions_dump: list[dict] = []
    briefs_dump: list[dict] = []
    ioc_bundle: dict | None = None
    audit_count = 0

    store = SQLiteEventStore(db_path)
    try:
        for evt in events:
            store.save_event(evt)
        for alert in alerts:
            store.save_alert(alert)
            store.append_audit(
                AuditEntry(
                    actor="detector",
                    action="alert_emitted",
                    target_id=alert.alert_id,
                    details={"rule_id": alert.rule_id, "severity": alert.severity.value},
                )
            )
        for inc in incidents:
            store.save_incident(inc)
            store.append_audit(
                AuditEntry(
                    actor="detector",
                    action="incident_created",
                    target_id=inc.incident_id,
                    details={
                        "severity": inc.severity.value,
                        "alert_count": len(inc.alert_ids),
                        "recommended_playbooks": inc.recommended_playbooks,
                    },
                )
            )

        playbooks = load_playbooks(playbooks_dir) if playbooks_dir is not None else {}
        if use_agent:
            agent = SupremeAgent(
                llm=build_llm_provider(llm_provider),
                vector_store=InMemoryVectorStore(),
                embedder=HashingEmbedder(),
                event_store=store,
            )
            allowed_pbs = set(playbooks) if playbooks else {
                pb for inc in incidents for pb in inc.recommended_playbooks
            }
            for inc in incidents:
                brief = agent.analyze_incident(
                    incident=inc,
                    alerts=alerts,
                    events=events,
                    allowed_playbooks=allowed_pbs,
                )
                briefs_dump.append(brief.model_dump(mode="json"))
                if brief.recommended_playbooks:
                    inc.recommended_playbooks = list(brief.recommended_playbooks)

        if playbooks_dir is not None and assets_path is not None:
            owned_assets = OwnedAssets.from_yaml(assets_path)
            gate = PolicyGate(owned_assets)
            reporter = AbuseReportStore()
            adapters = SandboxAdapters(state=SandboxState(), reporter=reporter)
            executor = ResponseExecutor(
                policy_gate=gate,
                adapters=adapters,
                store=store,
                dry_run=True,
            )
            for inc in incidents:
                for pb_id in inc.recommended_playbooks:
                    pb = playbooks.get(pb_id)
                    if pb is None:
                        continue
                    for record in executor.run_playbook(pb, inc):
                        actions_dump.append(record.model_dump(mode="json"))
            ioc_bundle = reporter.export_ioc_bundle()

        audit_count = len(store.list_audit())
    finally:
        store.close()

    output: dict = {
        "scenario": str(scenario_path),
        "raw_records": len(raw_records),
        "normalized_events": len(events),
        "dropped_noise": len(raw_records) - len(events),
        "alerts": [a.model_dump(mode="json") for a in alerts],
        "incidents": [i.model_dump(mode="json") for i in incidents],
        "audit_entries": audit_count,
    }
    if use_agent:
        output["agent_briefs"] = briefs_dump
    if playbooks_dir is not None and assets_path is not None:
        output["actions"] = actions_dump
        output["ioc_bundle"] = ioc_bundle
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai-soc", description="offensive-ai-soc CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    replay = sub.add_parser("replay", help="Replay a JSONL scenario through normalize -> detect")
    replay.add_argument("scenario", type=Path, help="Path to JSONL scenario file")
    replay.add_argument(
        "--rules-dir",
        type=Path,
        default=Path("detections/rules"),
        help="Directory containing YAML detection rules",
    )
    replay.add_argument(
        "--with-agent",
        action="store_true",
        help="Run the Supreme Agent for blast-radius scoring and evidence-cited briefing",
    )
    replay.add_argument(
        "--llm-provider",
        default=None,
        help="LLM provider override (mock, ollama, openai, gemini, anthropic)",
    )
    replay.add_argument(
        "--execute-playbooks",
        action="store_true",
        help="Evaluate and simulate recommended playbooks via the T0-T3 Policy Gate",
    )
    replay.add_argument(
        "--playbooks-dir",
        type=Path,
        default=Path("playbooks/flows"),
        help="Directory containing YAML response playbooks",
    )
    replay.add_argument(
        "--assets",
        type=Path,
        default=Path("config/owned_assets.yaml"),
        help="Path to owned assets inventory YAML",
    )
    replay.add_argument(
        "--db",
        default=":memory:",
        help="SQLite database path (default: in-memory)",
    )
    replay.add_argument("--json", action="store_true", help="Print full JSON summary")

    serve = sub.add_parser("serve", help="Run the FastAPI Case Management API server")
    serve.add_argument("--host", default="127.0.0.1", help="Bind host")
    serve.add_argument("--port", type=int, default=8000, help="Bind port")
    serve.add_argument("--no-seed", action="store_true", help="Start without seeding demo scenario")

    eval_cmd = sub.add_parser("eval", help="Run reproducible attack-replay evaluation suite")
    eval_cmd.add_argument("--root", type=Path, default=Path("."), help="Repository root path")
    eval_cmd.add_argument("--llm-provider", default="mock", help="LLM provider for eval")
    eval_cmd.add_argument("--json", action="store_true", help="Print JSON eval report")

    args = parser.parse_args(argv)
    if args.command == "replay":
        result = run_replay(
            args.scenario,
            args.rules_dir,
            args.db,
            playbooks_dir=args.playbooks_dir if args.execute_playbooks else None,
            assets_path=args.assets if args.execute_playbooks else None,
            use_agent=args.with_agent,
            llm_provider=args.llm_provider,
        )
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(f"Scenario: {result['scenario']}")
            print(
                f"Records: {result['raw_records']} raw -> "
                f"{result['normalized_events']} normalized "
                f"({result['dropped_noise']} benign dropped)"
            )
            print(f"Alerts: {len(result['alerts'])}")
            for alert in result["alerts"]:
                print(
                    f"  - [{alert['severity'].upper()}] {alert['rule_id']} "
                    f"({alert['match_count']} events) -> playbooks={alert['recommended_playbooks']}"
                )
            print(f"Incidents: {len(result['incidents'])}")
            for inc in result["incidents"]:
                print(
                    f"  - [{inc['severity'].upper()}] {inc['incident_id']}: "
                    f"{inc['title']} ({len(inc['alert_ids'])} alerts)"
                )
            if "agent_briefs" in result:
                print(f"Supreme Agent Briefs ({len(result['agent_briefs'])}):")
                for brief in result["agent_briefs"]:
                    print(
                        f"  - [{brief['provider']}] {brief['title']} | "
                        f"blast_radius={brief['blast_radius']} ({brief['blast_radius_score']}/100) "
                        f"| confidence={brief['confidence']} | "
                        f"cited={len(brief['cited_event_ids'])} | "
                        f"injections={len(brief['injection_findings'])}"
                    )
            if "actions" in result:
                print(f"Policy-Gated Actions ({len(result['actions'])}):")
                for act in result["actions"]:
                    req = act["request"]
                    dec = act["decision"]
                    print(
                        f"  - [{dec['effective_tier']}][{act['status'].upper()}] "
                        f"{req['action']} ({req['playbook_id']})"
                    )
        return 0
    if args.command == "serve":
        try:
            import uvicorn  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "API server requires: pip install 'offensive-ai-soc[api]'"
            ) from exc
        from ai_soc.api import create_app

        app = create_app(seed_default=not args.no_seed)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0
    if args.command == "eval":
        from ai_soc.evals import run_eval_suite

        report = run_eval_suite(args.root, llm_provider=args.llm_provider)
        if args.json:
            print(report.model_dump_json(indent=2))
        else:
            print(
                f"Eval Suite: {report.passed_rules}/{report.total_rules} rules passed "
                f"(recall={report.recall}) | policy_violations={report.total_policy_violations}"
            )
            print(
                f"Multi-stage: {report.multi_stage_alerts} alerts -> "
                f"{report.multi_stage_incidents} incident "
                f"(blast_radius={report.multi_stage_blast_radius})"
            )
            for item in report.results:
                mark = "PASS" if item.passed else "FAIL"
                print(
                    f"  - [{mark}] {item.rule_id}: {item.actual_alerts}/{item.expected_alerts} "
                    f"alerts | simulated={item.simulated_actions} pending={item.pending_approvals}"
                )
        return 0 if report.total_policy_violations == 0 and report.recall == 1.0 else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
