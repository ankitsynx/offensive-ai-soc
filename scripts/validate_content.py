#!/usr/bin/env python3
"""Validate community detections, playbooks, and connector manifests against JSON Schemas."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent

TIER_RANK: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2, "T3": 3}

# Monotonic minimum autonomy tier floors enforced across playbooks.
ACTION_TIER_FLOORS: dict[str, str] = {
    "firewall.block_ip": "T0",
    "email.quarantine_message": "T0",
    "reporter.draft_abuse_report": "T0",
    "identity.revoke_sessions": "T1",
    "endpoint.isolate_host": "T1",
    "identity.disable_privileged_account": "T2",
    "network.segment_subnet": "T2",
    "reporter.submit_abuse_report": "T2",
    "cloud.terminate_production_instance": "T3",
}


def load_yaml(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def load_validator(schema_path: Path) -> Draft202012Validator:
    with schema_path.open("r", encoding="utf-8") as fh:
        schema = json.load(fh)
    return Draft202012Validator(schema)


def validate_directory(
    directory: Path,
    pattern: str,
    schema_path: Path,
    label: str,
) -> tuple[list[tuple[Path, Any]], list[str]]:
    validator = load_validator(schema_path)
    items: list[tuple[Path, Any]] = []
    errors: list[str] = []

    files = sorted(directory.glob(pattern))
    if not files:
        errors.append(f"[{label}] No files matching {pattern} found in {directory}")
        return items, errors

    for path in files:
        try:
            doc = load_yaml(path)
        except yaml.YAMLError as exc:
            errors.append(f"[{label}] {path.relative_to(ROOT)}: YAML parse error: {exc}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"[{label}] {path.relative_to(ROOT)}: expected YAML mapping")
            continue
        for err in validator.iter_errors(doc):
            loc = ".".join(str(p) for p in err.absolute_path) or "<root>"
            errors.append(f"[{label}] {path.relative_to(ROOT)} ({loc}): {err.message}")
        items.append((path, doc))

    return items, errors


def main() -> int:
    errors: list[str] = []

    detections, det_errs = validate_directory(
        ROOT / "detections" / "rules",
        "*.yaml",
        ROOT / "detections" / "schema.json",
        "detection",
    )
    errors.extend(det_errs)

    playbooks, pb_errs = validate_directory(
        ROOT / "playbooks" / "flows",
        "*.yaml",
        ROOT / "playbooks" / "schema.json",
        "playbook",
    )
    errors.extend(pb_errs)

    connectors, conn_errs = validate_directory(
        ROOT / "connectors",
        "*/manifest.yaml",
        ROOT / "connectors" / "schema.json",
        "connector",
    )
    errors.extend(conn_errs)

    det_ids: set[str] = set()
    for path, doc in detections:
        det_id = doc.get("id")
        if det_id in det_ids:
            errors.append(f"[detection] Duplicate id '{det_id}' in {path.relative_to(ROOT)}")
        if isinstance(det_id, str):
            det_ids.add(det_id)
        scenario = doc.get("test_evidence", {}).get("sample_scenario")
        if isinstance(scenario, str) and not (ROOT / scenario).is_file():
            errors.append(
                f"[detection] {path.relative_to(ROOT)}: missing sample_scenario '{scenario}'"
            )

    pb_ids: set[str] = set()
    for path, doc in playbooks:
        pb_id = doc.get("id")
        if pb_id in pb_ids:
            errors.append(f"[playbook] Duplicate id '{pb_id}' in {path.relative_to(ROOT)}")
        if isinstance(pb_id, str):
            pb_ids.add(pb_id)

        for det_id in doc.get("detection_ids", []):
            if det_id not in det_ids:
                errors.append(
                    f"[playbook] {path.relative_to(ROOT)}: unknown detection_id '{det_id}'"
                )

        for step in doc.get("steps", []):
            action = step.get("action")
            tier = step.get("tier")
            step_id = step.get("id", "<unknown>")
            floor = ACTION_TIER_FLOORS.get(action)
            if floor and tier in TIER_RANK and TIER_RANK[tier] < TIER_RANK[floor]:
                errors.append(
                    f"[playbook] {path.relative_to(ROOT)} step '{step_id}': "
                    f"action '{action}' requires tier >= {floor}, got {tier}"
                )
            if tier == "T3" and step.get("timeout_default") == "allow":
                errors.append(
                    f"[playbook] {path.relative_to(ROOT)} step '{step_id}': "
                    "T3 actions cannot set timeout_default='allow'"
                )
            if tier == "T1" and "rollback" not in step:
                errors.append(
                    f"[playbook] {path.relative_to(ROOT)} step '{step_id}': "
                    "T1 actions must define a rollback block"
                )

    for path, doc in detections:
        for pb_id in doc.get("recommended_playbooks", []):
            if pb_id not in pb_ids:
                errors.append(
                    f"[detection] {path.relative_to(ROOT)}: unknown recommended_playbook '{pb_id}'"
                )

    for path, doc in connectors:
        sample_file = doc.get("sample_file")
        if isinstance(sample_file, str) and not (path.parent / sample_file).is_file():
            errors.append(
                f"[connector] {path.relative_to(ROOT)}: missing sample_file '{sample_file}'"
            )

    if errors:
        print("Content validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Content validation PASSED: "
        f"{len(detections)} detections, {len(playbooks)} playbooks, {len(connectors)} connectors."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
