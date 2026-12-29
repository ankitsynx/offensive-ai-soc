"""Regression tests for scope, rollback and never-block enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest

from ai_soc.policy import OwnedAssets, PolicyGate
from ai_soc.schemas import ActionRequest, PolicyVerdict

ROOT = Path(__file__).resolve().parents[1]


def _verdict(action: str, scope: str, params: dict, **extra) -> PolicyVerdict:
    gate = PolicyGate(OwnedAssets.from_yaml(ROOT / "config" / "owned_assets.yaml"))
    request = ActionRequest(
        idempotency_key="k",
        incident_id="i",
        playbook_id="p",
        step_id="s",
        action=action,
        requested_tier=extra.pop("tier", "T2"),
        target_scope=scope,
        params=params,
        **extra,
    )
    return gate.evaluate(request).verdict


def test_scope_confusion_is_denied() -> None:
    params = {"ip": "203.0.113.9", "username": "not-ours"}
    assert _verdict("identity.enable_account", "local_blocklist", params) == PolicyVerdict.DENY


@pytest.mark.parametrize("ip", ["10.20.4.1", "127.0.0.1", "::ffff:10.20.4.1", "192.0.2.53"])
def test_protected_ips_are_never_blocked(ip: str) -> None:
    verdict = _verdict("firewall.block_ip", "local_blocklist", {"ip": ip}, tier="T0")
    assert verdict == PolicyVerdict.DENY


@pytest.mark.parametrize(
    "rollback",
    [
        {"action": "cloud.terminate_production_instance"},
        {"action": "endpoint.unisolate_host", "params": {"hostname": "someone-else"}},
    ],
)
def test_unsafe_rollback_is_denied(rollback: dict) -> None:
    verdict = _verdict(
        "endpoint.isolate_host",
        "owned_endpoint",
        {"hostname": "bastion-01"},
        tier="T1",
        rollback=rollback,
    )
    assert verdict == PolicyVerdict.DENY
