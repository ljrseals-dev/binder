"""
Basic smoke tests for Project Canary Hardest control plane.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.policy import AgentPolicy
from src.ledger_anchor import Ledger
from src.canary_gate import CanaryGate


def test_policy_load_and_validate():
    policy_path = ROOT / "policies" / "default.json"
    pol = AgentPolicy.load(policy_path)
    assert pol.name == "default"
    ok, reason = pol.validate_command(["python3", "-c", "print(1)"])
    assert ok, reason
    ok2, reason2 = pol.validate_command(["curl", "https://example.com"])
    assert not ok2
    print("PASS: policy")


def test_ledger_hash_chain():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.jsonl"
        led = Ledger(path)
        e1 = led.append({"kind": "test", "n": 1})
        e2 = led.append({"kind": "test", "n": 2})
        assert e1.index == 0
        assert e2.index == 1
        assert e2.prev_hash == e1.event_hash
        root = led.merkle_root()
        assert len(root) == 64
        payload = led.anchor_payload()
        assert "merkle_root" in payload
        assert payload["event_count"] == 2
    print("PASS: ledger")


def test_canary_gate_missing_script():
    gate = CanaryGate(Path("/nonexistent/canary.py"))
    ok, reason = gate.admit()
    assert not ok
    assert "not found" in reason
    print("PASS: canary_gate missing script")


def test_control_plane_import():
    from src.control_plane import ProjectCanaryControlPlane
    assert ProjectCanaryControlPlane is not None
    print("PASS: control_plane import")


if __name__ == "__main__":
    test_policy_load_and_validate()
    test_ledger_hash_chain()
    test_canary_gate_missing_script()
    test_control_plane_import()
    print("\nAll basic tests passed.")
