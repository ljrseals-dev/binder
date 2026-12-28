#!/usr/bin/env python3
"""
CLI for Project Canary Hardest control plane.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .control_plane import ProjectCanaryControlPlane


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Project Canary Hardest – agentic OS control plane"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    # admit
    p_admit = sub.add_parser("admit", help="Run canary admission check")
    p_admit.add_argument("--canary", type=Path, required=True)

    # spawn
    p_spawn = sub.add_parser("spawn", help="Spawn an agent under policy + canary")
    p_spawn.add_argument("--canary", type=Path, required=True)
    p_spawn.add_argument("--ledger", type=Path, default=Path("canary-ledger.jsonl"))
    p_spawn.add_argument("--policy", type=Path, default=Path("policies/default.json"))
    p_spawn.add_argument("--approve", action="store_true", help="you have read the command and approve it")
    p_spawn.add_argument("command", nargs=argparse.REMAINDER)

    # anchor
    p_anchor = sub.add_parser("anchor", help="Compute and record Merkle root")
    p_anchor.add_argument("--ledger", type=Path, default=Path("canary-ledger.jsonl"))

    # list
    p_list = sub.add_parser("list", help="List live agents")
    p_list.add_argument("--canary", type=Path, required=True)
    p_list.add_argument("--ledger", type=Path, default=Path("canary-ledger.jsonl"))

    args = parser.parse_args(argv)

    if args.cmd == "admit":
        plane = ProjectCanaryControlPlane(
            canary_script=args.canary,
            ledger_path=Path("/dev/null"),
        )
        ok, reason = plane.gate.admit()
        print(json.dumps({"ok": ok, "reason": reason}, indent=2))
        return 0 if ok else 1

    if args.cmd == "spawn":
        cmd = args.command
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            print("ERROR: provide a command after --", file=sys.stderr)
            return 1
        plane = ProjectCanaryControlPlane(
            canary_script=args.canary,
            ledger_path=args.ledger,
        )
        try:
            pid = plane.request_agent(args.policy, cmd, approved=args.approve)
            print(json.dumps({"pid": pid, "status": "spawned"}, indent=2))
            return 0
        except PermissionError as e:
            print(json.dumps({"error": str(e)}, indent=2), file=sys.stderr)
            return 1

    if args.cmd == "anchor":
        plane = ProjectCanaryControlPlane(
            canary_script=Path("/dev/null"),
            ledger_path=args.ledger,
        )
        payload = plane.anchor_now()
        print(json.dumps(payload, indent=2))
        return 0

    if args.cmd == "list":
        plane = ProjectCanaryControlPlane(
            canary_script=args.canary,
            ledger_path=args.ledger,
        )
        agents = [
            {"pid": a.pid, "alive": a.alive, "policy": str(a.policy_path)}
            for a in plane.list_agents()
        ]
        print(json.dumps(agents, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
