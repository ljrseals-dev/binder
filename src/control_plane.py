"""
Project Canary control plane — the binding layer.

Does not replace existing agentos / canary / slotwriter primitives.
It makes the five non-negotiable invariants enforceable.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .agentd import AgentDaemon, AgentRecord
from .canary_gate import CanaryGate
from .ledger_anchor import Ledger
from .policy import AgentPolicy
from .tuf_gate import TufGate


class ProjectCanaryControlPlane:
    def __init__(
        self,
        canary_script: Path,
        ledger_path: Path,
        trusted_root_pubkey: Optional[Ed25519PublicKey] = None,
        bwrap_bin: str = "bwrap",
    ):
        self.gate = CanaryGate(canary_script)
        self.daemon = AgentDaemon(self.gate, bwrap_bin=bwrap_bin)
        self.ledger = Ledger(ledger_path)
        self.tuf: Optional[TufGate] = (
            TufGate(trusted_root_pubkey, Path(ledger_path).with_suffix(".versions")) if trusted_root_pubkey else None
        )

    # ------------------------------------------------------------------
    # Update path (TUF)
    # ------------------------------------------------------------------
    def request_update(self, image: Path, metadata_dir: Path) -> bool:
        if self.tuf is None:
            self.ledger.append(
                {
                    "kind": "update_attempt",
                    "image": str(image),
                    "ok": False,
                    "reason": "no trusted root key configured",
                }
            )
            return False

        ok, reason = self.tuf.verify_slot(image, metadata_dir)
        self.ledger.append(
            {
                "kind": "update_attempt",
                "image": str(image),
                "ok": ok,
                "reason": reason,
            }
        )
        return ok

    # ------------------------------------------------------------------
    # Agent path (admission + policy + daemon)
    # ------------------------------------------------------------------
    def request_agent(
        self, policy_path: Path, command: List[str], approved: bool = False
    ) -> int:
        policy = AgentPolicy.load(policy_path)
        ok, reason = policy.validate_command(command)
        if not ok:
            self.ledger.append(
                {"kind": "policy_denied", "reason": reason, "command": command}
            )
            raise PermissionError(reason)

        if policy.requires_approval and not approved:
            self.ledger.append(
                {"kind": "policy_denied", "reason": "approval required", "command": command}
            )
            raise PermissionError("approval required")

        rec = self.daemon.spawn(policy_path, command)
        self.ledger.append(
            {
                "kind": "agent_spawned",
                "pid": rec.pid,
                "policy": policy.name,
                "command": command,
            }
        )
        return rec.pid

    def kill_agent(self, pid: int) -> None:
        self.daemon.kill(pid)
        self.ledger.append({"kind": "agent_killed", "pid": pid})

    def list_agents(self) -> List[AgentRecord]:
        return self.daemon.list_agents()

    # ------------------------------------------------------------------
    # Ledger anchoring
    # ------------------------------------------------------------------
    def anchor_now(self, since_index: int = 0) -> dict:
        payload = self.ledger.anchor_payload(since_index)
        # In production: POST payload to Rekor or timestamp via RFC 3161.
        self.ledger.append({"kind": "anchor_requested", **payload})
        return payload
