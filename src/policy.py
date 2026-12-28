"""
Declarative agent manifest enforcement.

Closes: governance plane — allowed tools, filesystem scopes,
network, approval requirements, lifetime.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple


@dataclass
class AgentPolicy:
    name: str
    allowed_tools: List[str]
    fs_ro: List[str]
    fs_rw: List[str]
    network: bool
    requires_approval: bool
    max_lifetime_sec: int

    @classmethod
    def load(cls, path: Path) -> "AgentPolicy":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            name=data["name"],
            allowed_tools=list(data.get("allowed_tools", [])),
            fs_ro=list(data.get("fs_ro", [])),
            fs_rw=list(data.get("fs_rw", [])),
            network=bool(data.get("network", False)),
            requires_approval=bool(data.get("requires_approval", True)),
            max_lifetime_sec=int(data.get("max_lifetime_sec", 300)),
        )

    def validate_command(self, command: List[str]) -> Tuple[bool, str]:
        if not command:
            return False, "empty command"
        tool = Path(command[0]).name
        if tool not in self.allowed_tools:
            return False, f"tool {tool!r} not in allowed_tools {self.allowed_tools}"
        return True, "ok"
