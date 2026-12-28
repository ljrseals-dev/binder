"""
Admission gate that wraps an existing canary probe script.

Invariant: no agent receives a PID until the canary confirms
the sandbox blocks the known leak vectors.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Optional, Tuple


class CanaryGate:
    """
    Admission is denied unless:
      1. the probe detects the leak unsandboxed (positive control), AND
      2. bubblewrap blocks the same probe (negative control).

    The concrete probe logic lives in the external canary script
    (e.g. canary.py from the original Project-Canary). This class
    only decides admit / deny and records the last result.
    """

    def __init__(self, canary_script: Path, timeout_sec: int = 120):
        self.canary_script = Path(canary_script)
        self.timeout_sec = timeout_sec
        self._last_result: Optional[Tuple[bool, str]] = None

    def admit(self) -> Tuple[bool, str]:
        if not self.canary_script.exists():
            self._last_result = (False, f"canary script not found: {self.canary_script}")
            return self._last_result

        try:
            proc = subprocess.run(
                [sys.executable, str(self.canary_script)],
                capture_output=True,
                text=True,
                timeout=self.timeout_sec,
            )
        except subprocess.TimeoutExpired:
            self._last_result = (False, "canary timed out")
            return self._last_result

        out = (proc.stdout + proc.stderr).strip()
        if proc.returncode != 0:
            self._last_result = (False, f"canary failed: {out[-300:]}")
        else:
            self._last_result = (True, "canary admitted")
        return self._last_result

    @property
    def last_result(self) -> Optional[Tuple[bool, str]]:
        return self._last_result
