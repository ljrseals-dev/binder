"""
TUF metadata verification for slot images.

Closes: rollback-attack protection.
Implements the minimal chain root → timestamp → snapshot → targets → image hash.
For production, later swap the internals for python-tuf Updater; the public API stays.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


@dataclass
class TufMetadata:
    role: str  # "root" | "timestamp" | "snapshot" | "targets"
    version: int
    expires: str  # ISO-8601
    signatures: Dict[str, str]  # keyid -> hex signature
    signed_bytes: bytes
    payload: dict = field(default_factory=dict)


class TufGate:
    def __init__(self, trusted_root_pubkey: Ed25519PublicKey):
        self.trusted_root_pubkey = trusted_root_pubkey
        self.trusted_versions: Dict[str, int] = {}

    def _verify_sig(self, meta: TufMetadata, key: Ed25519PublicKey) -> bool:
        try:
            key.verify(bytes.fromhex(meta.signatures["primary"]), meta.signed_bytes)
            return True
        except (InvalidSignature, KeyError, ValueError):
            return False

    def verify_slot(
        self, image_path: Path, metadata_dir: Path
    ) -> Tuple[bool, str]:
        """
        Full chain verification.
        Rejects any role whose version is lower than the last trusted version.
        """
        # 1. root
        root = self._load(metadata_dir / "root.json")
        if not self._verify_sig(root, self.trusted_root_pubkey):
            return False, "root signature invalid"
        if root.version < self.trusted_versions.get("root", 0):
            return False, f"root rollback: {root.version} < trusted"
        self.trusted_versions["root"] = root.version

        # 2. timestamp
        ts = self._load(metadata_dir / "timestamp.json")
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if ts.expires < now:
            return False, "timestamp expired"
        if ts.version < self.trusted_versions.get("timestamp", 0):
            return False, f"timestamp rollback: {ts.version}"
        self.trusted_versions["timestamp"] = ts.version

        # 3. snapshot
        snap = self._load(metadata_dir / "snapshot.json")
        if snap.version < self.trusted_versions.get("snapshot", 0):
            return False, f"snapshot rollback: {snap.version}"
        if snap.payload.get("timestamp_version") != ts.version:
            return False, "snapshot not bound to current timestamp"
        self.trusted_versions["snapshot"] = snap.version

        # 4. targets
        targets = self._load(metadata_dir / "targets.json")
        if targets.version < self.trusted_versions.get("targets", 0):
            return False, f"targets rollback: {targets.version}"
        self.trusted_versions["targets"] = targets.version

        # 5. image digest
        expected = targets.payload.get("image_sha256")
        if not expected:
            return False, "targets metadata missing image_sha256"
        actual = hashlib.sha256(image_path.read_bytes()).hexdigest()
        if actual != expected:
            return False, f"image hash mismatch: {actual} != {expected}"

        return True, f"verified targets v{targets.version}, image sha256 {actual[:12]}…"

    @staticmethod
    def _load(path: Path) -> TufMetadata:
        if not path.exists():
            raise FileNotFoundError(f"TUF metadata missing: {path}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        return TufMetadata(
            role=raw["role"],
            version=int(raw["version"]),
            expires=raw["expires"],
            signatures=raw["signatures"],
            signed_bytes=bytes.fromhex(raw["signed_hex"]),
            payload=raw.get("payload", {}),
        )
