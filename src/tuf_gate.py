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
    """One trusted key signs all four roles. Version, expiry and payload are read
    only from the signed bytes: {"role","version","expires","payload"}."""

    def __init__(self, trusted_root_pubkey: Ed25519PublicKey, state_path: Optional[Path] = None):
        self.trusted_root_pubkey = trusted_root_pubkey
        self.state_path = Path(state_path) if state_path else None
        self.trusted_versions: Dict[str, int] = {}
        if self.state_path and self.state_path.exists():
            self.trusted_versions = json.loads(self.state_path.read_text(encoding="utf-8"))

    def verify_slot(self, image_path: Path, metadata_dir: Path) -> Tuple[bool, str]:
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        roles = {}
        try:
            for name in ("root", "timestamp", "snapshot", "targets"):
                meta = self._load(metadata_dir / f"{name}.json", self.trusted_root_pubkey)
                if meta.role != name:
                    return False, f"{name}: wrong role"
                if meta.expires < now:
                    return False, f"{name} expired"
                if meta.version < self.trusted_versions.get(name, 0):
                    return False, f"{name} rollback: {meta.version}"
                roles[name] = meta
            if roles["snapshot"].payload.get("timestamp_version") != roles["timestamp"].version:
                return False, "snapshot not bound to current timestamp"
            if roles["snapshot"].payload.get("targets_version") != roles["targets"].version:
                return False, "targets not bound to current snapshot"
            expected = roles["targets"].payload.get("image_sha256")
            actual = hashlib.sha256(image_path.read_bytes()).hexdigest()
        except (OSError, ValueError, KeyError, TypeError, AttributeError, InvalidSignature) as e:
            return False, f"metadata rejected: {type(e).__name__}"
        if actual != expected:
            return False, "image hash mismatch"
        # remember versions only after the whole chain has passed
        self.trusted_versions = {n: m.version for n, m in roles.items()}
        if self.state_path:
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.trusted_versions), encoding="utf-8")
            tmp.replace(self.state_path)
        return True, f"verified targets v{roles['targets'].version}, image sha256 {actual[:12]}"

    @staticmethod
    def _load(path: Path, key: Ed25519PublicKey) -> TufMetadata:
        raw = json.loads(path.read_text(encoding="utf-8"))
        signed = bytes.fromhex(raw["signed_hex"])
        key.verify(bytes.fromhex(raw["signatures"]["primary"]), signed)  # before parsing
        body = json.loads(signed)
        return TufMetadata(role=body["role"], version=int(body["version"]), expires=str(body["expires"]),
                           signatures=raw["signatures"], signed_bytes=signed, payload=body.get("payload", {}))
