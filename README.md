# Project Canary — Hardest

**Agentic OS control plane** that binds the classic Project Canary / Seals Agent Desktop primitives into enforceable invariants:

- bubblewrap sandboxing  
- SHA-256 action ledger  
- Ed25519-signed slot staging  
- leak-probe canary  

Modeled after the clean educational structure of [compiler-designer / NextDC-Agent](https://github.com/ljrseals-dev/compiler-designer).

> This is a **new process and project**, built from scratch.  
> It does **not** replace your existing `agentos.py`, `canary.py`, or `slotwriter/`.  
> It wraps them with a process model, a trust chain, and a governance layer.

## Non-negotiable invariants

1. No agent receives a PID until the canary confirms the sandbox blocks the known leak vectors.
2. No slot becomes bootable until a full TUF metadata chain (root → timestamp → snapshot → targets) verifies, and a rollback to a lower version is rejected.
3. Every agent has a dedicated PID and a PTY master owned by the supervisor; abrupt supervisor death must not orphan subprocesses.
4. The ledger is append-only hash-chained; a Merkle root of each epoch must be publishable to an external anchor (Rekor-compatible or RFC 3161 TSA).
5. Model output never reaches a shell directly: it passes through a policy / work-order check before the daemon executes it inside bubblewrap.

## Quick start

```bash
cd canary-hardest
pip install -r requirements.txt

# Smoke tests (no bubblewrap or real canary required)
python -m tests.test_basic

# Admission check (uses the stub canary)
python -m src.cli admit --canary examples/stub_canary.py

# Spawn an agent under the default policy
python -m src.cli spawn \
  --canary examples/stub_canary.py \
  --policy policies/default.json --approve \
  -- echo hello-from-agent

# Publish a Merkle root of the ledger
python -m src.cli anchor --ledger canary-ledger.jsonl
```

## Repository layout

```
canary-hardest/
├── README.md
├── LICENSE
├── requirements.txt
├── src/
│   ├── __init__.py
│   ├── tuf_gate.py          # TUF chain + rollback rejection
│   ├── canary_gate.py       # admission controller
│   ├── agentd.py            # PID / PTY / lifecycle daemon
│   ├── ledger_anchor.py     # hash-chained ledger + Merkle root
│   ├── policy.py            # declarative agent manifests
│   ├── control_plane.py     # façade that enforces the invariants
│   └── cli.py               # command-line front-end
├── policies/
│   └── default.json
├── docs/
│   ├── architecture.md
│   └── invariants.md
├── examples/
│   └── stub_canary.py       # offline stand-in for real canary.py
├── tests/
│   └── test_basic.py
└── scripts/
    └── run_smoke.sh
```

## How the pieces bind

```python
from pathlib import Path
from src.control_plane import ProjectCanaryControlPlane

plane = ProjectCanaryControlPlane(
    canary_script=Path("examples/stub_canary.py"),
    ledger_path=Path("canary-ledger.jsonl"),
    # trusted_root_pubkey=...   # supply Ed25519 public key for TUF
)

# 1. Admission-gated spawn
pid = plane.request_agent(
    Path("policies/default.json"),
    ["python3", "-c", "print(42)"],
)

# 2. TUF-verified update (requires real metadata + key)
# ok = plane.request_update(Path("slot.img"), Path("tuf-meta/"))

# 3. External anchor
payload = plane.anchor_now()
# POST payload["merkle_root"] to Rekor or an RFC 3161 TSA
```

## Integration with existing Project Canary / Seals code

1. Keep your real `canary.py` and point `--canary` at it.
2. Route every agent spawn through `plane.request_agent(...)` instead of a raw `subprocess` / bubblewrap call.
3. Add a `slotwriter verify` subcommand that calls `TufGate.verify_slot` before marking a slot bootable.
4. Schedule `plane.anchor_now()` via systemd timer or cron and publish the returned root.

## Optional backends

| Component     | Purpose                          | Required? |
|---------------|----------------------------------|-----------|
| bubblewrap    | Real isolation                   | Yes for live agents |
| cryptography  | Ed25519 TUF signatures           | Yes       |
| python-tuf    | Full TUF Updater                 | Optional  |
| Rekor / TSA   | External ledger anchor           | Optional  |

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

Educational / research control plane.  
Bubblewrap is weaker isolation than a VM; the canary does not test kernel escapes.  
All designs that interact with real system updates should be treated as **not production sign-off** until the full TUF chain and external anchoring are operational.
