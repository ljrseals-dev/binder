# Project Canary Hardest — Architecture

## High-Level Flow

```
Policy Manifest ──► Policy.check ──► CanaryGate.admit ──► AgentDaemon.spawn
                                                              │
                                                              ▼
                                                         bubblewrap
                                                              │
                                                              ▼
                                                         Ledger.append
                                                              │
                                                              ▼
                                                     Merkle root ──► external anchor
```

Update path (separate):

```
slot image + TUF metadata ──► TufGate.verify_slot ──► accept / reject
                                      │
                                      ▼
                               Ledger.append
```

## Components

| Module              | Responsibility                                      |
|---------------------|-----------------------------------------------------|
| `tuf_gate.py`       | Minimal TUF chain + rollback rejection              |
| `canary_gate.py`    | Admission controller around existing canary probe   |
| `agentd.py`         | PID, PTY, lifecycle, reaping                        |
| `ledger_anchor.py`  | Hash-chained events + Merkle root publication       |
| `policy.py`         | Declarative agent manifest                          |
| `control_plane.py`  | Single façade that enforces the five invariants     |
| `cli.py`            | Thin command-line front-end                         |

## Design Principles

1. **Never weaken existing primitives** — canary, slotwriter, bubblewrap stay as-is.
2. **Admission before PID** — the daemon refuses to spawn if the gate fails.
3. **Explicit confidence / audit** — every consequential action is ledgered.
4. **Educational and incremental** — modules are small enough to drop into an existing tree.
