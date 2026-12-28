# Non-negotiable Invariants

1. **No agent receives a PID** until the canary confirms the sandbox blocks the known leak vectors.
2. **No slot becomes bootable** until a full TUF metadata chain (root → timestamp → snapshot → targets) verifies, and a rollback to a lower version is rejected.
3. **Every agent has a dedicated PID and a PTY master** owned by the supervisor; abrupt supervisor death must not orphan subprocesses.
4. **The ledger is append-only hash-chained**; a Merkle root of each epoch must be publishable to an external anchor (Rekor-compatible endpoint or RFC 3161 TSA).
5. **Model output never reaches a shell directly**: it passes through a work-order / policy check before the daemon executes it inside bubblewrap.
