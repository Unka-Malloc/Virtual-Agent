---
name: virtual-agent-sidecar
description: Drive the virtual-agent facade from any language — `va serve` is an a4aa.v1-compatible session facade over the custody layer.
---

# virtual-agent Sidecar mode

Spawn `va serve`, speak `a4aa.v1` — the same NDJSON-RPC wire as
`a4aa serve` (see the a4aa sidecar protocol document).

## When to use

- The host is not Rust, or wants the custody+resolution chain behind a
  single session facade process.
- Sessions should carry custody evidence (which binding, which profile
  served, which document revision).

## Session shape

- `session/open` names a **binding** instead of a raw spec: the facade
  resolves the profile chain, verifies each candidate, and walks the
  chain until one answers. The single visible response pins a custody
  record — selector, serving `custody.profile`, spec hash, registry
  hash — for the candidate that actually serves. When every candidate
  fails, the last failure comes back with `error.data.attempts`
  recording how many were tried — never a silent fallback.
- `session/prompt`, `session/cancel`, `session/close` relay to the managed
  `a4aa serve` child unchanged; events and permission requests pass
  through under the host-facing session id, which the relay aliases
  across failover hops.
- A mid-run `retryable` failure with a certain non-effect reopens the
  next candidate and replays the verbatim prompt; the result pins the
  custody of the lane that answered. An `uncertainEffect` failure — the
  turn may already have executed — stays fail-closed so a replay cannot
  double-bill or duplicate work.
- **`replayUncertain`**: a host running an idempotent, read-only
  workload declares `"replayUncertain": true` on `session/open`; the
  flag rides the session across every hop and lets an uncertain mid-run
  death fail over too. It is relay-local metadata — never forwarded
  into the downstream spec. The superseded downstream session is closed
  best-effort on each hop.

## Rules that keep the contract

- The data root is a launch flag (`--data-root`), not a baked-in home —
  point it at the host's own custody directory.
- Every resolved candidate runs the format verifier before spawn; a refusal
  names the failing parameter.
