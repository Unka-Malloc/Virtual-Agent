# Agent rules for Virtual Agent

## Layer boundary (hard rule)

This crate is the user-facing facade over `awp` and `a4aa`. It owns:

- the registry document's lifecycle — storage, validation, merge,
  import/export, snapshot/commit/revert custody, seal/rollback
  integrity (every sanctioned write reseals; side-channel edits are
  refused at load and rolled back with an `integrity-violation`
  evidence snapshot; `va seal` blesses a reviewed file), the
  operator-write gate (registry-mutating verbs refuse callers inside a
  dispatched custody tree — `VA_CUSTODY_TREE` marker or an a4aa/awp
  ancestor — preserving the proposed payload under `proposals/`; reads
  stay open), and the
  verifier on `va set` and `va profile add` (parameter-level checks —
  a refusal names the failing parameter — plus model-reference
  admission that delegates route/catalog/endpoint resolution to
  `a4aa::route` and refuses what the declarations cannot serve);
- the session facade (`va serve`) — an `a4aa.v1`-compatible boundary that
  resolves bindings to ordered candidate chains, runs the same verifier
  on each candidate before spawn, walks the chain until a candidate
  answers `session/open` (`error.data.attempts` records how many were
  tried and `error.data.hops` the per-candidate `{profile, stage, code}`
  ledger), pins custody records (`custody.profile`, spec and registry
  hashes, relay build version) plus a `sessionAddress` (`{agent,
  session}` — the owning agent and the session's id inside its local
  store) onto the session and served prompt results, aliases the
  host-facing session id across failover hops, and reopens the next
  candidate on a mid-run `retryable` failure — replaying the verbatim
  prompt only when the effect is certain, or when the host opted in
  with `replayUncertain` on session/open (relay-local metadata, never
  forwarded downstream). A session address is owner-scoped: `resume`
  reaches only candidates of the agent that minted it — a same-agent
  failover re-attaches the superseded session's own native id, a foreign
  one opens fresh — and a stale-address refusal downgrades the same
  candidate to a fresh open once before the chain advances. A superseded
  downstream session is closed best-effort so failovers cannot strand
  live agent sessions.

  The classification is the protocol's own: the relay inherits
  retryable/uncertain-effect semantics from `a4aa` rather than
  inventing retry policy. Out of scope here: choosing which model or
  profile serves (the document declares the chain) and any retry
  policy inside an agent — a profile's behavior is awp's job, reaching
  the agent is a4aa's.

It must not grow agent semantics of its own: anything a profile *does*
is awp's job, anything about reaching the agent is a4aa's job. New
behavior that does not fit custody or session relay belongs to a
proposal against the layer below, not code here.

## Environment fidelity (hard rule)

Agent infrastructure never launches an agent with an empty or minimal
"no variables" environment — the user's machine is the source of
truth. Presets, cards and specs declare how every needed value is
*resolved* from the real environment: host environment variables
(PATH and friends), values inside configuration files (TOML, YAML or
JSON — read by key lookup, never copied by hand), and every model or
provider the agent can use. The custody layer resolves those
declarations into concrete values before spawn; the child receives
the user's real environment plus explicit overrides.

An agent started "clean" loses the user's configuration, credentials,
providers and tools — that is a defect, not hardening. Security lives
in *where* values resolve (locally, at the custody boundary) and
*what* may cross a remote boundary (literal values, not references) —
never in running with no environment at all.

## Verify

`scripts/verify.sh` — fmt + clippy + tests.
