# Design direction: the custody facade

This workspace family abstracts over agent hosts in **two opposite
directions** (see the sibling documents in A4AA, AwP and
AgentOps-Runtime for the full comparison). Virtual Agent sits on the
**native-max side**, one level above the runtime:

| layer | repo | owns |
|---|---|---|
| language | A4AA | what agents natively speak (adapter lanes, mechanism surface) |
| composition | AwP | which profiled agent you get (registry → `VirtualAgent`) |
| **custody + facade** | **Virtual Agent** | **where profiles live (save / edit / update / share) and where hosts open sessions** |

AwP is intentionally custody-free: a `RegistryDocument` is just data to
it — a config file, a section of a larger config, a synced bundle; the
crate does not care where it comes from. That boundary is what makes
this layer possible: Virtual Agent manages the document's lifecycle
(validation, atomic persistence, merge, export) and delegates every
execution to `awp` unchanged. It adds no agent semantics of its own —
it cannot, because the runtime it wraps does not define any either.

Corollaries:

- A profile that fails `awp::Registry::from_document` never lands in the
  store — custody without validation is just file copying.
- `va` does not execute agent turns. Execution stays in the runtime;
  custody stays here. `va set` and `va profile add` admit a write only
  after a deterministic format verifier accepts the entity's parameters
  — program path/PATH, cwd, env names and sources, lane fields. No
  process is spawned; a refusal names the failing parameter.
  `va profile add --preset` fills a canonical agent spec from AwP's
  preset library (verified program, argv, inheritAll env with no
  per-preset host-env constraint) rather than storing a hand-assembled
  command line;
  `va serve` is a session facade that relays `a4aa.v1` to a managed
  `a4aa serve` child — it resolves the session/open selector into the
  binding's ordered candidate chain, runs the same verifier on each
  candidate spec before spawn, walks the chain until a candidate
  answers (`error.data.attempts` records how many were tried), pins a
  custody record (selector, `custody.profile`, spec hash, registry
  hash) onto the result and served prompts, aliases the host-facing
  session id across failover hops, and reopens the next candidate on a
  mid-run `retryable` failure — replaying the verbatim prompt when the
  effect is certain, or when the host declared `replayUncertain` at
  open; a superseded downstream session is closed best-effort.
  Relaying is not agent semantics: the retryable/uncertain-effect
  classification is the protocol's own, not a retry policy invented
  here. The facade adds provenance and failover plumbing, not
  behavior — it does not choose which model or profile serves (the
  document declares the chain) and holds no retry policy inside an
  agent; permission requests, cancellation and uncertain-effect state
  pass through untouched.
- Sharing is a document operation: `va export <profile>` extracts the
  profile plus the agent spec it needs and the bindings that name it —
  a self-contained fragment another store can merge.
