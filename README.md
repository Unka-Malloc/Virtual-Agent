# virtual-agent — `va`

The user-facing profile-management facade over
[`agents-with-profiles`](https://crates.io/crates/agents-with-profiles)
(`awp`). awp is a runtime: hand it a `RegistryDocument` and it
materializes a `VirtualAgent` — it deliberately does not care where that
document lives, how profiles are saved, edited, restored, updated or
shared. **`va` owns that custody layer.**

```
~/.virtual-agent/registry.json   the canonical registry document
        │  managed by va (validate → atomic save → merge → share)
        ▼
   awp resolve / awp run         the runtime consumes it unchanged
```

Design premise: same as the sibling projects in
[docs/design-direction.md](docs/design-direction.md) — this layer adds
*user-side custody*, not new agent semantics.

## Commands

All commands accept `--data-root <dir>` before or after the command.
For example, `va --data-root /srv/registry list` and
`va serve --data-root /srv/registry` share one store. Without that flag,
`va` uses an absolute `VIRTUAL_AGENT_HOME` if set, otherwise `.virtual-agent`
under an absolute `HOME` or `USERPROFILE`. Invalid defaults fail instead of
creating a registry in the working directory.

`va serve --adapter-bin <path>` selects the adapter directly. Alternatively
pass `--config <file>` with trusted launch JSON such as
`{"runtime":{"adapter_program":"/opt/bin/a4aa"}}`. The flag takes priority
over the file, then `A4AA_BIN`, then `a4aa` on `PATH`. Session requests and
registry documents cannot select the adapter.

| command | what it does |
|---|---|
| `va init` | create the selected store |
| `va list [agents\|profiles\|bindings]` | enumerate registry entries |
| `va find [--json]` | report which known agents this machine actually carries — installed binary, markers-only, or not detected — joined onto registered agents, plus declared programs that do not resolve. Unregistered rows print an add hint (`add: va profile add <name> --preset <id>` for preset-backed agents, `add: va set agent <id> --file <fragment.json>` otherwise); `--json` is the machine form for hosts |
| `va show <agent\|profile\|binding> <id>` | print one entry as JSON |
| `va profile add <name> --preset <preset_id>` | create a standard profile from a canonical preset (`codex`, `cursor`, `dsh`, `hermes`, `opencode`, `pi`); fills verified program, argv, and `inheritAll` env (no per-preset host-env constraint). `<name>` is the display label: the profile key is derived from the fields (see Naming). Ad-hoc command lines are refused — `va set --file` stays the advanced-custody path. Every write is format-verified first; a refusal names the bad parameter |
| `va set <agent\|profile\|binding> <id> --file <fragment.json>` | upsert an agent/profile/binding fragment; a legacy `-default` agent id folds to `-auto`, a profile key is derived from the fields and bindings follow the rename; format-verified before save (no process is spawned; a refusal names the failing parameter) |
| `va migrate naming` | rewrite legacy agent ids (`<binary>-default` → `<binary>-auto`) and hand-written profile keys to their derived canonical ids in one pass; bindings follow. Already-canonical registries are a no-op |
| `va rm <agent\|profile\|binding> <id>` | remove an entry; a still-referenced agent or profile is refused rather than orphaned |
| `va edit` | open the registry in `$EDITOR`; validate on save |
| `va export [<profile>] [--out FILE]` | whole doc, or one profile + its agent + bindings |
| `va import <file> [--force]` | merge a registry document; collisions skip or overwrite |
| `va snapshots` | list registry snapshots with their op and content hash |
| `va restore <snapshot>` | roll back to a captured version |
| `va revert` | undo the most recent mutation |
| `va seal` | bless the reviewed file as the trusted baseline — the explicit adopt path for a deliberate hand edit (see Integrity) |
| `va check` | diff live binding chains against the declared table in `baseline.json`; exit non-zero and print want/got on any drift |
| `va run <profile\|binding> [extra awp args...]` | delegate to `awp run` with the managed registry |
| `va resolve <profile\|binding> [extra awp args...]` | delegate to `awp resolve` with the managed registry |
| `va serve` | `a4aa.v1`-compatible session facade: `session/open` names a binding, `va` resolves it to a spec, pins a custody record (selector, serving profile, spec hash, registry hash) onto the session and relays prompts, events, permissions and cancellation to the managed `a4aa serve` child |

Every mutation validates through `awp::Registry::from_document` before it
reaches disk — the store never holds a document the runtime would reject.
`va set` and `va profile add` also run a deterministic format verifier
before the write lands: program path/PATH, cwd, env names and sources,
lane fields. No process is spawned at admission. A refusal names the
exact parameter (`command.program`, `env["NAME"]`,
`fallbacks[1].profile`…). `va serve` session/open runs the same
verifier on each candidate spec before spawn. Preset env is
`inheritAll` with no per-preset host-env constraint — the child
receives the host environment.

Model references (`profile.model`) additionally resolve through
`a4aa::route`, which parses the supplier's own declared surface — dsh
profile patches, pi-ai's bundled catalogs, dsh's builtin `dsh-llm-*`
plugin routes, codex's fetched catalog — and probes the endpoint those
declarations publish with the credential the launch would use. The
admission policy is deliberate: a reference no declaration can serve,
or one whose configured credential the endpoint rejects (401/403), is
refused at write time — a profile must be servable before it is
recorded — while transport failures only warn, so an offline host can
still edit its registry. Supplier endpoints are never hardcoded.

Every mutation is also snapshotted beforehand (a `snapshots/` ring plus an
`index.jsonl` op log), so `va revert` and `va restore` can walk the
registry backwards.

## Integrity

Sanctioned writes (`va set`, `va rm`, `va migrate`, `va restore`, `va
revert`, `va edit`, init) reseal the registry: `registry.seal.json`
records the content hash, operation and actor (user/pid/exe), and
`registry.sealed.json` keeps a byte copy of the trusted document. Every
load compares the live file to that seal — a file edited outside `va`
(hash mismatch) is refused, rolled back to the sealed content, and the
tampered version is archived as an `integrity-violation` snapshot so the
attempt stays on record. This applies equally to human and agent writers:
the registry is custody, not a scratchpad. To adopt a deliberate hand
edit, review it and run `va seal` — the file is validated and sealed as
the new baseline.

`va check` reconciles live bindings against `baseline.json` in the store
root: `{"bindings": {"<binding-id>": ["<profile>", ...]}, "external_registries": {"<path-to-registry.json>": {"<binding-id>": [...]}}}` —
chains primary-first, one profile id per slot. `bindings` compares
against this registry; each entry under `external_registries` compares
against the JSON binding document at that path (leading `~/` expands
against `$HOME`). Output is `<id>: match` or `<id>: DRIFT` with
want/got arrays; any drift exits non-zero.

## Naming

Two names are derived, never hand-written:

- An **agent id** names the auto-lane policy, `<binary>-auto` (for
  example `pi-auto`, `codex-auto`). It is not a lane choice: the card
  declares the native surfaces it supports and custody selects the
  highest-capability available lane (`serve` > `sdk` > `acp`/`rpc` >
  `cli`). Per-lane sibling cards exist only when a lane genuinely needs
  separate tuning.
- A **profile id** is `<Harness>:<Provider>:<Model>:<Effort>`, built
  from the materialized fields, with each segment title-cased and empty
  segments skipped deterministically (`Pi:OpenAI:GPT-6.1-Sol:High`).
  `va set profile` and `va profile add` compute this key and refuse a
  write that would collide with a different profile; passing an id to
  `va set` names the entry being replaced, not a new ad-hoc key.

`va migrate naming` applies both rules to an existing registry in one
pass and remaps every profile and binding reference. The command is
idempotent: a canonical registry reports `registry naming is already
canonical` and is left untouched.

## Binding fallback chains

A binding names the profile that serves a role; a full binding may also
carry an ordered `fallbacks` chain — candidates tried when the primary
cannot serve (its model chain failed, the agent is absent, its session
cannot be established, or its availability excludes now):

```json
"bindings": {
  "worker": {
    "profile": "primary-p",
    "availability": { "notAfter": "2026-11-01" },
    "fallbacks": [
      "backup-p",
      { "profile": "promo-p", "availability": { "notBefore": "2026-10-01", "notAfter": "2026-12-01" } }
    ]
  }
}
```

- `availability` bounds (`notBefore` inclusive, `notAfter` exclusive)
  accept RFC 3339 timestamps or a bare `YYYY-MM-DD` (00:00 UTC); an absent
  bound is unbounded. A malformed bound fails validation outright.
- Every fallback entry must reference a profile that exists — a chain
  pointing at a missing profile is rejected at save, edit, and import.
- `va export <profile>` keeps the fragment self-contained: the exported
  bindings' fallback profiles and their agents ride along.
- `va serve` session/open resolves the chain the way awp does — an
  expired candidate is skipped before it can spend a request, and a
  `patch` lands on every candidate so the role stays identically tuned.
  Each profile expands into its primary lane and declared alternates in
  AwP order before the next profile is considered. Admission checks each
  materialized lane; an SDK without MCP registration does not hide an ACP
  alternate that can carry the requested tools. Custody pins the serving
  lane's effective spec hash.
- The session layer is a failover relay: a candidate whose `session/open`
  fails downstream hands the open to the next candidate before the host
  sees an answer. The single visible response carries the custody of the
  profile that actually serves (`custody.profile`); when every candidate
  fails, the host gets the last failure with `error.data.attempts`
  recording how many candidates were tried.

### Failover relay

What `va serve` retries while staying wire-compatible with `a4aa serve`:

- **A failed `session/open`** moves to the next candidate before the
  host sees an answer — downstream attempts carry relay-minted ids, so
  the one visible response is the host's own.
- **A mid-run `retryable` failure with a certain non-effect** reopens
  the next candidate and replays the verbatim prompt. The host keeps
  addressing the original session id — the relay aliases it to the new
  downstream session — and served prompt results pin `result.custody`
  to the lane that actually answered.
- **What is not retried:** an `uncertainEffect` failure — the request
  may already have executed — stays fail-closed so a replay cannot
  double-bill or duplicate work. Retryable/uncertain-effect is the
  protocol's own classification, not a retry policy invented here.
- **`replayUncertain`:** a host running an idempotent, read-only
  workload declares `"replayUncertain": true` on `session/open`; the
  flag rides the session across every failover hop and lets an
  uncertain mid-run death hand the prompt to the next candidate. It is
  relay-local metadata — never forwarded into the downstream spec.
- A failover closes the superseded downstream session best-effort, so a
  degraded primary cannot strand live agent sessions inside the managed
  `a4aa serve` child.

## Verify

`scripts/verify.sh` — fmt + clippy + tests.
