# Integration modes

Two ways to consume the virtual-agent facade, one semantics. A Rust host
embeds the crate and owns the registry document through the custody API; a
host in any other language spawns `va serve` and speaks `a4aa.v1` — the same
verifier and the same binding resolution apply on both paths.

## SDK — embed the crate

```toml
[dependencies]
virtual-agent = "0.1"
```

```rust
use virtual_agent::Store;

// The caller injects the data root; nothing here names a fixed home.
let store = Store::open(data_root)?;
let document = store.load()?;                    // validated registry document
store.save(&document, "import")?;                // validate → atomic write
store.snapshot("before-import")?;                // custody snapshot ring
let report = store.merge(other, /* force */ false)?; // registry merge
store.export_profile("reviewer")?;               // portable profile export
store.revert()?;                                 // undo the most recent change
store.restore("1733000000000.json")?;            // roll back to a snapshot
```

Custody ownership: `Store` carries the registry lifecycle — load/save with
atomic writes, snapshots, commit listing, revert, restore, merge and
export. `va`'s CLI is a thin shell over the same API; no custody
operation exists only on the command line.

Format verification is not a `Store` method: it lives in the
`virtual_agent::verify` free functions, applied at the admission points
— `verify::check_set` gates registry writes (`va set`, `va profile
add`) and `verify::check_spec_for_open` gates each candidate spec at
`va serve` session/open. An embedding host applies the same
deterministic checks wherever its own admission boundary sits.

## Sidecar — `va serve`

```sh
va serve [--data-root <dir>] [--adapter-bin <path>] [--config <file>]
```

The host may pass a trusted `runtime.adapter_program` in the launch JSON
or use `serve::run_with_runtime` in Rust. `--adapter-bin` wins over the file.
The registry is selected independently by the global `--data-root` option.

An `a4aa.v1`-compatible session facade over a managed `a4aa serve` child:
`session/open` names a binding, the facade resolves it through the
profile chain, runs the format verifier on each candidate and walks the
chain until one answers (`error.data.attempts` records the tries). A
mid-run `retryable` failure reopens the next candidate and replays the
prompt; `uncertainEffect` stays fail-closed unless the host declared
`"replayUncertain": true` at open (relay-local, never forwarded). The
visible answer and served prompt results pin a custody record —
selector, serving `custody.profile`, spec hash, registry hash — and
prompts, events, permissions and cancellation relay unchanged under
the host-facing session id. Wire framing and methods match
`a4aa serve` — see the a4aa sidecar protocol document.

## Skills

- `skills/sdk/` — custody API guidance (store lifecycle, snapshots,
  merges, format verification).
- `skills/sidecar/` — facade guidance (binding resolution, custody records,
  relay semantics).
