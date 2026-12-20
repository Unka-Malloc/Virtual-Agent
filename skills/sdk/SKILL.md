---
name: virtual-agent-sdk
description: Embed the virtual-agent custody layer in a Rust host — injected data root, registry lifecycle, verifier, snapshots and merges.
---

# virtual-agent SDK mode

Embed `virtual-agent` and own the registry document through `Store`.

## When to use

- The host is Rust and wants registry custody in-process: load, save,
  snapshot, revert, merge, export.
- The host owns its data root — `Store::open(root)` takes the caller's
  directory; the crate never fixes a home.

## Canonical calls

```rust
let store = virtual_agent::Store::open(data_root)?;
let doc = store.load()?;
store.save(&doc, "import")?;                 // validate → atomic write
store.snapshot("label")?;
let report = store.merge(other, force)?;
store.export_profile("reviewer")?;
store.revert()?;                             // newest snapshot back
store.restore("1733000000000.json")?;        // named snapshot back
```

Format verification lives in the `virtual_agent::verify` free functions
(`check_set` at registry writes, `check_spec_for_open` at session
admission), not on `Store` — apply it wherever your admission boundary
sits.

## Rules that keep the contract

- The store validates on the way in and out; a malformed document fails the
  call, never the file — writes are atomic.
- `va` CLI operations map one-to-one onto `Store`; anything the CLI can do
  the library can do.
- Binding/profile semantics belong to `awp`; session semantics to `a4aa` —
  this crate does not grow agent behavior of its own.
