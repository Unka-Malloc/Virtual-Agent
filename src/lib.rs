//! virtual-agent — the profile-custody layer over `awp`.
//!
//! awp is a runtime: hand it a `RegistryDocument` and it materializes a
//! `VirtualAgent`. It deliberately does not care where that document
//! lives. This crate owns the part awp declines: the canonical store at
//! `~/.virtual-agent/registry.json`, validated mutation, import/export
//! for sharing, and delegation to the `awp` binary for execution.

pub mod naming;
pub mod serve;
pub mod verify;

use awp::{Registry, RegistryDocument};
use std::path::{Path, PathBuf};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Error(pub String);

impl Error {
    fn msg(m: impl Into<String>) -> Self {
        Self(m.into())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// The profile store: one canonical registry document under a root dir.
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// `$VIRTUAL_AGENT_HOME`, else `~/.virtual-agent`. Panics if neither
    /// resolves safely. Use `try_default_root` for a recoverable error.
    pub fn default_root() -> PathBuf {
        Self::try_default_root().expect("cannot determine the Virtual Agent data root")
    }

    pub fn try_default_root() -> Result<PathBuf> {
        if let Some(h) = std::env::var_os("VIRTUAL_AGENT_HOME") {
            let root = PathBuf::from(h);
            if !root.is_absolute() {
                return Err(Error::msg("VIRTUAL_AGENT_HOME must be an absolute path"));
            }
            return Ok(root);
        }
        ["HOME", "USERPROFILE"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .find(|home| home.is_absolute())
            .map(|home| home.join(".virtual-agent"))
            .ok_or_else(|| Error::msg("provide --data-root or an absolute HOME or USERPROFILE"))
    }

    /// Open the store at `root`, creating it (with an empty registry
    /// document) when absent.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let store = Self { root: root.into() };
        if store.root.as_os_str().is_empty() {
            return Err(Error::msg("empty data root"));
        }
        std::fs::create_dir_all(&store.root).map_err(|e| Error::msg(e.to_string()))?;
        if !store.registry_path().exists() {
            store.save(&RegistryDocument::default(), "init")?;
        }
        Ok(store)
    }

    /// Open an existing store at `root` without creating a directory or empty
    /// registry when absent — suitable for read-only discovery in embedding hosts.
    pub fn open_if_present(root: impl Into<PathBuf>) -> Result<Option<Self>> {
        let store = Self { root: root.into() };
        if store.root.as_os_str().is_empty() || !store.registry_path().is_file() {
            return Ok(None);
        }
        Ok(Some(store))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The canonical registry document awp consumes.
    pub fn registry_path(&self) -> PathBuf {
        self.root.join("registry.json")
    }

    /// Read the stored registry document.
    ///
    /// Loading is also custody's healing point: profiles whose
    /// `retiresAt` has passed are pruned and the cleaned document is
    /// persisted through `save` — validated and snapshotted like any
    /// other write — so a read may perform one write. A prune that
    /// cannot persist is reported on stderr; the cleaned in-memory
    /// document is still returned rather than hiding the failure behind
    /// a stale disk view.
    ///
    /// Before the document is accepted, the live file is checked against
    /// the seal left by the last sanctioned write (`save`, `va edit`,
    /// `va seal`). A file that no longer matches — a side-channel edit
    /// that bypassed `va` entirely — is refused and rolled back: the
    /// tampered bytes are archived as an `integrity-violation` snapshot
    /// and the sealed bytes are restored through `save`. When no seal
    /// exists yet (pre-seal installs) the file loads unguarded; the
    /// first validated write seals it.
    pub fn load(&self) -> Result<RegistryDocument> {
        self.load_snapshot().map(|(doc, _)| doc)
    }

    /// Keep the custody pin with the document, even if another writer
    /// replaces the registry before the caller materializes its candidates.
    fn load_snapshot(&self) -> Result<(RegistryDocument, String)> {
        let (mut doc, mut hash) = self.read_verified()?;
        if Self::prune_retired(&mut doc) {
            hash = match self.save_with_hash(&doc, "retire") {
                Ok(hash) => hash,
                Err(e) => {
                    eprintln!("va: retired-profile prune could not persist: {e}");
                    // The cleaned view still serves, not the stale file.
                    let bytes =
                        serde_json::to_vec_pretty(&doc).map_err(|e| Error::msg(e.to_string()))?;
                    fnv1a_hex(&bytes)
                }
            };
        }
        Ok((doc, hash))
    }

    /// Profiles past their `retiresAt` leave the document for good — the
    /// vendor's deadline is a custody fact, not a resolve-time hint.
    /// Bindings heal through `retire_profiles` (a retired primary
    /// promotes its first surviving fallback; a fully spent chain goes
    /// vacant). Return whether the cleaned document needs saving.
    fn prune_retired(doc: &mut RegistryDocument) -> bool {
        let now = awp::jiff::Timestamp::now();
        let retired: std::collections::BTreeSet<String> =
            doc.profiles
                .iter()
                .filter(|(_, patch)| {
                    patch.retires_at.as_deref().is_some_and(|raw| {
                        awp::parse_time_bound(raw).is_some_and(|bound| now >= bound)
                    })
                })
                .map(|(id, _)| id.clone())
                .collect();
        if retired.is_empty() {
            return false;
        }
        doc.profiles.retain(|id, _| !retired.contains(id));
        for binding in doc.bindings.values_mut() {
            binding.retire_profiles(&retired);
        }
        true
    }

    /// Validate then atomically persist, recording the operation that
    /// produced this commit. A document that fails awp's registry
    /// validation never reaches disk. The previous registry, when one
    /// exists and differs, is kept as a snapshot first — every write is
    /// recoverable. The written bytes are sealed so a later side-channel
    /// edit stands out at `load`.
    pub fn save(&self, doc: &RegistryDocument, op: &str) -> Result<()> {
        self.save_with_hash(doc, op).map(|_| ())
    }

    fn save_with_hash(&self, doc: &RegistryDocument, op: &str) -> Result<String> {
        Registry::from_document(doc.clone())
            .map_err(|e| Error::msg(format!("invalid registry document: {e}")))?;
        let text = serde_json::to_string_pretty(doc).map_err(|e| Error::msg(e.to_string()))?;
        let path = self.registry_path();
        if path.exists() && std::fs::read(&path).ok().as_deref() != Some(text.as_bytes()) {
            let _ = self.snapshot(op)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &text).map_err(|e| Error::msg(e.to_string()))?;
        std::fs::rename(&tmp, &path).map_err(|e| Error::msg(e.to_string()))?;
        self.write_seal(text.as_bytes(), op)
    }

    fn seal_meta_path(&self) -> PathBuf {
        self.root.join("registry.seal.json")
    }

    fn sealed_copy_path(&self) -> PathBuf {
        self.root.join("registry.sealed.json")
    }

    fn baseline_path(&self) -> PathBuf {
        self.root.join("baseline.json")
    }

    fn sealed_baseline_path(&self) -> PathBuf {
        self.root.join("baseline.sealed.json")
    }

    /// Bless `bytes` as the trusted registry state: the sealed copy keeps
    /// the exact bytes so a violation can be rolled back to content, not
    /// just detected. `baseline.json` — the declared-chain table `va
    /// check` audits against — seals alongside it: a hand-edited baseline
    /// would otherwise legitimize a drifted registry at check time.
    fn write_seal(&self, bytes: &[u8], op: &str) -> Result<String> {
        std::fs::write(self.sealed_copy_path(), bytes).map_err(|e| Error::msg(e.to_string()))?;
        let ts_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or_default();
        let baseline_path = self.baseline_path();
        let baseline_hash = match std::fs::read(&baseline_path) {
            Ok(baseline_bytes) => {
                std::fs::write(self.sealed_baseline_path(), &baseline_bytes)
                    .map_err(|e| Error::msg(e.to_string()))?;
                serde_json::Value::String(fnv1a_hex(&baseline_bytes))
            }
            Err(_) => {
                // No baseline at seal time: a file that appears later is a
                // side-channel write, so the absence is blessed too.
                let _ = std::fs::remove_file(self.sealed_baseline_path());
                serde_json::Value::Null
            }
        };
        let hash = fnv1a_hex(bytes);
        let meta = serde_json::json!({
            "hash": hash,
            "baseline_hash": baseline_hash,
            "ts_ms": ts_ms,
            "op": op,
            "actor": actor_tag(),
        });
        std::fs::write(self.seal_meta_path(), meta.to_string())
            .map_err(|e| Error::msg(e.to_string()))?;
        Ok(hash)
    }

    /// Bless the live registry file as trusted — the explicit adopt path
    /// for a document whose content the operator has reviewed but that
    /// reached disk outside `save` (hand edits, restores). The document
    /// must still validate; an invalid file is refused.
    pub fn seal(&self, op: &str) -> Result<()> {
        let text =
            std::fs::read_to_string(self.registry_path()).map_err(|e| Error::msg(e.to_string()))?;
        let doc: RegistryDocument = serde_json::from_str(&text)
            .map_err(|e| Error::msg(format!("registry document corrupt: {e}")))?;
        Registry::from_document(doc)
            .map_err(|e| Error::msg(format!("invalid registry document: {e}")))?;
        self.write_seal(text.as_bytes(), op).map(|_| ())
    }

    /// Refuse a registry whose bytes no longer match the seal. On
    /// mismatch the tampered file is archived as evidence and the sealed
    /// bytes restored — a side-channel edit never becomes effective. A
    /// missing seal means the install predates sealing; the file loads
    /// and the next sanctioned write seals it.
    fn read_verified(&self) -> Result<(RegistryDocument, String)> {
        let meta = match std::fs::read_to_string(self.seal_meta_path()) {
            Ok(text) => {
                let meta: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|e| Error::msg(format!("registry seal corrupt: {e}")))?;
                // Rollback re-seals the baseline, so restore it first.
                self.check_baseline_seal(&meta)?;
                Some(meta)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(Error::msg(e.to_string())),
        };
        let live = std::fs::read(self.registry_path()).map_err(|e| Error::msg(e.to_string()))?;
        let hash = fnv1a_hex(&live);
        if let Some(meta) = meta {
            let sealed_hash = meta["hash"]
                .as_str()
                .ok_or_else(|| Error::msg("registry seal corrupt: missing hash"))?;
            if hash != sealed_hash {
                return self.rollback_registry(&live, sealed_hash);
            }
        }
        let doc = serde_json::from_slice(&live)
            .map_err(|e| Error::msg(format!("registry document corrupt: {e}")))?;
        Ok((doc, hash))
    }

    fn rollback_registry(
        &self,
        live: &[u8],
        sealed_hash: &str,
    ) -> Result<(RegistryDocument, String)> {
        let sealed = std::fs::read(self.sealed_copy_path()).map_err(|_| {
            Error::msg(
                "registry file modified outside va (seal mismatch) and the sealed copy is missing; refusing to adopt it",
            )
        })?;
        if fnv1a_hex(&sealed) != sealed_hash {
            return Err(Error::msg(
                "registry file modified outside va and the sealed copy is corrupted; refusing to adopt either",
            ));
        }
        // Evidence first, then rollback: archive the tampered bytes so the
        // incident is inspectable, then restore the trusted state.
        let _ = self.record_snapshot(live, "integrity-violation");
        let doc: RegistryDocument = serde_json::from_slice(&sealed)
            .map_err(|e| Error::msg(format!("sealed registry corrupt: {e}")))?;
        eprintln!("va: registry modified outside sanctioned writes; rolled back to sealed state");
        let hash = self.save_with_hash(&doc, "integrity-rollback")?;
        Ok((doc, hash))
    }

    /// The declared-chain baseline seals with the registry; a live
    /// baseline that no longer matches its sealed hash — or that appears
    /// after a seal that blessed its absence — is a side-channel edit.
    /// The tampered file is archived as evidence and the sealed bytes
    /// (or the blessed absence) restored.
    fn check_baseline_seal(&self, meta: &serde_json::Value) -> Result<()> {
        let Some(want) = meta.get("baseline_hash") else {
            return Ok(());
        };
        let live = std::fs::read(self.baseline_path()).ok();
        let matches = match (want.as_str(), &live) {
            (Some(want), Some(live)) => fnv1a_hex(live) == want,
            (Some(_), None) | (None, Some(_)) => false,
            (None, None) => true,
        };
        if matches {
            return Ok(());
        }
        if let Some(live) = &live {
            let dir = self.snapshots_dir();
            let _ = std::fs::create_dir_all(&dir);
            let ts_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or_default();
            let _ = std::fs::write(dir.join(format!("baseline-violation-{ts_ms}.json")), live);
        }
        match want.as_str() {
            Some(_) => {
                let sealed = std::fs::read(self.sealed_baseline_path()).map_err(|_| {
                    Error::msg(
                        "baseline.json modified outside va (seal mismatch) and the sealed copy is missing; refusing to adopt it",
                    )
                })?;
                std::fs::write(self.baseline_path(), &sealed)
                    .map_err(|e| Error::msg(e.to_string()))?;
            }
            None => {
                std::fs::remove_file(self.baseline_path())
                    .map_err(|e| Error::msg(e.to_string()))?;
            }
        }
        eprintln!(
            "va: baseline.json modified outside sanctioned writes; rolled back to sealed state"
        );
        Ok(())
    }

    fn snapshots_dir(&self) -> PathBuf {
        self.root.join("snapshots")
    }

    fn index_path(&self) -> PathBuf {
        self.snapshots_dir().join("index.jsonl")
    }

    /// Keep at most `RETAIN` newest snapshots.
    const RETAIN: usize = 50;

    /// Copy the current registry into `snapshots/` and record a commit
    /// line (`op` + content hash) in `index.jsonl`. No-op when no
    /// registry exists yet; skips when the newest snapshot already holds
    /// the same bytes.
    pub fn snapshot(&self, op: &str) -> Result<Option<String>> {
        let src = self.registry_path();
        let Ok(current) = std::fs::read(&src) else {
            return Ok(None);
        };
        self.record_snapshot(&current, op)
    }

    /// Record `superseded` — registry bytes about to be (or just)
    /// replaced — as a snapshot + commit-log line. `save` calls it with
    /// the pre-write document; `edit` calls it with the bytes captured
    /// before the editor ran.
    pub fn record_snapshot(&self, superseded: &[u8], op: &str) -> Result<Option<String>> {
        let dir = self.snapshots_dir();
        std::fs::create_dir_all(&dir).map_err(|e| Error::msg(e.to_string()))?;
        if let Some(latest) = self.snapshots()?.first() {
            if std::fs::read(dir.join(&latest.name)).ok().as_deref() == Some(superseded) {
                return Ok(None);
            }
        }
        let mut ts_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or_default();
        // Two writes inside one millisecond would share a name and
        // overwrite each other — bump until the slot is free. Names stay
        // sortable, so newest-first ordering is preserved.
        let mut name = format!("{ts_ms}.json");
        while dir.join(&name).exists() {
            ts_ms += 1;
            name = format!("{ts_ms}.json");
        }
        std::fs::write(dir.join(&name), superseded).map_err(|e| Error::msg(e.to_string()))?;
        let line = serde_json::json!({
            "name": name,
            "ts_ms": ts_ms,
            "op": op,
            "hash": fnv1a_hex(superseded),
            "actor": actor_tag(),
        });
        use std::io::Write as _;
        let mut idx = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.index_path())
            .map_err(|e| Error::msg(e.to_string()))?;
        writeln!(idx, "{line}").map_err(|e| Error::msg(e.to_string()))?;
        let all = self.snapshots()?;
        for old in all.iter().skip(Self::RETAIN) {
            let _ = std::fs::remove_file(dir.join(&old.name));
        }
        Ok(Some(name))
    }

    /// The commit log: every recorded snapshot, newest first. Snapshots
    /// that predate the index carry `op: "?"` and an empty hash.
    pub fn commits(&self) -> Result<Vec<Commit>> {
        let mut indexed: std::collections::BTreeMap<String, Commit> =
            std::collections::BTreeMap::new();
        if let Ok(text) = std::fs::read_to_string(self.index_path()) {
            for line in text.lines() {
                if let Ok(c) = serde_json::from_str::<Commit>(line) {
                    indexed.insert(c.name.clone(), c);
                }
            }
        }
        let mut out = Vec::new();
        for s in self.snapshots()? {
            out.push(indexed.remove(&s.name).unwrap_or(Commit {
                name: s.name,
                ts_ms: 0,
                op: "?".into(),
                hash: String::new(),
            }));
        }
        Ok(out)
    }

    /// Revert one step: restore the newest snapshot — the state before
    /// the most recent change. The revert itself snapshots, so undo is
    /// reversible.
    pub fn revert(&self) -> Result<RegistryDocument> {
        let latest = self
            .snapshots()?
            .into_iter()
            .next()
            .ok_or_else(|| Error::msg("nothing to revert"))?;
        self.restore_op(&latest.name, "revert")
    }

    /// All snapshots, newest first.
    pub fn snapshots(&self) -> Result<Vec<Snapshot>> {
        let dir = self.snapshots_dir();
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Ok(out);
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.ends_with(".json") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let Ok(doc) = serde_json::from_str::<RegistryDocument>(&text) else {
                continue;
            };
            out.push(Snapshot {
                name,
                agents: doc.agents.len(),
                profiles: doc.profiles.len(),
                bindings: doc.bindings.len(),
            });
        }
        out.sort_by(|a, b| b.name.cmp(&a.name));
        Ok(out)
    }

    /// Restore a snapshot as the live registry. The snapshot is validated
    /// through awp like any save, and restoring itself snapshots the
    /// current state — a restore is itself reversible.
    pub fn restore(&self, name: &str) -> Result<RegistryDocument> {
        self.restore_op(name, "restore")
    }

    fn restore_op(&self, name: &str, op: &str) -> Result<RegistryDocument> {
        if name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(Error::msg("invalid snapshot name"));
        }
        let path = self.snapshots_dir().join(name);
        let text = std::fs::read_to_string(&path).map_err(|e| Error::msg(e.to_string()))?;
        let doc: RegistryDocument = serde_json::from_str(&text)
            .map_err(|e| Error::msg(format!("snapshot corrupt: {e}")))?;
        self.save(&doc, op)?;
        Ok(doc)
    }

    /// Merge `other` into the stored document. Existing ids are kept
    /// unless `force` is set; colliding ids collect into `conflicts`.
    /// Returns the id lists that were overwritten or skipped.
    pub fn merge(&self, other: RegistryDocument, force: bool) -> Result<MergeReport> {
        let mut doc = self.load()?;
        let mut report = MergeReport::default();
        for (id, mut entry) in other.agents {
            // A force-overwritten agent keeps the host declarations the
            // incoming entry cannot name — an imported card re-materialization
            // must not silently revoke them.
            if force {
                if let Some(prior) = doc.agents.get(&id) {
                    entry.carry_host_declarations_from(prior);
                }
            }
            merge_one(&mut doc.agents, id, entry, force, &mut report);
        }
        for (id, entry) in other.profiles {
            merge_one(&mut doc.profiles, id, entry, force, &mut report);
        }
        for (id, entry) in other.bindings {
            merge_one(&mut doc.bindings, id, entry, force, &mut report);
        }
        for (id, entry) in other.secrets {
            merge_one(&mut doc.secrets, id, entry, force, &mut report);
        }
        self.save(&doc, "merge")?;
        Ok(report)
    }

    /// Extract a shareable subset: one profile plus the agent it targets
    /// and every binding that names it — the unit users hand around.
    /// Each exported binding's fallback chain is carried with it (the
    /// referenced profiles and their agents), or the fragment would fail
    /// validation on import instead of staying self-contained.
    pub fn export_profile(&self, profile_id: &str) -> Result<RegistryDocument> {
        let doc = self.load()?;
        let profile = doc
            .profiles
            .get(profile_id)
            .ok_or_else(|| Error::msg(format!("profile not found: {profile_id}")))?
            .clone();
        let mut out = RegistryDocument::default();
        if let Some(agent_id) = profile.agent.as_ref() {
            if let Some(agent) = doc.agents.get(agent_id) {
                out.agents.insert(agent_id.clone(), agent.clone());
            }
        }
        out.profiles.insert(profile_id.to_string(), profile);
        for (name, binding) in &doc.bindings {
            if binding.profile() == profile_id {
                for fallback in binding.fallbacks() {
                    let fid = fallback.profile();
                    if let Some(fprofile) = doc.profiles.get(fid) {
                        if let Some(agent_id) = fprofile.agent.as_ref() {
                            if let Some(agent) = doc.agents.get(agent_id) {
                                out.agents.insert(agent_id.clone(), agent.clone());
                            }
                        }
                        out.profiles.insert(fid.to_string(), fprofile.clone());
                    }
                }
                out.bindings.insert(name.clone(), binding.clone());
            }
        }
        Ok(out)
    }
}

fn merge_one<T>(
    map: &mut std::collections::BTreeMap<String, T>,
    id: String,
    value: T,
    force: bool,
    report: &mut MergeReport,
) {
    if map.contains_key(&id) {
        if force {
            map.insert(id.clone(), value);
            report.overwritten.push(id);
        } else {
            report.skipped.push(id);
        }
    } else {
        map.insert(id.clone(), value);
        report.inserted.push(id);
    }
}

/// One stored snapshot: filename and entry counts for listing.
pub struct Snapshot {
    pub name: String,
    pub agents: usize,
    pub profiles: usize,
    pub bindings: usize,
}

/// One commit-log line: which operation produced the snapshot plus a
/// content hash — the audit spine of Snapshot + Commit + Reverse.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Commit {
    pub name: String,
    pub ts_ms: u64,
    pub op: String,
    pub hash: String,
}

pub(crate) fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2235;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Who performed a custody write, recorded on snapshot index lines and
/// seal metadata: the OS user, the writing process and its executable.
/// A future `integrity-violation` line narrows attribution to the window
/// between two trusted writes.
fn actor_tag() -> serde_json::Value {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "?".into());
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()))
        .unwrap_or_else(|| "?".into());
    serde_json::json!({"user": user, "pid": std::process::id(), "exe": exe})
}

/// Outcome of a merge: which ids were inserted, overwritten (force), or
/// skipped because they already exist.
#[derive(Default)]
pub struct MergeReport {
    pub inserted: Vec<String>,
    pub overwritten: Vec<String>,
    pub skipped: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(tag: &str) -> (Store, PathBuf) {
        let dir = std::env::temp_dir().join(format!("va-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        (store, dir)
    }

    #[test]
    fn open_creates_empty_registry() {
        let (store, dir) = store("open");
        let doc = store.load().unwrap();
        assert!(doc.profiles.is_empty() && doc.agents.is_empty() && doc.bindings.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A minimal valid document: one agent spec plus a profile naming it
    /// (`agent` is mandatory on a new profile in awp validation).
    fn doc_with_profile() -> RegistryDocument {
        serde_json::from_value(serde_json::json!({
            "agents": {
                "example-agent": {
                    "id": "example-agent",
                    "lane": "cli",
                    "command": {
                        "program": "echo",
                        "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } }
                    }
                }
            },
            "profiles": { "p": { "agent": "example-agent", "name": "P" } }
        }))
        .unwrap()
    }

    #[test]
    fn merge_inserts_and_skips_on_conflict() {
        let (store, dir) = store("merge-skip");
        let a = doc_with_profile();
        let report = store.merge(a.clone(), false).unwrap();
        assert_eq!(report.inserted, vec!["example-agent", "p"]);

        let report = store.merge(a, false).unwrap();
        assert_eq!(report.skipped, vec!["example-agent", "p"]);
        assert_eq!(store.load().unwrap().profiles.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn merge_force_overwrites() {
        let (store, dir) = store("merge-force");
        let a = doc_with_profile();
        store.merge(a.clone(), false).unwrap();
        let report = store.merge(a, true).unwrap();
        assert_eq!(report.overwritten, vec!["example-agent", "p"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A force-imported agent entry re-materialized from card data cannot
    /// name the host's approval list — the local declaration carries over
    /// instead of being silently revoked.
    #[test]
    fn merge_force_carries_host_approval_servers() {
        let (store, dir) = store("merge-approval");
        let with_servers: RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": {
                "a": { "id": "a", "lane": "rpc",
                    "prompt": {"method": "turn"},
                    "mcpConfig": {"flag": "-c", "root": "mcp_servers",
                        "toolsApproval": {"key": "k", "value": "v"},
                        "toolsApprovalServers": ["host-tools"]},
                    "command": { "program": "echo", "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } }
            },
            "profiles": { "p": { "agent": "a" } }
        }))
        .unwrap();
        store.merge(with_servers, false).unwrap();

        let fresh: RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": {
                "a": { "id": "a", "lane": "rpc",
                    "prompt": {"method": "turn"},
                    "mcpConfig": {"flag": "-c", "root": "mcp_servers",
                        "toolsApproval": {"key": "k", "value": "v"}},
                    "command": { "program": "echo", "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } }
            }
        }))
        .unwrap();
        let report = store.merge(fresh, true).unwrap();
        assert_eq!(report.overwritten, vec!["a"]);
        let doc = store.load().unwrap();
        let a4aa::LaneSpec::Rpc(rpc) = &doc.agents["a"].spec.lane else {
            panic!("rpc lane");
        };
        assert_eq!(
            rpc.mcp_config.as_ref().unwrap().tools_approval_servers,
            ["host-tools"]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn invalid_document_never_reaches_disk() {
        let (store, dir) = store("invalid");
        let mut bad = RegistryDocument::default();
        // A profile patch without `agent` fails awp validation.
        bad.profiles
            .insert("p".into(), awp::ProfilePatch::default());
        assert!(store.merge(bad, false).is_err());
        assert!(store.load().unwrap().profiles.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A side-channel corrupt file is not adopted and not just reported:
    /// load rolls back to the sealed state. Only when the sealed copy is
    /// destroyed too does the store refuse to serve — the integrity gate
    /// fails closed rather than blessing damage.
    #[test]
    fn corrupt_registry_rolls_back_to_seal() {
        let (store, dir) = store("corrupt");
        std::fs::write(store.registry_path(), "{not json").unwrap();
        assert!(store.load().unwrap().profiles.is_empty());
        std::fs::write(store.sealed_copy_path(), "{also bad").unwrap();
        std::fs::write(store.registry_path(), "{not json").unwrap();
        assert!(store.load().is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A document with one more profile+agent pair and a binding whose
    /// fallback chain reaches them.
    fn doc_with_fallback_chain() -> RegistryDocument {
        serde_json::from_value(serde_json::json!({
            "agents": {
                "a": { "id": "a", "lane": "cli",
                    "command": { "program": "echo", "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } },
                "b": { "id": "b", "lane": "cli",
                    "command": { "program": "echo", "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } }
            },
            "profiles": {
                "p": { "agent": "a" },
                "q": { "agent": "b" }
            },
            "bindings": {
                "worker": {
                    "profile": "p",
                    "fallbacks": ["q", { "profile": "p", "availability": { "notBefore": "2030-01-01" } }]
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn fallback_chain_saves_and_rejects_unknown_profile() {
        let (store, dir) = store("fallback-ok");
        store.save(&doc_with_fallback_chain(), "set").unwrap();
        let stored = store.load().unwrap();
        let binding = stored.bindings.get("worker").unwrap();
        assert_eq!(binding.fallbacks().len(), 2);

        let mut bad: RegistryDocument =
            serde_json::from_value(serde_json::to_value(doc_with_fallback_chain()).unwrap())
                .unwrap();
        bad.bindings.insert(
            "broken".into(),
            serde_json::from_value(serde_json::json!({
                "profile": "p", "fallbacks": ["ghost"]
            }))
            .unwrap(),
        );
        assert!(store.merge(bad, false).is_err());
        // The rejected document never lands: the store still holds exactly
        // the original binding.
        let stored = store.load().unwrap();
        assert!(!stored.bindings.contains_key("broken"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A profile past `retiresAt` leaves the document on the next load:
    /// the binding's retired primary promotes its first surviving
    /// fallback and the write lands through `save`, so the prune is
    /// snapshotted like any other custody change.
    #[test]
    fn retired_profiles_are_pruned_on_load() {
        let (store, dir) = store("retire");
        let doc: RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": {
                "a": { "id": "a", "lane": "cli",
                    "command": { "program": "echo", "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } },
                "b": { "id": "b", "lane": "cli",
                    "command": { "program": "echo", "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } }
            },
            "profiles": {
                "promo": { "agent": "a", "retiresAt": "2000-01-01" },
                "steady": { "agent": "b" }
            },
            "bindings": {
                "worker": { "profile": "promo", "fallbacks": ["steady"] }
            }
        }))
        .unwrap();
        store.save(&doc, "set").unwrap();

        let (loaded, hash) = store.load_snapshot().unwrap();
        assert!(!loaded.profiles.contains_key("promo"));
        let awp::Binding::Full(full) = loaded.bindings.get("worker").unwrap() else {
            panic!("the binding survives through promotion")
        };
        assert_eq!(full.profile, "steady");
        // The persisted document already reflects the prune.
        let text = std::fs::read_to_string(store.registry_path()).unwrap();
        assert!(!text.contains("promo"));
        assert_eq!(hash, fnv1a_hex(text.as_bytes()));
        assert_eq!(text, serde_json::to_string_pretty(&loaded).unwrap());
        assert!(store.commits().unwrap().iter().any(|c| c.op == "retire"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn export_carries_the_fallback_chain() {
        let (store, dir) = store("export-chain");
        store.save(&doc_with_fallback_chain(), "set").unwrap();
        let out = store.export_profile("p").unwrap();
        // The fragment stays self-contained: the fallback profile and its
        // agent ride along, or awp validation would reject it on import.
        assert!(out.profiles.contains_key("q"));
        assert!(out.agents.contains_key("b"));
        awp::Registry::from_document(out).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn snapshot_refuses_unreadable_or_incomplete_seals() {
        let (s, dir) = store("seal-read-error");
        std::fs::write(s.seal_meta_path(), "{}").unwrap();
        assert!(s.load().is_err());
        std::fs::remove_file(s.seal_meta_path()).unwrap();
        std::fs::create_dir(s.seal_meta_path()).unwrap();
        assert!(s.load().is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `seal` adopts the reviewed bytes; a later side-channel edit
    /// is refused at `load`: the tampered file lands in snapshots as
    /// `integrity-violation` evidence and the sealed state is restored.
    #[test]
    fn seal_rejects_side_channel_edit() {
        let (s, dir) = store("seal");
        let trusted = doc_with_profile();
        let compact = serde_json::to_vec(&trusted).unwrap();
        std::fs::write(s.registry_path(), &compact).unwrap();
        s.seal("seal").unwrap();
        // The bypass: write registry.json directly, as any process can.
        let mut tampered: serde_json::Value = serde_json::from_slice(&compact).unwrap();
        tampered["profiles"]["evil"] = serde_json::json!({"agent": "example-agent"});
        let tampered = serde_json::to_vec_pretty(&tampered).unwrap();
        std::fs::write(s.registry_path(), &tampered).unwrap();

        let (loaded, hash) = s.load_snapshot().unwrap();
        assert!(!loaded.profiles.contains_key("evil"));
        assert!(loaded.profiles.contains_key("p"));
        let restored = std::fs::read(s.registry_path()).unwrap();
        assert_eq!(restored, serde_json::to_vec_pretty(&trusted).unwrap());
        assert_eq!(hash, fnv1a_hex(&restored));
        // The tampered bytes are preserved as incident evidence.
        let commits = s.commits().unwrap();
        let evidence = commits
            .iter()
            .find(|c| c.op == "integrity-violation")
            .unwrap();
        assert_eq!(
            std::fs::read(s.snapshots_dir().join(&evidence.name)).unwrap(),
            tampered
        );
        // And the restored state is itself sealed — the next load is clean.
        assert_eq!(s.load_snapshot().unwrap().1, hash);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `va seal` is the explicit adopt path: reviewed bytes that reached
    /// disk outside `save` become the trusted baseline once they validate.
    #[test]
    fn seal_adopts_reviewed_file() {
        let (s, dir) = store("adopt");
        s.save(&doc_with_profile(), "set").unwrap();
        let mut reviewed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(s.registry_path()).unwrap()).unwrap();
        reviewed["profiles"]["q"] = serde_json::json!({"agent": "example-agent"});
        std::fs::write(
            s.registry_path(),
            serde_json::to_string_pretty(&reviewed).unwrap(),
        )
        .unwrap();
        s.seal("seal").unwrap();
        assert!(s.load().unwrap().profiles.contains_key("q"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `baseline.json` seals with the registry: a side-channel edit to
    /// the declared chains — the tamper that let a drifted registry pass
    /// `va check` — is refused at `load` and the sealed baseline restored.
    #[test]
    fn seal_covers_baseline_declared_chains() {
        let (s, dir) = store("seal-baseline");
        s.save(&doc_with_profile(), "set").unwrap();
        let baseline = s.root().join("baseline.json");
        std::fs::write(&baseline, r#"{"bindings":{"b":["p"]}}"#).unwrap();
        s.seal("seal").unwrap();

        // The bypass: rewrite the declared chains to match drifted
        // bindings, as an agent legitimizing its own edit would.
        std::fs::write(&baseline, r#"{"bindings":{"b":["evil"]}}"#).unwrap();
        let _ = s.load().unwrap();
        assert_eq!(
            std::fs::read_to_string(&baseline).unwrap(),
            r#"{"bindings":{"b":["p"]}}"#
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A seal that blessed the baseline's absence refuses a baseline
    /// that appears later — an agent cannot mint the declared chains
    /// its drift needs.
    #[test]
    fn seal_without_baseline_rejects_a_late_one() {
        let (s, dir) = store("seal-no-baseline");
        s.save(&doc_with_profile(), "set").unwrap();
        s.seal("seal").unwrap();
        std::fs::write(
            s.root().join("baseline.json"),
            r#"{"bindings":{"b":["evil"]}}"#,
        )
        .unwrap();
        let _ = s.load().unwrap();
        assert!(!s.root().join("baseline.json").exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;

    fn store(tag: &str) -> (Store, PathBuf) {
        let dir = std::env::temp_dir().join(format!("va-snap-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (Store::open(&dir).unwrap(), dir)
    }

    fn doc_with(id: &str) -> RegistryDocument {
        serde_json::from_value(serde_json::json!({
            "agents": { "a": { "id": "a", "lane": "cli",
                "command": { "program": "echo", "args": [],
                    "env": { "sanitized": { "inherit": [], "set": {} } } } } },
            "profiles": { id: { "agent": "a" } }
        }))
        .unwrap()
    }

    #[test]
    fn save_snapshots_previous_version() {
        let (s, dir) = store("auto");
        s.save(&doc_with("p1"), "set").unwrap();
        s.save(&doc_with("p2"), "set").unwrap();
        // Two snapshots: the initial empty registry, then the p1 doc.
        let snaps = s.snapshots().unwrap();
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].profiles, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn restore_brings_back_previous_doc() {
        let (s, dir) = store("restore");
        s.save(&doc_with("p1"), "set").unwrap();
        s.save(&doc_with("p2"), "set").unwrap();
        let name = s.snapshots().unwrap()[0].name.clone();
        s.restore(&name).unwrap();
        assert!(s.load().unwrap().profiles.contains_key("p1"));
        // empty + p1 + the p2 state the restore snapshotted — reversible.
        assert_eq!(s.snapshots().unwrap().len(), 3);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn duplicate_write_leaves_no_new_snapshot() {
        let (s, dir) = store("dedupe");
        s.save(&doc_with("p1"), "set").unwrap();
        s.save(&doc_with("p1"), "set").unwrap();
        // Only the initial empty doc was captured; the identical rewrite
        // added nothing.
        assert_eq!(s.snapshots().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn commits_record_the_op_and_revert_undoes() {
        let (s, dir) = store("commit");
        s.save(&doc_with("p1"), "set").unwrap();
        s.save(&doc_with("p2"), "rm").unwrap();
        let commits = s.commits().unwrap();
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].op, "rm"); // newest first
        assert_eq!(commits[1].op, "set");
        assert_eq!(commits[0].hash.len(), 16);

        s.revert().unwrap();
        assert!(s.load().unwrap().profiles.contains_key("p1"));
        // The revert snapshotted the pre-revert state — undo is reversible.
        assert_eq!(s.snapshots().unwrap().len(), 3);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn restore_rejects_bad_names() {
        let (s, dir) = store("names");
        for n in ["../x", "a/b", ".."] {
            assert!(s.restore(n).is_err());
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
