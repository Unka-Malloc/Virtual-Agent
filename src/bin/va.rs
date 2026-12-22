//! va — Virtual Agent CLI: the profile-management facade over awp.
//!
//! Owns the canonical registry document at `~/.virtual-agent/registry.json`
//! (`--data-root` overrides). Execution is delegated to the `awp`
//! binary — this CLI manages custody, not runtime behavior.

use awp::{ProfilePatch, RegistryDocument};
use std::path::{Path, PathBuf};
use virtual_agent::serve::Runtime;
use virtual_agent::{Error, Result, Store};

fn usage() -> ! {
    eprintln!(
        "usage: va [--data-root <dir>] <command> [options]
  default root: $VIRTUAL_AGENT_HOME or ~/.virtual-agent
  va init
  va list [agents|profiles|bindings]
  va find [--json]                 discover which known agents this machine
                                 actually has — nothing is presupposed
  va show <agent|profile|binding> <id>
  va profile add <name> --preset <preset_id>
      presets: codex, cursor, dsh, hermes, opencode, pi
      the profile id is derived from the materialized fields
      every write is format-verified first; a refusal names the bad parameter
  va set <agent|profile|binding> <id> --file <fragment.json>
      --file remains the advanced-custody path; --preset refuses ad-hoc argv
      agent ids fold to <binary>-auto; profile ids are derived and bindings follow
  va migrate naming              rewrite legacy agent/profile ids in one pass
  va rm <agent|profile|binding> <id>
  va edit                         open the registry in $EDITOR
  va export [<profile>] [--out FILE]   share: whole doc or one profile unit
  va import <file> [--force]      merge a registry document
  va snapshots                    list commits (op + content hash + version)
  va restore <snapshot>           roll back to a captured version
  va revert                       undo the most recent change
  va seal                         bless the reviewed file as the trusted baseline
                                  (edits outside va are refused and rolled back)
  va check                        diff live bindings against baseline.json chains
  va run <profile|binding> [extra awp args...]
  va resolve <profile|binding> [extra awp args...]
  va serve [--data-root <dir>] [--adapter-bin <path>] [--config <file>]
                                  session facade over the registry"
    );
    std::process::exit(2)
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Positional tokens with known flags removed so those flags may appear
/// anywhere among `va set` / `va profile add` arguments.
fn positionals(args: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip_value = false;
    for a in args {
        if skip_value {
            skip_value = false;
            continue;
        }
        if value_flags.iter().any(|flag| a == *flag) {
            skip_value = true;
            continue;
        }
        out.push(a.clone());
    }
    out
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchConfig {
    runtime: Runtime,
}

fn launch_args(args: &mut Vec<String>) -> Result<(PathBuf, Runtime)> {
    let mut root = None;
    let mut adapter = None;
    let mut config = None;
    let mut index = 0;
    while index < args.len() {
        let slot = match args[index].as_str() {
            "--data-root" => &mut root,
            "--adapter-bin" => &mut adapter,
            "--config" if index == 0 || args[0] == "serve" => &mut config,
            "--" => break,
            _ => {
                index += 1;
                continue;
            }
        };
        let flag = args.remove(index);
        if slot.is_some() {
            return Err(Error(format!("duplicate {flag}")));
        }
        if !args
            .get(index)
            .is_some_and(|s| !s.trim().is_empty() && !s.starts_with("--"))
        {
            return Err(Error(format!("{flag} needs a path")));
        }
        *slot = Some(PathBuf::from(args.remove(index)));
    }
    if (adapter.is_some() || config.is_some()) && !args.first().is_some_and(|s| s == "serve") {
        return Err(Error("--adapter-bin and --config require serve".into()));
    }
    let mut runtime = if let Some(file) = config {
        let bytes =
            std::fs::read(&file).map_err(|e| Error(format!("read {}: {e}", file.display())))?;
        serde_json::from_slice::<LaunchConfig>(&bytes)
            .map_err(|e| Error(format!("invalid launch config: {e}")))?
            .runtime
    } else {
        Runtime::default()
    };
    runtime.adapter_program = adapter.or(runtime.adapter_program);
    Ok((root.map_or_else(Store::try_default_root, Ok)?, runtime))
}

/// A dispatched session is any process inside an a4aa/awp custody tree:
/// `va serve` stamps `VA_CUSTODY_TREE` on its a4aa child (spec
/// environments that inherit the host carry it onward to the agent's
/// tools), and the ancestry walk is the fallback a sanitized spec
/// cannot hide — a process cannot rewrite its own parent chain.
fn dispatched_tree() -> bool {
    if std::env::var_os("VA_CUSTODY_TREE").is_some() {
        return true;
    }
    #[cfg(unix)]
    {
        let mut pid = std::process::id();
        for _ in 0..16 {
            let Ok(out) = std::process::Command::new("ps")
                .args(["-o", "ppid=", "-o", "ucomm=", "-p", &pid.to_string()])
                .output()
            else {
                break;
            };
            if !out.status.success() {
                break;
            }
            let line = String::from_utf8_lossy(&out.stdout);
            let line = line.trim();
            let (ppid, comm) = match line.split_once(char::is_whitespace) {
                Some((ppid, comm)) => (ppid.trim(), comm.trim()),
                None => break,
            };
            if matches!(comm, "a4aa" | "awp") {
                return true;
            }
            let Ok(ppid) = ppid.parse::<u32>() else {
                break;
            };
            if ppid == 0 || ppid == pid {
                break;
            }
            pid = ppid;
        }
    }
    #[cfg(windows)]
    {
        return dispatched_tree_windows();
    }
    #[allow(unreachable_code)]
    false
}

/// Windows ancestry walk over a Toolhelp snapshot: one table read, then
/// hop the ppid chain looking for the custody binaries — the same
/// property the unix `ps` walk gives, no process spawning.
#[cfg(windows)]
fn dispatched_tree_windows() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return false;
    }
    let mut table: std::collections::HashMap<u32, (u32, String)> = std::collections::HashMap::new();
    let mut entry: PROCESSENTRY32 = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32>() as u32;
    if unsafe { Process32First(snap, &mut entry) } != 0 {
        loop {
            let name: String = entry
                .szExeFile
                .iter()
                .take_while(|c| **c != 0)
                .map(|c| *c as u8 as char)
                .collect();
            table.insert(
                entry.th32ProcessID,
                (entry.th32ParentProcessID, name.to_ascii_lowercase()),
            );
            if unsafe { Process32Next(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe {
        CloseHandle(snap);
    }
    let mut pid = std::process::id();
    for _ in 0..16 {
        let Some((ppid, name)) = table.get(&pid) else {
            break;
        };
        if matches!(name.as_str(), "a4aa" | "a4aa.exe" | "awp" | "awp.exe") {
            return true;
        }
        if *ppid == 0 || *ppid == pid {
            break;
        }
        pid = *ppid;
    }
    false
}

/// Inside a dispatched session a registry write is an operator action:
/// preserve the proposed payload as a review artifact, log the attempt,
/// then refuse. The proposal survives in `proposals/` so the operator
/// can apply it themselves — the session's capability to diagnose and
/// draft the change is untouched; only applying it is gated.
fn refuse_dispatched_write(root: &Path, args: &[String]) -> Error {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default();
    let proposal_dir = root.join("proposals");
    let mut artifact = String::new();
    if std::fs::create_dir_all(&proposal_dir).is_ok() {
        use std::io::Write;
        let record = serde_json::json!({
            "ts_ms": ts_ms,
            "argv": args,
            "pid": std::process::id(),
        });
        let log = proposal_dir.join("refusals.jsonl");
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
        {
            let _ = writeln!(f, "{record}");
        }
        if let Some(file) = flag(args, "--file") {
            let dst = proposal_dir.join(format!(
                "{ts_ms}-{}.json",
                args.first().map(String::as_str).unwrap_or("write")
            ));
            if std::fs::copy(&file, &dst).is_ok() {
                artifact = format!("; proposed payload preserved at {}", dst.display());
            }
        }
    }
    Error(format!(
        "registry writes are operator-only inside dispatched agent sessions — the change needs operator authorization{artifact}; record the proposal in the task outcome instead"
    ))
}

/// True when the argv verb mutates custody: registry content, custody
/// snapshots or the seal. Read verbs and session verbs stay open to
/// dispatched callers.
fn is_write_verb(args: &[String]) -> bool {
    matches!(
        args.first().map(String::as_str),
        Some(
            "set"
                | "rm"
                | "profile"
                | "migrate"
                | "edit"
                | "import"
                | "restore"
                | "revert"
                | "seal"
                | "init"
        )
    )
}

/// `va profile add <name> --preset <id>`: fill a verified agent spec and
/// profile from the canonical library. The profile key is derived from the
/// materialized fields; `<name>` is only its display label. Ad-hoc argv and
/// `--file` fragments are refused here; `va set --file` remains the
/// advanced-custody path.
fn add_profile(root: &Path, args: &[String]) -> Result<()> {
    if args
        .iter()
        .any(|a| a == "--file" || a == "--program" || a == "--args" || a == "--command")
    {
        return Err(Error(
            "ad-hoc command lines are not accepted with --preset; use va set --file for advanced custody"
                .into(),
        ));
    }
    let preset_id = flag(args, "--preset").ok_or_else(|| {
        Error(
            "missing --preset; profile add fills a canonical agent, not a raw command line".into(),
        )
    })?;
    let pos = positionals(args, &["--preset"]);
    let name = match pos.as_slice() {
        [_, _, name] if !name.starts_with('-') => name.clone(),
        [_, _, name, extra, ..] => {
            return Err(Error(format!(
                "ad-hoc command lines are not accepted; extra argument '{extra}' after profile '{name}'"
            )));
        }
        _ => usage(),
    };
    if name.is_empty() {
        return Err(Error("profile name is empty".into()));
    }
    let store = Store::open(root)?;
    let mut doc = store.load()?;
    let unit = awp::instantiate_preset(&preset_id, &name).map_err(|e| Error(e.to_string()))?;
    let agent_id = unit.agent.spec.id.clone();
    let mut agent = unit.agent;
    if let Some(prior) = doc.agents.get(&agent_id) {
        agent.carry_host_declarations_from(prior);
    }
    doc.agents.insert(agent_id, agent);
    let canonical = virtual_agent::naming::canonical_profile_id(&doc, &unit.profile);
    virtual_agent::naming::admit_profile_id(&doc, &canonical, None)?;
    let mut profile = unit.profile;
    profile.name = Some(name.clone());
    doc.profiles.insert(canonical.clone(), profile);
    virtual_agent::verify::check_set(&doc, "profile", &canonical)?;
    store.save(&doc, "profile add")?;
    println!("profile {canonical} saved (preset {preset_id}, name {name})");
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let (root, runtime) = launch_args(&mut args)?;
    let open_store = || Store::open(&root);
    // Operator-write gate: custody mutations belong to the operator. A
    // caller inside a dispatched agent session keeps every read verb but
    // cannot apply writes — the attempt is preserved as a proposal.
    if is_write_verb(&args) && dispatched_tree() {
        return Err(refuse_dispatched_write(&root, &args));
    }
    match args.first().map(String::as_str) {
        Some("init") => {
            let store = open_store()?;
            println!("store ready: {}", store.registry_path().display());
        }
        Some("list") => {
            let kind = args.get(1).map(String::as_str).unwrap_or("profiles");
            let doc = open_store()?.load()?;
            match kind {
                "agents" => doc.agents.keys().for_each(|k| println!("{k}")),
                "bindings" => doc.bindings.keys().for_each(|k| println!("{k}")),
                "profiles" => doc.profiles.keys().for_each(|k| println!("{k}")),
                _ => usage(),
            }
        }
        Some("find") => {
            // The Finder: report which known agents this machine actually
            // carries. Registered agents are joined on by binary name; a
            // declared program that does not resolve is reported, never
            // presupposed. `--json` is the machine form for hosts.
            fn basename(program: &str) -> &str {
                std::path::Path::new(program)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or(program)
            }
            let doc = open_store()?.load()?;
            let detections = awp::detect_agents();
            let mut rows: Vec<serde_json::Value> = Vec::new();
            for detection in &detections {
                let registered: Vec<&str> = doc
                    .agents
                    .iter()
                    .filter(|(id, entry)| {
                        entry
                            .lane_specs()
                            .iter()
                            .map(|spec| basename(&spec.command.program))
                            .any(|name| detection.binaries.contains(&name))
                            || id.as_str() == format!("{}-auto", detection.id)
                    })
                    .map(|(id, _)| id.as_str())
                    .collect();
                let addable = awp::lookup_preset(detection.id).is_some();
                if detection.installed() || !detection.markers.is_empty() || !registered.is_empty()
                {
                    rows.push(serde_json::json!({
                        "agent": detection.id,
                        "binary": detection.binary,
                        "markers": detection.markers,
                        "registered": registered,
                        "preset": addable,
                    }));
                } else {
                    rows.push(serde_json::json!({"agent": detection.id, "binary": null}));
                }
            }
            let unresolvable: Vec<serde_json::Value> =
                doc.agents
                    .iter()
                    .filter(|(_, entry)| {
                        !entry.lane_specs().iter().all(|spec| {
                            virtual_agent::verify::program_resolves(&spec.command.program)
                        })
                    })
                    .map(|(id, entry)| {
                        serde_json::json!({
                            "agent": id,
                            "program": entry.spec.command.program,
                        })
                    })
                    .collect();
            if args.iter().any(|arg| arg == "--json") {
                println!(
                    "{}",
                    serde_json::json!({"agents": rows, "unresolvable": unresolvable})
                );
                return Ok(());
            }
            for row in &rows {
                let agent = row["agent"].as_str().unwrap();
                match row["binary"].as_str() {
                    Some(binary) => {
                        let registered = row["registered"]
                            .as_array()
                            .map(|ids| ids.iter().filter_map(|id| id.as_str()).collect::<Vec<_>>())
                            .unwrap_or_default();
                        let note = if registered.is_empty() {
                            if row["preset"] == serde_json::json!(true) {
                                format!("add: va profile add <name> --preset {agent}")
                            } else {
                                "add: va set agent <id> --file <fragment.json>".to_string()
                            }
                        } else {
                            format!("registered: {}", registered.join(", "))
                        };
                        println!("{agent:<14} {binary}   ({note})");
                    }
                    None => {
                        let markers = row["markers"].as_array();
                        if markers.is_some_and(|markers| !markers.is_empty()) {
                            println!(
                                "{agent:<14} markers only: {}",
                                markers
                                    .unwrap()
                                    .iter()
                                    .filter_map(|m| m.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            );
                        } else {
                            println!("{agent:<14} not detected");
                        }
                    }
                }
            }
            for row in &unresolvable {
                println!(
                    "{}: declared program \"{}\" does not resolve on this machine",
                    row["agent"].as_str().unwrap(),
                    row["program"].as_str().unwrap()
                );
            }
        }
        Some("show") => {
            let (kind, id) = (args.get(1), args.get(2));
            let (kind, id) = match (kind, id) {
                (Some(k), Some(i)) => (k.as_str(), i.as_str()),
                _ => usage(),
            };
            let doc = open_store()?.load()?;
            let value = match kind {
                "agent" => doc.agents.get(id).map(|v| serde_json::to_value(v).unwrap()),
                "profile" => doc
                    .profiles
                    .get(id)
                    .map(|v| serde_json::to_value(v).unwrap()),
                "binding" => doc
                    .bindings
                    .get(id)
                    .map(|v| serde_json::to_value(v).unwrap()),
                _ => usage(),
            };
            let value = value.ok_or_else(|| Error(format!("{kind} not found: {id}")))?;
            println!("{}", serde_json::to_string_pretty(&value).unwrap());
        }
        Some("set") => {
            let file = flag(&args, "--file").ok_or_else(|| Error("missing --file".into()))?;
            let pos = positionals(&args, &["--file"]);
            let (kind, id) = match (pos.get(1), pos.get(2)) {
                (Some(k), Some(i)) => (k.clone(), i.clone()),
                _ => usage(),
            };
            let text =
                std::fs::read_to_string(&file).map_err(|e| Error(format!("read {file}: {e}")))?;
            let store = open_store()?;
            let mut doc = store.load()?;
            let saved = match kind.as_str() {
                "agent" => {
                    let mut entry: awp::AgentEntry =
                        serde_json::from_str(&text).map_err(|e| Error(e.to_string()))?;
                    let canonical = virtual_agent::naming::canonical_agent_id(&id);
                    if canonical != id && doc.agents.contains_key(&canonical) {
                        return Err(Error(format!(
                            "agent {canonical} already exists; edit it instead of rewriting {id} onto it"
                        )));
                    }
                    // A fragment that re-materializes the entry from card
                    // data alone must not silently revoke the host
                    // declarations the replaced entry carried — under
                    // either spelling when the id folds to canonical.
                    let prior = doc
                        .agents
                        .get(&canonical)
                        .or_else(|| doc.agents.get(&id))
                        .cloned();
                    if canonical != id {
                        doc.agents.remove(&id);
                        virtual_agent::naming::remap_agent_refs(&mut doc, &id, &canonical);
                    }
                    entry.spec.id = canonical.clone();
                    for alternate in &mut entry.alternates {
                        alternate.id = canonical.clone();
                    }
                    if let Some(prior) = &prior {
                        entry.carry_host_declarations_from(prior);
                    }
                    doc.agents.insert(canonical.clone(), entry);
                    virtual_agent::verify::check_set(&doc, "agent", &canonical)?;
                    canonical
                }
                "profile" => {
                    let mut patch: ProfilePatch =
                        serde_json::from_str(&text).map_err(|e| Error(e.to_string()))?;
                    // A profile written against the legacy agent spelling is
                    // admitted against the canonical agent when it exists;
                    // the verifier still names a genuinely missing agent.
                    if let Some(agent) = &patch.agent {
                        let canonical_agent = virtual_agent::naming::canonical_agent_id(agent);
                        if doc.agents.contains_key(&canonical_agent) {
                            patch.agent = Some(canonical_agent);
                        }
                    }
                    let canonical = virtual_agent::naming::canonical_profile_id(&doc, &patch);
                    virtual_agent::naming::admit_profile_id(&doc, &canonical, Some(&id))?;
                    if canonical != id {
                        doc.profiles.remove(&id);
                        virtual_agent::naming::remap_profile_refs(&mut doc, &id, &canonical);
                    }
                    doc.profiles.insert(canonical.clone(), patch);
                    virtual_agent::verify::check_set(&doc, "profile", &canonical)?;
                    canonical
                }
                "binding" => {
                    doc.bindings.insert(
                        id.clone(),
                        serde_json::from_str(&text).map_err(|e| Error(e.to_string()))?,
                    );
                    virtual_agent::verify::check_set(&doc, "binding", &id)?;
                    id.clone()
                }
                _ => usage(),
            };
            store.save(&doc, "set")?;
            if saved == id {
                println!("{kind} {id} saved");
            } else {
                println!("{kind} {id} saved as {saved}");
            }
        }
        Some("migrate") => match args.get(1).map(String::as_str) {
            Some("naming") => {
                let store = open_store()?;
                let mut doc = store.load()?;
                let report = virtual_agent::naming::migrate(&mut doc)?;
                let changed = report.agents + report.profiles + report.bindings;
                if changed == 0 && report.merged.is_empty() {
                    println!("registry naming is already canonical");
                } else {
                    for id in doc.profiles.keys().cloned().collect::<Vec<_>>() {
                        virtual_agent::verify::check_set(&doc, "profile", &id)?;
                    }
                    for id in doc.bindings.keys().cloned().collect::<Vec<_>>() {
                        virtual_agent::verify::check_set(&doc, "binding", &id)?;
                    }
                    store.save(&doc, "migrate naming")?;
                    println!(
                        "migrated agents={} profiles={} bindings={} merged={}",
                        report.agents,
                        report.profiles,
                        report.bindings,
                        if report.merged.is_empty() {
                            "-".to_string()
                        } else {
                            report.merged.join(",")
                        }
                    );
                }
            }
            _ => usage(),
        },
        Some("profile") => match args.get(1).map(String::as_str) {
            Some("add") => add_profile(&root, &args)?,
            _ => usage(),
        },
        Some("rm") => {
            let (kind, id) = (args.get(1).cloned(), args.get(2).cloned());
            let (kind, id) = match (kind, id) {
                (Some(k), Some(i)) => (k, i),
                _ => usage(),
            };
            let store = open_store()?;
            let mut doc = store.load()?;
            let removed = match kind.as_str() {
                "agent" => {
                    if let Some(profile) = doc
                        .profiles
                        .iter()
                        .find(|(_, profile)| profile.agent.as_deref() == Some(id.as_str()))
                        .map(|(profile_id, _)| profile_id.clone())
                    {
                        return Err(Error(format!(
                            "agent {id} is still referenced by profile {profile}; retarget or remove the profile first"
                        )));
                    }
                    doc.agents.remove(&id).is_some()
                }
                "profile" => {
                    if let Some(binding) = doc
                        .bindings
                        .iter()
                        .find(|(_, binding)| {
                            virtual_agent::naming::binding_profiles(binding)
                                .iter()
                                .any(|profile| profile == &id)
                        })
                        .map(|(binding_id, _)| binding_id.clone())
                    {
                        return Err(Error(format!(
                            "profile {id} is still referenced by binding {binding}; retarget or remove the binding first"
                        )));
                    }
                    doc.profiles.remove(&id).is_some()
                }
                "binding" => doc.bindings.remove(&id).is_some(),
                _ => usage(),
            };
            if !removed {
                return Err(Error(format!("{kind} not found: {id}")));
            }
            store.save(&doc, "rm")?;
            println!("{kind} {id} removed");
        }
        Some("edit") => {
            let store = open_store()?;
            let before = std::fs::read(store.registry_path()).ok();
            let editor = std::env::var("EDITOR").unwrap_or_else(|_| "vi".into());
            let status = std::process::Command::new(editor)
                .arg(store.registry_path())
                .status()
                .map_err(|e| Error(e.to_string()))?;
            if !status.success() {
                return Err(Error("editor exited non-zero".into()));
            }
            // The editor bypassed save(); if bytes changed, archive the
            // state it replaced so the custody chain stays complete.
            if std::fs::read(store.registry_path()).ok() != before {
                if let Some(old) = before {
                    store.record_snapshot(&old, "edit")?;
                }
            }
            // Saving is only acknowledged if the document still validates;
            // a valid edit is then sealed so it is the trusted state. The
            // raw bytes are checked rather than load() — load would see the
            // unsanctioned bytes as a seal violation and roll them back.
            let text =
                std::fs::read_to_string(store.registry_path()).map_err(|e| Error(e.to_string()))?;
            let doc: RegistryDocument = serde_json::from_str(&text)
                .map_err(|e| Error(format!("edited document corrupt: {e}")))?;
            awp::Registry::from_document(doc).map_err(|e| {
                Error(format!(
                    "edited document invalid, kept on disk for repair: {e}"
                ))
            })?;
            store.seal("edit")?;
            println!("registry valid");
        }
        Some("export") => {
            let positional = args.get(1).filter(|a| !a.starts_with('-'));
            let store = open_store()?;
            let doc = match positional {
                Some(id) => store.export_profile(id)?,
                None => store.load()?,
            };
            let text = serde_json::to_string_pretty(&doc).map_err(|e| Error(e.to_string()))?;
            match flag(&args, "--out") {
                Some(path) => {
                    std::fs::write(&path, text).map_err(|e| Error(e.to_string()))?;
                    println!("exported to {path}");
                }
                None => println!("{text}"),
            }
        }
        Some("import") => {
            let file = args.get(1).ok_or_else(|| Error("missing file".into()))?;
            let text =
                std::fs::read_to_string(file).map_err(|e| Error(format!("read {file}: {e}")))?;
            let doc: RegistryDocument =
                serde_json::from_str(&text).map_err(|e| Error(format!("invalid document: {e}")))?;
            let force = args.iter().any(|a| a == "--force");
            let report = open_store()?.merge(doc, force)?;
            println!(
                "imported={} overwritten={} skipped={}",
                report.inserted.len(),
                report.overwritten.len(),
                report.skipped.len()
            );
            if !report.skipped.is_empty() {
                println!("skipped existing ids: {}", report.skipped.join(", "));
            }
        }
        Some("snapshots") => {
            let store = open_store()?;
            let commits = store.commits()?;
            for s in store.snapshots()? {
                let c = commits.iter().find(|c| c.name == s.name);
                let (op, hash) = c
                    .map(|c| (c.op.as_str(), c.hash.as_str()))
                    .unwrap_or(("?", ""));
                println!(
                    "{}  {:<8} {}  agents={} profiles={} bindings={}",
                    s.name, op, hash, s.agents, s.profiles, s.bindings
                );
            }
        }
        Some("restore") => {
            let name = args
                .get(1)
                .ok_or_else(|| Error("missing snapshot name".into()))?;
            open_store()?.restore(name)?;
            println!("restored {name}");
        }
        Some("revert") => {
            open_store()?.revert()?;
            println!("reverted to previous snapshot");
        }
        Some("seal") => {
            // Bless the live file as the trusted baseline: validates,
            // then records the seal the integrity check compares against.
            open_store()?.seal("seal")?;
            println!("registry sealed");
        }
        Some("check") => {
            // Reconcile live bindings against the declared chain table in
            // `baseline.json` (registry-root). `bindings` entries compare
            // against this store; each entry under `external_registries`
            // compares against the JSON binding document at that path
            // (leading `~/` expands against `$HOME`). Any drift prints the
            // diff and the command exits non-zero.
            let store = open_store()?;
            let doc = store.load()?;
            let baseline_path = store.root().join("baseline.json");
            let text = std::fs::read_to_string(&baseline_path).map_err(|e| {
                Error(format!(
                    "read {}: {e} — write the declared chains there first",
                    baseline_path.display()
                ))
            })?;
            let baseline: serde_json::Value =
                serde_json::from_str(&text).map_err(|e| Error(format!("baseline corrupt: {e}")))?;
            let mut drift = false;
            let mut diff = |id: &str, want: &serde_json::Value, got: Vec<String>| {
                let want: Vec<String> = want
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if got == want {
                    println!("{id}: match");
                } else {
                    drift = true;
                    println!("{id}: DRIFT\n  want: {want:?}\n  got:  {got:?}");
                }
            };
            if let Some(bs) = baseline["bindings"].as_object() {
                for (id, want) in bs {
                    let got = doc
                        .bindings
                        .get(id)
                        .map(virtual_agent::naming::binding_profiles)
                        .unwrap_or_default();
                    diff(id, want, got);
                }
            }
            if let Some(regs) = baseline["external_registries"].as_object() {
                #[derive(serde::Deserialize)]
                #[serde(untagged)]
                enum ForeignFallback {
                    Id(String),
                    Entry { profile: String },
                }
                #[derive(serde::Deserialize)]
                struct ForeignBinding {
                    #[serde(default)]
                    profile: Option<String>,
                    #[serde(default)]
                    fallbacks: Vec<ForeignFallback>,
                }
                impl ForeignBinding {
                    fn chain(&self) -> Vec<String> {
                        let mut out = Vec::new();
                        if let Some(p) = &self.profile {
                            out.push(p.clone());
                        }
                        for f in &self.fallbacks {
                            match f {
                                ForeignFallback::Id(s) => out.push(s.clone()),
                                ForeignFallback::Entry { profile } => out.push(profile.clone()),
                            }
                        }
                        out
                    }
                }
                #[derive(serde::Deserialize)]
                struct ForeignRegistry {
                    #[serde(default)]
                    bindings: std::collections::BTreeMap<String, ForeignBinding>,
                }
                for (raw_path, entries) in regs {
                    let Some(bs) = entries.as_object() else {
                        return Err(Error(format!(
                            "external_registries[{raw_path}] must be a binding map"
                        )));
                    };
                    let reg_path = if let Some(rel) = raw_path.strip_prefix("~/") {
                        std::env::var_os("HOME")
                            .map(std::path::PathBuf::from)
                            .filter(|home| home.is_absolute())
                            .ok_or_else(|| {
                                Error("cannot expand ~/ without an absolute HOME".into())
                            })?
                            .join(rel)
                    } else {
                        std::path::PathBuf::from(raw_path)
                    };
                    let rtext = std::fs::read_to_string(&reg_path)
                        .map_err(|e| Error(format!("read {}: {e}", reg_path.display())))?;
                    let rdoc: ForeignRegistry = serde_json::from_str(&rtext)
                        .map_err(|e| Error(format!("external registry corrupt: {e}")))?;
                    for (id, want) in bs {
                        let got = rdoc
                            .bindings
                            .get(id)
                            .map(ForeignBinding::chain)
                            .unwrap_or_default();
                        diff(id, want, got);
                    }
                }
            }
            if drift {
                std::process::exit(1);
            }
        }
        Some("serve") => {
            if let Some(other) = args.get(1) {
                return Err(Error(format!("va serve: unknown argument '{other}'")));
            }
            virtual_agent::serve::run_with_runtime(&open_store()?, runtime)?;
        }
        Some(cmd @ ("run" | "resolve")) => {
            let name = args.get(1).ok_or_else(|| Error("missing name".into()))?;
            let store = open_store()?;
            let doc = store.load()?;
            let selector = if doc.bindings.contains_key(name) && !doc.profiles.contains_key(name) {
                "--binding"
            } else {
                "--profile"
            };
            let extra: Vec<String> = args.iter().skip(2).cloned().collect();
            let status = std::process::Command::new("awp")
                .arg(cmd)
                .arg("--config")
                .arg(store.registry_path())
                .arg(selector)
                .arg(name)
                .args(&extra)
                .status()
                .map_err(|e| Error(format!("failed to launch awp: {e}")))?;
            std::process::exit(status.code().unwrap_or(1));
        }
        _ => usage(),
    }
    Ok(())
}
