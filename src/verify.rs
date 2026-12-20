//! Format verifier — parameter checks for registry writes
//! (`va set`, `va profile add`) and session admission (`va serve`).
//!
//! Every refusal names the exact parameter that fails (`command.program`,
//! `env["NAME"]`, `fallbacks[1].profile`…). Structural checks stay
//! deterministic; model references resolve through `a4aa::route`, which
//! parses the supplier's own declared surface (dsh profile routes, pi-ai
//! catalogs, dsh builtin llm plugins, codex's fetched catalog) and probes
//! the endpoint those declarations publish — reaching the supplier is
//! a4aa's layer; what a resolution outcome does to the write is the
//! admission policy here. A reference nothing can serve, or one whose
//! declared credential the endpoint rejects, is refused at write time —
//! the operator's deliberate rule that a profile must be servable before
//! it is recorded — while transport failures warn, so an offline host can
//! still edit its registry.

use crate::{Error, Result};
use awp::{AgentSpec, CommandSpec, EnvPolicy, EnvSource, EnvValue, LaneSpec, RegistryDocument};
use std::collections::BTreeMap;

/// `va set` / `va profile add` admission: verify the entity's parameter
/// surface before the write lands.
pub fn check_set(doc: &RegistryDocument, kind: &str, id: &str) -> Result<()> {
    match kind {
        "agent" => {
            let entry = doc
                .agents
                .get(id)
                .ok_or_else(|| Error::msg(format!("verify refused: agent {id} not in document")))?;
            check_spec(&doc.secrets, &format!("agent {id}"), &entry.spec)
        }
        "profile" => check_profile(doc, id),
        "binding" => {
            let binding = doc.bindings.get(id).ok_or_else(|| {
                Error::msg(format!("verify refused: binding {id} not in document"))
            })?;
            for (i, pid) in std::iter::once(binding.profile())
                .chain(binding.fallbacks().iter().map(|f| f.profile()))
                .enumerate()
            {
                check_profile(doc, pid).map_err(|e| {
                    Error::msg(format!(
                        "verify refused: binding {id} {}: {e}",
                        if i == 0 {
                            format!("profile {pid}")
                        } else {
                            format!("fallbacks[{}].profile {pid}", i - 1)
                        }
                    ))
                })?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn check_profile(doc: &RegistryDocument, profile_id: &str) -> Result<()> {
    let profile = doc.profiles.get(profile_id).ok_or_else(|| {
        Error::msg(format!(
            "verify refused: profile {profile_id} not in document"
        ))
    })?;
    let agent_id = profile.agent.as_deref().ok_or_else(|| {
        Error::msg(format!(
            "verify refused: profile {profile_id}.agent is empty"
        ))
    })?;
    let entry = doc.agents.get(agent_id).ok_or_else(|| {
        Error::msg(format!(
            "verify refused: profile {profile_id}.agent \"{agent_id}\" not in registry"
        ))
    })?;
    if let Some(env) = &profile.env {
        check_env_map(&doc.secrets, &format!("profile {profile_id}.env"), env)?;
    }
    if let Some(cwd) = &profile.cwd {
        check_dir(&format!("profile {profile_id}.cwd"), cwd)?;
    }
    // The profile's MCP servers are materialized onto this agent at resolve
    // time. Check the merged spec, not just the agent's own list: a cli
    // lane (or an rpc lane without mcpConfig) must be refused here, before
    // the combination can sit in the registry and fail at session open.
    let mut spec = entry.spec.clone();
    if let Some(servers) = &profile.mcp_servers {
        match &mut spec.lane {
            LaneSpec::Acp { mcp_servers, .. } | LaneSpec::Serve { mcp_servers } => {
                mcp_servers.extend(servers.iter().cloned());
            }
            LaneSpec::Rpc(rpc) => rpc.mcp_servers.extend(servers.iter().cloned()),
            LaneSpec::Cli(cli) => cli.mcp_servers.extend(servers.iter().cloned()),
        }
    }
    check_spec(
        &doc.secrets,
        &format!("profile {profile_id}.agent \"{agent_id}\""),
        &spec,
    )?;
    check_model(profile_id, agent_id, entry, profile)
}

/// Model reachability — the second half of "a set must be servable": a
/// declared model reference is resolved against the supplier's own
/// configuration surface, not hardcoded knowledge. `["provider","model"]`
/// tuples are resolved the way dsh resolves them (profile patch routes,
/// pi-ai's bundled catalogs, and the routes dsh's own llm plugins
/// register), then the supplier endpoint is probed. A reference nothing
/// can serve is refused at write time, naming the bad parameter, instead
/// of failing every dispatch at session open.
fn check_model(
    profile_id: &str,
    agent_id: &str,
    entry: &awp::AgentEntry,
    profile: &awp::ProfilePatch,
) -> Result<()> {
    let Some(raw) = profile.model.as_deref() else {
        return Ok(());
    };
    // a4aa provider-tuple encoding: '["<provider>","<model>"]'.
    if let Ok(serde_json::Value::Array(pair)) = serde_json::from_str::<serde_json::Value>(raw) {
        if pair.len() == 2 {
            let provider = pair[0].as_str().unwrap_or_default();
            let model = pair[1].as_str().unwrap_or_default();
            return check_dsh_route(profile_id, entry, provider, model);
        }
    }
    if agent_id.starts_with("codex") {
        return check_codex_model(profile_id, raw);
    }
    Ok(())
}

/// Which dsh lane the agent's command binds (`--profile <name>`), when
/// the spec pins one.
fn lane_hint(entry: &awp::AgentEntry) -> Option<String> {
    let args = &entry.spec.command.args;
    for i in 0..args.len().saturating_sub(1) {
        if args[i] == "--profile" {
            return Some(args[i + 1].clone());
        }
    }
    None
}

fn check_dsh_route(
    profile_id: &str,
    entry: &awp::AgentEntry,
    provider: &str,
    model: &str,
) -> Result<()> {
    // Route facts resolve through a4aa — reaching the supplier is its
    // layer; admission policy (what a resolution outcome does to the
    // write) stays here.
    let Some(route) = a4aa::route::resolve_dsh_route(provider, lane_hint(entry).as_deref()) else {
        return Err(Error::msg(format!(
            "verify refused: profile {profile_id}.model provider \"{provider}\" is not a dsh route — absent from every profile's llm-pi-ai providers, from pi-ai's bundled catalog, and from dsh's builtin llm plugins"
        )));
    };
    // Closed catalogs are enforced: a patch's inline `models:` list or a
    // bundled catalog names every servable id. A builtin route's defaults
    // are advisory — settings may extend them — so a miss only warns.
    if !route.catalog.is_empty() && !route.catalog.iter().any(|m| m == model) {
        return Err(Error::msg(format!(
            "verify refused: profile {profile_id}.model \"{model}\" is not in provider \"{provider}\"'s declared catalog"
        )));
    }
    if route.catalog.is_empty()
        && !route.default_models.is_empty()
        && !route.default_models.iter().any(|m| m == model)
    {
        eprintln!(
            "va: warning: profile {profile_id}.model \"{model}\" is outside \"{provider}\"'s default catalog (settings may extend it; unverified)"
        );
    }
    match a4aa::route::probe_route(&route) {
        a4aa::route::Probe::CredentialRejected => Err(Error::msg(format!(
            "verify refused: profile {profile_id}.model provider \"{provider}\" rejected the configured credential at {}",
            route.base_url.unwrap_or_default()
        ))),
        a4aa::route::Probe::Unreachable(e) => {
            eprintln!(
                "va: warning: profile {profile_id}.model provider \"{provider}\" endpoint {} unreachable ({e}) — servability unverified",
                route.base_url.unwrap_or_default()
            );
            Ok(())
        }
        a4aa::route::Probe::CredentialWithheld => {
            eprintln!(
                "va: warning: profile {profile_id}.model provider \"{provider}\" endpoint {} is not a credential-admitted origin — servability unverified",
                route.base_url.unwrap_or_default()
            );
            Ok(())
        }
        a4aa::route::Probe::Reachable | a4aa::route::Probe::NoEndpoint => Ok(()),
    }
}

/// Codex models resolve against the supplier-fetched catalog codex keeps
/// in `~/.codex/models_cache.json`; a missing cache warns, never blocks.
fn check_codex_model(profile_id: &str, model: &str) -> Result<()> {
    let Some(known) = a4aa::route::codex_catalog() else {
        return Ok(());
    };
    if !known.is_empty() && !known.iter().any(|k| k.eq_ignore_ascii_case(model)) {
        return Err(Error::msg(format!(
            "verify refused: profile {profile_id}.model \"{model}\" is not in codex's supplier catalog ({})",
            known.join(", ")
        )));
    }
    Ok(())
}

pub fn check_spec(
    secrets: &BTreeMap<String, Vec<awp::SecretRecipe>>,
    label: &str,
    spec: &AgentSpec,
) -> Result<()> {
    check_spec_with(secrets, label, spec, true)
}

/// Session admission (`va serve` session/open): verify a resolved spec
/// before the custody layer is allowed to spawn it. A cli lane's server list
/// is left for a4aa to refuse with its typed `agent_mcp_server_invalid`, so
/// the host sees one stable error code instead of an untyped resolve
/// failure. Every other check is identical to [`check_spec`].
pub fn check_spec_for_open(
    secrets: &BTreeMap<String, Vec<awp::SecretRecipe>>,
    label: &str,
    spec: &AgentSpec,
) -> Result<()> {
    check_spec_with(secrets, label, spec, false)
}

fn check_spec_with(
    secrets: &BTreeMap<String, Vec<awp::SecretRecipe>>,
    label: &str,
    spec: &AgentSpec,
    refuse_cli_mcp: bool,
) -> Result<()> {
    check_command(secrets, &format!("{label}.command"), &spec.command)?;
    check_lane(secrets, label, &spec.lane, refuse_cli_mcp)
}

fn check_command(
    secrets: &BTreeMap<String, Vec<awp::SecretRecipe>>,
    label: &str,
    command: &CommandSpec,
) -> Result<()> {
    check_program(&format!("{label}.program"), &command.program)?;
    for (i, arg) in command.args.iter().enumerate() {
        if arg.trim().is_empty() {
            return Err(Error::msg(format!(
                "verify refused: {label}.args[{i}] is empty"
            )));
        }
    }
    if let Some(cwd) = &command.cwd {
        check_dir(&format!("{label}.cwd"), cwd)?;
    }
    match &command.env {
        EnvPolicy::InheritAll { set } => {
            check_env_map(secrets, &format!("{label}.env"), set)?;
        }
        EnvPolicy::Sanitized { inherit, set } => {
            for name in inherit {
                check_env_name(&format!("{label}.env.inherit"), name)?;
            }
            check_env_map(secrets, &format!("{label}.env"), set)?;
        }
    }
    Ok(())
}

/// A program parameter is correct when it resolves to an executable file:
/// explicit paths must exist with the execute bit; bare names must be
/// found on PATH. Binary health, boot time and protocol behavior are
/// runtime questions — not parameter format — and are out of scope.
/// The spawn-time program probe, without the refusal text: the Finder
/// report uses it to mark declared agents that cannot resolve on this
/// machine.
pub fn program_resolves(program: &str) -> bool {
    check_program("program", program).is_ok()
}

fn check_program(label: &str, program: &str) -> Result<()> {
    if program.trim().is_empty() {
        return Err(Error::msg(format!("verify refused: {label} is empty")));
    }
    if program.contains('/') || program.contains('\\') {
        if is_executable(std::path::Path::new(program)) {
            return Ok(());
        }
        return Err(Error::msg(format!(
            "verify refused: {label} \"{program}\" does not exist or is not executable"
        )));
    }
    let Some(path) = std::env::var_os("PATH") else {
        return Err(Error::msg(format!(
            "verify refused: {label} \"{program}\" cannot resolve — PATH is unset"
        )));
    };
    for dir in std::env::split_paths(&path) {
        if is_executable(&dir.join(program)) {
            return Ok(());
        }
    }
    Err(Error::msg(format!(
        "verify refused: {label} \"{program}\" not found on PATH"
    )))
}

fn is_executable(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn check_dir(label: &str, path: &std::path::Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    Err(Error::msg(format!(
        "verify refused: {label} \"{}\" is not an existing directory",
        path.display()
    )))
}

fn check_env_name(label: &str, name: &str) -> Result<()> {
    if name.is_empty() || name.contains('=') {
        return Err(Error::msg(format!(
            "verify refused: {label} entry \"{name}\" is not a valid variable name"
        )));
    }
    Ok(())
}

/// `command.env` and `profile.env` entries are optional references: the serve
/// boundary resolves what it can and drops an unresolved host variable or
/// secret before the spec crosses the wire. Admission therefore rejects only
/// malformed names and unregistered secret recipes; a missing host variable
/// must not keep a profile from being saved for a machine or session that
/// provides it later.
fn check_env_map(
    secrets: &BTreeMap<String, Vec<awp::SecretRecipe>>,
    label: &str,
    map: &BTreeMap<String, EnvValue>,
) -> Result<()> {
    for (name, value) in map {
        check_env_name(&format!("{label}[\"{name}\"]"), name)?;
        let EnvValue::Source(source) = value else {
            continue;
        };
        match source {
            EnvSource::HostEnv { .. } => {}
            EnvSource::Secret { secret } => {
                if !secrets.contains_key(secret) {
                    return Err(Error::msg(format!(
                        "verify refused: {label}[\"{name}\"] requires secret recipe \"{secret}\", which is not registered"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// A `lane.authKey` is the credential that makes the session usable, so it
/// stays fail-closed. A host reference is admitted only when the host already
/// provides it or when a registered secret recipe of the same name resolves
/// to a value — the exact resolution serve performs before spawn. A secret
/// reference must name a registered recipe.
fn check_auth_key(
    secrets: &BTreeMap<String, Vec<awp::SecretRecipe>>,
    label: &str,
    source: &EnvSource,
) -> Result<()> {
    check_env_name(&format!("{label}[\"authKey\"]"), "authKey")?;
    match source {
        EnvSource::HostEnv { host_env } => {
            if std::env::var_os(host_env).is_some()
                || secrets
                    .get(host_env)
                    .is_some_and(|recipes| awp::resolve_secret(recipes).is_some())
            {
                return Ok(());
            }
            Err(Error::msg(format!(
                "verify refused: {label}[\"authKey\"] requires host env \"{host_env}\", which is not set and has no resolvable secret recipe"
            )))
        }
        EnvSource::Secret { secret } => {
            if secrets.contains_key(secret) {
                return Ok(());
            }
            Err(Error::msg(format!(
                "verify refused: {label}[\"authKey\"] requires secret recipe \"{secret}\", which is not registered"
            )))
        }
    }
}

fn check_lane(
    secrets: &BTreeMap<String, Vec<awp::SecretRecipe>>,
    label: &str,
    lane: &LaneSpec,
    refuse_cli_mcp: bool,
) -> Result<()> {
    match lane {
        LaneSpec::Acp {
            mcp_servers,
            auth_key,
            ..
        } => {
            check_mcp_servers(&format!("{label}.lane.mcpServers"), mcp_servers)?;
            if let Some(source) = auth_key {
                check_auth_key(secrets, &format!("{label}.lane"), source)?;
            }
        }
        LaneSpec::Serve { mcp_servers } => {
            check_mcp_servers(&format!("{label}.lane.mcpServers"), mcp_servers)?;
        }
        LaneSpec::Rpc(rpc) => {
            if !rpc.mcp_servers.is_empty() {
                let config = rpc.mcp_config.as_ref().ok_or_else(|| {
                    Error::msg(format!(
                        "verify refused: {label}.lane.mcpServers is non-empty but the lane declares no mcpConfig registration surface"
                    ))
                })?;
                if config.flag.trim().is_empty() || config.root.trim().is_empty() {
                    return Err(Error::msg(format!(
                        "verify refused: {label}.lane.mcpConfig needs a non-empty flag and root"
                    )));
                }
                if let Some(approval) = &config.tools_approval {
                    if approval.key.trim().is_empty() || approval.value.trim().is_empty() {
                        return Err(Error::msg(format!(
                            "verify refused: {label}.lane.mcpConfig.toolsApproval needs a non-empty key and value"
                        )));
                    }
                    if config.tools_approval_servers.is_empty() {
                        return Err(Error::msg(format!(
                            "verify refused: {label}.lane.mcpConfig.toolsApproval needs an explicit toolsApprovalServers list; approval is never card-wide"
                        )));
                    }
                    for name in &config.tools_approval_servers {
                        if name.is_empty()
                            || !name
                                .chars()
                                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
                        {
                            return Err(Error::msg(format!(
                                "verify refused: {label}.lane.mcpConfig.toolsApprovalServers entries must use ASCII letters, digits, `_` or `-`"
                            )));
                        }
                    }
                } else if !config.tools_approval_servers.is_empty() {
                    return Err(Error::msg(format!(
                        "verify refused: {label}.lane.mcpConfig.toolsApprovalServers needs a toolsApproval key/value"
                    )));
                }
                check_rpc_mcp_servers(&format!("{label}.lane.mcpServers"), &rpc.mcp_servers)?;
            }
            if rpc.prompt.method.trim().is_empty() {
                return Err(Error::msg(format!(
                    "verify refused: {label}.lane.prompt.method is empty"
                )));
            }
            for (field, call) in [
                ("initialize", rpc.initialize.as_ref()),
                ("sessionOpen", rpc.session_open.as_ref()),
                ("sessionResume", rpc.session_resume.as_ref()),
                ("cancel", rpc.cancel.as_ref()),
            ] {
                if let Some(call) = call {
                    if call.method.trim().is_empty() {
                        return Err(Error::msg(format!(
                            "verify refused: {label}.lane.{field}.method is empty"
                        )));
                    }
                }
            }
        }
        LaneSpec::Cli(cli) => {
            if refuse_cli_mcp && !cli.mcp_servers.is_empty() {
                return Err(Error::msg(format!(
                    "verify refused: {label}.lane.mcpServers is non-empty but the cli lane declares no MCP registration surface"
                )));
            }
            for (field, args) in [
                ("args", &cli.args),
                ("resumeArgs", &cli.resume_args),
                ("resumeSpawnArgs", &cli.resume_spawn_args),
            ] {
                for (i, arg) in args.iter().enumerate() {
                    if arg.trim().is_empty() {
                        return Err(Error::msg(format!(
                            "verify refused: {label}.lane.{field}[{i}] is empty"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn check_mcp_servers(label: &str, servers: &[serde_json::Value]) -> Result<()> {
    for (i, server) in servers.iter().enumerate() {
        let item = format!("{label}[{i}]");
        let Some(obj) = server.as_object() else {
            return Err(Error::msg(format!(
                "verify refused: {item} is not an object"
            )));
        };
        match obj.get("command").and_then(|v| v.as_str()) {
            Some(command) => check_program(&format!("{item}.command"), command)?,
            None if obj.contains_key("url") => {}
            None => {
                return Err(Error::msg(format!(
                    "verify refused: {item} has neither \"command\" nor \"url\""
                )));
            }
        }
    }
    Ok(())
}

/// The RPC lane installs stdio MCP servers only. Refuse a remote or
/// malformed entry before the adapter is spawned; a4aa enforces the same
/// shape again at admission.
fn check_rpc_mcp_servers(label: &str, servers: &[serde_json::Value]) -> Result<()> {
    let mut names = std::collections::BTreeSet::new();
    for (i, server) in servers.iter().enumerate() {
        let item = format!("{label}[{i}]");
        let Some(obj) = server.as_object() else {
            return Err(Error::msg(format!(
                "verify refused: {item} is not an object"
            )));
        };
        for key in obj.keys() {
            if !matches!(key.as_str(), "name" | "command" | "args" | "env") {
                return Err(Error::msg(format!(
                    "verify refused: {item} has unsupported field {key:?}"
                )));
            }
        }
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|name| {
                !name.is_empty()
                    && name
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
            })
            .ok_or_else(|| {
                Error::msg(format!(
                    "verify refused: {item}.name must be non-empty ASCII letters, digits, `_` or `-`"
                ))
            })?;
        if !names.insert(name.to_owned()) {
            return Err(Error::msg(format!(
                "verify refused: {label} declares MCP server {name:?} more than once"
            )));
        }
        let command = obj
            .get("command")
            .and_then(|v| v.as_str())
            .filter(|command| !command.trim().is_empty())
            .ok_or_else(|| {
                Error::msg(format!(
                    "verify refused: {item}.command is required for an rpc lane"
                ))
            })?;
        check_program(&format!("{item}.command"), command)?;
        if let Some(args) = obj.get("args") {
            let Some(args) = args.as_array() else {
                return Err(Error::msg(format!(
                    "verify refused: {item}.args must be an array of strings"
                )));
            };
            if args.iter().any(|arg| arg.as_str().is_none()) {
                return Err(Error::msg(format!(
                    "verify refused: {item}.args must be an array of strings"
                )));
            }
        }
        if let Some(env) = obj.get("env") {
            match env {
                serde_json::Value::Array(entries) => {
                    for entry in entries {
                        let Some(entry) = entry.as_object() else {
                            return Err(Error::msg(format!(
                                "verify refused: {item}.env entries must be objects"
                            )));
                        };
                        if entry.get("name").and_then(|v| v.as_str()).is_none()
                            || entry.get("value").and_then(|v| v.as_str()).is_none()
                        {
                            return Err(Error::msg(format!(
                                "verify refused: {item}.env entries need string name and value"
                            )));
                        }
                    }
                }
                serde_json::Value::Object(entries) => {
                    if entries.values().any(|value| value.as_str().is_none()) {
                        return Err(Error::msg(format!(
                            "verify refused: {item}.env values must be strings"
                        )));
                    }
                }
                _ => {
                    return Err(Error::msg(format!(
                        "verify refused: {item}.env must be an array or object"
                    )));
                }
            }
        }
    }
    Ok(())
}
