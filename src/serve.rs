//! `va serve` — the Virtual-Agent session facade.
//!
//! A JSON-RPC 2.0 NDJSON service over stdio, wire-compatible with
//! `a4aa.v1`: hosts keep one `va serve` child per process and speak the
//! same session/open|prompt|cancel|close protocol they would to
//! `a4aa serve` — except session/open names a registry *selector*
//! (`profile` or `binding`, plus an optional `patch` merged into that
//! profile) instead of carrying a raw AgentSpec. Virtual-Agent resolves
//! the selector through awp against the custody store, pins the resolved
//! spec's content hash into the response (`custody`), and relays
//! everything else verbatim — events, permission requests and
//! cancellation flow through untouched, so uncertain-effect and
//! fail-closed semantics survive the extra hop intact.
//!
//! For agents without a streaming lane the facade is also where a
//! run-to-completion execution can be expressed as a streaming session;
//! synthesis arrives with the executor lane — the relay does not
//! fabricate traffic it cannot substantiate.
//!
//! A binding selector with a fallback chain turns session/open into a
//! failover relay: candidates are tried in order and a failed open hands
//! off to the next candidate before the host sees an answer. Downstream
//! attempts carry relay-minted ids so a retried open never surfaces as a
//! duplicate response; the single visible answer pins the custody of the
//! candidate that actually serves.
//!
//! Failover continues past establishment: a turn failure marked
//! `retryable` with a certain non-effect replays the prompt onto the
//! next candidate. Failures whose effect is *uncertain* — the request
//! may already have executed — stay fail-closed by default so a replay
//! cannot double-bill or duplicate work. A host running an idempotent,
//! read-only workload (for example a publication audit whose verdict is
//! sealed and deduplicated downstream) declares `replayUncertain` on
//! session/open; the flag rides the session across every failover hop
//! and lets an uncertain mid-run death — agent exit, transport loss —
//! hand the prompt to the next candidate instead of dying. The flag is
//! relay-local metadata and never reaches the downstream spec.
//!
//! A failover never strands what it leaves behind: the superseded
//! downstream session is closed best-effort once a candidate answers,
//! and retired ids keep a bounded relabel alias so late events still
//! land under the id the host knows.
//!
//! Resumable sessions are *addressed*, not tokenized: an open result
//! pins `sessionAddress` — `{agent, session}`, the owning agent's id
//! plus the session's native id inside that agent's own store — and a
//! host resumes by handing that same address back as `resume`. The
//! address is owner-scoped end to end: only candidates of the minting
//! agent ever receive it, so a foreign `session/open` can never refuse
//! on someone else's session id. A same-agent mid-run failover
//! re-attaches the superseded session's own native id; a foreign
//! candidate opens fresh and the verbatim prompt replay carries the
//! work. A stale-address refusal downgrades the candidate that holds
//! it to a fresh open once before the chain advances.

use crate::{fnv1a_hex, Error, Result, Store};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Trusted launch settings supplied by the host, never by a session request.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    pub adapter_program: Option<std::path::PathBuf>,
}

/// The custody record pinned onto a session/open result: which selector
/// produced the spec and what content the session actually runs.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Custody {
    pub selector: String,
    /// The profile that materialized the serving spec. For a binding
    /// that failed over this names the candidate that answered, not the
    /// declared primary.
    pub profile: String,
    #[serde(rename = "specHash")]
    pub spec_hash: String,
    #[serde(rename = "registryHash")]
    pub registry_hash: String,
    /// The relay build that resolved and served this session — run
    /// records pin it so a failure can always be read against the exact
    /// relay code that produced it.
    #[serde(rename = "vaVersion")]
    pub va_version: &'static str,
}

/// One resolved session/open candidate: the a4aa-shaped open params for
/// one profile in the selector's chain, plus the custody record the
/// session carries when this candidate ends up serving it.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// The profile's backing agent id — the owner scope a session
    /// address may be handed to. A resume binding only ever reaches a
    /// candidate of the agent that minted it.
    pub agent: String,
    pub params: Value,
    pub custody: Custody,
}

/// A resumable session is addressed, not tokenized: the agent that owns
/// the local conversation store plus the session's native id inside it.
/// An `{agent, session}` object names the owner explicitly; a bare
/// string is a legacy id whose owner is unknown — it attaches to the
/// first servable candidate only, never broadcast.
enum SessionAddress {
    None,
    Bare(String),
    Owned { agent: String, session: String },
}

fn session_address(params: &Map<String, Value>) -> SessionAddress {
    match params.get("resume") {
        Some(Value::Object(address)) => {
            let agent = address
                .get("agent")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let session = address
                .get("session")
                .or_else(|| address.get("id"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if agent.is_empty() || session.is_empty() {
                SessionAddress::None
            } else {
                SessionAddress::Owned {
                    agent: agent.to_string(),
                    session: session.to_string(),
                }
            }
        }
        Some(Value::String(id)) if !id.is_empty() => SessionAddress::Bare(id.clone()),
        _ => SessionAddress::None,
    }
}

/// The session/open `resume` value this candidate may receive. An owned
/// address reaches only candidates of the owning agent — every other
/// agent opens fresh, because a foreign session id is guaranteed refuse
/// in its store. A bare id's owner is unknown, so it attaches only to
/// the first servable candidate; a stale refusal downgrades that same
/// candidate to a fresh open instead of propagating the bad address
/// down the chain.
fn candidate_resume(
    address: &SessionAddress,
    candidate_agent: &str,
    first_servable: bool,
) -> Option<String> {
    match address {
        SessionAddress::Owned { agent, session } if agent == candidate_agent => {
            Some(session.clone())
        }
        SessionAddress::Bare(id) if first_servable => Some(id.clone()),
        _ => None,
    }
}

/// Whether a failed session/open names a stale or unsupported resume
/// binding — the remedy is the same candidate opened fresh, not the next
/// candidate carrying the same dead address.
fn stale_session_refusal(error: &Value) -> bool {
    matches!(
        error["data"]["code"].as_str(),
        Some("agent_session_not_found" | "agent_session_resume_unsupported")
    )
}

/// One chain attempt on the hop ledger: the candidate profile and the
/// typed failure it answered with, when the refusal carried one.
fn hop_record(custody: &Custody, error: &Value) -> Value {
    serde_json::json!({
        "profile": custody.profile,
        "stage": error["data"]["stage"].as_str().unwrap_or("session/open"),
        "code": error["data"]["code"].as_str().unwrap_or("untyped"),
    })
}

/// Annotate a terminal chain failure with the attempts count and the
/// per-hop ledger: every candidate tried, in order, with the typed
/// refusal it returned. The ledger records codes only — a candidate's
/// `session/open` refusal never impersonates the failure it is attached
/// to. An empty ledger leaves the error untouched: a chain that never
/// walked past its first refusal is not a chain, and its error passes
/// through as the downstream answered it.
fn annotate_chain_failure(error: &mut Value, attempts: u32, hops: &[Value]) {
    if hops.is_empty() {
        return;
    }
    if let Some(data) = error
        .as_object_mut()
        .map(|e| e.entry("data").or_insert_with(|| serde_json::json!({})))
        .and_then(Value::as_object_mut)
    {
        data.insert("attempts".into(), attempts.into());
        data.insert("hops".into(), hops.to_vec().into());
    }
}

/// Clone a candidate's open params with its resume binding removed —
/// the fresh-open downgrade for a stale session address.
fn params_without_resume(params: &Value) -> Value {
    let mut params = params.clone();
    if let Some(obj) = params.as_object_mut() {
        obj.remove("resume");
    }
    params
}

/// The open params a mid-run failover hands to the next candidate: the
/// declared params minus whatever resume binding the original request
/// carried, plus the superseded session's own address when — and only
/// when — the next candidate belongs to the agent that owns that
/// session's store. A same-agent failover continues the conversation
/// natively; a foreign one gets a fresh open and the verbatim prompt
/// replay carries the work.
fn failover_params(next: &Candidate, superseded_agent: &str, superseded_native: &str) -> Value {
    let mut params = params_without_resume(&next.params);
    if next.agent == superseded_agent && !superseded_native.is_empty() {
        if let Some(obj) = params.as_object_mut() {
            obj.insert(
                "resume".into(),
                Value::String(superseded_native.to_string()),
            );
        }
    }
    params
}

/// Selector targeting either a role binding (with availability & fallback chain)
/// or a single named profile inside the sealed Virtual-Agent registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selector<'a> {
    Binding(&'a str),
    Profile(&'a str),
}

/// One in-process candidate resolved from the sealed Virtual-Agent registry,
/// preserving the full `awp::VirtualAgent` runtime (instruction composition,
/// model windows, retry policy, secret resolver) alongside its custody pin.
pub struct ResolvedCandidate {
    pub agent: awp::VirtualAgent,
    pub custody: Custody,
}

/// Resolve `selector` in-process against `store` at the current instant.
pub fn resolve_virtual_chain<F>(
    store: &Store,
    selector: Selector<'_>,
    patch: Option<&awp::ProfilePatch>,
    cooldowns: Option<&awp::CooldownBook>,
    resolve_program: F,
) -> Result<Vec<ResolvedCandidate>>
where
    F: Fn(&str, &awp::Profile) -> Option<std::path::PathBuf>,
{
    resolve_virtual_chain_at(
        store,
        selector,
        patch,
        cooldowns,
        &awp::jiff::Timestamp::now(),
        resolve_program,
    )
}

/// Resolve `selector` in-process against `store` at `now`:
/// - verifies the registry and baseline seals before resolving the snapshot,
/// - filters `availability` (`notBefore` / `notAfter`) and `cooldowns`,
/// - applies optional per-request `patch` overlay without mutating disk,
/// - stamps any host-discovered executable (`resolve_program`, e.g. app-bundle
///   `RuntimeSource`) onto all lane specs before running `check_spec_for_open`,
/// - pins deterministic `Custody` (`selector`, `profile`, declared `specHash`,
///   `registryHash`, `vaVersion`).
pub fn resolve_virtual_chain_at<F>(
    store: &Store,
    selector: Selector<'_>,
    patch: Option<&awp::ProfilePatch>,
    cooldowns: Option<&awp::CooldownBook>,
    now: &awp::jiff::Timestamp,
    resolve_program: F,
) -> Result<Vec<ResolvedCandidate>>
where
    F: Fn(&str, &awp::Profile) -> Option<std::path::PathBuf>,
{
    let (kind, label) = match selector {
        Selector::Binding(id) => ("binding", id),
        Selector::Profile(id) => ("profile", id),
    };
    let (mut doc, registry_hash) = store.load_snapshot()?;
    let profile_ids: Vec<String> = match selector {
        Selector::Binding(id) => {
            let binding = doc
                .bindings
                .get(id)
                .ok_or_else(|| Error::msg(format!("binding not found: {id}")))?;
            std::iter::once(binding.profile().to_string())
                .chain(binding.fallbacks().iter().map(|f| f.profile().to_string()))
                .collect()
        }
        Selector::Profile(id) => vec![id.to_string()],
    };
    if !doc.profiles.contains_key(&profile_ids[0]) {
        return Err(Error::msg(format!("profile not found: {}", profile_ids[0])));
    }
    if let Some(overlay) = patch {
        let overlay_val = serde_json::to_value(overlay).map_err(|e| Error::msg(e.to_string()))?;
        if let Some(overlay_map) = overlay_val.as_object() {
            for profile_id in &profile_ids {
                let Some(entry) = doc.profiles.get_mut(profile_id) else {
                    continue;
                };
                let mut base =
                    serde_json::to_value(&*entry).map_err(|e| Error::msg(e.to_string()))?;
                if let Some(base_map) = base.as_object_mut() {
                    for (k, v) in overlay_map {
                        if !v.is_null() {
                            base_map.insert(k.clone(), v.clone());
                        }
                    }
                }
                *entry = serde_json::from_value(base).map_err(|e| Error::msg(e.to_string()))?;
            }
        }
    }
    let secrets = doc.secrets.clone();
    let registry = awp::Registry::from_document(doc)
        .map_err(|e| Error::msg(format!("invalid registry: {e}")))?;
    let agents: Vec<awp::VirtualAgent> = match selector {
        Selector::Binding(id) => {
            let chain = match cooldowns {
                Some(book) => book.resolve_chain_at(&registry, id, now),
                None => registry.resolve_chain_at(id, now),
            }
            .map_err(|e| Error::msg(format!("resolve {kind} {label}: {e}")))?;
            if chain.is_empty() {
                return Err(Error::msg(format!(
                    "resolve {kind} {label}: no candidate available now"
                )));
            }
            chain
        }
        Selector::Profile(id) => {
            if cooldowns.is_some_and(|book| book.cooling(id, now)) {
                return Err(Error::msg(format!(
                    "resolve {kind} {label}: profile is in refusal cooldown"
                )));
            }
            vec![registry
                .resolve(id)
                .map_err(|e| Error::msg(format!("resolve {kind} {label}: {e}")))?]
        }
    };
    let mut resolved = Vec::with_capacity(agents.len());
    let mut refused = Vec::new();
    for agent in agents {
        let declared_spec =
            serde_json::to_value(agent.spec()).map_err(|e| Error::msg(e.to_string()))?;
        let spec_hash = fnv1a_hex(declared_spec.to_string().as_bytes());
        let profile_id = agent.profile().id.clone();
        let agent = match resolve_program(&agent.profile().agent, agent.profile()) {
            Some(path) => agent.with_program(path.to_string_lossy().into_owned()),
            None => agent,
        };
        let mut lane_errors = Vec::new();
        let Some(admitted) = agent.retain_lanes(|lane_spec| {
            if lane_cannot_register_mcp(lane_spec) {
                lane_errors.push(format!(
                    "{profile_id}: the lane cannot register the session's declared MCP servers"
                ));
                return false;
            }
            match crate::verify::check_spec_for_open(&secrets, &profile_id, lane_spec) {
                Ok(()) => true,
                Err(e) => {
                    lane_errors.push(e.to_string());
                    false
                }
            }
        }) else {
            refused.extend(lane_errors);
            continue;
        };
        let custody = Custody {
            selector: format!("{kind}:{label}"),
            profile: profile_id,
            spec_hash,
            registry_hash: registry_hash.clone(),
            va_version: env!("CARGO_PKG_VERSION"),
        };
        resolved.push(ResolvedCandidate {
            agent: admitted,
            custody,
        });
    }
    if resolved.is_empty() {
        return Err(Error::msg(format!(
            "session/open {kind}:{label}: every candidate refused — {}",
            refused.join("; ")
        )));
    }
    Ok(resolved)
}

/// Resolve the session/open selector against the custody store into its
/// ordered candidate chain. `binding` selectors expand through awp's
/// `resolve_chain` — primary first, then each fallback whose
/// availability covers now; `profile` selectors yield a single
/// candidate. `patch` fields merge into every candidate's profile entry
/// before validation — per-request profile tuning without touching the
/// stored document.
pub fn open_chain(store: &Store, params: &Map<String, Value>) -> Result<Vec<Candidate>> {
    let binding = params.get("binding").and_then(Value::as_str);
    let profile = params.get("profile").and_then(Value::as_str);
    let (selector, label) = match (binding, profile) {
        (Some(b), None) => ("binding", b),
        (None, Some(p)) => ("profile", p),
        _ => {
            return Err(Error::msg(
                "session/open needs exactly one of binding or profile",
            ))
        }
    };
    let (mut doc, registry_hash) = store.load_snapshot()?;
    let profile_ids: Vec<String> = if selector == "binding" {
        let binding = doc
            .bindings
            .get(label)
            .ok_or_else(|| Error::msg(format!("binding not found: {label}")))?;
        // Every candidate in the fallback chain takes the patch — the role
        // stays identically tuned whichever profile actually serves.
        std::iter::once(binding.profile().to_string())
            .chain(binding.fallbacks().iter().map(|f| f.profile().to_string()))
            .collect()
    } else {
        vec![label.to_string()]
    };
    if !doc.profiles.contains_key(&profile_ids[0]) {
        return Err(Error::msg(format!("profile not found: {}", profile_ids[0])));
    }
    if let Some(patch) = params.get("patch").and_then(Value::as_object) {
        for profile_id in &profile_ids {
            let Some(entry) = doc.profiles.get_mut(profile_id) else {
                continue;
            };
            let mut base = serde_json::to_value(&*entry).map_err(|e| Error::msg(e.to_string()))?;
            if let Some(base_map) = base.as_object_mut() {
                for (k, v) in patch {
                    base_map.insert(k.clone(), v.clone());
                }
            }
            *entry = serde_json::from_value(base).map_err(|e| Error::msg(e.to_string()))?;
        }
    }
    let secrets = doc.secrets.clone();
    let registry = awp::Registry::from_document(doc)
        .map_err(|e| Error::msg(format!("invalid registry: {e}")))?;
    let agents: Vec<awp::VirtualAgent> = if selector == "binding" {
        let chain = registry
            .resolve_chain(label)
            .map_err(|e| Error::msg(format!("resolve {selector} {label}: {e}")))?;
        if chain.is_empty() {
            return Err(Error::msg(format!(
                "resolve {selector} {label}: no candidate available now"
            )));
        }
        chain
    } else {
        vec![registry
            .resolve(label)
            .map_err(|e| Error::msg(format!("resolve {selector} {label}: {e}")))?]
    };
    // The primary's declared tuning identifies "restated" request
    // fields: a request value equal to the binding's own declaration
    // carries no new intent — each candidate's own declaration governs
    // that field instead. Genuine request overrides (values differing
    // from the primary's declaration) stay pinned on every candidate,
    // keeping the role identically tuned by explicit request while the
    // backing profile may differ.
    let primary = agents.first().map(|agent| agent.profile().clone());
    // A resumable session is an address ({agent, session}), not a token
    // to broadcast: only candidates owned by the address's agent ever
    // receive it; every other candidate opens fresh.
    let address = session_address(params);
    let mut bare_attached = false;
    let mut chain = Vec::with_capacity(agents.len());
    let mut refused = Vec::new();
    // Lane variants that provably cannot carry this open's declared MCP
    // servers (a cli lane has no registration surface at all). They are
    // held out of the candidate order like failed spawns: attempted
    // mid-chain, a guaranteed refusal would mask the real last failure,
    // and a mid-turn failover could strand on a lane that can never
    // answer. Only when nothing servable survives does the first such
    // candidate stand — a4aa then still answers with the stable typed
    // `agent_mcp_server_invalid` refusal the host expects.
    let mut unservable: Vec<Candidate> = Vec::new();
    for agent in agents {
        // AwP already materialized every declared lane with this profile.
        // Preserve that order before moving to the next profile: dropping
        // alternates here would discard native capabilities (such as ACP
        // MCP registration when the primary SDK has no such surface).
        for lane_spec in agent.lane_specs() {
            // A candidate whose parameters do not verify cannot serve — drop
            // it like a failed spawn and let the next candidate answer. The
            // open itself only fails when nothing survives.
            if let Err(e) =
                crate::verify::check_spec_for_open(&secrets, &agent.profile().id, lane_spec)
            {
                refused.push(e.to_string());
                continue;
            }
            let mut spec =
                serde_json::to_value(lane_spec).map_err(|e| Error::msg(e.to_string()))?;
            // Hash the declared spec, not the materialized one — secret
            // resolution must not change the custody pin when a credential
            // rotates.
            let spec_hash = fnv1a_hex(spec.to_string().as_bytes());
            resolve_spec_env(&mut spec, &secrets);
            let custody = Custody {
                selector: format!("{selector}:{label}"),
                profile: agent.profile().id.clone(),
                spec_hash,
                registry_hash: registry_hash.clone(),
                va_version: env!("CARGO_PKG_VERSION"),
            };
            let mut out = Map::new();
            out.insert("spec".into(), spec);
            for key in ["cwd", "env", "options"] {
                if let Some(v) = params.get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
            // A bare legacy id attaches only to the first servable
            // candidate; an owned address waits for its owner (or never
            // leaves, when the owner is not in this chain).
            let first_servable = !bare_attached && chain.is_empty();
            if let Some(resume) = candidate_resume(&address, &agent.profile().agent, first_servable)
            {
                out.insert("resume".into(), Value::String(resume));
            }
            let session_support = lane_spec.selector_support(a4aa::SelectorPhase::Session);
            match out.get_mut("options") {
                Some(Value::Object(options)) => merge_declared_tuning(
                    options,
                    agent.profile(),
                    primary.as_ref(),
                    &session_support,
                ),
                None => {
                    let mut options = Map::new();
                    merge_declared_tuning(
                        &mut options,
                        agent.profile(),
                        primary.as_ref(),
                        &session_support,
                    );
                    if !options.is_empty() {
                        out.insert("options".into(), Value::Object(options));
                    }
                }
                _ => {}
            }
            let candidate = Candidate {
                agent: agent.profile().agent.clone(),
                params: Value::Object(out),
                custody,
            };
            if lane_cannot_register_mcp(lane_spec) {
                refused.push(format!(
                    "{}: the lane cannot register the session's declared MCP servers",
                    agent.profile().id
                ));
                unservable.push(candidate);
                continue;
            }
            bare_attached |= candidate.params.get("resume").is_some();
            chain.push(candidate);
        }
    }

    if chain.is_empty() {
        // Nothing servable survives: re-admit the first refused candidate
        // so a4aa's own typed refusal, not an untyped resolve error, is
        // what the host sees.
        chain.extend(unservable.into_iter().take(1));
    }
    if chain.is_empty() {
        return Err(Error::msg(format!(
            "session/open {selector}:{label}: every candidate refused — {}",
            refused.join("; ")
        )));
    }
    Ok(chain)
}

/// Whether a materialized lane spec provably cannot register its declared
/// MCP servers. The cli lane has no registration surface — a4aa refuses
/// any non-empty list at open — and an rpc lane needs a declared
/// `mcpConfig` (already refused by `check_spec_for_open`, kept here so the
/// predicate names the full contract). acp and serve carry the list
/// natively.
fn lane_cannot_register_mcp(spec: &a4aa::AgentSpec) -> bool {
    match &spec.lane {
        a4aa::LaneSpec::Cli(cli) => !cli.mcp_servers.is_empty(),
        a4aa::LaneSpec::Rpc(rpc) => !rpc.mcp_servers.is_empty() && rpc.mcp_config.is_none(),
        _ => false,
    }
}

/// The declared value of one tuning field on a profile.
fn declared_field<'a>(profile: &'a awp::Profile, key: &str) -> Option<&'a str> {
    let field = match key {
        "model" => &profile.model,
        "mode" => &profile.mode,
        "effort" => &profile.effort,
        "permission" => &profile.permission,
        _ => return None,
    };
    field.as_deref()
}

/// Merge the candidate profile's declared tuning into session options.
/// Request fields restating the *primary* candidate's declaration drop
/// out — the candidate's own declaration then governs them — while
/// genuine overrides stay pinned and remaining gaps take the declared
/// values. This is what makes a heterogeneous fallback chain viable:
/// each candidate serves with the tuning its profile declares, not the
/// primary's.
///
/// Only selectors the lane consumes at session establishment are
/// forwarded: a declaration a lane has no session surface for (RPC/ACP
/// permission presets, session-phase effort on lanes that apply it per
/// turn) stays admission metadata rather than becoming a session option
/// the lane must refuse.
fn merge_declared_tuning(
    options: &mut Map<String, Value>,
    profile: &awp::Profile,
    primary: Option<&awp::Profile>,
    support: &a4aa::SelectorSupportSet,
) {
    for key in ["model", "mode", "effort", "permission"] {
        let supported = match key {
            "model" => support.model,
            "mode" => support.mode,
            "effort" => support.effort,
            "permission" => support.permission,
            _ => a4aa::SelectorSupport::Unsupported,
        };
        if supported == a4aa::SelectorSupport::Unsupported {
            continue;
        }
        let restated = options
            .get(key)
            .and_then(Value::as_str)
            .zip(primary.and_then(|p| declared_field(p, key)))
            .is_some_and(|(requested, declared)| requested == declared);
        if restated {
            options.remove(key);
        }
        if !options.contains_key(key) {
            if let Some(declared) = declared_field(profile, key) {
                options.insert(key.to_string(), Value::String(declared.to_string()));
            }
        }
    }
}

/// Resolve the session/open selector to the first available candidate —
/// the spec a4aa opens when no failover is needed.
pub fn open_params(store: &Store, params: &Map<String, Value>) -> Result<(Value, Custody)> {
    let first = open_chain(store, params)?
        .into_iter()
        .next()
        .expect("open_chain never resolves empty");
    Ok((first.params, first.custody))
}

/// One in-flight session/open the relay is shepherding through the
/// candidate chain: the host's original request id, the custody of the
/// candidate currently downstream, the un-attempted remainder, and how
/// many candidates have been tried so far.
struct PendingOpen {
    host_id: Value,
    /// The candidate currently downstream — kept whole so a stale
    /// session address can downgrade the same candidate to a fresh open
    /// instead of spending a chain position on a guaranteed refusal.
    current: Candidate,
    rest: VecDeque<Candidate>,
    attempts: u32,
    /// Candidates already refused, in order — surfaced as `hops` on the
    /// terminal failure so the chain's walk is legible afterward.
    hops: Vec<Value>,
    /// Already retried once without the resume binding — a second stale
    /// refusal advances the chain like any other failure.
    fresh: bool,
    /// The host's replayUncertain declaration, carried into the live
    /// session so a mid-run uncertain failure may still fail over.
    replay_uncertain: bool,
}

/// A live session's remaining fallback lane: once opened, candidates
/// that have not been tried stay attached so a *retryable* turn failure
/// (provider auth, quota, transport) can move the turn to the next
/// profile instead of dying inside a lane that cannot serve.
struct LiveSession {
    /// Custody of the candidate actually serving — updated on failover
    /// so prompt results pin the lane that did the work, not the one
    /// that opened first and died.
    custody: Custody,
    /// The serving candidate's agent id — the owner scope of this
    /// session's native id. A failover may hand `native_session` to the
    /// next candidate only when it belongs to the same agent's store.
    agent: String,
    /// The session id inside the serving agent's own store — the
    /// resumable address a same-agent failover re-attaches to.
    native_session: String,
    rest: VecDeque<Candidate>,
    /// The host-facing session id this downstream session stands in for.
    host_session: String,
    /// Host-declared idempotence: an uncertain-effect turn failure may
    /// replay onto the next candidate instead of dying fail-closed.
    replay_uncertain: bool,
}

/// One reopen attempt for a live session after a retryable failure:
/// which host-facing session it stands in for and the host prompt
/// request awaiting replay onto the new downstream session.
struct PendingReopen {
    host_session: String,
    /// The downstream session this reopen abandons once a candidate
    /// answers — closed best-effort on success so a failover cannot
    /// strand a live agent session inside the a4aa child.
    superseded: String,
    /// The superseded session's own address — handed only to reopen
    /// candidates owned by the same agent.
    superseded_agent: String,
    superseded_native: String,
    current: Candidate,
    rest: VecDeque<Candidate>,
    /// The request body being replayed — its `id` stays the host's own
    /// across hops; only the wire copy is restamped per attempt.
    prompt: Value,
    /// The host's request id, carried separately so a multi-hop
    /// failover never loses it under a relay-minted id.
    prompt_id: Value,
    /// The prompt failure that started this reopen chain. When no
    /// candidate can reopen, the host's `session/prompt` is answered
    /// with this — the failure that actually killed its turn — not the
    /// last candidate's `session/open` refusal, which is a different
    /// operation on a lane the prompt never reached.
    last_failure: Value,
    attempts: u32,
    hops: Vec<Value>,
    fresh: bool,
    /// Carried from the live session — the declaration survives every
    /// hop so a replayed turn can itself fail over again.
    replay_uncertain: bool,
}

/// Pending session/opens, keyed by the relay-minted downstream id —
/// never by the host's own id, which a retry would otherwise answer
/// twice.
type Pending = Arc<Mutex<HashMap<String, PendingOpen>>>;

/// Live sessions keyed by the CURRENT downstream session id, plus the
/// host-facing → downstream alias every inbound call is rewritten
/// through (a failover changes the downstream id while the host keeps
/// addressing the original one).
type Sessions = Arc<Mutex<HashMap<String, LiveSession>>>;

/// In-flight session/prompt calls the relay forwarded downstream, keyed
/// by the id the downstream will answer — minted for replays, verbatim
/// for first attempts.
type InFlightPrompts = Arc<Mutex<HashMap<String, InFlightPrompt>>>;

struct InFlightPrompt {
    /// Downstream session the prompt went to.
    session_id: String,
    /// The id the host expects on the answer.
    host_id: Value,
    /// The request body as forwarded — a failover replays it verbatim
    /// with only the session id and request id restamped.
    body: Value,
}

/// Reopen attempts keyed by the relay-minted downstream open id.
type PendingReopens = Arc<Mutex<HashMap<String, PendingReopen>>>;

/// Downstream ids retired by failover, still mapped to their
/// host-facing session so events arriving after the hop relabel to the
/// id the host knows. Bounded — once the cap is exceeded the oldest
/// promotion evicts first.
type Retired = Arc<Mutex<VecDeque<(String, String)>>>;

/// Minted ids for relay-initiated session/close calls: their answers
/// are consumed internally instead of reaching the host.
type InternalCalls = Arc<Mutex<HashSet<String>>>;

fn id_key(id: &Value) -> String {
    match id {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Retired relabel entries stay only long enough for in-flight events
/// from a closing session to drain — a failover per turn cannot grow
/// the relay's memory without bound.
const RETIRED_CAP: usize = 64;

/// Record `downstream → host` for late-event relabeling, evicting the
/// oldest entry once the cap is exceeded.
fn retire(retired: &Retired, downstream: String, host: String) {
    let mut guard = retired.lock().unwrap();
    if let Some(pos) = guard.iter().position(|(down, _)| down == &downstream) {
        guard.remove(pos);
    }
    guard.push_back((downstream, host));
    while guard.len() > RETIRED_CAP {
        guard.pop_front();
    }
}

/// The serve boundary admits only literal env values: a spec naming a
/// host variable or secret by reference is refused by `a4aa serve` so a
/// remote client cannot exfiltrate host state. This custody boundary is
/// trusted and same-uid — it resolves declared references here, turning
/// registry `secrets` recipes and `hostEnv` indirections into literal
/// values before the spec crosses the wire. Credentials stay out of the
/// registry document and out of the wire spec's named references.
fn resolve_spec_env(
    spec: &mut Value,
    secrets: &std::collections::BTreeMap<String, Vec<awp::SecretRecipe>>,
) {
    let auth_key_name = spec
        .pointer("/authKey/hostEnv/host_env")
        .or_else(|| spec.pointer("/auth_key/hostEnv/host_env"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    for ptr in ["/command/env/inheritAll/set", "/command/env/sanitized/set"] {
        if let Some(set) = spec.pointer_mut(ptr).and_then(Value::as_object_mut) {
            let mut to_remove = Vec::new();
            for (k, value) in set.iter_mut() {
                let resolved =
                    if let Some(name) = value.pointer("/secret/secret").and_then(Value::as_str) {
                        secrets.get(name).and_then(|r| awp::resolve_secret(r))
                    } else if let Some(name) =
                        value.pointer("/hostEnv/host_env").and_then(Value::as_str)
                    {
                        std::env::var(name).ok().filter(|v| !v.is_empty())
                    } else {
                        None
                    };
                if let Some(resolved) = resolved {
                    *value = Value::String(resolved);
                } else if value.is_object() {
                    // Drop unresolved HostEnv/Secret references so sidecar wire validation doesn't reject the spec.
                    to_remove.push(k.clone());
                }
            }
            for k in to_remove {
                set.remove(&k);
            }

            // If auth_key names a hostEnv, ensure its value is resolved into set
            if let Some(name) = auth_key_name.as_deref() {
                if !set.contains_key(name) {
                    let resolved = secrets
                        .get(name)
                        .and_then(|r| awp::resolve_secret(r))
                        .or_else(|| std::env::var(name).ok().filter(|v| !v.is_empty()));
                    if let Some(val) = resolved {
                        set.insert(name.to_owned(), Value::String(val));
                    }
                }
            }
        }
    }
}

/// Write one framed line to the `a4aa serve` child. `None` stdin means
/// the relay already closed it — the child is on its way down.
fn write_downstream(child_in: &Mutex<Option<ChildStdin>>, line: &Value) -> bool {
    let mut guard = child_in.lock().unwrap();
    match guard.as_mut() {
        Some(w) => writeln!(w, "{line}").and_then(|_| w.flush()).is_ok(),
        None => false,
    }
}

/// Spawn `a4aa serve` and run the relay until host stdin closes — EOF
/// drops the child's stdin, which closes its sessions exactly as a
/// direct sidecar teardown would.
pub fn run(store: &Store) -> Result<()> {
    run_with_runtime(store, Runtime::default())
}

pub fn run_with_runtime(store: &Store, runtime: Runtime) -> Result<()> {
    let program = runtime
        .adapter_program
        .or_else(|| std::env::var_os("A4AA_BIN").map(Into::into))
        .unwrap_or_else(|| "a4aa".into());
    if program.as_os_str().is_empty() {
        return Err(Error::msg("adapter program must not be empty"));
    }
    let mut command = Command::new(program);
    // va is the local custody host: callers on this wire are already trusted
    // with the host environment, so InheritAll specs may cross the boundary.
    command.arg("serve").arg("--trust-host-env");
    // Dispatched-custody marker: spec environments that inherit the host
    // carry it into the agent's tool processes, so `va` can tell a
    // session's write attempt from an operator shell. The a4aa/awp
    // ancestry walk in `va` covers specs that sanitize env.
    command.env("VA_CUSTODY_TREE", "1");
    let mut child: Child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| Error::msg(format!("spawn a4aa serve: {e}")))?;
    // Shared with the upstream thread so a failed open can be retried on
    // the next candidate. The Option lets EOF close the child's stdin
    // even while the upstream thread still holds an Arc.
    let child_in = Arc::new(Mutex::new(child.stdin.take()));
    let child_out = child.stdout.take().expect("piped stdout");

    let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
    let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));
    let aliases: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let in_flight: InFlightPrompts = Arc::new(Mutex::new(HashMap::new()));
    let reopens: PendingReopens = Arc::new(Mutex::new(HashMap::new()));
    let retired: Retired = Arc::new(Mutex::new(VecDeque::new()));
    let internal_calls: InternalCalls = Arc::new(Mutex::new(HashSet::new()));
    // Downstream ids for relayed opens: `va-open-<pid>-<n>` — minted so a
    // host-chosen id cannot be mistaken for a failover attempt.
    let attempts = Arc::new(AtomicU64::new(0));
    let mint_id = |counter: &AtomicU64| {
        format!(
            "va-open-{}-{}",
            std::process::id(),
            counter.fetch_add(1, Ordering::Relaxed)
        )
    };
    let upstream = {
        let pending = Arc::clone(&pending);
        let sessions = Arc::clone(&sessions);
        let aliases = Arc::clone(&aliases);
        let in_flight = Arc::clone(&in_flight);
        let reopens = Arc::clone(&reopens);
        let retired = Arc::clone(&retired);
        let internal_calls = Arc::clone(&internal_calls);
        let child_in = Arc::clone(&child_in);
        let attempts = Arc::clone(&attempts);
        std::thread::spawn(move || {
            let stdout = std::io::stdout();
            // Lock per write, not for the whole relay: the input thread
            // must be able to answer a failed session/open while a live
            // session's events are flowing through here.
            for line in BufReader::new(child_out).lines() {
                let Ok(line) = line else { break };
                let mut v: Value = match serde_json::from_str(&line) {
                    Ok(v) => v,
                    Err(_) => {
                        let _ = writeln!(stdout.lock(), "{line}");
                        continue;
                    }
                };
                if v.get("method").is_none() {
                    if let Some(id) = v.get("id") {
                        let key = id_key(id);
                        // A relay-initiated session/close answer: consume
                        // it — the host never sent this request.
                        if internal_calls.lock().unwrap().remove(&key) {
                            continue;
                        }
                        // A reopen answer for a session whose turn failed
                        // retryably: success aliases the host-facing id
                        // onto the new downstream session and replays the
                        // prompt; failure walks the same candidate chain.
                        let reopen = reopens.lock().unwrap().remove(&key);
                        if let Some(mut reopen) = reopen {
                            if v.get("result").is_none() {
                                reopen
                                    .hops
                                    .push(hop_record(&reopen.current.custody, &v["error"]));
                                // A stale session address downgrades the
                                // same candidate to a fresh open once —
                                // the address, not the candidate, failed.
                                if !reopen.fresh
                                    && reopen.current.params.get("resume").is_some()
                                    && stale_session_refusal(&v["error"])
                                {
                                    let internal = mint_id(&attempts);
                                    let retry = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": internal,
                                        "method": "session/open",
                                        "params": params_without_resume(&reopen.current.params),
                                    });
                                    if write_downstream(&child_in, &retry) {
                                        reopen.fresh = true;
                                        reopens.lock().unwrap().insert(internal, reopen);
                                        continue;
                                    }
                                }
                                if let Some(next) = reopen.rest.pop_front() {
                                    let internal = mint_id(&attempts);
                                    let retry = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": internal,
                                        "method": "session/open",
                                        "params": failover_params(
                                            &next,
                                            &reopen.superseded_agent,
                                            &reopen.superseded_native,
                                        ),
                                    });
                                    if write_downstream(&child_in, &retry) {
                                        reopens.lock().unwrap().insert(
                                            internal,
                                            PendingReopen {
                                                current: next,
                                                attempts: reopen.attempts + 1,
                                                fresh: false,
                                                ..reopen
                                            },
                                        );
                                        continue;
                                    }
                                }
                                // The chain is spent (or downstream is
                                // gone): the host's prompt is answered
                                // with the failure that actually killed
                                // its turn, annotated with how many
                                // reopen candidates it took to give up —
                                // a refused candidate's session/open
                                // error never impersonates the prompt's
                                // own outcome.
                                if reopen.last_failure.is_object() {
                                    v.as_object_mut()
                                        .unwrap()
                                        .insert("error".into(), reopen.last_failure);
                                }
                                if let Some(error) = v.get_mut("error").filter(|e| e.is_object()) {
                                    annotate_chain_failure(error, reopen.attempts, &reopen.hops);
                                }
                                v.as_object_mut()
                                    .unwrap()
                                    .insert("id".into(), reopen.prompt_id.clone());
                            } else {
                                let new_session = v["result"]["sessionId"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_string();
                                let new_native = v["result"]["nativeSessionId"]
                                    .as_str()
                                    .filter(|id| !id.is_empty())
                                    .unwrap_or(&new_session)
                                    .to_string();
                                // Captured before the reopen's fields
                                // move into the new LiveSession.
                                let superseded = reopen.superseded.clone();
                                let host_session = reopen.host_session.clone();
                                {
                                    let mut map = aliases.lock().unwrap();
                                    map.insert(host_session.clone(), new_session.clone());
                                    if new_native != new_session {
                                        map.insert(new_native.clone(), new_session.clone());
                                    }
                                }
                                sessions.lock().unwrap().insert(
                                    new_session.clone(),
                                    LiveSession {
                                        custody: reopen.current.custody.clone(),
                                        agent: reopen.current.agent.clone(),
                                        native_session: new_native.clone(),
                                        rest: reopen.rest,
                                        host_session: reopen.host_session,
                                        replay_uncertain: reopen.replay_uncertain,
                                    },
                                );
                                if let Some(result) =
                                    v.get_mut("result").and_then(Value::as_object_mut)
                                {
                                    result.insert(
                                        "sessionAddress".into(),
                                        serde_json::json!({
                                            "agent": reopen.current.agent,
                                            "session": new_native,
                                        }),
                                    );
                                }
                                // The superseded downstream session is
                                // abandoned from here on: drop its live
                                // entry (and the Candidate chain it still
                                // held), keep a bounded relabel alias for
                                // late events, then close it best-effort
                                // so the a4aa child does not accumulate a
                                // live agent session per failover. A
                                // failed close must not break the
                                // failover — the new session serves.
                                // Prompts still in flight on it stay
                                // tracked: the close settles them with
                                // honest errors under their own ids.
                                sessions.lock().unwrap().remove(&superseded);
                                retire(&retired, superseded.clone(), host_session);
                                let close_id = format!(
                                    "va-close-{}-{}",
                                    std::process::id(),
                                    attempts.fetch_add(1, Ordering::Relaxed)
                                );
                                if write_downstream(
                                    &child_in,
                                    &serde_json::json!({
                                        "jsonrpc": "2.0", "id": close_id,
                                        "method": "session/close",
                                        "params": {"sessionId": superseded},
                                    }),
                                ) {
                                    internal_calls.lock().unwrap().insert(close_id);
                                }
                                let internal = mint_id(&attempts);
                                let mut replay = reopen.prompt.clone();
                                replay["params"]["sessionId"] = Value::String(new_session.clone());
                                replay["id"] = Value::String(internal.clone());
                                // The stored body keeps the host's own id —
                                // only the wire copy wears a minted one, so
                                // a further failover still knows whom to
                                // answer.
                                let mut stored = replay.clone();
                                stored["id"] = reopen.prompt_id.clone();
                                in_flight.lock().unwrap().insert(
                                    internal,
                                    InFlightPrompt {
                                        session_id: new_session,
                                        host_id: reopen.prompt_id.clone(),
                                        body: stored,
                                    },
                                );
                                if write_downstream(&child_in, &replay) {
                                    continue;
                                }
                                v = serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": reopen.prompt_id,
                                    "error": {"code": -32603,
                                        "message": "agent_protocol_failed [session/open]: downstream transport lost",
                                        "data": {"stage": "session/open", "code": "transport_error"}},
                                });
                            }
                        } else {
                            let open = pending.lock().unwrap().remove(&key);
                            if let Some(mut open) = open {
                                if v.get("result").is_none() {
                                    open.hops
                                        .push(hop_record(&open.current.custody, &v["error"]));
                                    // A stale session address downgrades
                                    // the same candidate to a fresh open
                                    // once: the address, not the
                                    // candidate, failed. A failed
                                    // session/open registered no
                                    // downstream session (a4aa only
                                    // registers on success), so retries
                                    // and chain advances have nothing to
                                    // close.
                                    if !open.fresh
                                        && open.current.params.get("resume").is_some()
                                        && stale_session_refusal(&v["error"])
                                    {
                                        let internal = mint_id(&attempts);
                                        let retry = serde_json::json!({
                                            "jsonrpc": "2.0",
                                            "id": internal,
                                            "method": "session/open",
                                            "params": params_without_resume(&open.current.params),
                                        });
                                        if write_downstream(&child_in, &retry) {
                                            open.fresh = true;
                                            pending.lock().unwrap().insert(internal, open);
                                            continue;
                                        }
                                    }
                                    if let Some(next) = open.rest.pop_front() {
                                        let internal = mint_id(&attempts);
                                        let retry = serde_json::json!({
                                            "jsonrpc": "2.0",
                                            "id": internal,
                                            "method": "session/open",
                                            "params": next.params,
                                        });
                                        if write_downstream(&child_in, &retry) {
                                            pending.lock().unwrap().insert(
                                                internal,
                                                PendingOpen {
                                                    host_id: open.host_id,
                                                    current: next,
                                                    rest: open.rest,
                                                    attempts: open.attempts + 1,
                                                    hops: open.hops,
                                                    fresh: false,
                                                    replay_uncertain: open.replay_uncertain,
                                                },
                                            );
                                            continue;
                                        }
                                    }
                                    // The chain is spent (or downstream is
                                    // gone): the last failure is the host's
                                    // answer, annotated with how many
                                    // candidates it took to get there and
                                    // what each one refused — but only once
                                    // the chain actually walked: a lone
                                    // candidate's refusal passes through as
                                    // the downstream answered it.
                                    if open.attempts > 1 {
                                        if let Some(error) =
                                            v.get_mut("error").filter(|e| e.is_object())
                                        {
                                            annotate_chain_failure(
                                                error,
                                                open.attempts,
                                                &open.hops,
                                            );
                                        }
                                    }
                                } else if let Some(result) =
                                    v.get_mut("result").and_then(Value::as_object_mut)
                                {
                                    if let Some(session_id) =
                                        result.get("sessionId").and_then(Value::as_str)
                                    {
                                        let session_id = session_id.to_string();
                                        let native = result
                                            .get("nativeSessionId")
                                            .and_then(Value::as_str)
                                            .filter(|id| !id.is_empty())
                                            .unwrap_or(&session_id)
                                            .to_string();
                                        {
                                            let mut map = aliases.lock().unwrap();
                                            map.insert(session_id.clone(), session_id.clone());
                                            if native != session_id {
                                                map.insert(native.clone(), session_id.clone());
                                            }
                                        }
                                        sessions.lock().unwrap().insert(
                                            session_id.clone(),
                                            LiveSession {
                                                custody: open.current.custody.clone(),
                                                agent: open.current.agent.clone(),
                                                native_session: native.clone(),
                                                rest: open.rest.clone(),
                                                host_session: session_id.clone(),
                                                replay_uncertain: open.replay_uncertain,
                                            },
                                        );
                                        // The resumable address the host
                                        // persists: the owning agent plus
                                        // the session's id inside its own
                                        // store — self-describing across
                                        // processes, never guessed.
                                        result.insert(
                                            "sessionAddress".into(),
                                            serde_json::json!({
                                                "agent": open.current.agent,
                                                "session": native,
                                            }),
                                        );
                                    }
                                    result.insert(
                                        "custody".into(),
                                        serde_json::to_value(&open.current.custody)
                                            .unwrap_or(Value::Null),
                                    );
                                }
                                if let Some(obj) = v.as_object_mut() {
                                    obj.insert("id".into(), open.host_id);
                                }
                            }
                        }
                        // A session/prompt answer: success passes through
                        // under the host's id; a *retryable* failure moves
                        // the turn onto the session's next candidate
                        // before the host sees anything.
                        let prompt = in_flight.lock().unwrap().remove(&key);
                        if let Some(prompt) = prompt {
                            // Replay only a certain non-effect: retryable
                            // marks a fresh attempt may succeed, while
                            // uncertainEffect admits the request may have
                            // been served already — replaying that could
                            // double-bill or duplicate work. A session
                            // opened with replayUncertain declares the
                            // workload idempotent, lifting that guard so
                            // a mid-run death still fails over.
                            let retryable = v.get("error").is_some()
                                && v["error"]["data"]["retryable"].as_bool().unwrap_or(false)
                                && (!v["error"]["data"]["uncertainEffect"]
                                    .as_bool()
                                    .unwrap_or(false)
                                    || sessions
                                        .lock()
                                        .unwrap()
                                        .get(&prompt.session_id)
                                        .map(|live| live.replay_uncertain)
                                        .unwrap_or(false));
                            let mut next_lane = None;
                            if retryable {
                                if let Some(live) =
                                    sessions.lock().unwrap().get_mut(&prompt.session_id)
                                {
                                    if let Some(next) = live.rest.pop_front() {
                                        next_lane = Some((
                                            next,
                                            live.rest.clone(),
                                            live.agent.clone(),
                                            live.native_session.clone(),
                                            live.host_session.clone(),
                                            live.replay_uncertain,
                                        ));
                                    }
                                }
                            }
                            match (retryable, next_lane) {
                                (
                                    true,
                                    Some((
                                        next,
                                        remaining,
                                        superseded_agent,
                                        superseded_native,
                                        host_session,
                                        replay_uncertain,
                                    )),
                                ) => {
                                    let internal = mint_id(&attempts);
                                    if write_downstream(
                                        &child_in,
                                        &serde_json::json!({
                                            "jsonrpc": "2.0",
                                            "id": internal,
                                            "method": "session/open",
                                            "params": failover_params(
                                                &next,
                                                &superseded_agent,
                                                &superseded_native,
                                            ),
                                        }),
                                    ) {
                                        reopens.lock().unwrap().insert(
                                            internal,
                                            PendingReopen {
                                                host_session,
                                                superseded: prompt.session_id.clone(),
                                                superseded_agent,
                                                superseded_native,
                                                current: next,
                                                rest: remaining,
                                                prompt: prompt.body,
                                                prompt_id: prompt.host_id,
                                                last_failure: v["error"].clone(),
                                                attempts: 1,
                                                hops: Vec::new(),
                                                fresh: false,
                                                replay_uncertain,
                                            },
                                        );
                                        continue;
                                    }
                                    v.as_object_mut()
                                        .unwrap()
                                        .insert("id".into(), prompt.host_id);
                                }
                                _ => {
                                    if let Some(obj) = v.as_object_mut() {
                                        obj.insert("id".into(), prompt.host_id);
                                        // A served prompt pins the custody
                                        // of the candidate that actually
                                        // answered — after failover this
                                        // names the fallback lane, not the
                                        // one that opened first and died.
                                        if let Some(result) =
                                            obj.get_mut("result").and_then(Value::as_object_mut)
                                        {
                                            let custody = sessions
                                                .lock()
                                                .unwrap()
                                                .get(&prompt.session_id)
                                                .map(|live| live.custody.clone());
                                            if let Some(custody) = custody {
                                                result.insert(
                                                    "custody".into(),
                                                    serde_json::to_value(custody)
                                                        .unwrap_or(Value::Null),
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if matches!(
                    v.get("method").and_then(Value::as_str),
                    Some("session/event" | "permission/request")
                ) {
                    // Both messages address the current downstream session.
                    // Keep the host-facing session ID stable across failover.
                    if let Some(sid) = v["params"]["sessionId"].as_str() {
                        let host_id = sessions
                            .lock()
                            .unwrap()
                            .get(sid)
                            .map(|l| l.host_session.clone())
                            .or_else(|| {
                                retired
                                    .lock()
                                    .unwrap()
                                    .iter()
                                    .find(|pair| pair.0.as_str() == sid)
                                    .map(|pair| pair.1.clone())
                            });
                        if let Some(host_id) = host_id {
                            if host_id != sid {
                                v["params"]["sessionId"] = Value::String(host_id);
                            }
                        }
                    }
                }
                let mut out = stdout.lock();
                let _ = writeln!(out, "{v}");
                let _ = out.flush();
            }
            // Downstream EOF: the a4aa child is gone, so every call it still
            // owes an answer fails here instead of hanging the host on a dead
            // lane. Prompt losses are uncertain — the turn may have executed
            // before the pipe broke.
            let lost = |id: &Value, stage: &str| {
                serde_json::json!({
                    "jsonrpc": "2.0", "id": id,
                    "error": {"code": -32603,
                        "message": format!("agent_protocol_failed [{stage}]: downstream transport lost"),
                        "data": {"stage": stage, "code": "transport_error", "uncertainEffect": true}},
                })
            };
            let mut out = stdout.lock();
            for (_, open) in pending.lock().unwrap().drain() {
                let _ = writeln!(out, "{}", lost(&open.host_id, "session/open"));
            }
            for (_, reopen) in reopens.lock().unwrap().drain() {
                let _ = writeln!(out, "{}", lost(&reopen.prompt_id, "session/prompt"));
            }
            for (_, prompt) in in_flight.lock().unwrap().drain() {
                let _ = writeln!(out, "{}", lost(&prompt.host_id, "session/prompt"));
            }
            let _ = out.flush();
        })
    };

    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let mut v: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let is_open = v.get("method").and_then(Value::as_str) == Some("session/open");
        if is_open {
            let id = v.get("id").cloned();
            let params = v.get("params").cloned().unwrap_or(Value::Null);
            let empty = Map::new();
            let params_obj = params.as_object().unwrap_or(&empty);
            match open_chain(store, params_obj) {
                Ok(chain) => {
                    let mut rest: VecDeque<Candidate> = chain.into();
                    let first = rest.pop_front().expect("open_chain never empties");
                    v.as_object_mut()
                        .unwrap()
                        .insert("params".into(), first.params.clone());
                    // Only requests expecting a reply get a pending
                    // failover slot — a notification has no answer for
                    // the relay to shepherd, so its primary candidate
                    // goes through as-is.
                    if let Some(id) = id {
                        let internal = mint_id(&attempts);
                        pending.lock().unwrap().insert(
                            internal.clone(),
                            PendingOpen {
                                host_id: id,
                                current: first,
                                rest,
                                attempts: 1,
                                hops: Vec::new(),
                                fresh: false,
                                replay_uncertain: params_obj
                                    .get("replayUncertain")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                            },
                        );
                        v.as_object_mut()
                            .unwrap()
                            .insert("id".into(), Value::String(internal));
                    }
                }
                Err(e) => {
                    let reply = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(Value::Null),
                        "error": {"code": -32602, "message": e.to_string(),
                                  "data": {"stage": "resolve"}},
                    });
                    let stdout = std::io::stdout();
                    let mut out = stdout.lock();
                    let _ = writeln!(out, "{reply}");
                    let _ = out.flush();
                    continue;
                }
            }
        }
        // Every other session/* call addresses the CURRENT downstream
        // session through the alias — the host keeps talking to the
        // original id even after a failover moved the lane.
        let method_name = v.get("method").and_then(Value::as_str).map(str::to_string);
        if let Some(method) = method_name.as_deref() {
            if method.starts_with("session/") {
                let host_sid = v["params"]["sessionId"].as_str().map(str::to_string);
                if let Some(sid) = &host_sid {
                    let current = aliases.lock().unwrap().get(sid).cloned();
                    if let Some(current) = current {
                        if &current != sid {
                            v["params"]["sessionId"] = Value::String(current);
                        }
                    }
                }
                if method == "session/prompt" {
                    if let Some(id) = v.get("id").cloned() {
                        in_flight.lock().unwrap().insert(
                            id_key(&id),
                            InFlightPrompt {
                                session_id: v["params"]["sessionId"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_string(),
                                host_id: id,
                                body: v.clone(),
                            },
                        );
                    }
                }
                if matches!(
                    method,
                    "session/cancel" | "session/close" | "session/delete"
                ) {
                    let sid = v["params"]["sessionId"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    sessions.lock().unwrap().remove(&sid);
                    let mut map = aliases.lock().unwrap();
                    map.retain(|host, down| host != &sid && down != &sid);
                    // Retired relabel entries for this host session go
                    // with it — the session is gone, so a late event has
                    // nothing left to be relabeled to.
                    if let Some(host_sid) = &host_sid {
                        retired
                            .lock()
                            .unwrap()
                            .retain(|(down, host)| host != host_sid && down != &sid);
                    }
                }
            }
        }
        if !write_downstream(&child_in, &v) {
            break;
        }
    }
    let _ = child_in.lock().unwrap().take();
    let _ = upstream.join();
    let _ = child.wait();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture programs must resolve on the host: open-time verification
    /// checks existence and executability, so the placeholders are real
    /// platform binaries that no test ever spawns.
    #[cfg(unix)]
    const ECHO: &str = concat!("/", "bin/echo");
    #[cfg(unix)]
    const CAT: &str = concat!("/", "bin/cat");
    #[cfg(windows)]
    const ECHO: &str = "C:/Windows/System32/whoami.exe";
    #[cfg(windows)]
    const CAT: &str = "C:/Windows/System32/findstr.exe";

    fn store(tag: &str) -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("va-serve-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (Store::open(&dir).unwrap(), dir)
    }

    /// Test keys are minted per run, never defaulted: the value still reads
    /// like a secret so resolution exercises real bytes, but nothing static
    /// ships in the test source.
    fn test_secret(label: &str) -> String {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!("{label}-{}-{nonce}", std::process::id())
    }

    /// Same rule for environment-variable names a secret resolves from:
    /// minted uppercase names cannot collide with a real credential variable.
    fn test_env_name(label: &str) -> String {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!(
            "VA_TEST_{}_{}_{nonce}",
            label.to_uppercase().replace('-', "_"),
            std::process::id()
        )
    }

    fn seed(store: &Store) {
        let doc: awp::RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": { "a": { "id": "a", "lane": "cli",
                "command": { "program": ECHO, "args": ["hi"],
                    "env": { "sanitized": { "inherit": [], "set": {} } } } } },
            "profiles": { "p": { "agent": "a", "model": "m0" } },
            "bindings": { "worker": { "profile": "p", "prompt": "do it" } }
        }))
        .unwrap();
        store.save(&doc, "set").unwrap();
    }

    #[test]
    fn open_resolves_binding_and_pins_custody() {
        let (s, dir) = store("binding");
        seed(&s);
        let params = serde_json::json!({
            "binding": "worker", "cwd": "/tmp/w", "options": {"model": "m1"}
        });
        let (params, custody) = open_params(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(params["cwd"], "/tmp/w");
        assert_eq!(params["options"]["model"], "m1");
        assert!(params["spec"]["command"]["program"].as_str().is_some());
        assert!(params.get("binding").is_none()); // selector never leaks downstream
        assert_eq!(custody.selector, "binding:worker");
        assert_eq!(custody.profile, "p");
        assert_eq!(custody.spec_hash.len(), 16);
        assert_eq!(
            custody.registry_hash,
            fnv1a_hex(&std::fs::read(s.registry_path()).unwrap())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn chain_pins_exact_snapshot_bytes_before_and_after_first_seal() {
        let (s, dir) = store("pre-seal");
        seed(&s);
        let compact = serde_json::to_vec(&s.load().unwrap()).unwrap();
        std::fs::write(s.registry_path(), &compact).unwrap();
        std::fs::remove_file(s.seal_meta_path()).unwrap();
        std::fs::remove_file(s.sealed_copy_path()).unwrap();

        let params = serde_json::json!({"profile": "p"});
        let (open, custody) = open_params(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(open["spec"]["command"]["program"], ECHO);
        assert_eq!(custody.registry_hash, fnv1a_hex(&compact));
        assert!(!s.seal_meta_path().exists());

        s.seal("seal").unwrap();
        let resolved =
            resolve_virtual_chain(&s, Selector::Profile("p"), None, None, |_, _| None).unwrap();
        assert_eq!(resolved[0].agent.spec().command.program, ECHO);
        assert_eq!(resolved[0].custody.registry_hash, fnv1a_hex(&compact));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn chain_pins_the_cleaned_snapshot_even_if_retirement_cannot_persist() {
        let (s, dir) = store("failed-prune");
        seed(&s);
        let cleaned = std::fs::read(s.registry_path()).unwrap();
        let mut doc = s.load().unwrap();
        let mut expired = doc.profiles["p"].clone();
        expired.retires_at = Some("2000-01-01".into());
        doc.profiles.insert("expired".into(), expired);
        s.save(&doc, "set").unwrap();
        let original = std::fs::read(s.registry_path()).unwrap();
        std::fs::create_dir(s.registry_path().with_extension("json.tmp")).unwrap();

        let params = serde_json::json!({"binding": "worker"});
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].custody.profile, "p");
        assert_eq!(chain[0].custody.registry_hash, fnv1a_hex(&cleaned));
        assert_eq!(std::fs::read(s.registry_path()).unwrap(), original);
        assert!(!s.load().unwrap().profiles.contains_key("expired"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn patch_merges_without_touching_the_stored_document() {
        let (s, dir) = store("patch");
        seed(&s);
        let params = serde_json::json!({
            "profile": "p",
            "patch": {"model": "override", "effort": "high"}
        });
        let (params, _) = open_params(&s, params.as_object().unwrap()).unwrap();
        assert!(params["spec"].is_object());
        // The stored document keeps its original model — patch is per-request.
        let doc = s.load().unwrap();
        assert_eq!(doc.profiles["p"].model.as_deref(), Some("m0"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Two agent lanes plus a binding whose primary candidate expired: the
    /// chain resolves the fallback profile, and `patch` tunes the profile
    /// that actually serves.
    fn seed_chain(store: &Store) {
        let doc: awp::RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": {
                "a": { "id": "a", "lane": "cli",
                    "command": { "program": ECHO, "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } },
                "b": { "id": "b", "lane": "cli",
                    "command": { "program": CAT, "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } }
            },
            "profiles": {
                "p": { "agent": "a" },
                "q": { "agent": "b" }
            },
            "bindings": {
                "worker": {
                    "profile": "p",
                    "availability": { "notAfter": "2000-01-01" },
                    "fallbacks": ["q"]
                },
                "duo": { "profile": "p", "fallbacks": ["q"] },
                "spent": {
                    "profile": "p",
                    "availability": { "notAfter": "2000-01-01" },
                    "fallbacks": [
                        { "profile": "q", "availability": { "notAfter": "2000-01-01" } }
                    ]
                }
            }
        }))
        .unwrap();
        store.save(&doc, "set").unwrap();
    }

    #[test]
    fn expired_primary_resolves_the_fallback_candidate() {
        let (s, dir) = store("chain-open");
        seed_chain(&s);
        let params = serde_json::json!({ "binding": "worker" });
        let (params, custody) = open_params(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(params["spec"]["command"]["program"].as_str(), Some(CAT));
        // The pin names the candidate that serves, not the expired primary.
        assert_eq!(custody.profile, "q");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A live chain resolves every candidate in order — primary first —
    /// so the relay can walk the list when an open fails downstream.
    #[test]
    fn chain_orders_live_candidates_primary_first() {
        let (s, dir) = store("chain-order");
        seed_chain(&s);
        let params = serde_json::json!({ "binding": "duo" });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].custody.profile, "p");
        assert_eq!(chain[1].custody.profile, "q");
        assert_eq!(
            chain[0].params["spec"]["command"]["program"].as_str(),
            Some(ECHO)
        );
        assert_eq!(
            chain[1].params["spec"]["command"]["program"].as_str(),
            Some(CAT)
        );
        // Distinct candidates pin distinct spec hashes under one selector.
        assert_ne!(chain[0].custody.spec_hash, chain[1].custody.spec_hash);
        assert_eq!(chain[0].custody.selector, "binding:duo");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn chain_custody_stays_with_the_loaded_snapshot_during_rotation() {
        let (s, dir) = store("rotate");
        seed_chain(&s);
        let before = std::fs::read(s.registry_path()).unwrap();
        let mut next = s.load().unwrap();
        next.agents.get_mut("a").unwrap().spec.command.program = CAT.into();
        let chain = resolve_virtual_chain(&s, Selector::Binding("duo"), None, None, |id, _| {
            if id == "a" {
                s.save(&next, "rotate").unwrap();
            }
            None
        })
        .unwrap();
        let after = std::fs::read(s.registry_path()).unwrap();
        assert_ne!(before, after);
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].agent.spec().command.program, ECHO);
        for candidate in chain {
            assert_eq!(candidate.custody.registry_hash, fnv1a_hex(&before));
        }

        let params = serde_json::json!({"binding": "duo"});
        let reopened = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(reopened.len(), 2);
        assert_eq!(reopened[0].params["spec"]["command"]["program"], CAT);
        for candidate in reopened {
            assert_eq!(candidate.custody.registry_hash, fnv1a_hex(&after));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lane_alternates_precede_the_next_profile_and_carry_the_patch() {
        let (s, dir) = store("lane-alternates");
        seed_chain(&s);
        let mut doc = s.load().unwrap();
        let alternate = serde_json::from_value(serde_json::json!({
            "id": "a", "lane": "acp",
            "command": {"program": CAT, "args": [],
                "env": {"sanitized": {"inherit": [], "set": {}}}}
        }))
        .unwrap();
        doc.agents.get_mut("a").unwrap().alternates.push(alternate);
        s.save(&doc, "set").unwrap();
        let before = std::fs::read(s.registry_path()).unwrap();
        let servers = serde_json::json!([{
            "name": "task-tools", "command": CAT, "args": [], "env": []
        }]);
        let params = serde_json::json!({
            "binding": "duo", "cwd": "/tmp/workspace",
            "patch": {"mcpServers": servers}, "options": {"model": "explicit"}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        // Both cli variants (p's primary and q's whole agent) cannot
        // register the patched MCP servers, so they leave the failover
        // order; the acp alternate is the only candidate that can serve.
        assert_eq!(chain.len(), 1);
        assert_eq!(
            chain
                .iter()
                .map(|c| c.custody.profile.as_str())
                .collect::<Vec<_>>(),
            ["p"]
        );
        assert_eq!(chain[0].params["spec"]["lane"], "acp");
        assert_eq!(chain[0].params["spec"]["mcp_servers"], servers);
        for candidate in &chain {
            assert_eq!(candidate.params["cwd"], "/tmp/workspace");
            assert_eq!(candidate.params["options"]["model"], "explicit");
        }
        assert_eq!(std::fs::read(s.registry_path()).unwrap(), before);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A cli lane cannot register the session's MCP servers: when the
    /// chain still holds a servable candidate, the refused lane leaves the
    /// failover order instead of standing last where its guaranteed
    /// refusal would mask the real last failure. A chain with nothing
    /// else keeps one refused candidate so a4aa still answers with the
    /// stable `agent_mcp_server_invalid` code.
    #[test]
    fn cli_lane_without_mcp_surface_leaves_the_chain_unless_alone() {
        let (s, dir) = store("cli-mcp-order");
        let mut doc = awp::RegistryDocument::default();
        let acp: a4aa::AgentSpec = serde_json::from_value(serde_json::json!({
            "id": "dual", "lane": "acp",
            "command": {"program": CAT, "args": ["acp"],
                "env": {"sanitized": {"inherit": [], "set": {}}}}
        }))
        .unwrap();
        let cli: a4aa::AgentSpec = serde_json::from_value(serde_json::json!({
            "id": "dual", "lane": "cli", "promptChannel": "arg-only",
            "command": {"program": ECHO, "args": ["{prompt}"],
                "env": {"sanitized": {"inherit": [], "set": {}}}}
        }))
        .unwrap();
        let mut entry = awp::AgentEntry::single(acp);
        entry.alternates.push(cli);
        doc.agents.insert("dual".into(), entry);
        doc.profiles.insert(
            "p".into(),
            serde_json::from_value(serde_json::json!({"agent": "dual"})).unwrap(),
        );
        doc.bindings.insert(
            "worker".into(),
            serde_json::from_value(serde_json::json!({"profile": "p"})).unwrap(),
        );
        s.save(&doc, "set").unwrap();

        let servers = serde_json::json!([{
            "name": "task-tools", "command": CAT, "args": [], "env": []
        }]);
        let params = serde_json::json!({
            "binding": "worker", "patch": {"mcpServers": servers}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].params["spec"]["lane"], "acp");

        // The same agent with only the cli lane: the refused candidate
        // stays so a4aa emits the typed refusal instead of a resolve error.
        let mut doc = s.load().unwrap();
        let only_cli = doc.agents.get_mut("dual").unwrap();
        only_cli.spec = only_cli.alternates.pop().unwrap();
        s.save(&doc, "set").unwrap();
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].params["spec"]["lane"], "cli");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mcp_patch_uses_acp_when_the_sdk_primary_cannot_register_tools() {
        let (s, dir) = store("sdk-acp-mcp");
        let mut unit = awp::preset::instantiate("dsh", "p").unwrap();
        let entry = &mut unit.agent;
        for spec in std::iter::once(&mut entry.spec).chain(entry.alternates.iter_mut()) {
            spec.command.program = CAT.into();
        }
        let mut doc = awp::RegistryDocument::default();
        doc.agents.insert(unit.agent.spec.id.clone(), unit.agent);
        doc.profiles.insert("p".into(), unit.profile);
        s.save(&doc, "set").unwrap();
        let params = serde_json::json!({
            "profile": "p", "patch": {"mcpServers": [{
                "name": "task-tools", "command": CAT, "args": [], "env": []
            }]}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].params["spec"]["lane"], "acp");
        assert_eq!(
            chain[0].params["spec"]["command"]["args"],
            serde_json::json!(["acp"])
        );
        assert_eq!(
            chain[0].params["spec"]["mcp_servers"][0]["name"],
            "task-tools"
        );
        assert_eq!(chain[0].custody.profile, "p");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The warden incident, replayed at the custody layer: codex-auto's
    /// entry is regenerated from card specs over the existing one. With
    /// host declarations carried across the rewrite, the rpc lane still
    /// admits the session's MCP servers instead of failing admission and
    /// degrading the open to the cli alternate that cannot serve them.
    #[test]
    fn rematerialized_codex_keeps_the_rpc_lane_for_mcp_opens() {
        let (s, dir) = store("codex-rpc-mcp");
        let mut doc = awp::RegistryDocument::default();
        awp::preset::apply_preset(&mut doc, "p", "codex").unwrap();
        {
            let entry = doc.agents.get_mut("codex-auto").unwrap();
            let a4aa::LaneSpec::Rpc(rpc) = &mut entry.spec.lane else {
                panic!("codex drives the rpc lane");
            };
            rpc.mcp_config.as_mut().unwrap().tools_approval_servers =
                vec!["project-automation".into()];
        }
        s.save(&doc, "set").unwrap();

        // The registry rewrite: preset re-materialization over the entry.
        let mut doc = s.load().unwrap();
        awp::preset::apply_preset(&mut doc, "p2", "codex").unwrap();
        // Deterministic programs: open-time verification checks resolution.
        {
            let entry = doc.agents.get_mut("codex-auto").unwrap();
            for spec in std::iter::once(&mut entry.spec).chain(entry.alternates.iter_mut()) {
                spec.command.program = CAT.into();
            }
        }
        s.save(&doc, "set").unwrap();

        let params = serde_json::json!({
            "profile": "p", "patch": {"mcpServers": [{
                "name": "project-automation", "command": CAT, "args": [], "env": []
            }]}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].params["spec"]["lane"], "rpc");
        assert_eq!(
            chain[0].params["spec"]["mcpConfig"]["toolsApprovalServers"],
            serde_json::json!(["project-automation"])
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fully_expired_chain_reports_no_candidate() {
        let (s, dir) = store("chain-spent");
        seed_chain(&s);
        let params = serde_json::json!({ "binding": "spent" });
        let err = open_chain(&s, params.as_object().unwrap()).unwrap_err();
        assert!(err.to_string().contains("no candidate available"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Differently-tuned candidates behind one binding: restating the
    /// primary's declared tuning must not pin it onto the fallback —
    /// each candidate serves with the tuning its profile declares.
    #[test]
    fn restated_tuning_lets_each_candidate_serve_its_own() {
        let (s, dir) = store("tuned-chain");
        let doc: awp::RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": {
                "a": { "id": "a", "lane": "cli",
                    "args": ["-m", "{model}", "-e", "{effort}"],
                    "command": { "program": ECHO, "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } },
                "b": { "id": "b", "lane": "cli",
                    "args": ["-m", "{model}", "-e", "{effort}"],
                    "command": { "program": CAT, "args": [],
                        "env": { "sanitized": { "inherit": [], "set": {} } } } }
            },
            "profiles": {
                "p": { "agent": "a", "model": "m-p", "effort": "high" },
                "q": { "agent": "b", "model": "m-q", "effort": "low" }
            },
            "bindings": { "duo": { "profile": "p", "fallbacks": ["q"] } }
        }))
        .unwrap();
        s.save(&doc, "set").unwrap();

        // The host restates the binding's declared tuning — both
        // candidates still serve their own declared values.
        let params = serde_json::json!({
            "binding": "duo", "options": {"model": "m-p", "effort": "high"}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].params["options"]["model"], "m-p");
        assert_eq!(chain[0].params["options"]["effort"], "high");
        assert_eq!(chain[1].params["options"]["model"], "m-q");
        assert_eq!(chain[1].params["options"]["effort"], "low");

        // A genuine override (differing from the primary's declaration)
        // pins every candidate — the role stays identically tuned.
        let params = serde_json::json!({
            "binding": "duo", "options": {"model": "m-x"}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].params["options"]["model"], "m-x");
        assert_eq!(chain[1].params["options"]["model"], "m-x");
        // ... while unstated fields still gap-fill per candidate.
        assert_eq!(chain[1].params["options"]["effort"], "low");

        // No request tuning at all: declarations carry the session.
        let params = serde_json::json!({ "binding": "duo" });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].params["options"]["model"], "m-p");
        assert_eq!(chain[1].params["options"]["effort"], "low");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn patch_lands_on_the_serving_candidate() {
        let (s, dir) = store("chain-patch");
        seed_chain(&s);
        let params = serde_json::json!({
            "binding": "worker",
            "patch": { "env": { "TUNED": "1" } }
        });
        let (params, _) = open_params(&s, params.as_object().unwrap()).unwrap();
        // The fallback serves, so its env carries the patch — a patch that
        // only reached the expired primary would drop silently.
        assert_eq!(
            params["spec"]["command"]["env"]["sanitized"]["set"]["TUNED"].as_str(),
            Some("1")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_selector_and_unknown_binding_fail() {
        let (s, dir) = store("bad");
        seed(&s);
        let empty = serde_json::json!({});
        assert!(open_params(&s, empty.as_object().unwrap()).is_err());
        let both = serde_json::json!({"profile": "p", "binding": "worker"});
        assert!(open_params(&s, both.as_object().unwrap()).is_err());
        let unknown = serde_json::json!({"binding": "nope"});
        assert!(open_params(&s, unknown.as_object().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resolve_spec_env_handles_inherit_all_and_drops_unresolved() {
        const SOURCE: &str = "VA_TEST_RECIPE_SOURCE";
        let Ok(env_source) = std::env::var(SOURCE) else {
            let name = test_env_name("env-source");
            let child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", std::thread::current().name().unwrap()])
                .env(SOURCE, &name)
                .env(&name, test_secret("resolved-token"))
                .env_remove("UNSET_PROXY_VAR_999")
                .status()
                .unwrap();
            assert!(child.success());
            return;
        };
        let token_recipe = test_env_name("token-recipe");
        let resolved = std::env::var(&env_source).unwrap();
        let api_token = test_env_name("api-token");
        let mut secrets = std::collections::BTreeMap::new();
        secrets.insert(
            token_recipe.clone(),
            vec![awp::SecretRecipe::Env {
                env: env_source.clone(),
            }],
        );

        let mut spec = serde_json::json!({
            "command": {
                "env": {
                    "inheritAll": {
                        "set": {
                            (api_token.clone()): {"secret": {"secret": token_recipe}},
                            "OPTIONAL_PROXY": {"hostEnv": {"host_env": "UNSET_PROXY_VAR_999"}},
                            "STATIC_VAL": "literal"
                        }
                    }
                }
            },
            "authKey": {"hostEnv": {"host_env": &api_token}}
        });

        resolve_spec_env(&mut spec, &secrets);

        let set = spec["command"]["env"]["inheritAll"]["set"]
            .as_object()
            .unwrap();
        assert_eq!(set[api_token.as_str()].as_str(), Some(resolved.as_str()));
        assert_eq!(set["STATIC_VAL"].as_str(), Some("literal"));
        assert!(!set.contains_key("OPTIONAL_PROXY"));
    }

    #[test]
    fn an_owned_session_address_reaches_only_its_owning_agent() {
        let (s, dir) = store("address");
        seed_chain(&s);
        // `duo` resolves [p on agent a, q on agent b]: the address owned
        // by agent b skips the primary entirely.
        let params = serde_json::json!({
            "binding": "duo",
            "resume": {"agent": "b", "session": "ses-b-1"}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].agent, "a");
        assert!(chain[0].params.get("resume").is_none());
        assert_eq!(chain[1].agent, "b");
        assert_eq!(chain[1].params["resume"].as_str(), Some("ses-b-1"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_bare_session_id_attaches_to_the_first_candidate_only() {
        let (s, dir) = store("bare");
        seed_chain(&s);
        let params = serde_json::json!({
            "binding": "duo",
            "resume": "ses-legacy"
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert_eq!(chain[0].params["resume"].as_str(), Some("ses-legacy"));
        assert!(chain[1].params.get("resume").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_address_without_its_owner_in_chain_attaches_nowhere() {
        let (s, dir) = store("ownerless");
        seed_chain(&s);
        let params = serde_json::json!({
            "binding": "duo",
            "resume": {"agent": "codex", "session": "rollout-1"}
        });
        let chain = open_chain(&s, params.as_object().unwrap()).unwrap();
        assert!(chain.iter().all(|c| c.params.get("resume").is_none()));
        let _ = std::fs::remove_dir_all(dir);
    }

    fn candidate(agent: &str, profile: &str, resume: Option<&str>) -> Candidate {
        let mut params = serde_json::json!({"spec": {"command": {}}});
        if let Some(resume) = resume {
            params["resume"] = serde_json::json!(resume);
        }
        Candidate {
            agent: agent.to_string(),
            params,
            custody: Custody {
                selector: "binding:worker".into(),
                profile: profile.to_string(),
                spec_hash: "0".repeat(16),
                registry_hash: "0".repeat(16),
                va_version: "test",
            },
        }
    }

    #[test]
    fn failover_reattaches_the_superseded_session_to_the_same_agent_only() {
        let same = candidate("a", "p", Some("ancestor"));
        let params = failover_params(&same, "a", "ses-current");
        // The superseded session's own id replaces whatever ancestor
        // binding the original open carried.
        assert_eq!(params["resume"].as_str(), Some("ses-current"));

        let foreign = candidate("b", "q", Some("ancestor"));
        let params = failover_params(&foreign, "a", "ses-current");
        assert!(params.get("resume").is_none());
    }

    #[test]
    fn stale_session_refusals_are_typed_not_sniffed() {
        let typed = serde_json::json!({"error": {"data": {"code": "agent_session_not_found"}}});
        assert!(stale_session_refusal(&typed["error"]));
        let unsupported =
            serde_json::json!({"error": {"data": {"code": "agent_session_resume_unsupported"}}});
        assert!(stale_session_refusal(&unsupported["error"]));
        let quota = serde_json::json!({"error": {"data": {"code": "agent_quota_exhausted"}}});
        assert!(!stale_session_refusal(&quota["error"]));
    }

    #[test]
    fn a_spent_chain_annotates_attempts_and_the_hop_ledger() {
        let custody = Custody {
            selector: "binding:worker".into(),
            profile: "p".into(),
            spec_hash: "0".repeat(16),
            registry_hash: "0".repeat(16),
            va_version: "test",
        };
        let refusal = serde_json::json!({
            "data": {"code": "agent_session_not_found", "stage": "session/open"}
        });
        let hops = vec![hop_record(&custody, &refusal)];
        let mut error = serde_json::json!({"code": -32603, "message": "refused"});
        annotate_chain_failure(&mut error, 3, &hops);
        assert_eq!(error["data"]["attempts"], 3);
        assert_eq!(error["data"]["hops"][0]["profile"], "p");
        assert_eq!(error["data"]["hops"][0]["code"], "agent_session_not_found");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_virtual_chain_verifies_seal_stamps_program_and_walks_cooldowns() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("va-inproc-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert!(Store::open_if_present(&root).unwrap().is_none());

        let store = Store::open(&root).unwrap();
        let bundle_bin = root.join("app-bundle-agent");
        std::fs::write(&bundle_bin, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&bundle_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let doc: awp::RegistryDocument = serde_json::from_value(serde_json::json!({
            "agents": {
                "bundled-agent": {
                    "id": "bundled-agent",
                    "lane": "acp",
                    "command": { "program": "not-on-path-bundled-cli", "args": ["acp"] }
                }
            },
            "profiles": {
                "primary-p": { "agent": "bundled-agent", "model": "m-primary", "instructions": "Be primary." },
                "backup-p": { "agent": "bundled-agent", "model": "m-backup", "instructions": "Be backup." }
            },
            "bindings": {
                "reviewer": {
                    "profile": "primary-p",
                    "prompt": "Audit diff.",
                    "fallbacks": ["backup-p"]
                }
            }
        }))
        .unwrap();
        store.save(&doc, "test-setup").unwrap();
        let reopened = Store::open_if_present(&root).unwrap().unwrap();
        let now = awp::jiff::Timestamp::now();
        let chain = resolve_virtual_chain_at(
            &reopened,
            Selector::Binding("reviewer"),
            None,
            None,
            &now,
            |_, _| Some(bundle_bin.clone()),
        )
        .unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].custody.profile, "primary-p");
        assert_eq!(chain[1].custody.profile, "backup-p");
        assert_eq!(
            chain[0].agent.spec().command.program,
            bundle_bin.to_string_lossy()
        );
        assert!(chain[0]
            .agent
            .profile()
            .instructions
            .as_deref()
            .unwrap_or_default()
            .contains("Audit diff."));

        let mut book = awp::CooldownBook::new();
        let mut quota = a4aa::AdapterError::permanent("agent_quota_exhausted", "session/prompt");
        quota.failure_class = Some(a4aa::FailureClass::QuotaExhausted);
        book.record(chain[0].agent.profile(), &quota, &now);
        let cooled = resolve_virtual_chain_at(
            &reopened,
            Selector::Binding("reviewer"),
            None,
            Some(&book),
            &now,
            |_, _| Some(bundle_bin.clone()),
        )
        .unwrap();
        assert_eq!(cooled.len(), 1);
        assert_eq!(cooled[0].custody.profile, "backup-p");
        let _ = std::fs::remove_dir_all(&root);
    }
}
