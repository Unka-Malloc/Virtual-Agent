//! Canonical registry naming.
//!
//! Two naming rules live here so every custody write and the one-shot
//! migration share one implementation:
//!
//! * an agent id names the auto-lane policy, `<binary>-auto`, never a
//!   particular lane or a legacy `-default` spelling;
//! * a profile id is derived from its fields,
//!   `<Harness>:<Provider>:<Model>:<Effort>`, title-cased with empty
//!   segments skipped. The operator supplies the profile's content, not a
//!   hand-written slug.
//!
//! The derivation is deliberately conservative: a field that is not
//! declared (no model, no effort, no provider prefix) yields an empty
//! segment and disappears. It never invents a provider or a model. A
//! profile may pin an explicit display label for the harness, provider or
//! model in its `extensions` map (`harness`, `provider`, `modelLabel`)
//! when the wire identifier is ambiguous; those labels are fields of the
//! profile too and are title-cased the same way.

use crate::{Error, Result};
use awp::{Binding, Fallback, ProfilePatch, RegistryDocument};
use std::collections::{BTreeMap, BTreeSet};

/// Collapse a legacy `-default` agent id, or a bare binary name, onto the
/// canonical auto-lane policy id. An id that already ends in `-auto` is
/// left alone, and a dedicated `-agent` id (the audit agent) is not a
/// per-binary lane policy and is preserved.
pub fn canonical_agent_id(id: &str) -> String {
    let id = id.trim();
    if id.is_empty() {
        return String::new();
    }
    if id.ends_with("-auto") || id.ends_with("-agent") {
        return id.to_string();
    }
    if let Some(base) = id.strip_suffix("-default") {
        return format!("{base}-auto");
    }
    format!("{id}-auto")
}

/// Derive the canonical profile id from the fields already declared on the
/// patch. The backing agent supplies the harness label when the profile
/// does not pin one; the model supplies its provider prefix.
pub fn canonical_profile_id(_doc: &RegistryDocument, profile: &ProfilePatch) -> String {
    let agent_id = profile.agent.as_deref().unwrap_or("");
    canonical_profile_id_for_agent(agent_id, profile)
}

/// The harness label for a binary/policy id. Most ids title-case cleanly;
/// the two that do not (`dsh` is an acronym, `cursor-agent` names a
/// product, not a lane) carry their conventional label here.
fn harness_from_agent_id(agent_id: &str) -> String {
    let base = agent_id
        .strip_suffix("-auto")
        .or_else(|| agent_id.strip_suffix("-default"))
        .unwrap_or(agent_id);
    match base {
        "dsh" => "DeepSeek Harness".to_owned(),
        "cursor-agent" => "Cursor".to_owned(),
        _ => base.to_owned(),
    }
}

fn canonical_profile_id_for_agent(agent_id: &str, profile: &ProfilePatch) -> String {
    let extensions = profile.extensions.as_ref();
    let hint = |key: &str| {
        extensions
            .and_then(|map| map.get(key))
            .and_then(|value| value.as_str())
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };

    // The harness is the binary/policy name (`<binary>-auto`), not the
    // agent's display label: the display label may carry a vendor prefix
    // ("Google Antigravity") or a product suffix ("Claude Code") that does
    // not belong in the id. `extensions.harness` can pin a different
    // human-readable harness label when the binary name is an acronym.
    let harness = hint("harness")
        .map(str::to_owned)
        .unwrap_or_else(|| harness_from_agent_id(agent_id));

    let (model_provider, model_id) = split_model(profile.model.as_deref());
    let provider = hint("provider")
        .map(str::to_owned)
        .or(model_provider)
        .unwrap_or_default();
    let model = hint("modelLabel")
        .map(str::to_owned)
        .or(model_id)
        .unwrap_or_default();
    let model = strip_effort_suffix(&model, profile.effort.as_deref());

    let segments = [
        title_segment(&harness),
        title_segment(&provider),
        title_segment(&model),
        title_segment(profile.effort.as_deref().unwrap_or("")),
    ];
    let id = segments
        .into_iter()
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join(":");
    if id.is_empty() {
        // A profile with no agent, no model and no effort cannot derive an
        // id; the caller's verifier will name the missing agent. Returning
        // an empty id keeps the refusal deterministic instead of guessing.
        return String::new();
    }
    id
}

/// Split the two shapes a profile model may use: a plain
/// `provider/model` label, or a JSON pair `["provider","model"]` used by
/// the harnesses that address a provider and a model separately. The
/// second half of a pair may itself carry a provider prefix; the model
/// segment never repeats it.
fn split_model(raw: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return (None, None);
    };
    if let Ok(serde_json::Value::Array(parts)) = serde_json::from_str::<serde_json::Value>(raw) {
        if parts.len() >= 2 {
            if let (Some(provider), Some(model)) = (parts[0].as_str(), parts[1].as_str()) {
                let model = model.rsplit('/').next().unwrap_or(model);
                return (Some(provider.to_owned()), Some(model.to_owned()));
            }
        }
    }
    match raw.split_once('/') {
        Some((provider, model)) => (
            Some(provider.to_owned()),
            Some(model.rsplit('/').next().unwrap_or(model).to_owned()),
        ),
        None => (None, Some(raw.to_owned())),
    }
}

/// Models such as `gemini-3.8-flash-high` often repeat the declared effort
/// in their own name. The canonical effort segment carries it once; strip
/// only a trailing `-<effort>` that exactly matches, and never reduce the
/// model to nothing.
fn strip_effort_suffix(model: &str, effort: Option<&str>) -> String {
    let model = model.trim();
    let Some(effort) = effort.map(str::trim).filter(|effort| !effort.is_empty()) else {
        return model.to_owned();
    };
    let suffix = format!("-{effort}");
    if model.len() > suffix.len() && model.to_ascii_lowercase().ends_with(&suffix) {
        model[..model.len() - suffix.len()].to_owned()
    } else {
        model.to_owned()
    }
}

/// Title-case one colon-separated segment. Words are split on whitespace,
/// `-` and `_`; the result is joined with `-` so a model label can never
/// introduce another id separator. Known acronyms and mixed-case product
/// names keep their conventional spelling.
fn title_segment(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    let words: Vec<String> = raw
        .split(['-', '_', ' '])
        .filter(|word| !word.is_empty())
        .map(title_word)
        .collect();
    words.join("-")
}

fn title_word(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    let known = match lower.as_str() {
        "ai" => "AI",
        "api" => "API",
        "acp" => "ACP",
        "cli" => "CLI",
        "glm" => "GLM",
        "gpt" => "GPT",
        "mcp" => "MCP",
        "openai" => "OpenAI",
        "rpc" => "RPC",
        "sdk" => "SDK",
        "swe" => "SWE",
        "xhigh" => "XHigh",
        "deepseek" => "DeepSeek",
        "opencode" => "OpenCode",
        "commandcode" => "CommandCode",
        _ => "",
    };
    if !known.is_empty() {
        return known.to_owned();
    }
    // Preserve an already-uppercase token (a product acronym the table does
    // not know yet); otherwise title-case it.
    let letters: Vec<char> = word.chars().filter(|ch| ch.is_alphabetic()).collect();
    if letters.len() > 1 && letters.iter().all(|ch| ch.is_uppercase()) {
        return word.to_owned();
    }
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => {
            let mut out = first.to_uppercase().to_string();
            out.push_str(&chars.as_str().to_lowercase());
            out
        }
        None => String::new(),
    }
}

/// What one migration changed. `merged` names old profile ids whose
/// canonical replacement already existed with identical serving fields,
/// so the duplicate entry was folded into it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Migration {
    pub agents: usize,
    pub profiles: usize,
    pub bindings: usize,
    pub merged: Vec<String>,
}

/// Rewrite a document to the canonical naming policy in one pass:
/// `-default` agents become `-auto`, every profile key is derived from its
/// fields, and every binding follows the profile it names. A canonical id
/// that already exists with different serving fields is a refusal, not a
/// silent overwrite; two functionally identical entries fold into one.
pub fn migrate(doc: &mut RegistryDocument) -> Result<Migration> {
    let mut report = Migration::default();

    // 1. Agent ids.
    let mut agent_map: BTreeMap<String, String> = BTreeMap::new();
    for id in doc.agents.keys() {
        let canonical = canonical_agent_id(id);
        if canonical != *id {
            agent_map.insert(id.clone(), canonical);
        }
    }
    ensure_unique_targets("agent", doc.agents.keys(), &agent_map)?;
    if !agent_map.is_empty() {
        let mut agents = BTreeMap::new();
        for (id, mut entry) in std::mem::take(&mut doc.agents) {
            let canonical = agent_map.get(&id).cloned().unwrap_or(id);
            entry.spec.id = canonical.clone();
            for alternate in &mut entry.alternates {
                alternate.id = canonical.clone();
            }
            agents.insert(canonical, entry);
        }
        doc.agents = agents;
        report.agents = agent_map.len();
    }
    for profile in doc.profiles.values_mut() {
        if let Some(agent) = profile.agent.as_mut() {
            if let Some(canonical) = agent_map.get(agent) {
                *agent = canonical.clone();
            }
        }
    }

    // 2. Profile ids. Profiles are taken out so the new key can be derived
    // against the already-renamed agent table without a mutable/immutable
    // borrow collision.
    let old_profiles = std::mem::take(&mut doc.profiles);
    let mut profile_map: BTreeMap<String, String> = BTreeMap::new();
    let mut profiles: BTreeMap<String, ProfilePatch> = BTreeMap::new();
    let mut origin: BTreeMap<String, String> = BTreeMap::new();
    for (old_id, mut profile) in old_profiles {
        let canonical = if let Some(agent) = profile.agent.as_deref() {
            canonical_profile_id_for_agent(agent, &profile)
        } else {
            String::new()
        };
        if canonical.is_empty() {
            return Err(Error(format!(
                "cannot derive a canonical id for profile {old_id}: it declares no agent, model or effort"
            )));
        }
        if origin.contains_key(&canonical) {
            let existing_id = origin
                .get(&canonical)
                .cloned()
                .unwrap_or_else(|| canonical.clone());
            let existing = profiles
                .get(&canonical)
                .expect("profile was inserted under its canonical id");
            if !same_serving_fields(existing, &profile) {
                return Err(Error(format!(
                    "profile ids {existing_id} and {old_id} both derive as {canonical} but declare different serving fields; resolve the duplicate first"
                )));
            }
            report.merged.push(old_id.clone());
            profile_map.insert(old_id, canonical);
            continue;
        }
        origin.insert(canonical.clone(), old_id.clone());
        profile_map.insert(old_id.clone(), canonical.clone());
        if profile.name.as_deref() != Some(canonical.as_str()) {
            profile.name = Some(canonical.clone());
        }
        profiles.insert(canonical, profile);
    }
    doc.profiles = profiles;
    report.profiles = profile_map.iter().filter(|(old, new)| old != new).count();

    // 3. Bindings follow their profiles.
    for binding in doc.bindings.values_mut() {
        if remap_binding(binding, &profile_map) {
            report.bindings += 1;
        }
    }

    if report.agents == 0 && report.profiles == 0 && report.merged.is_empty() {
        return Ok(report);
    }
    awp::Registry::from_document(doc.clone())
        .map_err(|error| Error(format!("migrated document is invalid: {error}")))?;
    Ok(report)
}

fn ensure_unique_targets<'a>(
    kind: &str,
    ids: impl Iterator<Item = &'a String>,
    map: &BTreeMap<String, String>,
) -> Result<()> {
    let existing: BTreeSet<&String> = ids.collect();
    let mut targets = BTreeSet::new();
    for canonical in map.values() {
        if existing.contains(canonical) && map.get(canonical).is_none() {
            return Err(Error(format!(
                "{kind} id {canonical} already exists and a legacy id also maps onto it"
            )));
        }
        if !targets.insert(canonical) {
            return Err(Error(format!("two {kind} ids map onto {canonical}")));
        }
    }
    Ok(())
}

/// Whether two patches describe the same serving profile. Display names
/// and the scheduler's state key are custody labels, not the model or
/// effort that the profile id is derived from, so a duplicate that differs
/// only in those labels is safe to fold.
fn same_serving_fields(a: &ProfilePatch, b: &ProfilePatch) -> bool {
    let mut a = a.clone();
    let mut b = b.clone();
    a.name = None;
    b.name = None;
    a.state_key = None;
    b.state_key = None;
    a == b
}

fn remap_binding(binding: &mut Binding, map: &BTreeMap<String, String>) -> bool {
    let mut changed = false;
    let mut remap = |id: &mut String| {
        if let Some(canonical) = map.get(id) {
            if canonical != id {
                *id = canonical.clone();
                changed = true;
            }
        }
    };
    match binding {
        Binding::Profile(profile) => remap(profile),
        Binding::Full(full) => {
            remap(&mut full.profile);
            for fallback in &mut full.fallbacks {
                match fallback {
                    Fallback::Id(id) => remap(id),
                    Fallback::Windowed(entry) => remap(&mut entry.profile),
                }
            }
        }
        Binding::None => {}
    }
    changed
}

/// Rewrite every binding reference from one profile id to another. Used
/// when a write computes a canonical id for an existing entry.
pub fn remap_profile_refs(doc: &mut RegistryDocument, old: &str, new: &str) -> usize {
    if old == new {
        return 0;
    }
    let map = BTreeMap::from([(old.to_owned(), new.to_owned())]);
    let mut changed = 0;
    for binding in doc.bindings.values_mut() {
        if remap_binding(binding, &map) {
            changed += 1;
        }
    }
    changed
}

/// Rewrite the agent reference on every profile that names one agent id.
/// Used when `va set agent` folds a legacy id onto its `-auto` form.
pub fn remap_agent_refs(doc: &mut RegistryDocument, old: &str, new: &str) -> usize {
    if old == new {
        return 0;
    }
    let mut changed = 0;
    for profile in doc.profiles.values_mut() {
        if profile.agent.as_deref() == Some(old) {
            profile.agent = Some(new.to_owned());
            changed += 1;
        }
    }
    changed
}

/// Every profile id a binding names, primary first.
pub fn binding_profiles(binding: &Binding) -> Vec<String> {
    let mut out = vec![binding.profile().to_owned()];
    out.extend(
        binding
            .fallbacks()
            .iter()
            .map(|fallback| fallback.profile().to_owned()),
    );
    out
}

/// Check the profile id a write is about to use. `replacing` is the id the
/// caller is updating: an existing entry under that id is the same profile,
/// not a collision. Any other entry already parked at the canonical id is
/// refused so a write can never silently overwrite a different profile.
pub fn admit_profile_id(
    doc: &RegistryDocument,
    canonical: &str,
    replacing: Option<&str>,
) -> Result<()> {
    if canonical.is_empty() {
        return Err(Error(
            "profile id cannot be derived: declare an agent, model or effort".into(),
        ));
    }
    if let Some(replacing) = replacing {
        if replacing == canonical {
            return Ok(());
        }
    }
    if doc.profiles.contains_key(canonical) {
        return Err(Error(format!(
            "profile {canonical} already exists; edit it instead of writing a second entry"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use awp::AgentEntry;
    use serde_json::json;

    fn doc_with_pi() -> RegistryDocument {
        let mut doc = RegistryDocument::default();
        let entry: AgentEntry = serde_json::from_value(json!({
            "id": "pi-auto",
            "clientName": "Pi",
            "lane": "rpc",
            "prompt": {"method": "prompt", "params": {"message": "{prompt}"}},
            "command": {"program": "pi", "args": ["--mode", "rpc"]},
        }))
        .unwrap();
        doc.agents.insert("pi-auto".into(), entry);
        doc
    }

    fn profile(model: &str, effort: &str) -> ProfilePatch {
        let mut patch = ProfilePatch {
            agent: Some("pi-auto".into()),
            model: Some(model.into()),
            effort: Some(effort.into()),
            ..Default::default()
        };
        patch.extensions = None;
        patch
    }

    #[test]
    fn agent_ids_name_the_auto_policy() {
        assert_eq!(canonical_agent_id("pi-default"), "pi-auto");
        assert_eq!(canonical_agent_id("pi"), "pi-auto");
        assert_eq!(canonical_agent_id("pi-auto"), "pi-auto");
        assert_eq!(
            canonical_agent_id("relv-auditor-agent"),
            "relv-auditor-agent"
        );
    }

    #[test]
    fn profile_ids_follow_harness_provider_model_effort() {
        let doc = doc_with_pi();
        assert_eq!(
            canonical_profile_id(&doc, &profile("openai/gpt-6.1-sol", "high")),
            "Pi:OpenAI:GPT-6.1-Sol:High"
        );
        assert_eq!(
            canonical_profile_id(&doc, &profile("openai/gpt-6.1-sol", "xhigh")),
            "Pi:OpenAI:GPT-6.1-Sol:XHigh"
        );
    }

    #[test]
    fn a_pair_shaped_model_and_an_effort_suffix_are_normalized() {
        let doc = doc_with_pi();
        assert_eq!(
            canonical_profile_id(
                &doc,
                &profile(r#"["command-code","deepseek/deepseek-v4.1-flash"]"#, "high")
            ),
            "Pi:Command-Code:DeepSeek-V4.1-Flash:High"
        );
        let mut with_suffix = profile("gemini-3.8-flash-high", "high");
        with_suffix.extensions = Some(BTreeMap::from([("provider".into(), json!("google"))]));
        assert_eq!(
            canonical_profile_id(&doc, &with_suffix),
            "Pi:Google:Gemini-3.8-Flash:High"
        );
    }

    #[test]
    fn missing_segments_are_skipped() {
        let doc = doc_with_pi();
        let mut patch = ProfilePatch {
            agent: Some("pi-auto".into()),
            ..Default::default()
        };
        patch.extensions = None;
        assert_eq!(canonical_profile_id(&doc, &patch), "Pi");
    }

    #[test]
    fn migration_renames_agents_profiles_and_bindings() {
        let mut doc = doc_with_pi();
        let legacy = doc.agents.remove("pi-auto").unwrap();
        let mut legacy = legacy;
        legacy.spec.id = "pi-default".into();
        doc.agents.insert("pi-default".into(), legacy);
        let mut old_profile = profile("openai/gpt-6.1-sol", "high");
        old_profile.agent = Some("pi-default".into());
        doc.profiles.insert("pi-gpt61-sol-high".into(), old_profile);
        let mut fallback = profile("openai/gpt-6.1-sol", "xhigh");
        fallback.agent = Some("pi-default".into());
        doc.profiles.insert("pi-gpt61-sol-xhigh".into(), fallback);
        doc.bindings.insert(
            "general-verifier".into(),
            Binding::Full(awp::BindingFull {
                profile: "pi-gpt61-sol-high".into(),
                fallbacks: vec![Fallback::Id("pi-gpt61-sol-xhigh".into())],
                ..Default::default()
            }),
        );
        let report = migrate(&mut doc).unwrap();
        assert_eq!(report.agents, 1);
        assert!(doc.agents.contains_key("pi-auto"));
        assert!(doc.profiles.contains_key("Pi:OpenAI:GPT-6.1-Sol:High"));
        assert!(doc.profiles.contains_key("Pi:OpenAI:GPT-6.1-Sol:XHigh"));
        let binding = &doc.bindings["general-verifier"];
        assert_eq!(binding.profile(), "Pi:OpenAI:GPT-6.1-Sol:High");
        assert_eq!(
            binding.fallbacks()[0].profile(),
            "Pi:OpenAI:GPT-6.1-Sol:XHigh"
        );
    }

    #[test]
    fn a_colliding_profile_is_refused() {
        let mut doc = doc_with_pi();
        doc.profiles
            .insert("a".into(), profile("openai/gpt-6.1-sol", "high"));
        let mut different = profile("openai/gpt-6.1-sol", "high");
        different.instructions = Some("a different role".into());
        doc.profiles.insert("b".into(), different);
        let err = migrate(&mut doc).unwrap_err().to_string();
        assert!(err.contains("different serving fields"), "{err}");
    }
}
