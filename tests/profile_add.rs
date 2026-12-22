//! `va profile add --preset` fills a canonical profile and runs the
//! format verifier. Ad-hoc command lines are refused.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const VA: &str = env!("CARGO_BIN_EXE_va");

fn home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("va-cli-preset-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn va(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(VA)
        .arg("--data-root")
        .arg(home)
        .env_remove("VA_CUSTODY_TREE")
        .env("PATH", "")
        .args(args)
        .output()
        .expect("spawn va")
}

fn va_path(home: &Path, path: &Path, args: &[&str]) -> std::process::Output {
    Command::new(VA)
        .arg("--data-root")
        .arg(home)
        .env_remove("VA_CUSTODY_TREE")
        .env("PATH", path)
        .args(args)
        .output()
        .expect("spawn va")
}

fn registry(home: &Path) -> Value {
    let text = std::fs::read_to_string(home.join("registry.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Profiles are keyed by their derived canonical id; the display name the
/// caller supplied is a field, not the key.
fn profile_id_by_name(doc: &Value, name: &str) -> String {
    doc["profiles"]
        .as_object()
        .and_then(|profiles| {
            profiles
                .iter()
                .find(|(_, profile)| profile["name"] == name)
                .map(|(id, _)| id.clone())
        })
        .unwrap_or_else(|| panic!("no profile named {name}: {}", doc["profiles"]))
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A bin dir holding executable stubs for the given preset ids — the
/// format verifier only checks that each preset's program resolves; the
/// stub bodies never run.
fn preset_bins(home: &Path, ids: &[&str]) -> PathBuf {
    let bin = home.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for id in ids {
        let program = match *id {
            "cursor" => "cursor-agent",
            other => other,
        };
        write_script(&bin, program, "#!/bin/sh\nexit 0\n");
    }
    bin
}

#[test]
fn preset_hermes_writes_agent_and_profile() {
    let home = home("hermes");
    let bin = preset_bins(&home, &["hermes"]);
    let out = va_path(
        &home,
        &bin,
        &["profile", "add", "reviewer", "--preset", "hermes"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = registry(&home);
    assert_eq!(doc["agents"]["hermes-auto"]["command"]["program"], "hermes");
    assert_eq!(
        doc["agents"]["hermes-auto"]["command"]["args"],
        serde_json::json!(["acp"])
    );
    assert_eq!(doc["agents"]["hermes-auto"]["lane"], "acp");
    let profile = profile_id_by_name(&doc, "reviewer");
    assert_eq!(doc["profiles"][&profile]["agent"], "hermes-auto");
    assert_eq!(doc["profiles"][&profile]["extensions"]["preset"], "hermes");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn preset_dsh_is_sdk_primary_with_the_acp_alternate() {
    let home = home("dsh");
    let bin = preset_bins(&home, &["dsh"]);
    let out = va_path(&home, &bin, &["profile", "add", "ds", "--preset", "dsh"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = registry(&home);
    // Capability ordering ranks SDK above ACP, so the auto-lane policy
    // materializes the official SDK stdio profile as primary.
    assert_eq!(
        doc["agents"]["dsh-auto"]["command"]["args"],
        serde_json::json!(["--profile", "sdk"])
    );
    assert_eq!(doc["agents"]["dsh-auto"]["lane"], "rpc");
    let alternates = doc["agents"]["dsh-auto"]["alternates"]
        .as_array()
        .expect("dsh alternates");
    assert_eq!(alternates.len(), 1);
    assert_eq!(alternates[0]["id"], "dsh-auto");
    assert_eq!(alternates[0]["lane"], "acp");
    assert_eq!(alternates[0]["command"]["args"], serde_json::json!(["acp"]));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn preset_opencode_keeps_serve_primary_and_acp_alternate() {
    let home = home("opencode");
    let bin = preset_bins(&home, &["opencode"]);
    let out = va_path(
        &home,
        &bin,
        &["profile", "add", "oc", "--preset", "opencode"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = registry(&home);
    assert_eq!(doc["agents"]["opencode-auto"]["lane"], "serve");
    assert_eq!(
        doc["agents"]["opencode-auto"]["command"]["args"],
        serde_json::json!(["serve", "--port", "0"])
    );
    let alternates = doc["agents"]["opencode-auto"]["alternates"]
        .as_array()
        .expect("opencode alternates");
    assert_eq!(alternates.len(), 1);
    assert_eq!(alternates[0]["lane"], "acp");
    assert_eq!(alternates[0]["command"]["args"], serde_json::json!(["acp"]));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn preset_pi_uses_mode_rpc() {
    let home = home("pi");
    let bin = preset_bins(&home, &["pi"]);
    let out = va_path(&home, &bin, &["profile", "add", "p", "--preset", "pi"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = registry(&home);
    assert_eq!(
        doc["agents"]["pi-auto"]["command"]["args"],
        serde_json::json!(["--mode", "rpc"])
    );
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn every_preset_generates_a_standard_profile() {
    let home = home("all");
    let bin = preset_bins(
        &home,
        &["codex", "cursor", "dsh", "hermes", "opencode", "pi"],
    );
    for id in ["codex", "cursor", "dsh", "hermes", "opencode", "pi"] {
        let name = format!("p-{id}");
        let out = va_path(&home, &bin, &["profile", "add", &name, "--preset", id]);
        assert!(out.status.success(), "{id}: {}", stderr(&out));
        let doc = registry(&home);
        let profile = profile_id_by_name(&doc, &name);
        assert_eq!(doc["profiles"][&profile]["agent"], format!("{id}-auto"));
        assert!(
            doc["agents"].get(format!("{id}-auto")).is_some(),
            "{id} agent missing"
        );
        assert!(
            doc["agents"][format!("{id}-auto")]["command"]["env"]
                .get("inheritAll")
                .is_some(),
            "{id} env is inheritAll, not a per-preset constraint"
        );
    }
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn missing_preset_is_refused() {
    let home = home("missing");
    let out = va(&home, &["profile", "add", "p"]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("missing --preset"), "{err}");
    // Validation returns before the store is opened, so the home may have
    // no registry.json. Either way the refused profile must not exist.
    let path = home.join("registry.json");
    if path.exists() {
        let doc = registry(&home);
        assert!(!doc["profiles"]
            .as_object()
            .is_some_and(|p| p.values().any(|profile| profile["name"] == "p")));
    }
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn unknown_preset_is_refused() {
    let home = home("unknown");
    let out = va(&home, &["profile", "add", "p", "--preset", "nope"]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("unknown preset"), "{err}");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn ad_hoc_command_line_is_refused() {
    let home = home("adhoc");
    let out = va(
        &home,
        &[
            "profile", "add", "p", "--preset", "hermes", "hermes", "acp", "--foo",
        ],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("ad-hoc command lines"), "{err}");
    let file = va(
        &home,
        &[
            "profile", "add", "p", "--preset", "hermes", "--file", "x.json",
        ],
    );
    assert!(!file.status.success());
    assert!(stderr(&file).contains("ad-hoc"), "{}", stderr(&file));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn verify_refuses_unresolvable_program() {
    let home = home("verify-miss");
    let out = va(&home, &["profile", "add", "p", "--preset", "hermes"]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("hermes"), "{err}");
    assert!(err.contains("not found on PATH"), "{err}");
    let doc = registry(&home);
    assert!(!doc["profiles"]
        .as_object()
        .is_some_and(|p| p.contains_key("p")));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
#[cfg(unix)]
fn verify_accepts_preset_when_program_resolves() {
    let home = home("verify-ok");
    let bin = preset_bins(&home, &["hermes"]);
    let out = va_path(
        &home,
        &bin,
        &["profile", "add", "reviewer", "--preset", "hermes"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = registry(&home);
    let profile = profile_id_by_name(&doc, "reviewer");
    assert_eq!(doc["profiles"][&profile]["agent"], "hermes-auto");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
#[cfg(unix)]
fn verify_accepts_all_presets_with_stub_programs() {
    let home = home("verify-lanes");
    let bin = preset_bins(
        &home,
        &["codex", "cursor", "dsh", "hermes", "opencode", "pi"],
    );
    for id in ["codex", "cursor", "dsh", "hermes", "opencode", "pi"] {
        let name = format!("p-{id}");
        let out = va_path(&home, &bin, &["profile", "add", &name, "--preset", id]);
        assert!(out.status.success(), "{id}: {}", stderr(&out));
        let doc = registry(&home);
        let profile = profile_id_by_name(&doc, &name);
        assert_eq!(
            doc["profiles"][&profile]["agent"],
            format!("{id}-auto"),
            "{id}"
        );
    }
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn duplicate_profile_is_refused() {
    let home = home("dup");
    let bin = preset_bins(&home, &["codex"]);
    assert!(
        va_path(&home, &bin, &["profile", "add", "p", "--preset", "codex"])
            .status
            .success()
    );
    let out = va_path(&home, &bin, &["profile", "add", "p", "--preset", "codex"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    let _ = std::fs::remove_dir_all(home);
}
