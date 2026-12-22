//! `va check` reconciles live binding chains against the declared
//! `baseline.json` table: a matching row prints `<id>: match` and exits
//! zero; drift prints `<id>: DRIFT` with want/got and exits non-zero.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

const VA: &str = env!("CARGO_BIN_EXE_va");

fn home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("va-cli-check-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn va(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(VA)
        .arg("--data-root")
        .arg(home)
        .env_remove("VA_CUSTODY_TREE")
        .args(args)
        .output()
        .expect("spawn va")
}

fn write_json(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
}

#[test]
fn explicit_root_wins_and_invalid_defaults_never_create_a_local_store() {
    let dir = home("root");
    let mut cmd = Command::new(VA);
    cmd.current_dir(&dir)
        .env_remove("VA_CUSTODY_TREE")
        .env_remove("VIRTUAL_AGENT_HOME")
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .arg("init");
    assert!(!cmd.output().unwrap().status.success());
    cmd.env("HOME", ".").env("USERPROFILE", "");
    assert!(!cmd.output().unwrap().status.success());
    cmd.env("VIRTUAL_AGENT_HOME", "");
    assert!(!cmd.output().unwrap().status.success());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    let chosen = dir.join("chosen");
    cmd.env("VIRTUAL_AGENT_HOME", dir.join("legacy"))
        .arg("--data-root");
    assert!(!cmd.output().unwrap().status.success());
    assert!(cmd.arg(&chosen).output().unwrap().status.success());
    assert!(chosen.join("registry.json").is_file());
    assert!(!dir.join("legacy").exists());
    assert!(!cmd
        .args(["--data-root", ""])
        .output()
        .unwrap()
        .status
        .success());
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn trusted_launch_file_selects_adapter_and_flag_overrides_it() {
    let dir = home("adapter");
    let config = dir.join("launch.json");
    let mut cmd = Command::new(VA);
    cmd.current_dir(&dir)
        .env("A4AA_BIN", dir.join("missing"))
        .arg("--data-root")
        .arg(&dir)
        .args(["serve", "--config"])
        .arg(&config);
    assert!(!cmd.output().unwrap().status.success());
    assert!(!dir.join("registry.json").exists());
    write_json(&config, &json!({"runtime":{"adapter_program":"true"}}));
    assert!(cmd.output().unwrap().status.success());
    write_json(
        &config,
        &json!({"runtime":{"adapter_program":dir.join("missing")}}),
    );
    assert!(!cmd.output().unwrap().status.success());
    assert!(cmd
        .args(["--adapter-bin", "true"])
        .output()
        .unwrap()
        .status
        .success());
    std::fs::remove_dir_all(dir).unwrap();
}

fn seed_doc(home: &Path, doc: Value) {
    assert!(va(home, &["init"]).status.success());
    write_json(&home.join("registry.json"), &doc);
    assert!(va(home, &["seal"]).status.success());
}

fn doc_with_binding() -> Value {
    let profile = |id: &str| json!({ "name": id, "agent": "a" });
    json!({
        "agents": { "a": { "id": "a", "lane": "acp",
            "command": { "program": "/bin/true", "args": [] } } },
        "profiles": {
            "P:One:High": profile("P:One:High"),
            "P:Two:High": profile("P:Two:High"),
            "P:Three:Max": profile("P:Three:Max")
        },
        "bindings": {
            "worker": {
                "profile": "P:One:High",
                "prompt": null,
                "fallbacks": ["P:Two:High", "P:Three:Max"]
            }
        }
    })
}

#[test]
fn check_reports_match_and_exits_zero() {
    let home = home("match");
    seed_doc(&home, doc_with_binding());
    write_json(
        &home.join("baseline.json"),
        &json!({
            "bindings": {
                "worker": ["P:One:High", "P:Two:High", "P:Three:Max"]
            }
        }),
    );
    // The declared chains seal with the registry: a baseline written
    // outside `va` becomes trusted only through the operator's adopt.
    assert!(va(&home, &["seal"]).status.success());
    let out = va(&home, &["check"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stdout: {stdout}");
    assert!(stdout.contains("worker: match"), "stdout: {stdout}");
    assert!(!stdout.contains("DRIFT"), "stdout: {stdout}");
}

#[test]
fn check_reports_drift_and_exits_nonzero() {
    let home = home("drift");
    seed_doc(&home, doc_with_binding());
    write_json(
        &home.join("baseline.json"),
        &json!({
            "bindings": {
                "worker": ["P:One:High", "P:Two:High", "P:Other:High"],
                "ghost": ["P:Nine:High"]
            }
        }),
    );
    assert!(va(&home, &["seal"]).status.success());
    let out = va(&home, &["check"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "stdout: {stdout}");
    assert!(stdout.contains("worker: DRIFT"), "stdout: {stdout}");
    assert!(stdout.contains("ghost: DRIFT"), "stdout: {stdout}");
    assert!(stdout.contains("P:Other:High"), "stdout: {stdout}");
}

#[test]
fn check_reconciles_external_registries() {
    let home = home("external");
    seed_doc(&home, doc_with_binding());
    let ext = home.join("external.json");
    write_json(
        &ext,
        &json!({
            "bindings": {
                "ext-role": {
                    "profile": "Ext:One",
                    "fallbacks": ["Ext:Two", { "profile": "Ext:Three" }]
                }
            }
        }),
    );
    write_json(
        &home.join("baseline.json"),
        &json!({
            "external_registries": {
                ext.to_string_lossy().into_owned(): {
                    "ext-role": ["Ext:One", "Ext:Two", "Ext:Three"]
                }
            }
        }),
    );
    assert!(va(&home, &["seal"]).status.success());
    let out = va(&home, &["check"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stdout: {stdout}");
    assert!(stdout.contains("ext-role: match"), "stdout: {stdout}");
}
