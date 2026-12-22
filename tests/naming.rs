//! Canonical naming behaviour at the custody write boundary:
//! `<binary>-auto` agents, field-derived profile ids, and binding
//! references that follow a rename.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const VA: &str = env!("CARGO_BIN_EXE_va");

fn home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("va-naming-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_registry(home: &Path, doc: &Value) {
    let text = serde_json::to_string_pretty(doc).unwrap();
    std::fs::write(home.join("registry.json"), text).unwrap();
}

fn registry(home: &Path) -> Value {
    let text = std::fs::read_to_string(home.join("registry.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn va(home: &Path, args: &[&str]) -> Output {
    Command::new(VA)
        .arg("--data-root")
        .arg(home)
        .env_remove("VA_CUSTODY_TREE")
        .args(args)
        .output()
        .expect("spawn va")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn pi_agent(id: &str) -> Value {
    json!({
        "id": id,
        "clientName": "Pi",
        "lane": "rpc",
        "prompt": {"method": "prompt", "params": {"message": "{prompt}"}},
        "command": {"program": "pi", "args": ["--mode", "rpc"]},
    })
}

#[test]
fn migrate_rewrites_agents_profiles_and_bindings() {
    let home = home("migrate");
    let mut agents = serde_json::Map::new();
    agents.insert("pi-default".into(), pi_agent("pi-default"));
    agents.insert("codex-default".into(), pi_agent("codex-default"));
    let doc = json!({
        "agents": agents,
        "profiles": {
            "pi-gpt61-sol-high": {
                "name": "pi-gpt61-sol-high",
                "agent": "pi-default",
                "model": "openai/gpt-6.1-sol",
                "effort": "high"
            },
            "pi-gpt61-sol-xhigh": {
                "name": "pi-gpt61-sol-xhigh",
                "agent": "pi-default",
                "model": "openai/gpt-6.1-sol",
                "effort": "xhigh"
            }
        },
        "bindings": {
            "general-verifier": {
                "profile": "pi-gpt61-sol-high",
                "fallbacks": ["pi-gpt61-sol-xhigh"]
            }
        }
    });
    write_registry(&home, &doc);

    let out = va(&home, &["migrate", "naming"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = registry(&home);
    assert!(doc["agents"].get("pi-auto").is_some(), "{doc}");
    assert!(doc["agents"].get("codex-auto").is_some(), "{doc}");
    assert!(doc["agents"].get("pi-default").is_none(), "{doc}");
    assert!(
        doc["profiles"].get("Pi:OpenAI:GPT-6.1-Sol:High").is_some(),
        "{doc}"
    );
    assert!(
        doc["profiles"].get("Pi:OpenAI:GPT-6.1-Sol:XHigh").is_some(),
        "{doc}"
    );
    assert_eq!(
        doc["bindings"]["general-verifier"]["profile"],
        "Pi:OpenAI:GPT-6.1-Sol:High"
    );
    assert_eq!(
        doc["bindings"]["general-verifier"]["fallbacks"][0],
        "Pi:OpenAI:GPT-6.1-Sol:XHigh"
    );

    let again = va(&home, &["migrate", "naming"]);
    assert!(again.status.success(), "{}", stderr(&again));
    assert!(
        String::from_utf8_lossy(&again.stdout).contains("already canonical"),
        "{}",
        String::from_utf8_lossy(&again.stdout)
    );
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn set_profile_derives_the_id_and_remaps_the_binding() {
    let home = home("set-profile");
    let doc = json!({
        "agents": {"pi-auto": pi_agent("pi-auto")},
        "profiles": {
            "legacy": {
                "name": "legacy",
                "agent": "pi-auto",
                "model": "openai/gpt-6.1-sol",
                "effort": "high"
            }
        },
        "bindings": {"general-verifier": {"profile": "legacy"}}
    });
    write_registry(&home, &doc);
    let fragment = home.join("profile.json");
    std::fs::write(
        &fragment,
        json!({
            "agent": "pi-auto",
            "model": "openai/gpt-6.1-sol",
            "effort": "high",
            "name": "Renamed"
        })
        .to_string(),
    )
    .unwrap();
    let out = va(
        &home,
        &[
            "set",
            "profile",
            "legacy",
            "--file",
            fragment.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = registry(&home);
    assert!(
        doc["profiles"].get("Pi:OpenAI:GPT-6.1-Sol:High").is_some(),
        "{doc}"
    );
    assert!(doc["profiles"].get("legacy").is_none(), "{doc}");
    assert_eq!(
        doc["bindings"]["general-verifier"]["profile"],
        "Pi:OpenAI:GPT-6.1-Sol:High"
    );

    let duplicate = home.join("duplicate.json");
    std::fs::write(
        &duplicate,
        json!({
            "agent": "pi-auto",
            "model": "openai/gpt-6.1-sol",
            "effort": "high"
        })
        .to_string(),
    )
    .unwrap();
    let refused = va(
        &home,
        &[
            "set",
            "profile",
            "another",
            "--file",
            duplicate.to_str().unwrap(),
        ],
    );
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("already exists"),
        "{}",
        stderr(&refused)
    );
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn set_agent_folds_a_legacy_default_id() {
    let home = home("set-agent");
    let doc = json!({
        "agents": {"pi-default": pi_agent("pi-default")},
        "profiles": {
            "legacy": {"name": "legacy", "agent": "pi-default", "model": "openai/gpt-6.1-sol", "effort": "high"}
        }
    });
    write_registry(&home, &doc);
    let fragment = home.join("agent.json");
    std::fs::write(&fragment, pi_agent("pi-default").to_string()).unwrap();
    let out = va(
        &home,
        &[
            "set",
            "agent",
            "pi-default",
            "--file",
            fragment.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = registry(&home);
    assert!(doc["agents"].get("pi-auto").is_some(), "{doc}");
    assert!(doc["agents"].get("pi-default").is_none(), "{doc}");
    assert_eq!(doc["profiles"]["legacy"]["agent"], "pi-auto");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn profile_add_uses_the_derived_key() {
    let home = home("add");
    let bin = home.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let pi = bin.join("pi");
    std::fs::write(&pi, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pi, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = std::env::join_paths([bin.as_path()]).unwrap();
    let out = Command::new(VA)
        .arg("--data-root")
        .arg(&home)
        .env_remove("VA_CUSTODY_TREE")
        .env("PATH", path)
        .args(["profile", "add", "p", "--preset", "pi"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = registry(&home);
    assert!(doc["agents"].get("pi-auto").is_some(), "{doc}");
    let profile = doc["profiles"]
        .as_object()
        .and_then(|profiles| {
            profiles
                .iter()
                .find(|(_, value)| value["name"] == "p")
                .map(|(id, _)| id.clone())
        })
        .unwrap_or_else(|| panic!("profile p missing: {}", doc["profiles"]));
    assert_eq!(profile, "Pi");
    let _ = std::fs::remove_dir_all(home);
}
