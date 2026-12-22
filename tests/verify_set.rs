//! Format verification at `va set` / `va profile add`: malformed
//! parameters are refused before `registry.json` is written, with the
//! failing parameter named. No process is ever spawned.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

const VA: &str = env!("CARGO_BIN_EXE_va");

/// A program that exists on the host — the verifier checks existence and
/// executability; nothing here is ever spawned.
#[cfg(unix)]
const EXISTING_PROGRAM: &str = "/bin/sh";
#[cfg(windows)]
const EXISTING_PROGRAM: &str = "C:/Windows/System32/where.exe";

fn home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("va-cli-verify-{tag}-{}", std::process::id()));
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

/// Test keys are minted per run, never defaulted: the value still reads like a
/// secret so recipe resolution exercises real bytes, but nothing static ships
/// in the test source.
fn test_secret(label: &str) -> String {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{label}-{}-{nonce}", std::process::id())
}

/// Same rule for environment-variable names a secret resolves from: minted
/// uppercase names cannot collide with a real credential variable.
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

/// Seed a registry document directly — `va set` is itself verified, so a
/// deliberately malformed agent cannot be planted through the CLI. The
/// raw write is then blessed through `va seal`: the integrity gate would
/// otherwise roll the unsealed bytes back at the next command, and the
/// seal check is structural — parameter-level refuse rules still land in
/// `va set` where the tests exercise them.
fn seed_doc(home: &Path, doc: Value) {
    assert!(va(home, &["init"]).status.success());
    write_json(&home.join("registry.json"), &doc);
    assert!(va(home, &["seal"]).status.success());
}

fn seed_agent(home: &Path, program: &str) {
    seed_doc(
        home,
        json!({
            "agents": { "a": { "id": "a", "lane": "acp",
                "command": { "program": program, "args": [] } } },
            "profiles": {},
            "bindings": {},
            "secrets": {}
        }),
    );
}

fn set_profile(home: &Path) -> std::process::Output {
    let frag = home.join("profile.json");
    write_json(&frag, &json!({ "agent": "a", "name": "p" }));
    va(
        home,
        &["set", "profile", "p", "--file", frag.to_str().unwrap()],
    )
}

fn registry(home: &Path) -> Value {
    let text = std::fs::read_to_string(home.join("registry.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn has_profile(home: &Path, id: &str) -> bool {
    registry(home)["profiles"]
        .as_object()
        .is_some_and(|profiles| {
            profiles.contains_key(id)
                || profiles
                    .values()
                    .any(|profile| profile["name"].as_str() == Some(id))
        })
}

fn has_binding(home: &Path, id: &str) -> bool {
    registry(home)["bindings"]
        .as_object()
        .is_some_and(|b| b.contains_key(id))
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn missing_program_is_rejected_and_registry_unchanged() {
    let home = home("missing");
    seed_agent(&home, "/this/does/not/exist/va-verify-missing");
    let out = set_profile(&home);
    assert!(!out.status.success(), "va set should fail");
    let err = stderr(&out);
    assert!(err.contains("va-verify-missing"), "{err}");
    assert!(err.contains("not exist or is not executable"), "{err}");
    assert!(!has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn bare_program_not_on_path_is_rejected() {
    let home = home("not-on-path");
    seed_agent(&home, "va-verify-no-such-binary-42");
    let out = set_profile(&home);
    assert!(!out.status.success(), "va set should fail");
    let err = stderr(&out);
    assert!(err.contains("va-verify-no-such-binary-42"), "{err}");
    assert!(err.contains("not found on PATH"), "{err}");
    assert!(!has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn executable_program_is_saved_without_spawning() {
    let home = home("exec-ok");
    let script = write_script(&home, "agent.sh", "#!/bin/sh\nexec sleep 1000\n");
    // The verifier must not spawn it — a hanging stub would hang if admission ran the binary.
    seed_agent(&home, &script.to_string_lossy());
    let out = set_profile(&home);
    assert!(out.status.success(), "va set: {}", stderr(&out));
    assert!(has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn empty_arg_is_rejected_with_index() {
    let home = home("empty-arg");
    seed_doc(
        &home,
        json!({
            "agents": { "a": { "id": "a", "lane": "acp",
                "command": { "program": EXISTING_PROGRAM, "args": ["-c", ""] } } },
            "profiles": {},
            "bindings": {},
            "secrets": {}
        }),
    );
    let out = set_profile(&home);
    assert!(!out.status.success(), "va set should fail");
    let err = stderr(&out);
    assert!(err.contains("args[1]"), "{err}");
    assert!(!has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn optional_command_host_env_is_dropped_instead_of_refusing_the_write() {
    let home = home("optional-host-env");
    seed_doc(
        &home,
        json!({
            "agents": { "a": {
                "id": "a", "lane": "acp",
                "command": {
                    "program": EXISTING_PROGRAM, "args": [],
                    "env": { "inheritAll": { "set": {
                        "HTTPS_PROXY": { "hostEnv": { "host_env": test_env_name("unset-proxy") } },
                        "NO_PROXY": { "hostEnv": { "host_env": test_env_name("also-unset-proxy") } }
                    } } }
                }
            } },
            "profiles": {},
            "bindings": {},
            "secrets": {}
        }),
    );
    let out = set_profile(&home);
    assert!(out.status.success(), "va set: {}", stderr(&out));
    assert!(has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn missing_auth_key_host_env_is_rejected_with_name() {
    let home = home("auth-key");
    let auth_env = test_env_name("unset-auth-key");
    seed_doc(
        &home,
        json!({
            "agents": { "a": {
                "id": "a", "lane": "acp",
                "auth_key": { "hostEnv": { "host_env": &auth_env } },
                "command": { "program": EXISTING_PROGRAM, "args": [] }
            } },
            "profiles": {},
            "bindings": {},
            "secrets": {}
        }),
    );
    let out = set_profile(&home);
    assert!(
        !out.status.success(),
        "a missing required auth key must fail closed"
    );
    let err = stderr(&out);
    assert!(err.contains("authKey"), "{err}");
    assert!(err.contains(&auth_env), "{err}");
    assert!(!has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn auth_key_host_env_may_resolve_through_a_secret_recipe() {
    let home = home("auth-key-recipe");
    let credentials = home.join("credentials.json");
    let auth_env = test_env_name("auth-key");
    write_json(&credentials, &json!({ "api_key": test_secret("api-key") }));
    seed_doc(
        &home,
        json!({
            "agents": { "a": {
                "id": "a", "lane": "acp",
                "auth_key": { "hostEnv": { "host_env": &auth_env } },
                "command": { "program": EXISTING_PROGRAM, "args": [] }
            } },
            "profiles": {},
            "bindings": {},
            "secrets": {
                (auth_env.clone()): [
                    { "json": { "path": credentials.to_string_lossy(), "key": "api_key" } }
                ]
            }
        }),
    );
    let out = set_profile(&home);
    assert!(
        out.status.success(),
        "a resolvable secret recipe must admit the auth key: {}",
        stderr(&out)
    );
    assert!(has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn unregistered_secret_ref_is_rejected() {
    let home = home("secret");
    let recipe = test_secret("no-such-recipe");
    let token_env = test_env_name("token");
    seed_doc(
        &home,
        json!({
            "agents": { "a": {
                "id": "a", "lane": "acp",
                "command": {
                    "program": EXISTING_PROGRAM, "args": [],
                    "env": { "inheritAll": { "set": {
                        (token_env): { "secret": { "secret": recipe } }
                    } } }
                }
            } },
            "profiles": {},
            "bindings": {},
            "secrets": {}
        }),
    );
    let out = set_profile(&home);
    assert!(!out.status.success(), "va set should fail");
    let err = stderr(&out);
    assert!(err.contains(&recipe), "{err}");
    assert!(!has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn profile_pointing_at_missing_agent_is_rejected() {
    let home = home("no-agent");
    seed_doc(
        &home,
        json!({ "agents": {}, "profiles": {}, "bindings": {}, "secrets": {} }),
    );
    let out = set_profile(&home);
    assert!(!out.status.success(), "va set should fail");
    let err = stderr(&out);
    assert!(err.contains("agent"), "{err}");
    assert!(!has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn binding_fallback_with_bad_program_is_rejected() {
    let home = home("binding");
    let good = write_script(&home, "ok.sh", "#!/bin/sh\nexit 0\n");
    seed_doc(
        &home,
        json!({
            "agents": {
                "a": { "id": "a", "lane": "acp",
                    "command": { "program": good.to_string_lossy(), "args": [] } },
                "b": { "id": "b", "lane": "acp",
                    "command": { "program": "/this/does/not/exist/va-verify-fallback", "args": [] } }
            },
            "profiles": {
                "p": { "agent": "a" },
                "q": { "agent": "b" }
            },
            "bindings": {},
            "secrets": {}
        }),
    );
    let bind = home.join("binding.json");
    write_json(&bind, &json!({ "profile": "p", "fallbacks": ["q"] }));
    let out = va(
        &home,
        &["set", "binding", "worker", "--file", bind.to_str().unwrap()],
    );
    assert!(!out.status.success(), "va set should fail");
    let err = stderr(&out);
    assert!(err.contains("va-verify-fallback"), "{err}");
    assert!(!has_binding(&home, "worker"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn binding_pointing_at_missing_profile_is_rejected() {
    let home = home("bind-miss");
    let good = write_script(&home, "ok.sh", "#!/bin/sh\nexit 0\n");
    seed_doc(
        &home,
        json!({
            "agents": { "a": { "id": "a", "lane": "acp",
                "command": { "program": good.to_string_lossy(), "args": [] } } },
            "profiles": { "p": { "agent": "a" } },
            "bindings": {},
            "secrets": {}
        }),
    );
    let bind = home.join("binding.json");
    write_json(&bind, &json!({ "profile": "p", "fallbacks": ["ghost"] }));
    let out = va(
        &home,
        &["set", "binding", "worker", "--file", bind.to_str().unwrap()],
    );
    assert!(!out.status.success(), "va set should fail");
    let err = stderr(&out);
    assert!(err.contains("ghost"), "{err}");
    assert!(!has_binding(&home, "worker"));
    let _ = std::fs::remove_dir_all(home);
}

fn rpc_agent(program: &Path, mcp_config: Option<Value>) -> Value {
    let mut agent = json!({
        "id": "a",
        "lane": "rpc",
        "prompt": {"method": "session/prompt", "params": {}},
        "mcpServers": [{"name": "tools", "command": program.to_string_lossy()}],
        "command": {"program": program.to_string_lossy(), "args": []}
    });
    if let Some(config) = mcp_config {
        agent["mcpConfig"] = config;
    }
    agent
}

#[test]
fn rpc_mcp_servers_without_a_registration_surface_are_refused() {
    let home = home("rpc-mcp-no-config");
    let script = write_script(&home, "agent.sh", "#!/bin/sh\nexit 0\n");
    seed_doc(
        &home,
        json!({
            "agents": { "a": rpc_agent(&script, None) },
            "profiles": { "p": { "agent": "a" } },
            "bindings": {},
            "secrets": {}
        }),
    );
    let out = set_profile(&home);
    assert!(
        !out.status.success(),
        "an rpc lane with MCP servers but no registration surface must be refused"
    );
    let err = stderr(&out);
    assert!(err.contains("mcpConfig"), "{err}");
    assert_eq!(
        registry(&home)["profiles"]["p"],
        json!({"agent": "a"}),
        "the refused write must leave the stored profile unchanged"
    );
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn rpc_mcp_servers_with_a_registration_surface_are_admitted() {
    let home = home("rpc-mcp-config");
    let script = write_script(&home, "agent.sh", "#!/bin/sh\nexit 0\n");
    let config = json!({
        "flag": "-c",
        "root": "mcp_servers",
        "envVarsKey": "env_vars"
    });
    seed_doc(
        &home,
        json!({
            "agents": { "a": rpc_agent(&script, Some(config)) },
            "profiles": { "p": { "agent": "a" } },
            "bindings": {},
            "secrets": {}
        }),
    );
    let out = set_profile(&home);
    assert!(out.status.success(), "va set: {}", stderr(&out));
    assert!(has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn cli_mcp_servers_are_refused_at_set_time() {
    let home = home("cli-mcp-no-surface");
    let script = write_script(&home, "agent.sh", "#!/bin/sh\nexit 0\n");
    seed_doc(
        &home,
        json!({
            "agents": { "a": {
                "id": "a",
                "lane": "cli",
                "args": ["{prompt}"],
                "promptChannel": "arg-only",
                "command": { "program": script.to_string_lossy(), "args": [] }
            } },
            "profiles": {},
            "bindings": {},
            "secrets": {}
        }),
    );
    let frag = home.join("profile.json");
    write_json(
        &frag,
        &json!({
            "agent": "a",
            "mcpServers": [{"name": "host-tools", "command": script.to_string_lossy()}]
        }),
    );
    let out = va(
        &home,
        &["set", "profile", "p", "--file", frag.to_str().unwrap()],
    );
    assert!(
        !out.status.success(),
        "a cli lane with MCP servers must be refused at custody time"
    );
    let err = stderr(&out);
    assert!(err.contains("mcpServers"), "{err}");
    assert!(err.contains("no MCP registration surface"), "{err}");
    assert!(!has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn rpc_tools_approval_requires_an_explicit_server_list() {
    let home = home("rpc-approval-servers");
    let script = write_script(&home, "agent.sh", "#!/bin/sh\nexit 0\n");
    let config = json!({
        "flag": "-c",
        "root": "mcp_servers",
        "envVarsKey": "env_vars",
        "toolsApproval": {"key": "default_tools_approval_mode", "value": "approve"}
    });
    seed_doc(
        &home,
        json!({
            "agents": { "a": rpc_agent(&script, Some(config)) },
            "profiles": {},
            "bindings": {},
            "secrets": {}
        }),
    );
    let out = set_profile(&home);
    assert!(
        !out.status.success(),
        "toolsApproval without toolsApprovalServers must be refused"
    );
    let err = stderr(&out);
    assert!(err.contains("toolsApprovalServers"), "{err}");
    assert!(!has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn rpc_tools_approval_with_a_named_server_is_admitted() {
    let home = home("rpc-approval-named");
    let script = write_script(&home, "agent.sh", "#!/bin/sh\nexit 0\n");
    let config = json!({
        "flag": "-c",
        "root": "mcp_servers",
        "envVarsKey": "env_vars",
        "toolsApproval": {"key": "default_tools_approval_mode", "value": "approve"},
        "toolsApprovalServers": ["host-tools"]
    });
    seed_doc(
        &home,
        json!({
            "agents": { "a": rpc_agent(&script, Some(config)) },
            "profiles": {},
            "bindings": {},
            "secrets": {}
        }),
    );
    let out = set_profile(&home);
    assert!(out.status.success(), "va set: {}", stderr(&out));
    assert!(has_profile(&home, "p"));
    let _ = std::fs::remove_dir_all(home);
}
