//! CLI coverage for `va find` and `va rm`: the Finder's `--json` rows
//! (installed stub, markers-only detection, registered join, declared
//! program that cannot resolve) and the refusal paths that must leave
//! the registry byte-identical.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const VA: &str = env!("CARGO_BIN_EXE_va");

fn home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("va-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_registry(home: &Path, doc: &Value) {
    let text = serde_json::to_string_pretty(doc).unwrap();
    std::fs::write(home.join("registry.json"), text).unwrap();
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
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

fn cli_agent(id: &str, program: &str) -> Value {
    json!({
        "id": id, "lane": "cli",
        "command": {"program": program, "args": [],
            "env": {"sanitized": {"inherit": [], "set": {}}}}
    })
}

/// `va find --json` against a controlled machine: `--data-root`
/// holds the registry, `HOME` holds the marker files detection expands
/// `{home}` against, and `PATH` is exactly the directory handed in so
/// stub binaries are the whole detection surface.
fn find_json(home: &Path, host_home: &Path, path: &Path) -> Value {
    let out = Command::new(VA)
        .arg("--data-root")
        .arg(home)
        .env_remove("VA_CUSTODY_TREE")
        .env("HOME", host_home)
        .env("PATH", path)
        .args(["find", "--json"])
        .output()
        .expect("spawn va find");
    assert!(out.status.success(), "{}", stderr(&out));
    serde_json::from_slice(&out.stdout).expect("find --json emits JSON")
}

fn agent_row<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["agents"]
        .as_array()
        .expect("agents is an array")
        .iter()
        .find(|row| row["agent"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("no find row for {id}: {report}"))
}

#[test]
fn find_json_reports_installed_registered_markers_and_unresolvable() {
    let home = home("find");
    let host_home = home.join("host-home");
    let bin = home.join("bin");
    let empty_bin = home.join("empty-bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&empty_bin).unwrap();
    // A `pi` stub on PATH is the installed detection; a settings marker
    // under the controlled HOME is what remains when the binary is gone.
    let pi = bin.join("pi");
    std::fs::write(&pi, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pi, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let marker = host_home.join(".pi/agent/settings.json");
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::write(&marker, "{}").unwrap();

    write_registry(
        &home,
        &json!({
            "agents": {
                "pi-auto": cli_agent("pi-auto", "pi"),
                "ghost": cli_agent("ghost", "va-no-such-program")
            },
            "profiles": {},
            "bindings": {}
        }),
    );

    // PATH carries the stub: pi reports installed and joins onto the
    // registered pi-auto agent, while the ghost's declared program
    // resolves nowhere and lands in `unresolvable`.
    let report = find_json(&home, &host_home, &bin);
    let row = agent_row(&report, "pi");
    assert!(row["binary"].as_str().is_some(), "{row}");
    assert!(
        row["registered"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id.as_str() == Some("pi-auto")),
        "{row}"
    );
    assert_eq!(row["preset"], true, "{row}");
    assert!(
        report["unresolvable"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["agent"].as_str() == Some("ghost")
                    && row["program"].as_str() == Some("va-no-such-program")
            }),
        "{report}"
    );

    // Without the binary the same machine degrades to markers-only:
    // `binary` is null but the config markers still report.
    let report = find_json(&home, &host_home, &empty_bin);
    let row = agent_row(&report, "pi");
    assert!(row["binary"].is_null(), "{row}");
    assert!(
        row["markers"]
            .as_array()
            .map(|markers| !markers.is_empty())
            .unwrap_or(false),
        "{row}"
    );
    let _ = std::fs::remove_dir_all(home);
}

/// Both dependency refusals must name the blocker and leave the
/// registry byte-identical — a refused removal writes nothing.
#[test]
fn rm_refusals_leave_the_registry_byte_identical() {
    let home = home("rm");
    write_registry(
        &home,
        &json!({
            "agents": {"a": cli_agent("a", "echo")},
            "profiles": {"p": {"agent": "a"}},
            "bindings": {"b": {"profile": "p"}}
        }),
    );
    let registry_path = home.join("registry.json");
    let before = std::fs::read(&registry_path).unwrap();

    let out = va(&home, &["rm", "agent", "a"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains(
            "agent a is still referenced by profile p; retarget or remove the profile first"
        ),
        "{}",
        stderr(&out)
    );
    assert_eq!(std::fs::read(&registry_path).unwrap(), before);

    let out = va(&home, &["rm", "profile", "p"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains(
            "profile p is still referenced by binding b; retarget or remove the binding first"
        ),
        "{}",
        stderr(&out)
    );
    assert_eq!(std::fs::read(&registry_path).unwrap(), before);
    let _ = std::fs::remove_dir_all(home);
}
