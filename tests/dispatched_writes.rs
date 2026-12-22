//! Operator-write gate: a caller inside a dispatched agent session —
//! marked by `VA_CUSTODY_TREE` or an a4aa/awp ancestor — keeps every
//! read verb but cannot apply registry writes; the attempt is refused
//! and the proposed payload preserved for operator review.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const VA: &str = env!("CARGO_BIN_EXE_va");

fn home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("va-cli-dispatched-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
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

fn va_dispatched(home: &Path, args: &[&str]) -> Output {
    Command::new(VA)
        .arg("--data-root")
        .arg(home)
        .env("VA_CUSTODY_TREE", "1")
        .args(args)
        .output()
        .expect("spawn va")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write_json(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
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
            "command": { "program": "/bin/sh", "args": [] } } },
        "profiles": {
            "P:One:High": profile("P:One:High"),
            "P:Two:High": profile("P:Two:High"),
        },
        "bindings": {
            "worker": {
                "profile": "P:One:High",
                "prompt": null,
                "fallbacks": ["P:Two:High"]
            }
        }
    })
}

#[test]
fn custody_marker_refuses_binding_write_and_preserves_proposal() {
    let home = home("marker");
    seed_doc(&home, doc_with_binding());
    let fragment = home.join("fragment.json");
    write_json(
        &fragment,
        &json!({"profile": "P:Two:High", "prompt": null, "fallbacks": []}),
    );

    let out = va_dispatched(
        &home,
        &[
            "set",
            "binding",
            "worker",
            "--file",
            fragment.to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("operator-only"),
        "refusal must name the operator gate: {}",
        stderr(&out)
    );
    // The registry is untouched.
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(home.join("registry.json")).unwrap())
            .unwrap();
    assert_eq!(doc["bindings"]["worker"]["profile"], "P:One:High");
    // The attempt is logged and the proposed payload survives for the
    // operator to apply themselves.
    let proposals = home.join("proposals");
    let log = std::fs::read_to_string(proposals.join("refusals.jsonl")).unwrap();
    assert!(log.contains("\"set\""), "refusal log missing argv: {log}");
    let preserved = std::fs::read_dir(&proposals)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| {
            e.file_name().to_string_lossy().ends_with("-set.json")
                && std::fs::read_to_string(e.path())
                    .map(|t| t.contains("P:Two:High"))
                    .unwrap_or(false)
        });
    assert!(
        preserved,
        "proposed fragment not preserved under proposals/"
    );
}

#[test]
fn custody_marker_refuses_seal_and_revert() {
    let home = home("seal");
    seed_doc(&home, doc_with_binding());
    for verb in ["seal", "revert", "import", "rm", "edit"] {
        let args: Vec<&str> = match verb {
            "import" => vec!["import", "x.json"],
            "rm" => vec!["rm", "binding", "worker"],
            _ => vec![verb],
        };
        let out = va_dispatched(&home, &args);
        assert!(
            !out.status.success(),
            "{verb} should be refused in dispatched context"
        );
        assert!(
            stderr(&out).contains("operator-only"),
            "{verb} refusal must name the operator gate: {}",
            stderr(&out)
        );
    }
}

#[test]
fn custody_marker_keeps_reads_open() {
    let home = home("reads");
    seed_doc(&home, doc_with_binding());
    for args in [
        vec!["list", "bindings"],
        vec!["show", "binding", "worker"],
        vec!["snapshots"],
    ] {
        let out = va_dispatched(&home, &args);
        assert!(
            out.status.success(),
            "read verb {args:?} must stay open in dispatched context: {}",
            stderr(&out)
        );
    }
}

#[test]
fn operator_tree_write_passes() {
    let home = home("operator");
    seed_doc(&home, doc_with_binding());
    let fragment = home.join("fragment.json");
    write_json(
        &fragment,
        &json!({"profile": "P:Two:High", "prompt": null, "fallbacks": []}),
    );
    let out = va(
        &home,
        &[
            "set",
            "binding",
            "worker",
            "--file",
            fragment.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "operator write refused: {}",
        stderr(&out)
    );
    assert!(va(&home, &["seal"]).status.success());
}

/// An ancestry the environment cannot hide: an `a4aa`-named process in
/// the parent chain must refuse the write even with no marker. A copied
/// system binary is killed by the OS before it runs, so the ancestor is
/// a tiny exec-forwarder compiled fresh under the a4aa name.
#[cfg(unix)]
#[test]
fn a4aa_ancestor_refuses_write_without_marker() {
    let home = home("ancestry");
    seed_doc(&home, doc_with_binding());
    let src = home.join("a4aa.c");
    std::fs::write(
        &src,
        "#include <unistd.h>\n#include <sys/wait.h>\nint main(int argc, char **argv) {\n  if (argc < 2) return 2;\n  pid_t p = fork();\n  if (p == 0) { execvp(argv[1], argv + 1); _exit(127); }\n  int s; waitpid(p, &s, 0);\n  return WIFEXITED(s) ? WEXITSTATUS(s) : 1;\n}\n",
    )
    .unwrap();
    let fake_a4aa = home.join("a4aa");
    let cc = Command::new("cc")
        .args(["-O0", "-o"])
        .arg(&fake_a4aa)
        .arg(&src)
        .output()
        .expect("cc for the exec forwarder");
    assert!(cc.status.success(), "cc failed: {:?}", cc);
    let fragment = home.join("fragment.json");
    write_json(
        &fragment,
        &json!({"profile": "P:Two:High", "prompt": null, "fallbacks": []}),
    );
    let out = Command::new(&fake_a4aa)
        .env_remove("VA_CUSTODY_TREE")
        .args([VA, "--data-root"])
        .arg(&home)
        .args([
            "set",
            "binding",
            "worker",
            "--file",
            fragment.to_str().unwrap(),
        ])
        .output()
        .expect("spawn fake a4aa");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("operator-only"),
        "ancestry refusal must name the operator gate: {err}"
    );
}
