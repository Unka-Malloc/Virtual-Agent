//! End-to-end failover relay: `va serve` against a stub `a4aa serve`
//! that fails session/open for agents it cannot "spawn". The host asks
//! for a binding once; the relay walks the candidate chain until one
//! answers, and the host sees a single response pinning the custody of
//! the candidate that actually serves.
//!
//! The stub is a shebang shell script spawned as `a4aa`; Windows has no
//! equivalent executable-script carrier, so the rig is unix-only.
#![cfg(unix)]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

const REGISTRY: &str = r#"{
    "agents": {
        "a": { "id": "a", "lane": "cli",
            "command": { "program": "fail-primary", "args": [],
                "env": { "sanitized": { "inherit": [], "set": {} } } } },
        "b": { "id": "b", "lane": "cli",
            "command": { "program": "ok-backup", "args": [],
                "env": { "sanitized": { "inherit": [], "set": {} } } } },
        "c": { "id": "c", "lane": "cli",
            "command": { "program": "fail-backup", "args": [],
                "env": { "sanitized": { "inherit": [], "set": {} } } } },
        "w": { "id": "w", "lane": "cli",
            "command": { "program": "ok-weak", "args": [],
                "env": { "sanitized": { "inherit": [], "set": {} } } } },
        "s": { "id": "s", "lane": "cli",
            "command": { "program": "ok-strong", "args": [],
                "env": { "sanitized": { "inherit": [], "set": {} } } } },
        "k": { "id": "k", "lane": "cli",
            "command": { "program": "ok-shaky", "args": [],
                "env": { "sanitized": { "inherit": [], "set": {} } } } },
        "w2": { "id": "w2", "lane": "cli",
            "command": { "program": "ok-weak2", "args": [],
                "env": { "sanitized": { "inherit": [], "set": {} } } } },
        "x": { "id": "x", "lane": "cli",
            "command": { "program": "stale-x", "args": [],
                "env": { "sanitized": { "inherit": [], "set": {} } } } }
    },
    "profiles": {
        "p": { "agent": "a" },
        "q": { "agent": "b" },
        "r": { "agent": "c" },
        "pw": { "agent": "w" },
        "ps": { "agent": "s" },
        "pk": { "agent": "k" },
        "pw2": { "agent": "w2" },
        "pw_same": { "agent": "w" },
        "px": { "agent": "x" }
    },
    "bindings": {
        "worker": { "profile": "p", "fallbacks": ["q"] },
        "doomed": { "profile": "p", "fallbacks": ["r"] },
        "prompted": { "profile": "pw", "fallbacks": ["ps"] },
        "deep": { "profile": "pw", "fallbacks": ["pw2", "ps"] },
        "shaky": { "profile": "pk", "fallbacks": ["ps"] },
        "weakrefused": { "profile": "pw", "fallbacks": ["r"] },
        "samechain": { "profile": "pw", "fallbacks": ["pw_same"] },
        "weakstale": { "profile": "pw", "fallbacks": ["px"] }
    }
}"#;

/// A stub `a4aa serve`: answers session/open with an error for any
/// program it cannot spawn, a sessionId plus nativeSessionId derived
/// from the program name otherwise; session/prompt fails with a
/// retryable auth refusal on a "weak" session, a retryable-but-uncertain
/// loss on a "shaky" one, and succeeds elsewhere. A `resume` the local
/// store does not know (anything not `native-*`) answers with the typed
/// `agent_session_not_found` refusal a real agent returns for a foreign
/// session id, and a `stale-` program refuses the open the same way.
/// Every request line is logged so the test can count and order the
/// attempts.
const STUB: &str = r#"#!/bin/sh
[ "$VA_CUSTODY_TREE" = 1 ] || exit 3
while IFS= read -r line; do
  printf '%s\n' "$line" >> "${A4AA_STUB_LOG:-/dev/null}"
  id=$(printf '%s' "$line" | sed -nE 's/.*"id":("[^"]*"|[0-9]+),"method".*/\1/p')
  case "$line" in
    *'"method":"session/prompt"'*)
      case "$line" in
        *'sess-ok-weak'*|*'sess-ok-weak2'*)
          printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"auth required","data":{"retryable":true}}}\n' "$id" ;;
        *'sess-ok-shaky'*)
          printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":"lost mid-turn","data":{"retryable":true,"uncertainEffect":true}}}\n' "$id" ;;
        *'sess-ok-strong'*'fallback permission'*)
          printf '{"jsonrpc":"2.0","id":"permission-1","method":"permission/request","params":{"sessionId":"sess-ok-strong"}}\n'
          IFS= read -r permission
          case "$permission" in
            *'"id":"permission-1"'*'"selected":"allow"'*)
              printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id" ;;
            *) exit 2 ;;
          esac ;;
        *)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id" ;;
      esac
      continue ;;
    *'"method":"session/open"'*) ;;
    *) continue ;;
  esac
  prog=$(printf '%s' "$line" | sed -n 's/.*"program":"\([^"]*\)".*/\1/p')
  case "$line" in
    *'"resume":"native-'*)
      : ;; # the local store owns this session id — resume admitted
    *'"resume":'*)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"Session not found","data":{"code":"agent_session_not_found","stage":"session/open"}}}\n' "$id"
      continue ;;
  esac
  case "$line" in
    *'"program":"stale-'*)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"Session not found","data":{"code":"agent_session_not_found","stage":"session/open"}}}\n' "$id" ;;
    *'"program":"ok-'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"sess-%s","nativeSessionId":"native-%s"}}\n' "$id" "$prog" "$prog" ;;
    *)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"cannot spawn agent"}}\n' "$id" ;;
  esac
done
"#;

/// A stub that opens sessions happily but dies mid-turn: session/prompt
/// makes the child exit without answering, so the relay hits downstream
/// EOF with a call still in flight.
const DYING_STUB: &str = r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> "${A4AA_STUB_LOG:-/dev/null}"
  id=$(printf '%s' "$line" | sed -nE 's/.*"id":("[^"]*"|[0-9]+),"method".*/\1/p')
  case "$line" in
    *'"method":"session/prompt"'*) exit 3 ;;
    *'"method":"session/open"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"sess-doomed"}}\n' "$id" ;;
    *) continue ;;
  esac
done
"#;

struct Rig {
    dir: PathBuf,
    log: PathBuf,
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<Value>,
}

fn rig(tag: &str) -> Rig {
    rig_with_stub(tag, STUB)
}

fn rig_with_stub(tag: &str, stub_body: &str) -> Rig {
    let dir = std::env::temp_dir().join(format!("va-relay-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let home = dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("registry.json"), REGISTRY).unwrap();

    let stub = dir.join("a4aa-stub.sh");
    std::fs::write(&stub, stub_body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // Format verification runs at session/open: the registry's program
    // names must resolve. Stub executables carry the names; the a4aa stub
    // still decides which "spawn" succeeds.
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for program in [
        "fail-primary",
        "ok-backup",
        "fail-backup",
        "ok-weak",
        "ok-strong",
        "ok-shaky",
        "ok-weak2",
        "stale-x",
    ] {
        let path = bin.join(program);
        std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    let log = dir.join("requests.log");

    let mut child = Command::new(env!("CARGO_BIN_EXE_va"))
        .args(["serve", "--data-root"])
        .arg(&home)
        .arg("--adapter-bin")
        .arg(&stub)
        .env_remove("VA_CUSTODY_TREE")
        .env("A4AA_STUB_LOG", &log)
        .env(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx
                .send(serde_json::from_str::<Value>(&line).unwrap_or(Value::Null))
                .is_err()
            {
                break;
            }
        }
    });
    Rig {
        dir,
        log,
        child,
        stdin,
        lines: rx,
    }
}

impl Rig {
    fn send(&mut self, request: &Value) {
        writeln!(self.stdin, "{request}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn recv(&self, secs: u64) -> Value {
        self.lines
            .recv_timeout(Duration::from_secs(secs))
            .expect("timed out waiting for a va response")
    }

    /// The session/open request lines the stub a4aa saw, in order.
    fn downstream_opens(&self) -> Vec<String> {
        std::fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("\"method\":\"session/open\""))
            .map(str::to_owned)
            .collect()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn failed_open_fails_over_to_the_next_candidate() {
    let mut rig = rig("failover");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "worker" }
    }));

    let reply = rig.recv(15);
    // One host answer, on the host's own id — the retry never leaks a
    // second response or a relay-minted id upstream.
    assert_eq!(reply["id"], 1);
    assert_eq!(reply["result"]["sessionId"], "sess-ok-backup");
    let custody = &reply["result"]["custody"];
    assert_eq!(custody["selector"], "binding:worker");
    // The custody pin names the profile that actually serves.
    assert_eq!(custody["profile"], "q");
    assert_eq!(custody["specHash"].as_str().unwrap().len(), 16);

    // Downstream the relay spent two attempts: the failing primary, then
    // the backup that answered.
    let opens = rig.downstream_opens();
    assert_eq!(opens.len(), 2);
    assert!(opens[0].contains("fail-primary"));
    assert!(opens[1].contains("ok-backup"));

    // No second answer surfaces for the same request.
    assert!(rig.lines.recv_timeout(Duration::from_secs(2)).is_err());
}

#[test]
fn exhausted_chain_returns_the_last_failure() {
    let mut rig = rig("exhausted");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 2,
        "method": "session/open",
        "params": { "binding": "doomed" }
    }));

    let reply = rig.recv(15);
    assert_eq!(reply["id"], 2);
    assert_eq!(reply["error"]["code"], -32000);
    // The answer admits the relay walked the chain before giving up.
    assert_eq!(reply["error"]["data"]["attempts"], 2);
    // The hop ledger names every candidate tried, in order, with the
    // refusal code it returned.
    let hops = &reply["error"]["data"]["hops"];
    assert_eq!(hops[0]["profile"], "p");
    assert_eq!(hops[1]["profile"], "r");
    assert_eq!(rig.downstream_opens().len(), 2);
}

#[test]
fn single_candidate_error_passes_through_unannotated() {
    let mut rig = rig("single");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 3,
        "method": "session/open",
        "params": { "profile": "p" }
    }));

    let reply = rig.recv(15);
    assert_eq!(reply["id"], 3);
    assert_eq!(reply["error"]["code"], -32000);
    assert!(reply["error"]["data"].is_null());
    assert_eq!(rig.downstream_opens().len(), 1);
}

fn downstream_prompts(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("\"method\":\"session/prompt\""))
        .map(str::to_owned)
        .collect()
}

/// session/close requests the relay sent downstream — a failover closes
/// the superseded session instead of stranding it inside the child.
fn downstream_closes(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("\"method\":\"session/close\""))
        .map(str::to_owned)
        .collect()
}

#[test]
fn retryable_prompt_failure_replays_on_the_next_candidate() {
    let mut rig = rig("prompt-failover");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "prompted" }
    }));
    let opened = rig.recv(15);
    assert_eq!(opened["result"]["sessionId"], "sess-ok-weak");

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 10,
        "method": "session/prompt",
        "params": { "sessionId": "sess-ok-weak", "text": "do work" }
    }));

    // One answer on the host's own id: the relay opened the next
    // candidate and replayed the prompt there.
    let reply = rig.recv(15);
    assert_eq!(reply["id"], 10);
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    // The prompt's custody names the fallback that served, not the
    // candidate that opened first and refused the turn.
    assert_eq!(reply["result"]["custody"]["profile"], "ps");

    let opens = rig.downstream_opens();
    assert_eq!(opens.len(), 2);
    assert!(opens[0].contains("ok-weak"));
    assert!(opens[1].contains("ok-strong"));

    // The replayed prompt went to the NEW downstream session — and the
    // host's session id stays stable: the next call still says
    // "sess-ok-weak" and the relay rewrites it downstream.
    let prompts = downstream_prompts(&rig.log);
    assert_eq!(prompts.len(), 2);
    assert!(prompts[0].contains("sess-ok-weak"));
    assert!(prompts[1].contains("sess-ok-strong"));

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 11,
        "method": "session/prompt",
        "params": { "sessionId": "sess-ok-weak", "text": "again" }
    }));
    let reply = rig.recv(15);
    assert_eq!(reply["id"], 11);
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    let prompts = downstream_prompts(&rig.log);
    assert_eq!(prompts.len(), 3);
    assert!(prompts[2].contains("sess-ok-strong"));

    // The superseded session was closed downstream — the failover did
    // not strand a live agent session inside the a4aa child.
    let closes = downstream_closes(&rig.log);
    assert_eq!(closes.len(), 1, "{closes:?}");
    assert!(closes[0].contains("sess-ok-weak"), "{closes:?}");

    // No second answer ever surfaces for either request — and the
    // relay's own close answer never leaks upstream either.
    assert!(rig.lines.recv_timeout(Duration::from_secs(2)).is_err());
}

#[test]
fn fallback_permission_uses_the_original_host_session_id() {
    let mut rig = rig("fallback-permission");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open", "params": { "binding": "prompted" }
    }));
    let opened = rig.recv(15);
    let host_session = &opened["result"]["sessionId"];
    assert_eq!(host_session, "sess-ok-weak");

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 2, "method": "session/prompt",
        "params": { "sessionId": host_session, "text": "fallback permission" }
    }));
    let permission = rig.recv(15);
    assert_eq!(permission["method"], "permission/request");
    assert_eq!(permission["params"]["sessionId"], *host_session);

    rig.send(&json!({
        "jsonrpc": "2.0", "id": permission["id"], "result": { "selected": "allow" }
    }));
    let reply = rig.recv(15);
    assert_eq!(reply["id"], 2);
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    assert_eq!(reply["result"]["custody"]["profile"], "ps");
}

#[test]
fn downstream_eof_fails_in_flight_calls_instead_of_hanging() {
    let mut rig = rig_with_stub("eof", DYING_STUB);
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "worker" }
    }));
    let opened = rig.recv(15);
    assert_eq!(opened["result"]["sessionId"], "sess-doomed");

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 10,
        "method": "session/prompt",
        "params": { "sessionId": "sess-doomed", "text": "do work" }
    }));

    // The child died mid-turn: the relay must settle the host call with
    // an uncertain transport failure, not leave it open forever.
    let reply = rig.recv(15);
    assert_eq!(reply["id"], 10);
    assert_eq!(reply["error"]["data"]["code"], "transport_error");
    assert_eq!(reply["error"]["data"]["uncertainEffect"], true);
}

#[test]
fn multi_hop_failover_keeps_the_host_request_id() {
    let mut rig = rig("prompt-deep");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "deep" }
    }));
    let opened = rig.recv(15);
    assert_eq!(opened["result"]["sessionId"], "sess-ok-weak");

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 10,
        "method": "session/prompt",
        "params": { "sessionId": "sess-ok-weak", "text": "do work" }
    }));

    // Two hops: weak refuses, weak2 refuses, strong serves — the answer
    // still lands on the host's own id, not a relay-minted one.
    let reply = rig.recv(15);
    assert_eq!(reply["id"], 10);
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    assert_eq!(reply["result"]["custody"]["profile"], "ps");
    assert_eq!(rig.downstream_opens().len(), 3);
    assert_eq!(downstream_prompts(&rig.log).len(), 3);
}

/// A spent reopen chain answers the host's prompt with the failure that
/// killed its turn — never the refused candidate's session/open error,
/// which is a different operation on a lane the prompt never reached.
#[test]
fn spent_reopen_chain_returns_the_prompt_failure_not_the_last_refusal() {
    let mut rig = rig("reopen-spent");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "weakrefused" }
    }));
    let opened = rig.recv(15);
    assert_eq!(opened["result"]["sessionId"], "sess-ok-weak");

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 10,
        "method": "session/prompt",
        "params": { "sessionId": "sess-ok-weak", "text": "do work" }
    }));

    // The turn died with the serving lane's "auth required"; the
    // fallback's "cannot spawn agent" session/open refusal must not
    // impersonate the prompt's own outcome.
    let reply = rig.recv(15);
    assert_eq!(reply["id"], 10);
    assert_eq!(reply["error"]["code"], -32000);
    assert_eq!(reply["error"]["message"], "auth required");
    assert_eq!(reply["error"]["data"]["retryable"], true);
    // Two downstream session/opens: the initial open and the spent reopen.
    assert_eq!(rig.downstream_opens().len(), 2);
}

#[test]
fn uncertain_prompt_failure_never_replays() {
    let mut rig = rig("prompt-uncertain");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "shaky" }
    }));
    let opened = rig.recv(15);
    assert_eq!(opened["result"]["sessionId"], "sess-ok-shaky");

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 10,
        "method": "session/prompt",
        "params": { "sessionId": "sess-ok-shaky", "text": "do work" }
    }));

    // A mid-turn loss may have been served already — the host sees the
    // failure verbatim and the fallback is never spent on a replay.
    let reply = rig.recv(15);
    assert_eq!(reply["id"], 10);
    assert_eq!(reply["error"]["code"], -32603);
    assert_eq!(rig.downstream_opens().len(), 1);
    assert_eq!(downstream_prompts(&rig.log).len(), 1);
}

/// The mirror image under a host-declared idempotent workload: the same
/// uncertain mid-turn failure on the same binding fails over, because
/// session/open carried `replayUncertain` — the declaration rides the
/// session and lifts the fail-closed guard for this session alone.
#[test]
fn replay_uncertain_opt_in_replays_a_mid_turn_loss() {
    let mut rig = rig("prompt-replay");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "shaky", "replayUncertain": true }
    }));
    let opened = rig.recv(15);
    assert_eq!(opened["result"]["sessionId"], "sess-ok-shaky");

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 10,
        "method": "session/prompt",
        "params": { "sessionId": "sess-ok-shaky", "text": "do work" }
    }));

    // The relay opens the fallback and replays the verbatim prompt —
    // one answer on the host's own id, custody pinned to the survivor.
    let reply = rig.recv(15);
    assert_eq!(reply["id"], 10);
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    assert_eq!(reply["result"]["custody"]["profile"], "ps");
    let opens = rig.downstream_opens();
    assert_eq!(opens.len(), 2);
    assert!(opens[0].contains("ok-shaky"));
    assert!(opens[1].contains("ok-strong"));
    let prompts = downstream_prompts(&rig.log);
    assert_eq!(prompts.len(), 2);
    assert!(prompts[0].contains("sess-ok-shaky"));
    assert!(prompts[1].contains("sess-ok-strong"));

    // No second answer ever surfaces for the request.
    assert!(rig.lines.recv_timeout(Duration::from_secs(2)).is_err());
}

/// `replayUncertain` is relay metadata, never a downstream field: the
/// wire spec carries no trace of it.
#[test]
fn replay_uncertain_never_leaks_into_the_downstream_spec() {
    let mut rig = rig("replay-scoped");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "worker", "replayUncertain": true }
    }));
    let reply = rig.recv(15);
    assert_eq!(reply["result"]["sessionId"], "sess-ok-backup");
    assert!(!rig
        .downstream_opens()
        .iter()
        .any(|line| line.contains("replayUncertain")));
}

/// The resumable session is an address, not a broadcast token: an
/// `{agent, session}` resume reaches only candidates the owning agent
/// can serve — every other candidate opens fresh. The open result hands
/// the host a self-describing address to persist for the next run.
#[test]
fn owned_session_address_reaches_only_its_owner() {
    let mut rig = rig("address-owned");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "worker",
                    "resume": {"agent": "b", "session": "native-b-9"} }
    }));
    let reply = rig.recv(15);
    assert_eq!(reply["result"]["sessionId"], "sess-ok-backup");

    let opens = rig.downstream_opens();
    assert_eq!(opens.len(), 2, "{opens:?}");
    // The primary is agent a: the foreign-owned address never leaves
    // the relay toward it — its open carries no resume at all.
    assert!(opens[0].contains("fail-primary"), "{opens:?}");
    assert!(!opens[0].contains(r#""resume":""#), "{opens:?}");
    // The owner receives the session id verbatim — no translation.
    assert!(opens[1].contains("ok-backup"), "{opens:?}");
    assert!(opens[1].contains(r#""resume":"native-b-9""#), "{opens:?}");

    // The answer names the address the host should hand back later:
    // the serving agent and the session's id inside its own store.
    assert_eq!(reply["result"]["sessionAddress"]["agent"], "b");
    assert_eq!(
        reply["result"]["sessionAddress"]["session"],
        "native-ok-backup"
    );
}

/// A bare resume id names no owner, so it binds to the first servable
/// candidate only. When that binding is stale the refusal is typed
/// (`agent_session_not_found`), and the remedy is the same candidate
/// opened fresh — not the next candidate carrying the same dead id.
#[test]
fn stale_resume_downgrades_the_same_candidate_to_fresh() {
    let mut rig = rig("stale-downgrade");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "worker", "resume": "ses-foreign" }
    }));
    let reply = rig.recv(15);
    assert_eq!(reply["result"]["sessionId"], "sess-ok-backup");

    let opens = rig.downstream_opens();
    // Three downstream opens: the primary with the stale id, the same
    // primary retried fresh, then the fallback fresh. The stale id
    // never crosses to the second candidate.
    assert_eq!(opens.len(), 3, "{opens:?}");
    assert!(opens[0].contains("fail-primary"), "{opens:?}");
    assert!(opens[0].contains(r#""resume":"ses-foreign""#), "{opens:?}");
    assert!(opens[1].contains("fail-primary"), "{opens:?}");
    assert!(!opens[1].contains(r#""resume":""#), "{opens:?}");
    assert!(opens[2].contains("ok-backup"), "{opens:?}");
    assert!(!opens[2].contains(r#""resume":""#), "{opens:?}");
}

/// The incident this change fixes: a resumed session whose turn dies
/// retryably fails over, and the next candidate — owned by a different
/// agent — must open FRESH. Forwarding the original session id to it
/// was what burned whole fallback chains before.
#[test]
fn failover_never_forwards_a_foreign_session_id() {
    let mut rig = rig("failover-foreign");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "prompted",
                    "resume": {"agent": "w", "session": "native-w-9"} }
    }));
    let opened = rig.recv(15);
    assert_eq!(opened["result"]["sessionId"], "sess-ok-weak");

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 10,
        "method": "session/prompt",
        "params": { "sessionId": "sess-ok-weak", "text": "do work" }
    }));

    let reply = rig.recv(15);
    assert_eq!(reply["id"], 10);
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    assert_eq!(reply["result"]["custody"]["profile"], "ps");

    let opens = rig.downstream_opens();
    assert_eq!(opens.len(), 2, "{opens:?}");
    // The owner got its own id back; the failover candidate got a
    // fresh open — no `resume` field at all.
    assert!(opens[0].contains(r#""resume":"native-w-9""#), "{opens:?}");
    assert!(opens[1].contains("ok-strong"), "{opens:?}");
    assert!(!opens[1].contains(r#""resume":""#), "{opens:?}");
}

/// A same-agent failover does the opposite: it re-attaches the
/// superseded session's own native id, so the conversation continues
/// in the store that already holds it.
#[test]
fn same_agent_failover_reattaches_the_superseded_session() {
    let mut rig = rig("failover-same");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "samechain" }
    }));
    let opened = rig.recv(15);
    assert_eq!(opened["result"]["sessionId"], "sess-ok-weak");
    assert_eq!(
        opened["result"]["sessionAddress"]["session"],
        "native-ok-weak"
    );

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 10,
        "method": "session/prompt",
        "params": { "sessionId": "sess-ok-weak", "text": "do work" }
    }));

    // The same store keeps refusing the turn — the reopen resumed the
    // superseded session, and the replayed prompt hits the same weak
    // lane answer. What matters is the reopen's resume binding.
    let reply = rig.recv(15);
    assert_eq!(reply["error"]["message"], "auth required");

    let opens = rig.downstream_opens();
    assert_eq!(opens.len(), 2, "{opens:?}");
    assert!(!opens[0].contains(r#""resume":""#), "{opens:?}");
    assert!(
        opens[1].contains(r#""resume":"native-ok-weak""#),
        "same-agent failover must re-attach the superseded native id: {opens:?}"
    );
}

/// A spent reopen chain reports the hop ledger on the prompt failure:
/// which candidates were tried and the typed refusal each returned.
/// Codes only — a refused candidate's open error never impersonates
/// the prompt's own outcome.
#[test]
fn a_spent_reopen_chain_reports_the_hop_ledger() {
    let mut rig = rig("reopen-ledger");
    rig.send(&json!({
        "jsonrpc": "2.0", "id": 1,
        "method": "session/open",
        "params": { "binding": "weakstale" }
    }));
    let opened = rig.recv(15);
    assert_eq!(opened["result"]["sessionId"], "sess-ok-weak");

    rig.send(&json!({
        "jsonrpc": "2.0", "id": 10,
        "method": "session/prompt",
        "params": { "sessionId": "sess-ok-weak", "text": "do work" }
    }));

    let reply = rig.recv(15);
    assert_eq!(reply["id"], 10);
    // The host sees the failure that killed its turn — not the stale
    // refusal the reopen candidate answered with.
    assert_eq!(reply["error"]["message"], "auth required");
    // …annotated with the walk it took to give up.
    assert_eq!(reply["error"]["data"]["attempts"], 1);
    let hops = &reply["error"]["data"]["hops"];
    assert_eq!(hops[0]["profile"], "px");
    assert_eq!(hops[0]["stage"], "session/open");
    assert_eq!(hops[0]["code"], "agent_session_not_found");
}
