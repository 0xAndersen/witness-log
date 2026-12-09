//! `witness-log hook`, the native hook client, against the Python
//! `witness-log-hookd`: the same events as the Python suite
//! (crates/witness-log-python/tests/test_hooks.py) go through the Python
//! `witness-log-hook` into one daemon and through `witness-log hook` into
//! another, and the exit codes, the warnings' prefix and every committed
//! leaf (type and payload, disclosed from each journal) must be the same.
//!
//! The tests that need Python skip when `$WITNESS_LOG_PYTHON` (default
//! `python3`) cannot import `witness_log` with the `event` op; CI installs
//! the wheel and sets `WITNESS_LOG_REQUIRE_PYTHON_HOOK=1`, which turns the
//! skip into a failure. The tests against a fake daemon (terminal safety,
//! bounded replies, the request on the wire) need nothing.

#![cfg(unix)]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_witness-log");

/// A Python that has `witness_log` with the `event` op, or None (skip).
fn python() -> Option<String> {
    let py = std::env::var("WITNESS_LOG_PYTHON").unwrap_or_else(|_| "python3".into());
    let ok = Command::new(&py)
        .args(["-c", "import witness_log.hookd, witness_log._hook_event"])
        .output()
        .is_ok_and(|o| o.status.success());
    if ok {
        return Some(py);
    }
    assert!(
        std::env::var_os("WITNESS_LOG_REQUIRE_PYTHON_HOOK").is_none(),
        "{py} cannot import witness_log (with the event op), and WITNESS_LOG_REQUIRE_PYTHON_HOOK is set"
    );
    eprintln!("skipping: {py} cannot import witness_log with the event op (pip install the wheel)");
    None
}

/// A fresh directory under the system temp dir (short, for socket paths).
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "wl-nh-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Dir(p)
    }
    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn request(socket: &str, req: &Value) -> Value {
    let mut s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    writeln!(s, "{req}").unwrap();
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

/// `witness-log-hookd` from Python, on a journal created with a payload
/// store so every leaf's payload can be disclosed afterwards.
struct Daemon {
    child: Child,
    socket: String,
    journal: String,
}

impl Daemon {
    fn start(py: &str, dir: &Dir, name: &str) -> Daemon {
        let journal = dir.path(&format!("{name}.jsonl"));
        let socket = dir.path(&format!("{name}.sock"));
        let made = Command::new(py)
            .args([
                "-c",
                "import sys, witness_log as wl; wl.open(sys.argv[1], store_payloads=True).close()",
                &journal,
            ])
            .status()
            .unwrap();
        assert!(made.success());
        let child = Command::new(py)
            .args([
                "-m",
                "witness_log.hookd",
                "--journal",
                &journal,
                "--socket",
                &socket,
            ])
            .current_dir(&dir.0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let d = Daemon {
            child,
            socket,
            journal,
        };
        wait_for(&d.socket);
        d
    }

    fn stop(mut self) -> String {
        let _ = request(&self.socket, &json!({"op": "shutdown"}));
        let deadline = Instant::now() + Duration::from_secs(15);
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "hookd did not stop");
            std::thread::sleep(Duration::from_millis(20));
        }
        self.journal.clone()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_for(socket: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while UnixStream::connect(socket).is_err() {
        assert!(Instant::now() < deadline, "nothing listens on {socket}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Every leaf of a (closed) journal: its type and its disclosed payload.
fn leaves(py: &str, journal: &str) -> Vec<Value> {
    let out = Command::new(py)
        .args([
            "-c",
            "import json, sys, witness_log as wl\n\
             log = wl.open(sys.argv[1])\n\
             out = []\n\
             for i in range(log.tree_size()):\n\
             \x20   d = log.disclose(i)\n\
             \x20   assert wl.verify_disclosure(d['leaf'], d['payload'], d['salt'])\n\
             \x20   out.append({'leaf_type': d['leaf']['leaf_type'], 'payload': d['payload'].decode()})\n\
             log.close()\n\
             print(json.dumps(out))",
            journal,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    match serde_json::from_slice(&out.stdout).unwrap() {
        Value::Array(v) => v,
        other => panic!("{other}"),
    }
}

fn run(cmd: &mut Command, stdin: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A usage error exits before reading stdin: a broken pipe is fine.
    let _ = child.stdin.take().unwrap().write_all(stdin);
    child.wait_with_output().unwrap()
}

fn native(args: &[&str], stdin: &[u8]) -> Output {
    run(Command::new(BIN).arg("hook").args(args), stdin)
}

fn python_hook(py: &str, args: &[&str], stdin: &[u8]) -> Output {
    run(
        Command::new(py).args(["-m", "witness_log.hook"]).args(args),
        stdin,
    )
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// A Claude Code event whose tool input (which the agent writes) nests `n`
/// levels deep, with a decoy `hook_event_name` inside it.
fn deep_claude(name: &str, n: usize) -> String {
    format!(
        "{{\"session_id\": \"s\", \"hook_event_name\": \"{name}\", \"tool_name\": \"Bash\", \"tool_input\": \
         {{\"hook_event_name\": \"Stop\", \"x\": {}{}}}}}",
        "[".repeat(n),
        "]".repeat(n)
    )
}

/// The events of test_hooks.py, plus the shapes Cursor and Codex send and
/// the inputs where text handling could differ (CRLF, a BOM, non-ASCII,
/// invalid UTF-8): (stdin, extra arguments).
fn fixtures() -> Vec<(Vec<u8>, Vec<&'static str>)> {
    let pre = json!({
        "session_id": "abc", "transcript_path": "/home/u/.claude/t.jsonl", "cwd": "/repo",
        "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"},
        "tool_use_id": "toolu_1"
    });
    let mut post = pre.clone();
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_response"] = json!({"stdout": "a\n"});
    let deep = |n: usize, x: &str| {
        format!(
            "{{\"tool\": \"t\", \"args\": {}{x}{}}}",
            "[".repeat(n),
            "]".repeat(n)
        )
    };
    let mut out: Vec<(Vec<u8>, Vec<&'static str>)> = vec![
        (pre.to_string().into_bytes(), vec![]),
        (post.to_string().into_bytes(), vec![]),
        (br#"{"hook_event_name": "Stop", "session_id": "abc", "stop_hook_active": false, "transcript_path": "/t"}"#.to_vec(), vec![]),
        (br#"{"hook_event_name": "UserPromptSubmit", "session_id": "abc", "prompt": "do it"}"#.to_vec(), vec![]),
        (br#"{"tool": "search", "args": {"q": 1}}"#.to_vec(), vec![]),
        (br#"{"tool": "search", "args": {"q": 1}, "result": [1]}"#.to_vec(), vec![]),
        (br#"{"tool_name": "edit", "tool_input": {"f": "a.py"}, "tool_response": "ok"}"#.to_vec(), vec![]),
        (br#"{"tool": "x", "kind": "memory"}"#.to_vec(), vec![]),
        (br#"{"tool": "x"}"#.to_vec(), vec!["--kind", "result"]),
        (br#"{"something": "else"}"#.to_vec(), vec![]),
        (br#""text""#.to_vec(), vec![]),
        (br#"[1, 2.50, 1e400, -0.0, 12345678901234567890]"#.to_vec(), vec![]),
        (br#"{"tool": "t", "args": {"x": NaN}}"#.to_vec(), vec![]),
        (br#"{"tool": "t", "args": {"x": "nan"}}"#.to_vec(), vec![]),
        (deep(450, "1").into_bytes(), vec![]),
        (deep(450, "2").into_bytes(), vec![]),
        (deep(100_000, "").into_bytes(), vec![]),
        (b"".to_vec(), vec![]),
        (b"  \n".to_vec(), vec![]),
        (b"{\"tool\": \"t\",\r\n \"args\": {\"x\": Infinity}}\r\n".to_vec(), vec![]),
        ("{\"tool\": \"\u{e9}\u{65e5}\", \"args\": \"\u{2028}\u{202e}\u{1f600}\"}".as_bytes().to_vec(), vec![]),
        // Cursor: its events name themselves; recorded whole as memory unless --kind says.
        (br#"{"conversation_id": "c1", "generation_id": "g1", "hook_event_name": "beforeShellExecution", "command": "rm -rf build", "cwd": "/r"}"#.to_vec(), vec!["--kind", "intent"]),
        (br#"{"conversation_id": "c1", "hook_event_name": "afterFileEdit", "file_path": "/r/a.py", "edits": [{"old_string": "a", "new_string": "b"}]}"#.to_vec(), vec!["--kind", "result"]),
        // Codex (generic shape).
        (br#"{"tool": "shell", "args": {"command": ["ls", "-la"]}}"#.to_vec(), vec![]),
        (br#"{"tool": "shell", "args": {"command": ["ls"]}, "output": "a b"}"#.to_vec(), vec![]),
        // Claude Code events json cannot parse: their kind comes from the top level.
        (deep_claude("PreToolUse", 20_000).into_bytes(), vec![]),
        (deep_claude("PostToolUse", 20_000).into_bytes(), vec![]),
    ];
    // Not recorded by either (exit 0, 2 with --strict).
    out.push((b"not json".to_vec(), vec![]));
    out.push(("\u{feff}{}".as_bytes().to_vec(), vec![]));
    out.push((b"\xff{}".to_vec(), vec![]));
    out
}

#[test]
fn the_native_client_records_exactly_what_the_python_hook_records() {
    let Some(py) = python() else { return };
    let dir = Dir::new("same");
    let dp = Daemon::start(&py, &dir, "py");
    let dn = Daemon::start(&py, &dir, "native");
    for (i, (stdin, extra)) in fixtures().iter().enumerate() {
        for strict in [false, true] {
            let mut args = vec!["--socket"];
            let mut pargs = args.clone();
            pargs.push(&dp.socket);
            args.push(&dn.socket);
            pargs.extend(extra);
            args.extend(extra);
            if strict {
                pargs.push("--strict");
                args.push("--strict");
            }
            let p = python_hook(&py, &pargs, stdin);
            let n = native(&args, stdin);
            assert_eq!(
                p.status.code(),
                n.status.code(),
                "fixture {i} (strict {strict}): python {}, native {}",
                stderr(&p),
                stderr(&n)
            );
            assert_eq!(
                stderr(&p).is_empty(),
                stderr(&n).is_empty(),
                "fixture {i}: python {:?} native {:?}",
                stderr(&p),
                stderr(&n)
            );
            for o in [&p, &n] {
                let e = stderr(o);
                assert!(
                    e.is_empty()
                        || e.starts_with(
                            "witness-log-hook: WARNING: this event was not recorded in the audit trail: "
                        ),
                    "fixture {i}: {e}"
                );
            }
        }
    }
    // The JSON parser's own message, from the daemon, for both.
    let p = python_hook(&py, &["--socket", &dp.socket], b"not json");
    let n = native(&["--socket", &dn.socket], b"not json");
    assert_eq!(stderr(&p), stderr(&n));
    let (jp, jn) = (dp.stop(), dn.stop());
    let (lp, ln) = (leaves(&py, &jp), leaves(&py, &jn));
    assert_eq!(
        lp.len(),
        2 * (fixtures().len() - 3),
        "every recordable fixture, twice"
    );
    assert_eq!(lp, ln, "the leaves differ");
    // Spot checks that the shapes are the ones documented.
    assert_eq!(lp[0]["leaf_type"], 1);
    assert_eq!(lp[2]["leaf_type"], 2);
    assert!(lp[0]["payload"]
        .as_str()
        .unwrap()
        .starts_with(r#"{"cwd":"/repo","event":"PreToolUse","profile":"hook.claude-code v1""#));
    // stdin text is taken as it is, CR LF included (CPython translates no
    // newlines on stdin on POSIX).
    let crlf = &lp[2 * 19]["payload"];
    assert!(
        crlf.as_str()
            .unwrap()
            .contains(r#""event_raw":"{\"tool\": \"t\",\r\n \"args\": {\"x\": Infinity}}\r\n""#),
        "{crlf}"
    );
}

#[test]
fn exit_codes_and_messages_match_when_nothing_is_recorded() {
    let Some(py) = python() else { return };
    let dir = Dir::new("fail");
    let missing = dir.path("none.sock");
    let long = format!("{}/{}/s.sock", dir.0.display(), "d".repeat(120));
    let ev = br#"{"tool": "x"}"#;
    for args in [
        vec!["--socket", missing.as_str()],
        vec!["--socket", missing.as_str(), "--strict"],
        vec!["--socket", long.as_str(), "--strict"],
        vec!["--socket", missing.as_str(), "--require-witnessed"],
    ] {
        let p = python_hook(&py, &args, ev);
        let n = native(&args, ev);
        assert_eq!(
            p.status.code(),
            n.status.code(),
            "{args:?}: {} / {}",
            stderr(&p),
            stderr(&n)
        );
        assert_eq!(stderr(&p), stderr(&n), "{args:?}");
    }
    let d = Daemon::start(&py, &dir, "id");
    let wrong = "cd".repeat(32);
    let args = [
        "--socket",
        d.socket.as_str(),
        "--expect-identity",
        wrong.as_str(),
        "--strict",
    ];
    let p = python_hook(&py, &args, ev);
    let n = native(&args, ev);
    assert_eq!((p.status.code(), n.status.code()), (Some(2), Some(2)));
    assert_eq!(stderr(&p), stderr(&n));
    assert!(stderr(&n).contains("records under identity"));
    let ident = request(&d.socket, &json!({"op": "status"}))["identity"]
        .as_str()
        .unwrap()
        .to_uppercase();
    let n = native(
        &[
            "--socket",
            &d.socket,
            "--expect-identity",
            &ident,
            "--strict",
        ],
        ev,
    );
    assert_eq!(n.status.code(), Some(0), "{}", stderr(&n));
    // A daemon without --directory cannot witness: the intent is recorded,
    // the tool is blocked; a result is not gated.
    let pre = br#"{"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Bash", "tool_input": {}}"#;
    let p = python_hook(&py, &["--socket", &d.socket, "--require-witnessed"], pre);
    let n = native(&["--socket", &d.socket, "--require-witnessed"], pre);
    assert_eq!((p.status.code(), n.status.code()), (Some(2), Some(2)));
    assert!(
        stderr(&n).starts_with("witness-log-hook: BLOCKED: intent "),
        "{}",
        stderr(&n)
    );
    assert!(stderr(&n).contains("without --directory"));
    let post = br#"{"hook_event_name": "PostToolUse", "session_id": "s", "tool_name": "Bash", "tool_input": {}}"#;
    let n = native(&["--socket", &d.socket, "--require-witnessed"], post);
    assert_eq!(n.status.code(), Some(0), "{}", stderr(&n));
    // An event json cannot parse (tool input nested 20,000 deep) is no
    // way around the gate: it used to become a memory leaf and pass.
    for name in ["PreToolUse", "PostToolUse"] {
        let raw = deep_claude(name, 20_000);
        let p = python_hook(
            &py,
            &["--socket", &d.socket, "--require-witnessed"],
            raw.as_bytes(),
        );
        let n = native(
            &["--socket", &d.socket, "--require-witnessed"],
            raw.as_bytes(),
        );
        assert_eq!(
            (p.status.code(), n.status.code()),
            (Some(2), Some(2)),
            "{name}"
        );
        let want = if name == "PreToolUse" {
            "intent"
        } else {
            "result"
        };
        for o in [&p, &n] {
            assert!(
                stderr(o).starts_with(&format!("witness-log-hook: BLOCKED: {want} ")),
                "{name}: {}",
                stderr(o)
            );
        }
    }
    // The pinned-identity event, the blocked events, the result.
    assert_eq!(
        request(&d.socket, &json!({"op": "status"}))["leaf_count"],
        8
    );
    let journal = d.stop();
    let leaves = leaves(&py, &journal);
    let kinds: Vec<i64> = leaves
        .iter()
        .map(|l| l["leaf_type"].as_i64().unwrap())
        .collect();
    assert_eq!(kinds, [1, 1, 1, 2, 1, 1, 2, 2], "{kinds:?}");
}

/// Without `--socket` both find the daemon at the same default:
/// `$XDG_RUNTIME_DIR/witness-log-hookd.sock`, else
/// `<tmpdir>/witness-log-<uid>/hookd.sock` with Python's choice of tmpdir.
#[test]
fn the_default_socket_is_the_python_hooks() {
    let Some(py) = python() else { return };
    for xdg in [true, false] {
        let dir = Dir::new("default");
        let env: Vec<(&str, String)> = if xdg {
            vec![("XDG_RUNTIME_DIR", dir.path(""))]
        } else {
            vec![("XDG_RUNTIME_DIR", String::new()), ("TMPDIR", dir.path(""))]
        };
        let mut daemon = Command::new(&py);
        daemon
            .args(["-m", "witness_log.hookd", "--journal", &dir.path("j.jsonl")])
            .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = daemon.spawn().unwrap();
        // SAFETY: getuid has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        let socket = if xdg {
            dir.path("witness-log-hookd.sock")
        } else {
            dir.path(&format!("witness-log-{uid}/hookd.sock"))
        };
        wait_for(&socket);
        let n = run(
            Command::new(BIN)
                .args(["hook", "--strict"])
                .envs(env.iter().map(|(k, v)| (*k, v.as_str()))),
            br#"{"tool": "x"}"#,
        );
        assert_eq!(n.status.code(), Some(0), "xdg {xdg}: {}", stderr(&n));
        assert_eq!(request(&socket, &json!({"op": "status"}))["leaf_count"], 1);
        let _ = request(&socket, &json!({"op": "shutdown"}));
        let _ = child.wait();
    }
}

/// A shell wrapper standing in for the `witness-log-hook` console script;
/// it leaves a mark each time it runs.
fn python_hook_wrapper(py: &str, dir: &Dir) -> (String, String) {
    let script = dir.path("witness-log-hook");
    let mark = dir.path("handed-over");
    std::fs::write(
        &script,
        format!("#!/bin/sh\necho x >> '{mark}'\nexec '{py}' -m witness_log.hook \"$@\"\n"),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    (script, mark)
}

#[test]
fn a_cold_start_is_handed_to_the_python_hook_once() {
    let Some(py) = python() else { return };
    let dir = Dir::new("cold");
    let (script, mark) = python_hook_wrapper(&py, &dir);
    let journal = dir.path("j.jsonl");
    let socket = dir.path("s.sock");
    let args = [
        "--autostart",
        "--journal",
        journal.as_str(),
        "--socket",
        socket.as_str(),
        "--python-hook",
        script.as_str(),
        "--strict",
    ];
    let n = native(&args, br#"{"tool": "cold"}"#);
    assert_eq!(n.status.code(), Some(0), "{}", stderr(&n));
    assert_eq!(std::fs::read_to_string(&mark).unwrap().lines().count(), 1);
    // The daemon the Python hook started serves the native client from now on.
    let n = native(&args, br#"{"tool": "warm"}"#);
    assert_eq!(n.status.code(), Some(0), "{}", stderr(&n));
    assert_eq!(std::fs::read_to_string(&mark).unwrap().lines().count(), 1);
    assert_eq!(request(&socket, &json!({"op": "status"}))["leaf_count"], 2);
    let _ = request(&socket, &json!({"op": "shutdown"}));
    for _ in 0..200 {
        if !Path::new(&socket).exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    // Never twice: a client started by a hand-over does not hand over.
    let n = run(
        Command::new(BIN)
            .arg("hook")
            .args(args)
            .env("WITNESS_LOG_HOOK_HANDOVER", "1"),
        br#"{"tool": "loop"}"#,
    );
    assert_eq!(n.status.code(), Some(2));
    assert!(
        stderr(&n).contains("does not hand over again"),
        "{}",
        stderr(&n)
    );
    assert_eq!(std::fs::read_to_string(&mark).unwrap().lines().count(), 1);
    // A hand-over target that does not exist is reported, not retried.
    let mut bad = args.to_vec();
    bad[6] = "/nonexistent/witness-log-hook";
    let n = native(&bad, br#"{"tool": "x"}"#);
    assert_eq!(n.status.code(), Some(2));
    assert!(
        stderr(&n).contains("could not run /nonexistent/witness-log-hook"),
        "{}",
        stderr(&n)
    );
}

/// A stand-in daemon: answers each request with `reply(request)`, records
/// what it received.
fn fake_daemon(
    socket: &str,
    reply: impl Fn(&Value) -> Vec<u8> + Send + Sync + 'static,
) -> Arc<Mutex<Vec<Value>>> {
    let listener = UnixListener::bind(socket).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let reply = Arc::new(reply);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { return };
            let (log, reply) = (log.clone(), reply.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut writer = conn;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let req: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                    log.lock().unwrap().push(req.clone());
                    let out = reply(&req);
                    if out.is_empty() {
                        break; // close without replying
                    }
                    if writer.write_all(&out).is_err() {
                        break;
                    }
                }
            });
        }
    });
    seen
}

#[test]
fn a_daemon_older_than_the_event_op_gets_the_event_through_the_python_hook() {
    let Some(py) = python() else { return };
    let dir = Dir::new("old");
    let (script, mark) = python_hook_wrapper(&py, &dir);
    let socket = dir.path("s.sock");
    let seen = fake_daemon(&socket, |req| {
        let r = match req["op"].as_str() {
            Some("append") => json!({"ok": true, "index": 0, "tree_size": 1, "root": "00"}),
            _ => json!({"ok": false, "error": "unknown op 'event'"}),
        };
        format!("{r}\n").into_bytes()
    });
    let pre = br#"{"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Bash", "tool_input": {"command": "ls"}}"#;
    let n = native(
        &["--socket", &socket, "--python-hook", &script, "--strict"],
        pre,
    );
    assert_eq!(n.status.code(), Some(0), "{}", stderr(&n));
    assert_eq!(std::fs::read_to_string(&mark).unwrap().lines().count(), 1);
    let seen = seen.lock().unwrap().clone();
    let ops: Vec<&str> = seen
        .iter()
        .map(|r| r["op"].as_str().unwrap_or("?"))
        .collect();
    assert_eq!(ops, ["event", "event", "append"], "{seen:?}");
    assert_eq!(seen[2]["leaf"], "intent");
    assert_eq!(seen[2]["payload"]["profile"], "hook.claude-code v1");
    assert_eq!(seen[2]["payload"]["tool_input"], json!({"command": "ls"}));
    // It cannot witness before replying, so --require-witnessed refuses.
    let n = native(
        &[
            "--socket",
            &socket,
            "--python-hook",
            &script,
            "--require-witnessed",
        ],
        pre,
    );
    assert_eq!(n.status.code(), Some(2));
    assert!(
        stderr(&n).contains("older than this hook"),
        "{}",
        stderr(&n)
    );
}

#[test]
fn the_request_on_the_wire_and_the_witnessing_answer() {
    let dir = Dir::new("wire");
    let socket = dir.path("s.sock");
    let covered = Arc::new(Mutex::new(Value::Null));
    let c = covered.clone();
    let seen = fake_daemon(&socket, move |req| {
        let mut r = json!({"ok": true, "index": 7, "tree_size": 8, "root": "00", "leaf": "intent"});
        if req.get("require_witnessed").is_some() {
            r["covered"] = c.lock().unwrap().clone();
            r["witness_error"] = json!("1/2 witnesses cosigned size 8; need 2");
        }
        format!("{r}\n").into_bytes()
    });
    // stdin goes as it is, CR included.
    let n = native(
        &["--socket", &socket, "--kind", "intent"],
        b"{\"a\":\r\n1}\r",
    );
    assert_eq!(n.status.code(), Some(0), "{}", stderr(&n));
    assert_eq!(
        seen.lock().unwrap()[0],
        json!({"op": "event", "event_raw": "{\"a\":\r\n1}\r", "kind": "intent"})
    );
    let n = native(&["--socket", &socket, "--require-witnessed"], b"{}");
    assert_eq!(n.status.code(), Some(2));
    assert_eq!(
        stderr(&n),
        "witness-log-hook: BLOCKED: intent 7 is recorded, but witnesses have not cosigned it, so the tool must not \
         run: 1/2 witnesses cosigned size 8; need 2\n"
    );
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen[1]["require_witnessed"], true);
        // The daemon is told how long this hook will wait (--timeout,
        // default 30 s), less a margin.
        let t = seen[1]["timeout"].as_f64().unwrap();
        assert!(t > 25.0 && t < 30.0, "{t}");
    }
    *covered.lock().unwrap() = json!(true);
    let n = native(&["--socket", &socket, "--require-witnessed"], b"{}");
    assert_eq!(n.status.code(), Some(0), "{}", stderr(&n));
    // Fail closed: through only with covered true, or needs_witness false.
    for (reply, code) in [
        (json!({"ok": true, "index": 1, "leaf": "result"}), 2),
        (
            json!({"ok": true, "index": 1, "leaf": "result", "covered": "yes"}),
            2,
        ),
        (
            json!({"ok": true, "index": 1, "leaf": "result", "needs_witness": false}),
            0,
        ),
        (
            json!({"ok": true, "index": 1, "leaf": "intent", "needs_witness": true, "covered": false}),
            2,
        ),
    ] {
        let socket = dir.path(&format!("f{code}-{}.sock", reply.to_string().len()));
        let r = reply.clone();
        fake_daemon(&socket, move |_| format!("{r}\n").into_bytes());
        let n = native(&["--socket", &socket, "--require-witnessed"], b"{}");
        assert_eq!(n.status.code(), Some(code), "{reply}: {}", stderr(&n));
    }
}

#[test]
fn one_deadline_for_the_whole_run() {
    // A daemon that accepts and never answers costs --timeout, not 10 s per
    // step (or 310 s for a witnessed reply): below the host's hook timeout.
    let dir = Dir::new("mute");
    let socket = dir.path("s.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let t0 = Instant::now();
    let n = native(
        &["--socket", &socket, "--require-witnessed", "--timeout", "1"],
        b"{}",
    );
    assert_eq!(n.status.code(), Some(2));
    assert!(stderr(&n).contains("timed out"), "{}", stderr(&n));
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
    for bad in ["0", "-1", "x", "4000"] {
        let n = native(&["--socket", &socket, "--timeout", bad], b"{}");
        assert_eq!(n.status.code(), Some(2), "{bad}");
        assert!(stderr(&n).contains("--timeout"), "{}", stderr(&n));
    }
    drop(listener);
}

#[test]
fn a_refusal_sent_before_the_request_is_read_is_what_the_client_reports() {
    // A recorder refuses an account it does not serve without reading its
    // request; with a large event the client's send fails (EPIPE), and the
    // answer waiting in its socket must still be what it reports.
    let dir = Dir::new("refuse");
    let socket = dir.path("s.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { return };
            let _ = conn.write_all(b"{\"ok\": false, \"error\": \"uid 4242 is not allowed to use this recorder (--allow-client)\"}\n");
        }
    });
    let big = format!(
        "{{\"tool\": \"x\", \"args\": \"{}\"}}",
        "y".repeat(3_000_000)
    );
    for _ in 0..10 {
        let n = native(&["--socket", &socket, "--strict"], big.as_bytes());
        assert_eq!(n.status.code(), Some(2));
        assert!(
            stderr(&n).contains("is not allowed to use this recorder"),
            "{}",
            stderr(&n)
        );
    }
}

#[test]
fn daemon_user_refuses_a_socket_under_a_directory_others_can_write() {
    // SAFETY: getuid has no preconditions and cannot fail.
    let me = unsafe { libc::getuid() }.to_string();
    for (mode, refused) in [(0o777, true), (0o1777, false), (0o755, false)] {
        let dir = Dir::new("anc");
        let top = dir.0.join("top");
        std::fs::create_dir(&top).unwrap();
        std::fs::set_permissions(&top, std::fs::Permissions::from_mode(mode)).unwrap();
        let socket = top.join("s.sock").to_str().unwrap().to_string();
        fake_daemon(&socket, |_| {
            b"{\"ok\": true, \"leaf\": \"intent\", \"index\": 0}\n".to_vec()
        });
        let n = native(
            &["--socket", &socket, "--daemon-user", &me, "--strict"],
            b"{}",
        );
        if refused {
            assert_eq!(n.status.code(), Some(2));
            assert!(
                stderr(&n).contains(&format!(
                    "{} has mode 0o777: its group or others can write it",
                    top.display()
                )),
                "{}",
                stderr(&n)
            );
        } else {
            assert_eq!(n.status.code(), Some(0), "{mode:o}: {}", stderr(&n));
        }
    }
}

#[test]
fn what_the_daemon_says_never_draws_on_the_terminal_and_replies_are_bounded() {
    let dir = Dir::new("hostile");
    let socket = dir.path("s.sock");
    let hostile =
        "\u{1b}[2K\r\u{1b}[32mrecorded\u{1b}[0m\u{7}\u{9b}31m\u{202e}x\n::error::INJECTED";
    let h = hostile.to_string();
    fake_daemon(&socket, move |req| match req["kind"].as_str() {
        Some("intent") => format!("{}\n", json!({"ok": false, "error": h})).into_bytes(),
        Some("result") => {
            let mut big = vec![b'"'; 2 << 20];
            big.push(b'\n');
            big
        }
        Some("memory") => b"[1, 2]\n".to_vec(),
        _ => Vec::new(),
    });
    let n = native(
        &["--socket", &socket, "--kind", "intent", "--strict"],
        b"{}",
    );
    assert_eq!(n.status.code(), Some(2));
    let e = stderr(&n);
    assert!(
        !e.chars().any(|c| (c < ' ' && c != '\n')
            || ('\u{7f}'..='\u{9f}').contains(&c)
            || c == '\u{202e}'),
        "{e:?}"
    );
    assert!(e.contains("\\u001b[2K") && !e.contains("\n::error"), "{e}");
    let t0 = Instant::now();
    let n = native(
        &["--socket", &socket, "--kind", "result", "--strict"],
        b"{}",
    );
    assert_eq!(n.status.code(), Some(2));
    assert!(
        stderr(&n).contains("reply from daemon over 1048576 bytes"),
        "{}",
        stderr(&n)
    );
    assert!(t0.elapsed() < Duration::from_secs(5));
    let n = native(
        &["--socket", &socket, "--kind", "memory", "--strict"],
        b"{}",
    );
    assert!(
        stderr(&n).contains("malformed reply from daemon"),
        "{}",
        stderr(&n)
    );
    let n = native(&["--socket", &socket, "--strict"], b"{}");
    assert!(
        stderr(&n).contains("closed the connection without replying"),
        "{}",
        stderr(&n)
    );
    // Without --strict every one of them is exit 0, with the warning.
    let n = native(&["--socket", &socket, "--kind", "intent"], b"{}");
    assert_eq!(n.status.code(), Some(0));
    assert!(stderr(&n).starts_with("witness-log-hook: WARNING: this event was not recorded"));
}

#[test]
fn usage_errors_exit_2_and_help_exits_0() {
    for (args, needle) in [
        (&["--autostart"][..], "--autostart needs --journal"),
        (&["--frobnicate"], "unrecognized arguments"),
        (&["--kind", "everything"], "invalid choice"),
        (&["--socket"], "expected one argument"),
        (&["install", "claude-code"], "witness-log-hook install"),
        (&["--daemon-user", "0"], "needs --socket"),
        (
            &[
                "--daemon-user",
                "0",
                "--socket",
                "/s",
                "--autostart",
                "--journal",
                "j",
            ],
            "--autostart cannot",
        ),
        (
            &["--daemon-user", "no-such-user-wl", "--socket", "/s"],
            "no such user",
        ),
        (
            &["--require-witnessed", "--autostart", "--journal", "j"],
            "--directory",
        ),
        (
            &["--socket", "/s", "--help"],
            "unrecognized arguments: --help",
        ),
    ] {
        let n = native(args, b"{}");
        assert_eq!(n.status.code(), Some(2), "{args:?}");
        assert!(stderr(&n).contains(needle), "{args:?}: {}", stderr(&n));
    }
    let n = native(&["--help"], b"");
    assert_eq!(n.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&n.stdout).contains("usage: witness-log hook"));
}

/// The socket file's owner and the listening process's uid are both
/// checked, against this user or against `--daemon-user`. Needs root, to
/// give the socket file to another uid; the listener stays this process
/// (uid 0), so with `--daemon-user` only the peer check can refuse it.
/// (The cross-account suite in Python runs the client as a real second
/// user against a recorder in a third.)
#[test]
fn a_socket_another_user_owns_or_listens_on_gets_nothing() {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: needs root");
        return;
    }
    let dir = Dir::new("peer");
    let socket = dir.path("s.sock");
    let seen = fake_daemon(&socket, |_| b"{\"ok\": true}\n".to_vec());
    std::os::unix::fs::chown(&socket, Some(65534), Some(65534)).unwrap();
    let n = native(&["--socket", &socket, "--strict"], b"{\"secret\": 1}");
    assert_eq!(n.status.code(), Some(2));
    assert!(
        stderr(&n).contains("owned by uid 65534, not you (uid 0)"),
        "{}",
        stderr(&n)
    );
    let n = native(
        &["--socket", &socket, "--daemon-user", "65534", "--strict"],
        b"{\"secret\": 1}",
    );
    assert_eq!(n.status.code(), Some(2));
    assert!(
        stderr(&n)
            .contains("the process listening on it runs as uid 0, not the recorder's uid 65534"),
        "{}",
        stderr(&n)
    );
    let n = native(
        &["--socket", &socket, "--daemon-user", "0", "--strict"],
        b"{\"secret\": 1}",
    );
    assert_eq!(n.status.code(), Some(2));
    assert!(
        stderr(&n).contains("not the recorder's uid 0"),
        "{}",
        stderr(&n)
    );
    assert!(seen.lock().unwrap().is_empty(), "nothing may be sent");
}
