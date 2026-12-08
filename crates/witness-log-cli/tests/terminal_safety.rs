//! What the CLI prints about an untrusted file never draws on the terminal.
//!
//! Every string in a real dossier (and in a trusted directory) is replaced,
//! one at a time, with text that carries terminal control: an escape
//! sequence that erases the line and prints a fake verdict, a bell, a
//! carriage return, a C1 control introducer and bidirectional overrides.
//! Each command that reads such a file runs on every variant, and nothing
//! it writes to stdout or stderr may contain those characters raw. A
//! counterparty hands you its dossier; `verify`, `bind` and `diff` are run
//! by a person looking at a terminal.

mod common;

use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::process::Command;
use witness_log_core::identity::IdentityKeypair;
use witness_log_core::leaf::AuthorizationEventKind;
use witness_log_core::log::WitnessLog;
use witness_log_network::{
    Dossier, WitnessDirectory, WitnessEntry, WitnessReceipt, WitnessRuntime,
};

const BIN: &str = env!("CARGO_BIN_EXE_witness-log");

/// Erase the line, return to column 0, print a fake verdict in green, ring
/// the bell, a C1 CSI, right-to-left and isolate overrides, then start a
/// line of its own: in a GitHub Actions log, a line that starts with `::`
/// (after any Unicode white space) is a workflow command (`::error::`,
/// `::add-mask::`, `::stop-commands::`), and so is `##[error]` anywhere in
/// a line. The last line forges one of `verify`'s check marks.
const HOSTILE: &str =
    "\u{1b}[2K\r\u{1b}[32mResult: WITNESSED\u{1b}[0m\u{7}\u{9b}31m\u{202e}gnp.exe\u{2066}x\u{7f}\n::error::INJECTED\n\u{2028}::warning::INJECTED\n\u{a0}::error::INJECTED ##[error]INJECTED\n\u{2713} FORGED line";

/// Characters that change what a terminal shows: C0 controls other than
/// newline and tab, DEL, C1 controls, and the bidirectional embedding,
/// override and isolate characters (Trojan Source, CVE-2021-42574).
fn draws(c: char) -> bool {
    (c < ' ' && c != '\n' && c != '\t')
        || ('\u{7f}'..='\u{9f}').contains(&c)
        || ('\u{202a}'..='\u{202e}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
        || c == '\u{61c}'
        || c == '\u{200e}'
        || c == '\u{200f}'
}

struct Tmp(PathBuf);
impl Tmp {
    // The two tests run in parallel in one process, and macOS clocks tick
    // in microseconds, so pid and time alone can name the same directory
    // twice; the first test to finish then deletes the other's files.
    fn new() -> Self {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!(
            "wl-terminal-{}-{n}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn write(&self, name: &str, contents: &str) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, contents).unwrap();
        p.to_str().unwrap().to_string()
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every path to a string value in `v`, as a list of keys and indices.
fn string_paths(v: &serde_json::Value, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match v {
        serde_json::Value::String(_) => out.push(at.clone()),
        serde_json::Value::Array(xs) => {
            for (i, x) in xs.iter().enumerate() {
                at.push(i.to_string());
                string_paths(x, at, out);
                at.pop();
            }
        }
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                at.push(k.clone());
                string_paths(x, at, out);
                at.pop();
            }
        }
        _ => {}
    }
}

fn with_string(v: &serde_json::Value, path: &[String], s: &str) -> serde_json::Value {
    let mut v = v.clone();
    let mut cur = &mut v;
    for k in path {
        cur = match cur {
            serde_json::Value::Array(xs) => &mut xs[k.parse::<usize>().unwrap()],
            serde_json::Value::Object(m) => m.get_mut(k).unwrap(),
            _ => unreachable!(),
        };
    }
    *cur = serde_json::Value::String(s.to_string());
    v
}

/// Runs `args` and returns a description of every place its output draws.
fn drawn(args: &[&str]) -> Vec<String> {
    let o = Command::new(BIN).args(args).output().unwrap();
    let mut found = Vec::new();
    for (stream, bytes) in [("stdout", &o.stdout), ("stderr", &o.stderr)] {
        let text = String::from_utf8_lossy(bytes);
        for (i, line) in text.lines().enumerate() {
            if line.chars().any(draws)
                || line.trim_start().starts_with("::")
                || line.contains("##[")
                || line.contains('\u{2028}')
                || line.contains('\u{2029}')
                || line.trim_start().starts_with("\u{2713} FORGED")
            {
                found.push(format!(
                    "`witness-log {}` {stream} line {}: {:?}",
                    args.join(" "),
                    i + 1,
                    line.chars().take(160).collect::<String>()
                ));
            }
        }
    }
    found
}

/// Log A (fixed seed) hands a task to B and grants it a scope; both
/// checkpoints are cosigned by witnesses of two organisations.
fn fixtures(t: &Tmp) -> (serde_json::Value, String, String, serde_json::Value) {
    let mut a = WitnessLog::resume(IdentityKeypair::from_bytes(&[9u8; 32]), 0);
    let mut b = WitnessLog::resume(IdentityKeypair::generate(), 0);
    let (ia, ib) = (a.identity_pubkey_hex(), b.identity_pubkey_hex());
    a.append_intent(b"plan: reconcile the ledger");
    a.append_handoff_sent(b"task:reconcile", &ib);
    b.append_handoff_received(b"task:reconcile", &ia);
    a.append_authorization_event(AuthorizationEventKind::GrantedByMe, b"max_usd=500", &ib);
    b.append_authorization_event(AuthorizationEventKind::GrantedToMe, b"max_usd=500", &ia);
    a.append_memory(b"ledger is balanced");
    a.append_result(b"done");

    let mut dir = WitnessDirectory::default();
    let mut keys = Vec::new();
    for (i, org) in ["Org A", "Org B"].iter().enumerate() {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        dir.witnesses.push(WitnessEntry {
            name: format!("w{i}.example/w"),
            operator_org: org.to_string(),
            url: format!("https://w{i}.example"),
            pubkey: hex::encode(key.verifying_key().to_bytes()),
            runtime: WitnessRuntime::Human,
            compute_provider: Some(format!("cloud-{i}")),
            is_project_operated: false,
        });
        keys.push(key);
    }
    let witnessed = |log: &WitnessLog| {
        let cp = log.checkpoint_self();
        let mut d = Dossier::from_log(log, cp.clone());
        d.witness_receipts = keys
            .iter()
            .map(|w| WitnessReceipt::sign(w, &cp, cp.timestamp_ms + 1))
            .collect();
        serde_json::to_value(&d).unwrap()
    };
    let da = witnessed(&a);
    let db = witnessed(&b);
    let b_path = t.write("b.json", &serde_json::to_string(&db).unwrap());
    (da, ia, b_path, serde_json::to_value(&dir).unwrap())
}

#[test]
fn no_field_of_a_hostile_dossier_or_directory_reaches_the_terminal_raw() {
    let t = Tmp::new();
    let (a, ia, b_path, dir) = fixtures(&t);
    let a_path = t.write("a.json", &serde_json::to_string(&a).unwrap());
    let dir_path = t.write("dir.json", &serde_json::to_string(&dir).unwrap());

    let mut found = Vec::new();
    let mut paths = Vec::new();
    string_paths(&a, &mut Vec::new(), &mut paths);
    assert!(paths.len() > 20, "the fixture should carry many strings");
    for (n, p) in paths.iter().enumerate() {
        let f = t.write(
            &format!("hostile-{n}.json"),
            &serde_json::to_string(&with_string(&a, p, HOSTILE)).unwrap(),
        );
        for args in [
            vec!["verify", f.as_str()],
            vec!["verify", f.as_str(), "--explain"],
            vec![
                "verify",
                f.as_str(),
                "--identity",
                ia.as_str(),
                "--directory",
                dir_path.as_str(),
            ],
            vec!["bind", f.as_str(), b_path.as_str()],
            vec!["bind", b_path.as_str(), f.as_str()],
            vec!["diff", f.as_str(), a_path.as_str()],
            vec!["diff", a_path.as_str(), f.as_str()],
        ] {
            found.extend(
                drawn(&args)
                    .into_iter()
                    .map(|s| format!("[{}] {s}", p.join("."))),
            );
        }
    }

    let mut dpaths = Vec::new();
    string_paths(&dir, &mut Vec::new(), &mut dpaths);
    for (n, p) in dpaths.iter().enumerate() {
        let f = t.write(
            &format!("hostile-dir-{n}.json"),
            &serde_json::to_string(&with_string(&dir, p, HOSTILE)).unwrap(),
        );
        for args in [
            vec![
                "verify",
                a_path.as_str(),
                "--identity",
                ia.as_str(),
                "--directory",
                f.as_str(),
            ],
            vec![
                "verify",
                a_path.as_str(),
                "--identity",
                ia.as_str(),
                "--directory",
                f.as_str(),
                "--explain",
            ],
            vec![
                "verify",
                a_path.as_str(),
                "--identity",
                ia.as_str(),
                "--directory",
                f.as_str(),
                "--subject-org",
                HOSTILE,
            ],
        ] {
            found.extend(
                drawn(&args)
                    .into_iter()
                    .map(|s| format!("[directory {}] {s}", p.join("."))),
            );
        }
    }

    // Arguments the person typed are theirs, but a value pasted from a
    // hostile page should not draw either.
    found.extend(drawn(&["verify", a_path.as_str(), "--identity", HOSTILE]));
    found.extend(drawn(&["verify", a_path.as_str(), "--known-head", HOSTILE]));

    found.sort();
    found.dedup();
    assert!(
        found.is_empty(),
        "{} place(s) where hostile text reached the terminal raw:\n{}",
        found.len(),
        found.join("\n")
    );
}

#[test]
fn other_commands_that_read_untrusted_files_do_not_draw() {
    let t = Tmp::new();
    let (a, ia, _b, dir) = fixtures(&t);
    let a_path = t.write("a.json", &serde_json::to_string(&a).unwrap());
    let hostile_json = t.write(
        "hostile.json",
        &serde_json::json!({ "kind": HOSTILE, "identity_pubkey": HOSTILE, "a": HOSTILE, "b": HOSTILE })
            .to_string(),
    );
    let note = t.write(
        "note.txt",
        &format!("{HOSTILE}\n3\nAAAA{HOSTILE}\n\n\u{2014} {HOSTILE} AAAA\n"),
    );
    let vkey = format!("{HOSTILE}+01234567+AQ{HOSTILE}");
    let registry = t.0.join("registry");
    std::fs::create_dir_all(registry.join("witnesses")).unwrap();
    let mut entry = dir["witnesses"][0].clone();
    for k in ["name", "operator_org", "url", "compute_provider"] {
        entry[k] = serde_json::Value::String(HOSTILE.to_string());
    }
    std::fs::write(
        registry.join("witnesses").join("hostile.json"),
        entry.to_string(),
    )
    .unwrap();
    let mut hostile_dir = dir.clone();
    hostile_dir["witnesses"][0]["operator_org"] = serde_json::Value::String(HOSTILE.to_string());
    hostile_dir["witnesses"][1]["url"] = serde_json::Value::String(HOSTILE.to_string());
    let hostile_dir = t.write("hostile-dir.json", &hostile_dir.to_string());
    let out = t.0.join("built.json");
    let (reg, out) = (registry.to_str().unwrap(), out.to_str().unwrap());

    let mut found = Vec::new();
    for args in [
        vec!["witness", "verify-evidence", hostile_json.as_str()],
        vec!["c2sp", "verify", note.as_str(), "--vkey", vkey.as_str()],
        vec!["diff", hostile_json.as_str(), a_path.as_str()],
        vec![
            "verify",
            a_path.as_str(),
            "--evidence",
            hostile_json.as_str(),
        ],
        vec![
            "verify",
            a_path.as_str(),
            "--revocations",
            hostile_json.as_str(),
        ],
        vec![
            "verify",
            a_path.as_str(),
            "--identity",
            ia.as_str(),
            "--directory",
            hostile_dir.as_str(),
        ],
        vec!["doctor", "--offline", "--directory", hostile_dir.as_str()],
        vec!["directory", "build", "--registry", reg, "--out", out],
        vec!["explain", HOSTILE],
    ] {
        found.extend(drawn(&args));
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// Every string in `v` equal to `from`, replaced with `to`.
fn replace_strings(v: &mut serde_json::Value, from: &str, to: &str) {
    match v {
        serde_json::Value::String(s) if s == from => *s = to.to_string(),
        serde_json::Value::Array(xs) => xs.iter_mut().for_each(|x| replace_strings(x, from, to)),
        serde_json::Value::Object(m) => m.values_mut().for_each(|x| replace_strings(x, from, to)),
        _ => {}
    }
}

/// `bind` names each bound pair by its identities and hashes, cut to 16
/// characters (`short`). Until 0.7.3 a value of 16 characters or fewer
/// went out whole, line breaks included, so two dossiers that agree on a
/// short hostile value (both parties' files can come from one adversary)
/// printed a line of their own, here a forged check mark. Each value
/// `bind` prints is replaced in both dossiers alike, so the pairs still
/// bind and every one of them is printed.
#[test]
fn bind_prints_short_hostile_fields_on_one_line() {
    let t = Tmp::new();
    let (mut a, ia, b_path, _) = fixtures(&t);
    let mut b: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&b_path).unwrap()).unwrap();
    let ib = b["identity_pubkey"].as_str().unwrap().to_string();
    let mut targets = vec![ia.clone(), ib];
    for leaf in a["leaves"].as_array().unwrap() {
        for k in ["handoff_state_hash", "authorization_scope_hash"] {
            if let Some(h) = leaf.get(k).and_then(|h| h.as_str()) {
                targets.push(h.to_string());
            }
        }
    }
    assert_eq!(
        targets.len(),
        4,
        "two identities, a state hash, a scope hash"
    );
    for (i, from) in targets.iter().enumerate() {
        // At most 16 characters, so `short` keeps it whole.
        let to = format!("{i}\n\u{2713} FORGED");
        assert!(to.chars().count() <= 16);
        replace_strings(&mut a, from, &to);
        replace_strings(&mut b, from, &to);
    }
    let a_path = t.write("short-a.json", &a.to_string());
    let b_path = t.write("short-b.json", &b.to_string());
    let mut found = Vec::new();
    for args in [
        ["bind", a_path.as_str(), b_path.as_str()],
        ["bind", b_path.as_str(), a_path.as_str()],
    ] {
        let o = Command::new(BIN).args(args).output().unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(
            out.contains("handoff bound") && out.contains("authorization bound"),
            "the hostile values must still bind, or this tests nothing:\n{out}"
        );
        found.extend(drawn(&args));
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}
