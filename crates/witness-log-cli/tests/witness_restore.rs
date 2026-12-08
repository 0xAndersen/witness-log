//! A witness key restored without its memory is refused at start.
//!
//! An operator's test of 0.7.2: `witness.key` and `witness.json` copied
//! next to an empty `logs/`, `serve` started, and the witness cosigned a
//! fork of a log the same key had already cosigned: the key had signed two
//! histories for one log. `witness.json` now carries how far the key has
//! cosigned, and `serve` refuses a `logs/` that is behind it unless told,
//! by name, that the operator accepts the risk.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_witness-log");
const ACCEPT: &str = "--i-restored-from-backup-and-accept-the-risk";

fn tmpdir() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "wl-restore-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn wl(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap()
}

/// `witness serve` on a free port: the child and its URL, once listening.
fn serve(dir: &Path, extra: &[&str]) -> (Child, String, Vec<String>) {
    let mut child = Command::new(BIN)
        .args(["witness", "serve"])
        .arg(dir)
        .args(["--listen", "127.0.0.1:0"])
        .args(extra)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut seen = Vec::new();
    let url = loop {
        let line = lines
            .next()
            .expect("serve exited before listening")
            .unwrap();
        if let Some(i) = line.find("http://") {
            break line[i..].split_whitespace().next().unwrap().to_string();
        }
        seen.push(line);
    };
    std::thread::spawn(move || for _ in lines {});
    (child, url, seen)
}

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn a_key_copied_next_to_an_empty_logs_dir_is_refused() {
    let root = tmpdir();
    let w = root.join("w");
    let out = wl(
        &root,
        &[
            "witness",
            "init",
            w.to_str().unwrap(),
            "--name",
            "restore.test/w",
            "--org",
            "R",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The witness cosigns one log's head.
    let (child, url, _) = serve(&w, &["--open-enrollment"]);
    let mut entry: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    entry["url"] = serde_json::Value::String(url);
    let directory = root.join("dir.json");
    std::fs::write(
        &directory,
        serde_json::json!({ "witnesses": [entry] }).to_string(),
    )
    .unwrap();
    let journal = root.join("agent.jsonl");
    let j = journal.to_str().unwrap();
    assert!(wl(&root, &["log", "init", j]).status.success());
    for p in ["one", "two", "three"] {
        assert!(wl(&root, &["log", "append", j, "--intent", p])
            .status
            .success());
    }
    let out = wl(
        &root,
        &[
            "witness",
            "submit",
            j,
            "--directory",
            directory.to_str().unwrap(),
            "--min",
            "1",
            "--out",
            root.join("d.json").to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Killed, not stopped: the first cosignature's mark is written at once.
    stop(child);
    let cfg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(w.join("witness.json")).unwrap()).unwrap();
    assert_eq!(cfg["cosigned"]["logs"], 1, "{cfg}");
    assert_eq!(cfg["cosigned"]["last_size"], 3, "{cfg}");

    // The restore: same key and witness.json, an empty logs/.
    std::fs::remove_dir_all(w.join("logs")).unwrap();
    std::fs::create_dir(w.join("logs")).unwrap();
    // (Windows releases a killed process's file lock shortly after it
    // exits, not always before `wait` returns.)
    let mut tries = 0;
    let out = loop {
        let out = wl(
            &root,
            &[
                "witness",
                "serve",
                w.to_str().unwrap(),
                "--listen",
                "127.0.0.1:0",
            ],
        );
        tries += 1;
        if tries < 100 && String::from_utf8_lossy(&out.stderr).contains("held by pid") {
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        break out;
    };
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("refusing to serve"), "{err}");
    assert!(
        err.contains("holds 0 log records, but this witness had cosigned for 1 logs"),
        "{err}"
    );
    assert!(err.contains(ACCEPT), "{err}");
    assert!(!w.join("witness.lock").exists(), "the lock is released");

    // The operator who accepts the risk, by name, gets a warning and a witness.
    let (child, _, before) = serve(&w, &[ACCEPT]);
    assert!(
        before
            .iter()
            .any(|l| l.starts_with("WARNING: logs/ holds 0")),
        "{before:?}"
    );
    stop(child);
    let _ = std::fs::remove_dir_all(&root);
}
