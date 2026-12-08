//! `witness-log witness ...` -- run a `c2sp.org/tlog-witness` witness, and
//! submit an agent's checkpoints to witnesses to get a WITNESSED dossier.
//!
//! Safety properties the server enforces, in priority order:
//!
//! 1. **Persist before cosigning.** A log's new size/root is written and
//!    fsynced (atomic rename, then directory fsync) BEFORE the cosignature
//!    leaves the process. The decision is made on a copy of the record;
//!    if persisting fails, the cached copy is dropped (the file stays the
//!    authority) and the client gets a 500, never a cosignature. A
//!    witness that cosigns, crashes and restarts with older state can be
//!    walked onto a fork -- this is the one bug a witness must not have.
//! 2. **One process per state directory.** A lock file, held with an OS
//!    lock for the life of the process, stops two witnesses sharing state
//!    (each would hold its own in-memory view and could cosign two forks
//!    between them), whatever PIDs they have. And `witness.json` records
//!    how far the key has cosigned, so a key started next to an older
//!    `logs/` is refused.
//! 3. **Serialized decisions.** All add-checkpoint handling runs under one
//!    mutex, so reading a log's record, the size check and the persist are
//!    atomic (spec: "to prevent a rollback race").
//! 4. **Bounded everything.** See `http.rs` for request limits; open
//!    enrollment is capped in total logs and per-client rate, `evidence/`
//!    in bytes, files and per-client rate, and the state disk keeps a
//!    reserve for logs already enrolled (`witness_limits.rs`). Records are
//!    read on demand with a bounded cache (`witness_store.rs`), so startup
//!    time and memory do not grow with the number of logs witnessed.
//!
//! State layout (`<dir>`):
//!   witness.key    32-byte Ed25519 seed, hex, mode 0600
//!   witness.json   key name, operator org, public URL, compute provider
//!   logs/<sha256(origin)>.json   one record per witnessed log, read when a
//!                  request for that origin arrives
//!   evidence/<sha256(origin)>.json  proven equivocation (two log-signed
//!                  roots for one size) -- self-contained, publishable
//!   witness.lock   held while serving

use crate::http::{self, Request, Response};
use crate::witness_limits::{self, EvidenceLimits, EvidenceStore, Health, RateLimit, Reserve};
use crate::witness_store::{persist_record, record_path, LogStore, DEFAULT_CACHE_CAPACITY};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use witness_log_core::c2sp::{
    canonical_origin, Checkpoint, Cosignature, NoteSignature, VerifierKey,
};
use witness_log_network::tlog_witness::{
    cosignature_to_receipt, AddCheckpointOutcome, AddCheckpointRequest, KnownLog,
};
use witness_log_network::{Dossier, WitnessDirectory, WitnessEntry, WitnessReceipt};

const USAGE: &str = "usage:
  witness-log witness init <dir> --name <key-name> [--org <operator>] [--url <public-url>] [--compute <provider>] [--json]
      --json  print one JSON object (identity hex, c2sp vkey, org, data dir) and nothing else on stdout
  witness-log witness serve <dir> [--listen 127.0.0.1:7380] [--open-enrollment]
                                  [--max-logs 100000] [--max-conns 256] [--max-conns-per-ip 16]
                                  [--enroll-rate 600] [--evidence-rate 60]
                                  [--trusted-proxy CIDR]... [--client-ip-header x-forwarded-for]
                                  [--max-evidence-mib 64] [--max-evidence-files 10000]
                                  [--min-free-mib 64] [--min-free-inodes 4096]
                                  [--i-restored-from-backup-and-accept-the-risk]
      Per client: --max-conns-per-ip connections (an IPv6 client is its /64);
      --enroll-rate new logs and --evidence-rate kept equivocation proofs a
      minute (an IPv6 client is its /48 for these).
      Behind a reverse proxy, name the address range it connects from with
      --trusted-proxy (repeatable, e.g. 10.0.0.0/8 or fdaa::/16). Only from those
      peers, the client is taken from the rightmost X-Forwarded-For address that
      is not itself in a trusted range, or from Fly-Client-IP with
      --client-ip-header fly-client-ip; a missing or unparsable header leaves
      the proxy's own address. Headers from any other peer are ignored. Without
      --trusted-proxy every client behind a proxy shares the proxy's address,
      and only raising --max-conns-per-ip and --enroll-rate lets them all in.
      Disk: evidence/ keeps at most --max-evidence-mib and --max-evidence-files
      (0 keeps none). With less than --min-free-mib or --min-free-inodes free on
      the state disk, new logs (503) and new evidence are refused while logs
      already enrolled keep advancing (0 turns a check off). GET /health answers
      503 with the reason then, and after a failed state write until one
      succeeds; GET / answers 200 while the process serves.
      witness.json records how far this key has cosigned; serve refuses to start
      when logs/ is behind that (a key copied or restored without its memory,
      which would let it cosign a second history of a log). Only an operator
      certain no log can be shown another history starts it once with
      --i-restored-from-backup-and-accept-the-risk.
  witness-log witness add-log <dir> <origin> <log-vkey>
  witness-log witness info <http://witness-url>
  witness-log witness submit <journal> --directory <witnesses.json> [--out dossier.json]
                                  [--state <client-state.json>] [--min <n>] [--allow-partial]
                                  [--identity-seed-env NAME | --identity-seed-file F]
      Fail-closed: --min defaults to max(2, N/2+1) for a directory of N witnesses, and
      any witness answering 422 (your history contradicts what it cosigned) makes the
      exit status 20. --allow-partial instead verifies the dossier it wrote against the
      directory and exits by verdict (0 WITNESSED, 10 CONSISTENT-UNWITNESSED, ...).
      A sealed journal needs its seed: --identity-seed-env NAME or --identity-seed-file F.
  witness-log witness submit <journal> --fleet <url> [--fleet-wait SECS] [--directory ...] [--out ...]
      EXPERIMENTAL (RFC-0001): append the checkpoint to an organisation's fleet log
      and add a fleet_anchor to the dossier; --directory is then optional. See
      `witness-log fleet --help`.
  witness-log witness verify-evidence <evidence.json> [--vkey <log vkey>]
      Check an equivocation proof a witness recorded under evidence/:
      exit 0 if it proves two signed roots for one size, 40 if not, 2 unreadable.";

#[derive(Serialize, Deserialize, Clone)]
struct WitnessConfig {
    key_name: String,
    operator_org: String,
    public_url: String,
    #[serde(default)]
    compute_provider: Option<String>,
    /// Hex public key of `witness.key` at init. `serve` refuses to start
    /// if the key on disk is a different one: a state directory restored
    /// next to the wrong key would cosign heads that key never saw.
    /// Absent in directories initialised before 0.3.2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pubkey_hex: Option<String>,
    /// How far this key has cosigned, as `serve` last wrote it (after the
    /// records it describes were persisted). `serve` refuses to start when
    /// `logs/` holds less than this: a key copied or restored without its
    /// memory. Absent until the first cosignature after 0.7.3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cosigned: Option<CosignMark>,
}

/// A high-water mark of this key's cosignatures, kept in `witness.json`
/// because that file goes wherever the key goes (`serve` needs both).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct CosignMark {
    /// Log records `logs/` held at the last cosignature. Records are never
    /// removed, so `logs/` must hold at least this many.
    logs: u64,
    /// The last log cosigned, and the size and root it was cosigned at:
    /// its record must be at that size with that root, or larger.
    last_origin: String,
    last_size: u64,
    last_root: String,
    last_unix: u64,
}

/// The `serve` flag that starts a witness whose `logs/` is behind what
/// `witness.json` says its key cosigned.
const ACCEPT_RESTORED_STATE: &str = "--i-restored-from-backup-and-accept-the-risk";

/// Whether `logs` holds at least what `mark` says this key cosigned. `Err`
/// says what is missing. An unreadable record is not judged here: the
/// request path refuses that log on its own.
fn check_memory(mark: &CosignMark, logs: &mut LogStore) -> Result<(), String> {
    let held = logs.count() as u64;
    if held < mark.logs {
        return Err(format!(
            "logs/ holds {held} log record{}, but this witness had cosigned for {} logs",
            if held == 1 { "" } else { "s" },
            mark.logs
        ));
    }
    let origin = &mark.last_origin;
    match logs.get(origin) {
        Ok(Some(k)) if k.tree_size > mark.last_size => Ok(()),
        Ok(Some(k))
            if k.tree_size == mark.last_size
                && hex::encode(k.root_hash).eq_ignore_ascii_case(&mark.last_root) =>
        {
            Ok(())
        }
        Ok(Some(k)) => Err(format!(
            "the record for {origin} is at size {} (root {}), but this witness last cosigned \
             it at size {} (root {})",
            k.tree_size,
            hex::encode(k.root_hash),
            mark.last_size,
            mark.last_root
        )),
        Ok(None) => Err(format!(
            "logs/ has no record for {origin}, which this witness last cosigned at size {}",
            mark.last_size
        )),
        Err(_) => Ok(()),
    }
}

fn usage_err(msg: &str) -> ExitCode {
    eprintln!("{msg}\n\n{USAGE}");
    ExitCode::from(2)
}

fn flag(args: &[String], name: &str) -> Option<String> {
    crate::flag_value(args, name)
}

pub fn run(args: &[String]) -> ExitCode {
    let sub = args.first().map(String::as_str);
    let rest = args.get(1..).unwrap_or(&[]);
    if crate::asks_sub_help(sub, rest) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match sub {
        Some("init") => cmd_init(rest),
        Some("serve") => cmd_serve(rest),
        Some("add-log") => cmd_add_log(rest),
        Some("info") => cmd_info(rest),
        Some("submit") => cmd_submit(rest),
        Some("verify-evidence") => cmd_verify_evidence(rest),
        _ => usage_err("witness: expected a subcommand"),
    }
}

// ------------------------------------------------------- verify-evidence

/// Independently check a proof written by `serve` under `evidence/`.
/// Anyone holding the file can run this; no witness state is needed.
fn cmd_verify_evidence(args: &[String]) -> ExitCode {
    let Some(path) = args.first().filter(|a| !a.starts_with("--")) else {
        return usage_err("witness verify-evidence: missing <evidence.json>");
    };
    // Accept the file as `serve` writes it ({"proof": {...}}) or a bare
    // proof, by the same rule as `verify --evidence`.
    let proof = match crate::read_evidence(path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::from(2);
        }
    };
    let describe = |n: &str| -> String {
        witness_log_core::c2sp::SignedNote::parse(n)
            .ok()
            .and_then(|note| Checkpoint::from_note(&note).ok())
            .map(|c| format!("size {} root {}", c.tree_size, hex::encode(c.root_hash)))
            .unwrap_or_else(|| "unparsable note".to_string())
    };
    println!("origin:  {}", proof.origin);
    println!("log key: {}", proof.log_vkey);
    println!("note A:  {}", describe(&proof.earlier_note));
    println!("note B:  {}", describe(&proof.conflicting_note));
    // The key the notes are checked under is never the one inside the
    // file: a canonical origin names its own key; any other origin needs
    // `--vkey` from the log's directory entry (review round 2, W1).
    let supplied = flag(args, "--vkey");
    let proven = match &supplied {
        Some(v) => match witness_log_core::c2sp::VerifierKey::parse(v) {
            Ok(k) => proof.verify_with_key(&k),
            Err(e) => {
                eprintln!("--vkey: {e}");
                return ExitCode::from(2);
            }
        },
        None => proof.verify(),
    };
    if proven {
        println!("PROVEN: both notes are signed by the log's key (taken from its canonical origin or --vkey, not from this file), name the same origin and size, and commit different roots. This identity showed two histories.");
        ExitCode::SUCCESS
    } else if supplied.is_none()
        && witness_log_core::c2sp::identity_from_canonical_origin(&proof.origin).is_none()
    {
        println!("NOT PROVEN: the origin is not canonical, so the log's key cannot be taken from it; pass --vkey <the log's key as you know it>. The key inside the file is not trusted.");
        ExitCode::from(crate::exit::INVALID)
    } else {
        println!("NOT PROVEN: the notes do not both verify under the log's key with one origin, one size and two roots. This file is not evidence of equivocation.");
        ExitCode::from(crate::exit::INVALID)
    }
}

pub(crate) fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// C2SP key names: non-empty, no whitespace, no '+' (field separator).
fn valid_key_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && n.chars()
            .all(|c| !c.is_whitespace() && !c.is_control() && c != '+')
}

/// Write `data` to `path` atomically and durably: temp file, fsync,
/// rename, fsync the directory. Mode 0600 on Unix: for keys, state and
/// anything else only this user should read.
pub(crate) fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    atomic_write_mode(path, data, 0o600)
}

/// `atomic_write` for files meant to be handed on: dossiers, directories,
/// notes. Mode 0644 on Unix. Until 0.3.6 dossiers were written 0600, so a
/// dossier produced under one account could not be read by the service
/// account or CI step meant to verify it.
pub(crate) fn atomic_write_shared(path: &Path, data: &[u8]) -> std::io::Result<()> {
    atomic_write_mode(path, data, 0o644)
}

fn atomic_write_mode(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    #[cfg(not(unix))]
    let _ = mode;
    // `Path::new("dossier.json").parent()` is `Some("")`, not `None`;
    // opening "" to fsync it fails with ENOENT after the rename already
    // succeeded, which made `submit --out dossier.json` in the current
    // directory report failure for a file it had written.
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // A random suffix and an exclusive create: with a predictable name
    // opened by create+truncate, a local user who planted a symlink at
    // `.<name>.tmp-<pid>` in a shared directory (an `--out` under /tmp)
    // had the write follow it to a file of their choosing (security sweep
    // of 0.6.0, F11). `create_new` (O_CREAT|O_EXCL) never follows a
    // symlink and never reuses an existing file.
    let (tmp, mut f) = {
        use rand::RngCore;
        let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("f");
        let mut attempt = 0;
        loop {
            let tmp = dir.join(format!(
                ".{base}.tmp-{}-{:016x}",
                std::process::id(),
                rand::rngs::OsRng.next_u64()
            ));
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(mode);
            }
            match opts.open(&tmp) {
                Ok(f) => break (tmp, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 8 => {
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    };
    let written = f.write_all(data).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Read a 32-byte hex seed file (`witness.key`, `fleet.key`). The file's
/// text, the decoded bytes and the seed are all wiped when dropped; only
/// the `SigningKey` built from the result (which wipes itself) remains.
pub(crate) fn read_seed_file(p: &Path) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    use zeroize::Zeroizing;
    let text = Zeroizing::new(fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?);
    let bad = || format!("{}: not a 32-byte hex seed", p.display());
    let bytes = Zeroizing::new(hex::decode(text.trim()).map_err(|_| bad())?);
    if bytes.len() != 32 {
        return Err(bad());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

fn load_key(dir: &Path) -> Result<SigningKey, String> {
    let seed = read_seed_file(&dir.join("witness.key"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn load_config(dir: &Path) -> Result<WitnessConfig, String> {
    let p = dir.join("witness.json");
    let s = fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    let c: WitnessConfig = serde_json::from_str(&s).map_err(|e| format!("{}: {e}", p.display()))?;
    if !valid_key_name(&c.key_name) {
        return Err(format!("{}: invalid key_name", p.display()));
    }
    Ok(c)
}

// ------------------------------------------------------------------ init

fn cmd_init(args: &[String]) -> ExitCode {
    let Some(dir) = args.first().filter(|a| !a.starts_with("--")) else {
        return usage_err("witness init: missing <dir>");
    };
    let Some(name) = flag(args, "--name") else {
        return usage_err(
            "witness init: --name <key-name> is required (e.g. witness.example.org/w1)",
        );
    };
    if !valid_key_name(&name) {
        return usage_err("witness init: key name must be non-empty, without spaces or '+'");
    }
    // An empty --org was scored by verifiers as an operator of its own,
    // and a non-http --url produced an entry no client can submit to;
    // both were accepted before 0.3.6.
    if flag(args, "--org").is_some_and(|o| o.trim().is_empty()) {
        return usage_err(
            "witness init: --org must be non-empty (verifiers count operators by it)",
        );
    }
    if let Some(u) = flag(args, "--url") {
        if !(u.starts_with("http://") || u.starts_with("https://")) {
            return usage_err(&format!(
                "witness init: --url must start with http:// or https://, got {u:?}"
            ));
        }
    }
    let dir = PathBuf::from(dir);
    if dir.join("witness.key").exists() {
        eprintln!(
            "{}: already initialised (witness.key exists); refusing to overwrite a key",
            dir.display()
        );
        return ExitCode::from(1);
    }
    if let Err(e) = fs::create_dir_all(dir.join("logs")) {
        eprintln!("{}: {e}", dir.display());
        return ExitCode::from(1);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let operator_org = flag(args, "--org").unwrap_or_else(|| "unspecified".into());
    if operator_org == "unspecified" {
        eprintln!(
            "warning: no --org given. Verifiers score operator diversity by this label; every \
             witness left 'unspecified' shares one bucket and can never count as independent \
             of the others. Set --org to the organisation that runs this witness."
        );
    }
    let cfg = WitnessConfig {
        key_name: name,
        operator_org,
        public_url: flag(args, "--url").unwrap_or_else(|| "http://127.0.0.1:7380".into()),
        compute_provider: flag(args, "--compute"),
        pubkey_hex: Some(hex::encode(key.verifying_key().to_bytes())),
        cosigned: None,
    };
    let key_hex = zeroize::Zeroizing::new(hex::encode(key.to_bytes()));
    let wrote = atomic_write(&dir.join("witness.key"), key_hex.as_bytes()).and_then(|_| {
        let json = serde_json::to_vec_pretty(&cfg).map_err(std::io::Error::other)?;
        atomic_write(&dir.join("witness.json"), &json)
    });
    if let Err(e) = wrote {
        eprintln!("{}: {e}", dir.display());
        return ExitCode::from(1);
    }
    let entry = directory_entry(&cfg, &key);
    let vkey = VerifierKey::for_cosignature(&cfg.key_name, &key.verifying_key()).encode();
    if args.iter().any(|a| a == "--json") {
        // One object, nothing else on stdout: a script reads it with one
        // JSON parse. `entry` is the directory entry other tools accept.
        let doc = serde_json::json!({
            "identity": hex::encode(key.verifying_key().to_bytes()),
            "vkey": vkey,
            "org": cfg.operator_org,
            "name": cfg.key_name,
            "url": cfg.public_url,
            "data_dir": dir.display().to_string(),
            "entry": entry,
        });
        println!("{}", serde_json::to_string(&doc).unwrap_or_default());
        return ExitCode::SUCCESS;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&entry).unwrap_or_default()
    );
    eprintln!(
        "\nwitness initialised in {}\n  vkey: {vkey}\n  The JSON above is this witness's directory entry. Publish it;\n  verifiers add it to the directory they trust.",
        dir.display(),
    );
    ExitCode::SUCCESS
}

fn directory_entry(cfg: &WitnessConfig, key: &SigningKey) -> WitnessEntry {
    WitnessEntry::independent(
        &cfg.key_name,
        &cfg.operator_org,
        &cfg.public_url,
        hex::encode(key.verifying_key().to_bytes()),
        cfg.compute_provider.clone(),
    )
}

// --------------------------------------------------------------- add-log

fn cmd_add_log(args: &[String]) -> ExitCode {
    let pos: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let (Some(dir), Some(origin), Some(vkey)) = (pos.first(), pos.get(1), pos.get(2)) else {
        return usage_err("witness add-log: need <dir> <origin> <log-vkey>");
    };
    let dir = PathBuf::from(dir);
    let vk = match VerifierKey::parse(vkey) {
        Ok(v) => v,
        Err(e) => return usage_err(&format!("witness add-log: bad vkey: {e}")),
    };
    if vk.name != **origin {
        return usage_err("witness add-log: vkey name must equal the origin");
    }
    // A canonical origin names its own key: a record holding any other
    // key would refuse every checkpoint the log signs (403), and open
    // enrollment never replaces an existing record.
    if let Some(named) = witness_log_core::c2sp::identity_from_canonical_origin(origin) {
        let expected = VerifierKey::for_ed25519(origin, &named);
        if vk != expected {
            eprintln!(
                "witness add-log: {origin} is a canonical origin, so it names its own key \
                 ({}), and the vkey given is not that key's. Refusing to record it: this \
                 witness would refuse every checkpoint the log signs. The vkey for this \
                 origin is:\n  {}",
                hex::encode(named.to_bytes()),
                expected.encode()
            );
            return ExitCode::from(2);
        }
    }
    if !dir.join("witness.key").exists() {
        return usage_err("witness add-log: <dir> is not an initialised witness");
    }
    // The witness's lock, as `serve` takes it: a running witness can
    // enroll this origin itself (open enrollment) between the check below
    // and the write, and the write would replace that record with size 0,
    // a rollback.
    let _lock = match acquire_lock(&dir) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "witness add-log: {e}\n  add-log writes the witness's state: stop `witness \
                 serve` for {}, add the log, then start it again.",
                dir.display()
            );
            return ExitCode::from(1);
        }
    };
    let path = record_path(&dir, origin);
    if path.exists() {
        eprintln!("{origin}: already witnessed; refusing to reset its state (that would allow a rollback)");
        return ExitCode::from(1);
    }
    if let Err(e) = fs::create_dir_all(dir.join("logs")) {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    let k = KnownLog::new(origin, vk);
    match persist_record(&dir, &k) {
        Ok(()) => {
            eprintln!("added {origin}; the witness serves it from its next start");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

// ----------------------------------------------------------------- serve

/// A state directory's lock file, held with an OS lock for the life of the
/// process ([`witness_log_core::lockfile`]): the kernel releases it however
/// the process ends, so a lock file nobody holds was left by a process that
/// is gone, and one that is held belongs to a running process whatever PID
/// it names (in a container every witness is PID 1).
pub(crate) struct Lock(witness_log_core::lockfile::LockFile);
impl Lock {
    /// True while the lock file still carries this process's random token.
    /// Checked before every cosignature: if the file was deleted and
    /// another process took the directory, we find out before signing
    /// anything, not after two witnesses diverged.
    pub(crate) fn still_ours(&self) -> bool {
        self.0.still_ours()
    }
    /// Remove the lock file if it is still ours. Idempotent; the OS lock
    /// goes when the process exits.
    pub(crate) fn release(&self) {
        self.0.release();
    }
}

/// Stop cleanly on SIGTERM/SIGINT: wait for any in-flight decision to
/// finish (the server mutex), release the lock, exit 0. Without this a
/// normal `systemctl stop` left `witness.lock` behind and every restart
/// reported a crash. Signals are blocked in this thread before the
/// accept loop spawns workers, so they inherit the mask and only the
/// waiter thread receives them.
#[cfg(unix)]
fn stop_cleanly_on_signal(server: Arc<Mutex<Server>>) {
    on_stop_signal(move |sig| {
        let mut s = server.lock().unwrap_or_else(|e| e.into_inner());
        eprintln!(
            "witness stopping on signal {sig}: {} cosigned since start",
            s.cosigned
        );
        if s.mark_pending {
            s.write_mark();
        }
        s.lock.release();
    });
}

/// Run `stop` on the first SIGTERM/SIGINT, then exit 0. Call before
/// spawning any thread that should not receive the signals (see
/// `stop_cleanly_on_signal`).
#[cfg(unix)]
pub(crate) fn on_stop_signal(stop: impl FnOnce(i32) + Send + 'static) {
    // SAFETY: plain libc signal-mask calls on a zeroed, then initialised,
    // sigset; the spawned thread only ever calls sigwait on that set.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        std::thread::spawn(move || {
            let mut sig: libc::c_int = 0;
            if libc::sigwait(&set, &mut sig) == 0 {
                stop(sig);
                std::process::exit(0);
            }
        });
    }
}

pub(crate) fn acquire_lock(dir: &Path) -> Result<Lock, String> {
    acquire_lock_at(
        &dir.join("witness.lock"),
        "Two witnesses on one state directory could cosign two forks.",
    )
}

/// Take the lock file `p` for this process, for as long as it runs. `why`
/// says what two holders could do, for the refusal.
///
/// Through 0.7.2 the file held only a PID, and a lock naming this
/// process's own PID was taken for a leftover: in containers, where every
/// witness is PID 1, two witnesses on one volume each removed the other's
/// lock and both served, and one key cosigned two forks at one size. Now a
/// lock is stale only when no process holds its OS lock, whatever PID it
/// names.
pub(crate) fn acquire_lock_at(p: &Path, why: &str) -> Result<Lock, String> {
    use witness_log_core::lockfile::{LockError, LockFile};
    let file_name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    match LockFile::acquire(p) {
        Ok(a) => {
            if let Some(pid) = a.stale_pid {
                let pid = if pid.is_empty() { "?".to_string() } else { pid };
                eprintln!(
                    "taking over a stale {file_name} left by pid {pid}: no running process holds \
                     it (the previous run was killed or crashed)"
                );
            }
            if !a.lock.os_locked() {
                eprintln!(
                    "warning: {} is on a filesystem without file locks; if this process is \
                     killed, delete the lock file by hand before starting again",
                    p.display()
                );
            }
            Ok(Lock(a.lock))
        }
        Err(e @ LockError::Held { .. }) => Err(format!(
            "{} is {e}. {why} Refusing to start; stop the other process first.",
            p.display()
        )),
        Err(e @ LockError::Unverifiable { .. }) => Err(format!(
            "{} was {e}. {why} If no process is using this directory, delete the lock file.",
            p.display()
        )),
        Err(LockError::Io(e)) => Err(format!("{}: {e}", p.display())),
    }
}

struct Server {
    lock: Lock,
    refused_unproven: u64,
    dir: PathBuf,
    cfg: WitnessConfig,
    key: SigningKey,
    /// Per-log records, read on demand (bounded cache, never a full scan).
    logs: LogStore,
    open_enrollment: bool,
    max_logs: usize,
    /// Per-client enrollment rate limit (`--enroll-rate`).
    enroll_rate: RateLimit,
    /// `evidence/`, capped and rate-limited.
    evidence: EvidenceStore,
    /// Free space and inodes kept for logs already enrolled.
    reserve: Reserve,
    /// What `GET /health` reports; shared with the route outside the mutex.
    health: Arc<Health>,
    started: u64,
    cosigned: u64,
    refused_forks: u64,
    /// When `witness.json`'s cosign mark was last written, and whether the
    /// one in `cfg` is newer than that.
    mark_written: Option<Instant>,
    mark_pending: bool,
}

impl Server {
    /// Record a cosignature in `cfg`'s mark, and write `witness.json` at
    /// most once a second (and on a clean stop). A mark that lags is safe:
    /// it only ever says less than the records on disk hold.
    fn note_cosignature(&mut self, origin: &str, size: u64, root: &[u8; 32]) {
        self.cfg.cosigned = Some(CosignMark {
            logs: self.logs.count() as u64,
            last_origin: origin.to_string(),
            last_size: size,
            last_root: hex::encode(root),
            last_unix: now_s(),
        });
        self.mark_pending = true;
        if self
            .mark_written
            .map_or(true, |t| t.elapsed() >= Duration::from_secs(1))
        {
            self.write_mark();
        }
    }

    /// Write `witness.json` with the current mark. A failure is reported
    /// and retried with the next cosignature; it never withholds one (the
    /// records are the authority, the mark only a tripwire).
    fn write_mark(&mut self) {
        self.mark_written = Some(Instant::now());
        let res = serde_json::to_vec_pretty(&self.cfg)
            .map_err(std::io::Error::other)
            .and_then(|json| atomic_write(&self.dir.join("witness.json"), &json));
        match res {
            Ok(()) => self.mark_pending = false,
            Err(e) => eprintln!(
                "could not record the cosign mark in {}: {e}",
                self.dir.join("witness.json").display()
            ),
        }
    }
}

/// Default new-log enrollments per client IP per minute. Generous on
/// purpose: a fleet of agents behind one NAT or CI runner must be able to
/// enroll together (the live 50-agent run hit a 30/min limit). Storage is
/// bounded by `--max-logs`, not by this.
const DEFAULT_ENROLL_PER_MINUTE: usize = 600;

/// Every argument after `<dir>` is a flag `witness serve` knows, followed by
/// a value unless it is a switch.
fn serve_flags_known(args: &[String]) -> Result<(), String> {
    const VALUED: &[&str] = &[
        "--listen",
        "--max-logs",
        "--max-conns",
        "--max-conns-per-ip",
        "--enroll-rate",
        "--evidence-rate",
        "--max-evidence-mib",
        "--max-evidence-files",
        "--min-free-mib",
        "--min-free-inodes",
        "--trusted-proxy",
        "--client-ip-header",
    ];
    let switches = ["--open-enrollment", ACCEPT_RESTORED_STATE];
    let mut i = 1;
    while i < args.len() {
        let a = args[i].as_str();
        if VALUED.contains(&a) {
            match args.get(i + 1) {
                Some(v) if !v.starts_with("--") => i += 2,
                _ => return Err(format!("witness serve: {a} requires a value")),
            }
        } else if switches.contains(&a) {
            i += 1;
        } else {
            return Err(format!(
                "witness serve: unknown argument {}",
                witness_log_core::echo::quoted(a)
            ));
        }
    }
    Ok(())
}

fn cmd_serve(args: &[String]) -> ExitCode {
    let Some(dir) = args.first().filter(|a| !a.starts_with("--")) else {
        return usage_err("witness serve: missing <dir>");
    };
    // Several of these flags carry security meaning (--trusted-proxy, the
    // disk reserve): a misspelt one silently doing nothing is not safe.
    if let Err(e) = serve_flags_known(args) {
        return usage_err(&e);
    }
    let dir = PathBuf::from(dir);
    let listen = flag(args, "--listen").unwrap_or_else(|| "127.0.0.1:7380".into());
    let parse_n = |f: &str, d: usize| -> Result<usize, ExitCode> {
        match flag(args, f) {
            None => Ok(d),
            Some(v) => v
                .parse()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| usage_err(&format!("{f}: expected a positive integer"))),
        }
    };
    let max_logs = match parse_n("--max-logs", 100_000) {
        Ok(n) => n,
        Err(c) => return c,
    };
    let max_conns = match parse_n("--max-conns", 256) {
        Ok(n) => n,
        Err(c) => return c,
    };
    let max_per_ip = match parse_n("--max-conns-per-ip", 16) {
        Ok(n) => n,
        Err(c) => return c,
    };
    let enroll_per_minute = match parse_n("--enroll-rate", DEFAULT_ENROLL_PER_MINUTE) {
        Ok(n) => n,
        Err(c) => return c,
    };
    // Disk limits: 0 is allowed (turns the check off, or keeps no evidence).
    let parse_u64 = |f: &str, d: u64| -> Result<u64, ExitCode> {
        match flag(args, f) {
            None => Ok(d),
            Some(v) => v
                .parse()
                .map_err(|_| usage_err(&format!("{f}: expected a non-negative integer"))),
        }
    };
    macro_rules! or_exit {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(c) => return c,
            }
        };
    }
    let evidence_limits = EvidenceLimits {
        max_bytes: or_exit!(parse_u64(
            "--max-evidence-mib",
            witness_limits::DEFAULT_MAX_EVIDENCE_MIB
        ))
        .saturating_mul(1024 * 1024),
        max_files: or_exit!(parse_u64(
            "--max-evidence-files",
            witness_limits::DEFAULT_MAX_EVIDENCE_FILES
        )),
        per_minute: or_exit!(parse_n(
            "--evidence-rate",
            witness_limits::DEFAULT_EVIDENCE_PER_MINUTE
        )),
    };
    let reserve = Reserve {
        min_free_bytes: or_exit!(parse_u64(
            "--min-free-mib",
            witness_limits::DEFAULT_MIN_FREE_MIB
        ))
        .saturating_mul(1024 * 1024),
        min_free_inodes: or_exit!(parse_u64(
            "--min-free-inodes",
            witness_limits::DEFAULT_MIN_FREE_INODES
        )),
    };
    let trust = match proxy_trust(args) {
        Ok(t) => t,
        Err(e) => return usage_err(&format!("witness serve: {e}")),
    };
    let (cfg, key) = match (load_config(&dir), load_key(&dir)) {
        (Ok(c), Ok(k)) => (c, k),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!(
                "{e}\n(run `witness-log witness init {} --name <key-name>` first)",
                dir.display()
            );
            return ExitCode::from(1);
        }
    };
    if let Some(expected) = &cfg.pubkey_hex {
        let actual = hex::encode(key.verifying_key().to_bytes());
        if !expected.eq_ignore_ascii_case(&actual) {
            eprintln!(
                "{}: witness.key ({actual}) is not the key witness.json was initialised with \
                 ({expected}). Refusing to serve: logs/ is that key's memory, and another key \
                 using it would cosign heads it never saw. Restore witness.key, witness.json \
                 and logs/ from the same backup.",
                dir.display()
            );
            return ExitCode::from(1);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = fs::metadata(dir.join("witness.key")) {
            if m.permissions().mode() & 0o077 != 0 {
                eprintln!(
                    "WARNING: {}/witness.key is readable by other users. Anyone who reads \
                     it can forge this witness's cosignatures. Run: chmod 600 {}/witness.key",
                    dir.display(),
                    dir.display()
                );
            }
        }
    }
    let lock = match acquire_lock(&dir) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    // Lists logs/ by name only. Records are read when a request for their
    // origin arrives; an unreadable one fails that request closed.
    let mut logs = match LogStore::open(&dir, DEFAULT_CACHE_CAPACITY) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("refusing to start: {e}");
            return ExitCode::from(1);
        }
    };
    // A key copied or restored without its memory: witness.json (which
    // goes wherever the key goes) says how far this key has cosigned, and
    // logs/ holds less. Serving would let a log this key already cosigned
    // be walked onto a fork. One record read, at start only.
    if let Some(mark) = &cfg.cosigned {
        if let Err(why) = check_memory(mark, &mut logs) {
            if args.iter().any(|a| a == ACCEPT_RESTORED_STATE) {
                eprintln!(
                    "WARNING: {why}. Serving anyway ({ACCEPT_RESTORED_STATE}). Any log this key \
                     cosigned beyond what logs/ holds can now be cosigned on a fork, and the \
                     key would be recorded as equivocating."
                );
            } else {
                eprintln!(
                    "{}: refusing to serve: {why}. logs/ is behind this key's own history: it was \
                     restored from an older backup, copied without the key's memory, or records \
                     were deleted. Serving now could cosign a second history of a log this key \
                     already cosigned, and the key would be recorded as equivocating, for good. \
                     Restore logs/ from a snapshot taken after the last cosignature (with \
                     witness.key and witness.json from the same snapshot), or retire this key and \
                     `init` a new witness. Only if you are certain no log can be shown a \
                     different history than this key cosigned, start once with \
                     {ACCEPT_RESTORED_STATE}.",
                    dir.display()
                );
                return ExitCode::from(1);
            }
        }
    }
    let listener = match std::net::TcpListener::bind(&listen) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {listen}: {e}");
            return ExitCode::from(1);
        }
    };
    let bound = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(listen);
    eprintln!(
        "witness {} listening on http://{bound} ({} logs, open enrollment: {}{})",
        cfg.key_name,
        logs.count(),
        if args.iter().any(|a| a == "--open-enrollment") {
            "on"
        } else {
            "off"
        },
        if trust.ranges.is_empty() {
            String::new()
        } else {
            format!(
                ", clients named by {} from {}",
                match trust.header {
                    http::ClientIpHeader::XForwardedFor => "X-Forwarded-For",
                    http::ClientIpHeader::FlyClientIp => "Fly-Client-IP",
                },
                trust
                    .ranges
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        }
    );
    let health = Arc::new(Health::new(&dir, reserve));
    if let Some(why) = health.degraded() {
        eprintln!("warning: degraded at start: {why}");
    }
    let server = Arc::new(Mutex::new(Server {
        lock,
        refused_unproven: 0,
        evidence: EvidenceStore::open(&dir, evidence_limits, reserve),
        dir,
        cfg,
        key,
        logs,
        open_enrollment: args.iter().any(|a| a == "--open-enrollment"),
        max_logs,
        enroll_rate: RateLimit::new(enroll_per_minute),
        reserve,
        health: health.clone(),
        started: now_s(),
        cosigned: 0,
        refused_forks: 0,
        mark_written: None,
        mark_pending: false,
    }));
    #[cfg(unix)]
    stop_cleanly_on_signal(server.clone());
    let handler = Arc::new(move |req: &Request| route(&server, &health, req));
    http::serve(listener, max_conns, max_per_ip, trust, handler);
    ExitCode::SUCCESS
}

/// `--trusted-proxy CIDR` (repeatable) and `--client-ip-header`.
pub(crate) fn proxy_trust(args: &[String]) -> Result<http::ProxyTrust, String> {
    let mut trust = http::ProxyTrust::default();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--trusted-proxy" {
            let v = args
                .get(i + 1)
                .ok_or("--trusted-proxy needs an address range, e.g. 10.0.0.0/8")?;
            trust
                .ranges
                .push(http::Cidr::parse(v).map_err(|e| format!("--trusted-proxy {e}"))?);
            i += 1;
        }
        i += 1;
    }
    if let Some(h) = flag(args, "--client-ip-header") {
        if trust.ranges.is_empty() {
            return Err(
                "--client-ip-header applies to requests from a --trusted-proxy; give one".into(),
            );
        }
        trust.header =
            http::ClientIpHeader::parse(&h).map_err(|e| format!("--client-ip-header {e}"))?;
    }
    Ok(trust)
}

fn route(server: &Arc<Mutex<Server>>, health: &Health, req: &Request) -> Response {
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/add-checkpoint") => add_checkpoint(server, req),
        ("GET", "/") => info(server),
        // Not behind the server's mutex: a health probe answers even while
        // a decision is being persisted.
        ("GET", "/health") => health.response(),
        (_, "/add-checkpoint") | (_, "/") | (_, "/health") => {
            Response::text(405, "method not allowed\n")
        }
        _ => Response::text(404, "not found\n"),
    }
}

fn info(server: &Arc<Mutex<Server>>) -> Response {
    let s = server.lock().unwrap_or_else(|e| e.into_inner());
    let entry = directory_entry(&s.cfg, &s.key);
    let body = serde_json::json!({
        "software": format!("witness-log {}", env!("CARGO_PKG_VERSION")),
        "protocol": "c2sp.org/tlog-witness",
        "key_name": s.cfg.key_name,
        "pubkey_hex": hex::encode(s.key.verifying_key().to_bytes()),
        "vkey": VerifierKey::for_cosignature(&s.cfg.key_name, &s.key.verifying_key()).encode(),
        "open_enrollment": s.open_enrollment,
        "logs": s.logs.count(),
        "cosigned_since_start": s.cosigned,
        "proven_equivocations_since_start": s.refused_forks,
        "refused_unproven_since_start": s.refused_unproven,
        "evidence_files": s.evidence.files(),
        "evidence_not_kept_since_start": s.evidence.not_recorded,
        "degraded": s.health.degraded(),
        "started_unix": s.started,
        "directory_entry": entry,
    });
    Response::json(200, serde_json::to_string_pretty(&body).unwrap_or_default())
}

fn add_checkpoint(server: &Arc<Mutex<Server>>, req: &Request) -> Response {
    let Ok(body) = std::str::from_utf8(&req.body) else {
        return Response::text(400, "body is not UTF-8\n");
    };
    let request = match AddCheckpointRequest::parse(body) {
        Ok(r) => r,
        Err(e) => return Response::text(400, format!("{e}\n")),
    };
    let origin = match Checkpoint::from_note(&request.checkpoint_note) {
        Ok(c) => c.origin,
        Err(_) => return Response::text(403, "checkpoint signature not verified\n"),
    };

    let mut guard = server.lock().unwrap_or_else(|e| e.into_inner());
    let s = &mut *guard;
    if !s.lock.still_ours() {
        eprintln!(
            "FATAL: {}/witness.lock no longer carries this process's token -- another witness took \
             over this state directory. Exiting without cosigning anything further.",
            s.dir.display()
        );
        std::process::exit(3);
    }
    // What this witness already cosigned for the origin: its record file,
    // read now unless it is cached. A record that exists but cannot be
    // read or trusted is NOT an unknown log -- enrolling it afresh at size
    // 0 would cosign a fork -- so the request is refused until the
    // operator restores the file.
    let held = match s.logs.get(&origin) {
        Ok(held) => held,
        Err(e) => {
            eprintln!(
                "refusing {origin}: unreadable record ({e}). Not cosigning for this log until \
                 the file is restored; do not delete it (the log would be enrolled afresh at \
                 size 0)."
            );
            return Response::text(
                500,
                "witness state for this log is unreadable; not cosigning\n",
            );
        }
    };
    let (mut record, newly_enrolled) = match held {
        Some(k) => (k, false),
        None => {
            let unknown = AddCheckpointOutcome::UnknownLog {
                origin: origin.clone(),
            };
            if !s.open_enrollment {
                let (text, ctype) = unknown.http_body();
                return Response::typed(unknown.http_status(), ctype, text);
            }
            if s.logs.count() >= s.max_logs {
                return Response::text(503, "witness is at its log capacity\n").retry_after(3600);
            }
            // Known logs must always be able to advance: below the disk
            // reserve no new log takes the space they need. (Not logged per
            // request: anyone can send new origins. /health and GET / say
            // why.)
            if s.reserve.shortfall(&s.dir).is_some() {
                return Response::text(
                    503,
                    "witness is low on disk space; not enrolling new logs\n",
                )
                .retry_after(3600);
            }
            let client = http::enroll_key(req.client);
            if let Err(wait) = s.enroll_rate.check(client) {
                return Response::text(429, "enrollment rate limit\n").retry_after(wait);
            }
            let enrolled = KnownLog::from_canonical_request(&request);
            if enrolled.is_some() {
                s.enroll_rate.spend(client);
            }
            match enrolled {
                Some(k) => (k, true),
                // The origin names its own key, so this witness DOES know
                // which key must have signed: a failure here is a bad
                // signature (403), not an unknown log (404).
                None if witness_log_core::c2sp::identity_from_canonical_origin(&origin)
                    .is_some() =>
                {
                    return Response::text(403, "checkpoint signature not verified\n");
                }
                None => {
                    let (text, ctype) = unknown.http_body();
                    return Response::typed(unknown.http_status(), ctype, text);
                }
            }
        }
    };

    // `record` is a copy: the store changes only once the advanced record
    // is on disk, so a refusal or a failed persist leaves nothing to undo.
    // A log enrolled by this request therefore exists only once its first
    // cosignature is persisted; every other outcome -- including a 422 on
    // first contact, which the final review found left a phantom log
    // counting toward --max-logs -- leaves no trace. (A first-contact
    // request can never be provable equivocation: the witness holds
    // nothing to contradict.)
    let outcome = record.handle_add_checkpoint(&request, &s.cfg.key_name, &s.key, now_s());

    match &outcome {
        AddCheckpointOutcome::Cosigned { .. } => {
            let (size, root) = (record.tree_size, record.root_hash);
            if let Err(e) = s.logs.put(record, newly_enrolled) {
                // DO NOT release the cosignature.
                eprintln!("persist failed for {origin}: {e}; cosignature withheld");
                s.health.set_persist_error(Some(&e));
                return Response::text(500, "could not persist state; not cosigning\n");
            }
            s.health.set_persist_error(None);
            s.cosigned += 1;
            // After the record is on disk, so the mark never says more
            // than the records do.
            s.note_cosignature(&origin, size, &root);
        }
        AddCheckpointOutcome::ConsistencyFailed {
            equivocation: Some(proof),
            ..
        } => {
            s.refused_forks += 1;
            s.evidence.record(proof, Some(http::enroll_key(req.client)));
        }
        AddCheckpointOutcome::ConsistencyFailed { .. } => {
            // Refused, but a failing proof is not proof of a fork: anyone
            // can attach a junk proof to an honest log's checkpoint.
            s.refused_unproven += 1;
        }
        _ => {}
    }
    let (text, ctype) = outcome.http_body();
    Response::typed(outcome.http_status(), ctype, text)
}

// ------------------------------------------------------------------ info

fn cmd_info(args: &[String]) -> ExitCode {
    let Some(url) = args.first() else {
        return usage_err("witness info: missing <url>");
    };
    let u = match http::parse_url(url) {
        Ok(u) => u,
        Err(e) => return usage_err(&e),
    };
    match http::request(&u, "GET", "/", b"", Duration::from_secs(5)) {
        Ok((200, body, _)) => {
            // The witness's own description, as JSON. Re-serialized, so a
            // string in it cannot carry a raw line break onto the terminal;
            // a body that is not JSON is shown on one line.
            let text = String::from_utf8_lossy(&body);
            match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()),
                Err(_) => println!("{}", untrusted_text(&text)),
            }
            ExitCode::SUCCESS
        }
        Ok((st, body, _)) => {
            eprintln!(
                "{url}: HTTP {st}: {}",
                untrusted_text(&String::from_utf8_lossy(&body))
            );
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("{url}: {e}");
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------- submit

/// Client-side memory of how far each witness has cosigned this log, so
/// the next submission carries the right `old` size and proof without a
/// 409 round-trip. Losing it is harmless (the 409 tells us).
#[derive(Serialize, Deserialize, Default)]
struct ClientState {
    /// witness pubkey hex -> last cosigned size
    sizes: std::collections::BTreeMap<String, u64>,
    /// Largest head any witness has cosigned for this log (size, root hex).
    /// Used to refuse submitting a history that contradicts it: witnesses
    /// would record that as proof this identity equivocated.
    #[serde(default)]
    cosigned_size: u64,
    #[serde(default)]
    cosigned_root: String,
}

struct Outcome {
    name: String,
    result: Result<(WitnessReceipt, u64), SubmitError>,
}

/// Why one witness did not cosign.
#[derive(Debug, Clone)]
pub(crate) enum SubmitError {
    /// HTTP 422: the witness holds a cosigned head this history does not
    /// extend. Either a fork or a corrupted journal; never safe to ignore.
    Refused(String),
    Other(String),
}

impl std::fmt::Display for SubmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(t) => write!(
                f,
                "REFUSED (422): not consistent with what this witness already cosigned for \
                 this identity -- a forked history or a corrupted journal. {t}"
            ),
            Self::Other(t) => f.write_str(t),
        }
    }
}

impl From<String> for SubmitError {
    fn from(s: String) -> Self {
        Self::Other(s)
    }
}

/// The default `--min`: a strict majority of the directory, and never
/// fewer than the two independent operators WITNESSED needs. A directory
/// of one witness therefore cannot pass without an explicit `--min 1`.
pub(crate) fn default_min(directory_size: usize) -> usize {
    (directory_size / 2 + 1).max(2)
}

/// What one submission round produced.
pub(crate) struct SubmitReport {
    pub dossier: Dossier,
    pub cosigned: usize,
    pub refused_422: usize,
    /// One line per witness, as printed to stderr: `✓ name cosigned size N`
    /// or `✗ name <reason>`.
    pub lines: Vec<String>,
    pub origin: String,
}

/// Submit `log`'s head to `contact` (a subset of `directory`, or all of
/// it), persist client state to `state_path`, and return the dossier.
/// Shared by `witness submit` and the fleet; `journal serve`'s POST
/// /submit runs the two halves itself ([`plan_submission`] under its
/// mutex, [`run_submission`] without it).
///
/// `Err` is a problem with the inputs or a refusal to proceed (the
/// journal contradicts a head witnesses already cosigned); a witness that
/// declined is reported in the `SubmitReport`, not as `Err`.
pub(crate) fn submit_log(
    log: &witness_log_core::log::WitnessLog,
    directory: &WitnessDirectory,
    contact: &[WitnessEntry],
    state_path: &str,
) -> Result<SubmitReport, String> {
    let plan = plan_submission(log, state_path)?;
    Ok(run_submission(plan, directory, contact, state_path))
}

/// Everything a submission takes from the log, so the network round can
/// run without it (and without whatever lock guards it).
pub(crate) struct SubmitPlan {
    state: ClientState,
    origin: String,
    checkpoint: Checkpoint,
    note: witness_log_core::c2sp::SignedNote,
    native: witness_log_core::sth::SignedTreeHead,
    /// The dossier of this head, without receipts yet. Its leaves are a
    /// copy of the log's, so the tree for consistency proofs is rebuilt
    /// from them in [`run_submission`], outside the caller's lock.
    dossier: Dossier,
}

impl SubmitPlan {
    /// The identity whose head this is, hex.
    pub(crate) fn identity(&self) -> &str {
        &self.dossier.identity_pubkey
    }
}

/// The part of a submission that needs the log: the checkpoint, its
/// signed note, the leaf hashes for consistency proofs, the dossier, and
/// the refusal to submit a history that contradicts what witnesses already
/// cosigned (read from `state_path`). No network.
pub(crate) fn plan_submission(
    log: &witness_log_core::log::WitnessLog,
    state_path: &str,
) -> Result<SubmitPlan, String> {
    let state: ClientState = fs::read_to_string(state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let key = SigningKey::from_bytes(&log.identity_bytes());
    let origin = canonical_origin(&key.verifying_key());
    let checkpoint = log.c2sp_checkpoint(&origin);

    // Safety guard: never publish a history that contradicts one witnesses
    // already cosigned for this identity (e.g. a journal restored from an
    // old backup and then appended to). Witnesses would refuse it, and a
    // same-size conflict is recorded as proof that this identity
    // equivocated -- permanently.
    if state.cosigned_size > 0 {
        let prior_root: Option<[u8; 32]> = hex::decode(&state.cosigned_root)
            .ok()
            .and_then(|b| b.try_into().ok());
        let consistent = match prior_root {
            None => false,
            Some(_) if checkpoint.tree_size < state.cosigned_size => false,
            Some(r) => log
                .consistency_proof(state.cosigned_size)
                .map(|p| {
                    witness_log_core::merkle::verify_consistency(
                        state.cosigned_size,
                        &r,
                        checkpoint.tree_size,
                        &checkpoint.root_hash,
                        &p,
                    )
                })
                .unwrap_or(false),
        };
        if !consistent {
            return Err(format!(
                "REFUSING TO SUBMIT: witnesses already cosigned size {} for this identity, and \
                 this journal (size {}) does not extend it. Submitting would get this identity \
                 recorded as equivocating. Restore the journal that was witnessed. \
                 (State: {state_path})",
                state.cosigned_size, checkpoint.tree_size
            ));
        }
    }
    let note = checkpoint
        .sign(&key)
        .map_err(|e| format!("could not sign checkpoint: {e}"))?;
    let native = log.checkpoint(&key);
    let dossier = Dossier::from_log(log, native.clone());
    Ok(SubmitPlan {
        state,
        origin,
        checkpoint,
        note,
        native,
        dossier,
    })
}

/// The network round of a submission: ask every witness in `contact` in
/// parallel, save what they cosigned to `state_path`, and return the
/// dossier with their receipts. Each witness gets at most
/// [`SUBMIT_BUDGET`], retries included.
pub(crate) fn run_submission(
    plan: SubmitPlan,
    directory: &WitnessDirectory,
    contact: &[WitnessEntry],
    state_path: &str,
) -> SubmitReport {
    let SubmitPlan {
        mut state,
        origin,
        checkpoint,
        note,
        native,
        dossier,
    } = plan;
    // Each worker needs consistency proofs for whatever `old` size its
    // witness reports. The leaf hashes are enough for that, and a
    // MerkleTree is Sync, so build one from the planned copy of the leaves
    // and share it rather than touching the log (which `journal serve`
    // holds under its own mutex).
    let mut tree = witness_log_core::merkle::MerkleTree::new();
    for l in &dossier.leaves {
        tree.append(witness_log_core::merkle::leaf_hash(&l.canonical_bytes()));
    }
    let tree = Arc::new(tree);

    // Ask every witness in parallel.
    let handles: Vec<_> = contact
        .iter()
        .map(|w| {
            let w = w.clone();
            let tree = tree.clone();
            let checkpoint = checkpoint.clone();
            let note = note.clone();
            let native = native.clone();
            let known = state
                .sizes
                .get(&w.pubkey.to_ascii_lowercase())
                .copied()
                .unwrap_or(0);
            std::thread::spawn(move || Outcome {
                name: w.name.clone(),
                result: submit_one(&w, &tree, &checkpoint, &note, &native, known),
            })
        })
        .collect();

    let mut receipts = Vec::new();
    let mut lines = Vec::new();
    let mut refused_422 = 0usize;
    for h in handles {
        let Ok(o) = h.join() else { continue };
        match o.result {
            Ok((receipt, size)) => {
                lines.push(format!("  ✓ {:<32} cosigned size {size}", o.name));
                state
                    .sizes
                    .insert(receipt.witness_pubkey.to_ascii_lowercase(), size);
                receipts.push(receipt.with_witness_name(o.name));
            }
            Err(e) => {
                if matches!(e, SubmitError::Refused(_)) {
                    refused_422 += 1;
                }
                lines.push(format!("  ✗ {:<32} {e}", o.name));
            }
        }
    }
    if !receipts.is_empty() && checkpoint.tree_size >= state.cosigned_size {
        state.cosigned_size = checkpoint.tree_size;
        state.cosigned_root = hex::encode(checkpoint.root_hash);
    }
    if let Ok(json) = serde_json::to_vec_pretty(&state) {
        if let Err(e) = atomic_write(Path::new(state_path), &json) {
            lines.push(format!("warning: could not save {state_path}: {e}"));
        }
    }

    let cosigned = receipts.len();
    let mut dossier = dossier.with_receipts(receipts);
    dossier.witness_directory = directory.clone();
    SubmitReport {
        dossier,
        cosigned,
        refused_422,
        lines,
        origin,
    }
}

fn cmd_submit(args: &[String]) -> ExitCode {
    let Some(journal) = args.first().filter(|a| !a.starts_with("--")) else {
        return usage_err("witness submit: missing <journal>");
    };
    // Every other argument is a known flag followed by its value. 0.3.5
    // ignored anything else, so `--mni 2` silently meant `--min 1`.
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--directory"
            | "--out"
            | "--state"
            | "--min"
            | "--identity-seed-env"
            | "--identity-seed-file"
            | "--fleet"
            | "--fleet-wait" => i += 2,
            "--allow-partial" => i += 1,
            other => {
                return usage_err(&format!(
                    "witness submit: unexpected argument {other:?} \
                     (flags: --directory, --out, --state, --min, --allow-partial, \
                     --identity-seed-env, --identity-seed-file, --fleet, --fleet-wait)"
                ))
            }
        }
    }
    // RFC-0001 (experimental): append to a fleet log, with or without the
    // direct path. Without --fleet nothing below changes.
    if args.iter().any(|a| a == "--fleet") {
        if args.iter().any(|a| a == "--allow-partial") {
            return usage_err("witness submit: --allow-partial is not supported with --fleet");
        }
        return crate::fleet_cmd::cmd_submit_fleet(journal, args);
    }
    if args.iter().any(|a| a == "--fleet-wait") {
        return usage_err("witness submit: --fleet-wait needs --fleet <url>");
    }
    let Some(dir_path) = flag(args, "--directory") else {
        return usage_err("witness submit: --directory <witnesses.json> is required");
    };
    let out_path = flag(args, "--out").unwrap_or_else(|| "dossier.json".into());
    let state_path = flag(args, "--state").unwrap_or_else(|| format!("{journal}.witnesses.json"));
    let allow_partial = args.iter().any(|a| a == "--allow-partial");
    let seed = match crate::identity_seed_from_args(args) {
        Ok(s) => s,
        Err(e) => return usage_err(&e),
    };

    let (log, report) = match crate::replay_journal(journal, seed.as_deref()) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("{journal}: {e}");
            return ExitCode::from(2);
        }
    };
    if report.dropped_trailing_lines > 0 {
        eprintln!(
            "note: {journal} has a partially written last line (agent mid-write?); \
             submitting the {} complete leaves",
            log.tree_size()
        );
    }
    let directory: WitnessDirectory = match crate::read_input(&dir_path)
        .map_err(|e| e.to_string())
        .and_then(|s| crate::parse_directory(&s))
    {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{dir_path}: {e}");
            return ExitCode::from(2);
        }
    };
    let n_dir = directory.witnesses.len();
    let min: usize = match flag(args, "--min").map(|v| v.parse()) {
        None => default_min(n_dir),
        Some(Ok(n)) => n,
        Some(Err(_)) => return usage_err("--min: expected an integer"),
    };
    if min > n_dir {
        eprintln!(
            "note: --min {min} cannot be met by a directory of {n_dir} witness{} \
             (the default is max(2, N/2+1); pass --min explicitly to lower it)",
            if n_dir == 1 { "" } else { "es" }
        );
    }

    let result = match submit_log(&log, &directory, &directory.witnesses, &state_path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    for l in &result.lines {
        eprintln!("{l}");
    }
    let json = match serde_json::to_vec_pretty(&result.dossier) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = atomic_write_shared(Path::new(&out_path), &json) {
        eprintln!("{out_path}: {e}");
        return ExitCode::from(1);
    }
    let n = result.cosigned;
    eprintln!(
        "{n}/{} witnesses cosigned size {} for {}\nwrote {out_path}. Verify with:\n  witness-log verify {out_path} --identity {} --directory <directory YOU trust>",
        n_dir,
        result.dossier.checkpoint.tree_size,
        result.origin,
        result.dossier.identity_pubkey
    );
    // The verdict this dossier reaches against the directory it was
    // submitted to, with the count gate at --min. Printed either way;
    // with --allow-partial it is also the exit status.
    let ctx = witness_log_network::VerifyContext {
        expected_identity_pubkey: Some(&result.dossier.identity_pubkey),
        trusted_directory: Some(&directory),
        min_receipts: Some(min),
        revocations: &[],
        known_heads: &[],
        evidence: &[],
        subject_org: None,
        accept_fleet_anchor: false,
    };
    let verdict = result
        .dossier
        .verify(crate::DEFAULT_QUORUM_THRESHOLD, &ctx)
        .verdict;
    eprintln!("verdict against {dir_path} with --min {min}: {verdict}");
    if allow_partial {
        return crate::exit_code_for(&verdict);
    }
    if result.refused_422 > 0 {
        eprintln!(
            "{} witness{} REFUSED this history (422). Nothing about this is partial: a \
             refusal means the journal does not extend a head that witness already cosigned. \
             Exit 20. (--allow-partial exits by verdict instead.)",
            result.refused_422,
            if result.refused_422 == 1 { "" } else { "es" }
        );
        return ExitCode::from(crate::exit::SUBMIT_REFUSED);
    }
    if n < min {
        eprintln!(
            "{n} cosignature{} is below --min {min}; exit 20. (--allow-partial exits by verdict instead.)",
            if n == 1 { "" } else { "s" }
        );
        return ExitCode::from(crate::exit::SUBMIT_REFUSED);
    }
    ExitCode::SUCCESS
}

/// Submit to one witness, following at most two 409 corrections.
fn submit_one(
    w: &WitnessEntry,
    tree: &witness_log_core::merkle::MerkleTree,
    checkpoint: &Checkpoint,
    note: &witness_log_core::c2sp::SignedNote,
    native: &witness_log_core::sth::SignedTreeHead,
    known: u64,
) -> Result<(WitnessReceipt, u64), SubmitError> {
    let (cos, vkey) = cosign_one(w, tree, checkpoint, note, known, "journal")?;
    match cosignature_to_receipt(&cos, &vkey, checkpoint, native) {
        Some(c) => Ok((c.receipt, checkpoint.tree_size)),
        None => Err("HTTP 200 but no valid cosignature from the expected key"
            .to_string()
            .into()),
    }
}

/// Ask one witness to cosign `checkpoint` (signed as `note`) and return its
/// cosignature with the verifier key it verified under: only a cosignature
/// from THIS directory entry's key, over THIS checkpoint, is accepted. A
/// green status code proves nothing. Used for an agent's own checkpoint
/// (`submit`) and a fleet log's (`fleet witness`); `history` names what
/// `tree` is in error messages ("journal", "fleet log").
pub(crate) fn cosign_one(
    w: &WitnessEntry,
    tree: &witness_log_core::merkle::MerkleTree,
    checkpoint: &Checkpoint,
    note: &witness_log_core::c2sp::SignedNote,
    known: u64,
    history: &str,
) -> Result<(Cosignature, VerifierKey), SubmitError> {
    let url = http::parse_url(&w.url)?;
    let wpk: [u8; 32] = hex::decode(w.pubkey.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "directory entry has a malformed pubkey".to_string())?;
    let wvk = ed25519_dalek::VerifyingKey::from_bytes(&wpk)
        .map_err(|_| "directory entry pubkey is not a valid key".to_string())?;
    let text = post_add_checkpoint(
        &url,
        "/add-checkpoint",
        tree,
        note,
        checkpoint.tree_size,
        known,
        "witness already cosigned",
        history,
    )?;
    for line in text.lines().filter(|l| !l.is_empty()) {
        let Ok(sig) = NoteSignature::parse(line) else {
            continue;
        };
        let Ok(cos) = Cosignature::from_note_signature(&sig) else {
            continue;
        };
        let vkey = VerifierKey::for_cosignature(&sig.key_name, &wvk);
        if witness_log_network::tlog_witness::verify_cosignature_response(&cos, &vkey, checkpoint) {
            return Ok((cos, vkey));
        }
    }
    Err("HTTP 200 but no valid cosignature from the expected key"
        .to_string()
        .into())
}

/// The longest one witness exchange may take: every attempt, and every
/// `Retry-After` wait between them. Five attempts with a minute's wait each
/// and 10 s requests could otherwise take over five minutes, and `journal
/// serve` answers its client only after the slowest witness.
pub(crate) const SUBMIT_BUDGET: Duration = Duration::from_secs(120);

/// The `c2sp.org/tlog-witness` exchange: POST an add-checkpoint body for
/// `note` (a checkpoint of `tree` at `size`) to `path`, starting from
/// `known` as the old size and following the server's 409 corrections and
/// Retry-After, at most five attempts. Returns the 200 body. A 422 is
/// [`SubmitError::Refused`]. `held` and `history` word the error when the
/// server holds more than `tree` has ("witness already cosigned",
/// "journal").
#[allow(clippy::too_many_arguments)]
pub(crate) fn post_add_checkpoint(
    url: &http::Url,
    path: &str,
    tree: &witness_log_core::merkle::MerkleTree,
    note: &witness_log_core::c2sp::SignedNote,
    size: u64,
    known: u64,
    held: &str,
    history: &str,
) -> Result<String, SubmitError> {
    post_add_checkpoint_within(
        SUBMIT_BUDGET,
        url,
        path,
        tree,
        note,
        size,
        known,
        held,
        history,
    )
}

/// [`post_add_checkpoint`] with the time budget as a parameter (tests).
#[allow(clippy::too_many_arguments)]
fn post_add_checkpoint_within(
    budget: Duration,
    url: &http::Url,
    path: &str,
    tree: &witness_log_core::merkle::MerkleTree,
    note: &witness_log_core::c2sp::SignedNote,
    size: u64,
    known: u64,
    held: &str,
    history: &str,
) -> Result<String, SubmitError> {
    let mut old = if known > size { 0 } else { known };
    let deadline = Instant::now() + budget;
    let out_of_time = || -> SubmitError {
        format!(
            "no cosignature within {} s (retries and Retry-After waits included)",
            budget.as_secs()
        )
        .into()
    };
    for _ in 0..5 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(out_of_time());
        }
        let proof = if old == 0 || old == size {
            vec![]
        } else {
            tree.consistency_proof(old, size)
                .ok_or_else(|| format!("cannot prove consistency from size {old}"))?
        };
        let body = AddCheckpointRequest {
            old_size: old,
            consistency_proof: proof,
            checkpoint_note: note.clone(),
        }
        .to_http_body()
        .map_err(|e| e.to_string())?;
        let (status, resp, retry_after) = http::request(
            url,
            "POST",
            path,
            body.as_bytes(),
            Duration::from_secs(10).min(left),
        )?;
        let text = String::from_utf8_lossy(&resp).to_string();
        match status {
            200 => return Ok(text),
            409 => {
                let theirs: u64 = text
                    .trim()
                    .parse()
                    .map_err(|_| format!("HTTP 409 with unparseable size {:?}", text.trim()))?;
                if theirs > size {
                    return Err(format!(
                        "{held} size {theirs} but this {history} has only {size} \
                         leaves -- truncated {history}, or this log was forked"
                    )
                    .into());
                }
                old = theirs;
            }
            // Enrollment rate limit or a busy witness: honour Retry-After
            // (the server's windows are at most a minute). Found by the
            // 1,000-agent swarm: fleets of agents behind one address hit
            // the per-address enrollment limit together.
            429 | 503 if retry_after.is_some_and(|s| s <= 60) => {
                let wait = Duration::from_secs(retry_after.unwrap_or(1));
                if wait >= deadline.saturating_duration_since(Instant::now()) {
                    return Err(out_of_time());
                }
                std::thread::sleep(wait);
            }
            422 => return Err(SubmitError::Refused(untrusted_text(&text))),
            other => return Err(status_error(other, path, &text).into()),
        }
    }
    Err(
        "no cosignature after 5 attempts (size changes or rate limiting)"
            .to_string()
            .into(),
    )
}

/// A witness's response body, for a terminal: bounded, on one line, with
/// every control character escaped. A witness is a remote party; its body
/// must not be able to move the cursor or print a forged "✓ cosigned" line.
pub(crate) fn untrusted_text(body: &str) -> String {
    let one_line: String = body
        .trim()
        .chars()
        .flat_map(|c| match c {
            '\n' | '\r' | '\t' => vec![' '],
            c if c.is_control()
                || ('\u{202a}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c) =>
            {
                c.escape_unicode().collect()
            }
            c => vec![c],
        })
        .collect();
    witness_log_core::echo::bounded(&one_line)
}

/// What an unexpected add-checkpoint status means, in the terms of
/// `c2sp.org/tlog-witness`. Witnesses outside this project (omniwitness,
/// litewitness) answer with a bare status or a generic body, so the status
/// is the message.
fn status_error(status: u16, path: &str, body: &str) -> String {
    let body = untrusted_text(body);
    let detail = if body.is_empty() {
        String::new()
    } else {
        format!(" ({body})")
    };
    match (status, path) {
        (404, "/add-checkpoint") => format!(
            "HTTP 404{detail}: this witness has not enrolled the log, or this URL is not its \
             add-checkpoint endpoint. A witness-log witness enrolls a log with `witness add-log`; \
             a public witness-network witness once a log list it configures carries it \
             (`witness-log witness-network request`)"
        ),
        (403, "/add-checkpoint") => format!(
            "HTTP 403{detail}: the witness could not verify the checkpoint's signature: it \
             holds a different key for this origin"
        ),
        (429, "/add-checkpoint") => format!(
            "HTTP 429{detail}: the witness is busy or limiting requests. For a public \
             witness, keep to the add-checkpoint rate your log declared"
        ),
        (other, _) => format!("HTTP {other}{detail}"),
    }
}

#[cfg(test)]
mod status_error_tests {
    use super::{status_error, untrusted_text};

    #[test]
    fn statuses_from_other_witnesses_are_explained() {
        let e = status_error(404, "/add-checkpoint", "");
        assert!(
            e.starts_with("HTTP 404: this witness has not enrolled the log"),
            "{e}"
        );
        assert!(
            e.contains("witness add-log") && e.contains("witness-network request"),
            "{e}"
        );
        let e = status_error(
            403,
            "/add-checkpoint",
            "checkpoint signature not verified\n",
        );
        assert!(
            e.starts_with("HTTP 403 (checkpoint signature not verified): "),
            "{e}"
        );
        let e = status_error(429, "/add-checkpoint", "Too Many Requests\n");
        assert!(
            e.starts_with("HTTP 429 (Too Many Requests): the witness is busy"),
            "{e}"
        );
        // Not a witness endpoint: the status as it was.
        assert_eq!(status_error(429, "/add-entry", ""), "HTTP 429");
        assert_eq!(
            status_error(404, "/add-entry", "not found\n"),
            "HTTP 404 (not found)"
        );
        assert_eq!(status_error(500, "/add-checkpoint", ""), "HTTP 500");
    }

    #[test]
    fn a_witness_body_cannot_draw_on_the_terminal() {
        let e = status_error(
            403,
            "/add-checkpoint",
            "\x1b[2K\r  \u{2713} forged cosigned\nmore\u{202e}",
        );
        assert!(!e.chars().any(|c| c.is_control()), "{e:?}");
        assert!(e.contains("\\u{1b}[2K") && e.contains("\\u{202e}"), "{e}");
        let long = untrusted_text(&"x".repeat(100_000));
        assert!(long.len() < 1_000, "{}", long.len());
    }
}

#[cfg(test)]
mod retry_budget_tests {
    use super::*;
    use std::io::Read;

    /// A witness answering every request with 429 and `Retry-After: 30`:
    /// the submission gives up when the next wait would pass its budget,
    /// instead of sleeping (up to five times a minute) and holding its
    /// caller.
    #[test]
    fn retry_after_waits_stop_at_the_budget() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = http::parse_url(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = served.clone();
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let Ok(mut s) = s else { continue };
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Read the whole request before answering and closing: on
                // Windows, closing with unread bytes resets the connection
                // and the client sees WSAECONNABORTED instead of the 429.
                let mut req = Vec::new();
                let mut buf = [0u8; 8192];
                let body_len = loop {
                    let Ok(n) = s.read(&mut buf) else { break None };
                    if n == 0 {
                        break None;
                    }
                    req.extend_from_slice(&buf[..n]);
                    if let Some(end) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&req[..end]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break Some((end + 4, len));
                    }
                };
                if let Some((start, len)) = body_len {
                    while req.len() < start + len {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                }
                let _ = s.write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 0\r\n\r\n",
                );
                let _ = s.shutdown(std::net::Shutdown::Write);
                let _ = s.read(&mut buf);
            }
        });
        let key = SigningKey::from_bytes(&[3; 32]);
        let mut tree = witness_log_core::merkle::MerkleTree::new();
        tree.append(witness_log_core::merkle::leaf_hash(b"x"));
        let note = Checkpoint {
            origin: canonical_origin(&key.verifying_key()),
            tree_size: 1,
            root_hash: tree.root(),
            extensions: vec![],
        }
        .sign(&key)
        .unwrap();
        let start = Instant::now();
        let e = post_add_checkpoint_within(
            Duration::from_secs(5),
            &url,
            "/add-checkpoint",
            &tree,
            &note,
            1,
            0,
            "witness already cosigned",
            "journal",
        )
        .unwrap_err();
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert!(e.to_string().contains("no cosignature within 5 s"), "{e}");
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(SUBMIT_BUDGET, Duration::from_secs(120));
    }
}

#[cfg(test)]
mod atomic_write_tests {
    use super::*;

    /// Security sweep of 0.6.0, F11: a symlink planted where the old,
    /// predictable temp name would be is never followed, and a symlink at
    /// the destination is replaced by the rename, not written through.
    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_is_not_followed() {
        let dir = std::env::temp_dir().join(format!(
            "wl-atomic-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"keep me").unwrap();
        let out = dir.join("dossier.json");
        std::os::unix::fs::symlink(
            &victim,
            dir.join(format!(".dossier.json.tmp-{}", std::process::id())),
        )
        .unwrap();
        atomic_write_shared(&out, b"{}").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"keep me");
        assert_eq!(fs::read(&out).unwrap(), b"{}");
        let out2 = dir.join("linked.json");
        std::os::unix::fs::symlink(&victim, &out2).unwrap();
        atomic_write_shared(&out2, b"new").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"keep me");
        assert!(!fs::symlink_metadata(&out2)
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod lock_tests {
    use super::*;
    use std::time::Instant;

    /// `docker kill` then `docker start`: the witness is pid 1 both times,
    /// so the lock left behind names the new process's own pid. Before
    /// 0.3.6 `process_alive` saw itself and the witness refused to start
    /// forever (found by the operator-kit work).
    #[test]
    fn a_lock_naming_our_own_pid_is_stale() {
        let dir = std::env::temp_dir().join(format!(
            "wl-lock-own-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("witness.lock"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        let lock = acquire_lock(&dir).expect("a lock naming our own pid must be taken over");
        assert!(lock.still_ours());
        drop(lock);
        assert!(!dir.join("witness.lock").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Not a test of its own: the child process of
    /// `a_held_lock_naming_our_own_pid_is_refused`. Holds the witness lock
    /// of `$WL_LOCK_HOLDER_DIR` until its stdin closes.
    #[test]
    #[ignore]
    fn lock_holder_child() {
        let Some(dir) = std::env::var_os("WL_LOCK_HOLDER_DIR") else {
            return;
        };
        let dir = PathBuf::from(dir);
        let lock = acquire_lock(&dir).unwrap();
        fs::write(dir.join("holder.ready"), b"").unwrap();
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        drop(lock);
    }

    /// The equivocation two auditors reproduced: two witnesses on one
    /// state directory, both PID 1 in their own PID namespaces. The second
    /// found a lock naming its own PID, took it for a leftover of an
    /// earlier run, removed it and served; one key then cosigned two forks
    /// at one size. Here another process holds the lock (its OS lock), and
    /// the file names this process's PID with another token, which is
    /// exactly what the second container saw: refused. Once the holder is
    /// gone, the same file is taken over as stale.
    #[test]
    fn a_held_lock_naming_our_own_pid_is_refused() {
        use std::process::{Command, Stdio};
        let dir = std::env::temp_dir().join(format!(
            "wl-lock-held-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "witness_cmd::lock_tests::lock_holder_child",
                "--test-threads=1",
            ])
            .env("WL_LOCK_HOLDER_DIR", &dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let ready = dir.join("holder.ready");
        let start = Instant::now();
        while !ready.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "the holder process never took the lock"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let ours = std::process::id().to_string();
        let lock_path = dir.join("witness.lock");
        fs::write(&lock_path, format!("{ours} {}\n", "0".repeat(32))).unwrap();

        let err = acquire_lock(&dir)
            .err()
            .expect("a lock held by a running process must be refused, whatever pid it names");
        assert!(err.contains(&format!("held by pid {ours}")), "{err}");
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap(),
            format!("{ours} {}\n", "0".repeat(32)),
            "the refusal leaves the file alone"
        );

        // The holder exits (as after `docker kill`): the lock is stale now.
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        // Windows releases a dead process's file locks shortly after it
        // exits, not necessarily before `wait` returns.
        let lock = (0..200)
            .find_map(|_| {
                acquire_lock(&dir).ok().or_else(|| {
                    std::thread::sleep(Duration::from_millis(25));
                    None
                })
            })
            .expect("a lock nobody holds is taken over");
        assert!(lock.still_ours());
        drop(lock);
        assert!(!lock_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// `add-log` writes state, so it takes the witness's lock (a running
    /// witness could enroll the origin itself between the existence check
    /// and the write, and be rolled back to size 0), and a canonical
    /// origin's vkey must be the key the origin names.
    #[test]
    fn add_log_takes_the_lock_and_checks_a_canonical_origins_key() {
        let dir = std::env::temp_dir().join(format!(
            "wl-add-log-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("logs")).unwrap();
        fs::write(dir.join("witness.key"), "not read by add-log").unwrap();
        let key = SigningKey::from_bytes(&[5; 32]);
        let origin = canonical_origin(&key.verifying_key());
        let record = record_path(&dir, &origin);
        let args = |vkey: String| vec![dir.display().to_string(), origin.clone(), vkey];

        let other = SigningKey::from_bytes(&[6; 32]);
        let _ = cmd_add_log(&args(
            VerifierKey::for_ed25519(&origin, &other.verifying_key()).encode(),
        ));
        assert!(
            !record.exists(),
            "a key the origin does not name is refused"
        );

        let right = VerifierKey::for_ed25519(&origin, &key.verifying_key()).encode();
        {
            let _serving = acquire_lock(&dir).unwrap();
            let _ = cmd_add_log(&args(right.clone()));
            assert!(
                !record.exists(),
                "refused while a witness holds the directory"
            );
        }
        let _ = cmd_add_log(&args(right));
        assert!(record.exists());
        assert!(!dir.join("witness.lock").exists(), "released");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Two locks on one directory in one process (two handles) exclude each
    /// other too, and `still_ours` notices a file replaced under it.
    #[test]
    fn a_second_lock_in_the_same_process_is_refused() {
        let dir = std::env::temp_dir().join(format!(
            "wl-lock-twice-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let first = acquire_lock(&dir).unwrap();
        let err = acquire_lock(&dir).err().expect("refused");
        assert!(err.contains("held by pid"), "{err}");
        assert!(first.still_ours());
        fs::write(dir.join("witness.lock"), b"1 someone-else\n").unwrap();
        assert!(!first.still_ours());
        drop(first);
        assert!(dir.join("witness.lock").exists(), "not ours: left alone");
        let _ = fs::remove_dir_all(&dir);
    }
}

/// The request path of `serve`, in process: records read on demand, a
/// bounded cache, and the one mutex that makes each decision atomic.
#[cfg(test)]
mod serve_tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use witness_log_core::merkle::{leaf_hash, MerkleTree};
    use witness_log_network::tlog_witness::EquivocationProof;

    /// A log identity and the leaves of one history it signs.
    struct TestLog {
        key: SigningKey,
        leaves: Vec<String>,
    }

    impl TestLog {
        fn new(seed: u8, leaves: &[&str]) -> Self {
            Self {
                key: SigningKey::from_bytes(&[seed; 32]),
                leaves: leaves.iter().map(|l| l.to_string()).collect(),
            }
        }
        fn origin(&self) -> String {
            canonical_origin(&self.key.verifying_key())
        }
        fn tree(&self) -> MerkleTree {
            let mut t = MerkleTree::new();
            for l in &self.leaves {
                t.append(leaf_hash(l.as_bytes()));
            }
            t
        }
        /// The add-checkpoint body for this history's head, from `old`.
        fn body(&self, old: u64) -> Vec<u8> {
            let t = self.tree();
            let size = t.size();
            let proof = if old == 0 || old == size {
                vec![]
            } else {
                t.consistency_proof(old, size).unwrap()
            };
            self.request(old, proof)
        }
        fn request(&self, old: u64, proof: Vec<[u8; 32]>) -> Vec<u8> {
            let t = self.tree();
            let cp = Checkpoint {
                origin: self.origin(),
                tree_size: t.size(),
                root_hash: t.root(),
                extensions: vec![],
            };
            AddCheckpointRequest {
                old_size: old,
                consistency_proof: proof,
                checkpoint_note: cp.sign(&self.key).unwrap(),
            }
            .to_http_body()
            .unwrap()
            .into_bytes()
        }
    }

    fn witness_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "wl-serve-{tag}-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(d.join("logs")).unwrap();
        d
    }

    const NO_RESERVE: Reserve = Reserve {
        min_free_bytes: 0,
        min_free_inodes: 0,
    };

    /// A `serve` over `dir` as `cmd_serve` builds it, with a record cache
    /// of `cache` entries and `--max-logs max_logs`.
    fn server(dir: &Path, cache: usize, max_logs: usize) -> Arc<Mutex<Server>> {
        Arc::new(Mutex::new(Server {
            lock: acquire_lock(dir).unwrap(),
            refused_unproven: 0,
            dir: dir.to_path_buf(),
            cfg: WitnessConfig {
                key_name: "w.test/witness".into(),
                operator_org: "Test".into(),
                public_url: "http://127.0.0.1:7380".into(),
                compute_provider: None,
                pubkey_hex: None,
                cosigned: None,
            },
            key: SigningKey::from_bytes(&[42; 32]),
            logs: LogStore::open(dir, cache).unwrap(),
            open_enrollment: true,
            max_logs,
            enroll_rate: RateLimit::new(usize::MAX),
            // No disk reserve: these tests must not depend on the free space
            // of the machine running them (the reserve has its own test).
            evidence: EvidenceStore::open(dir, EvidenceLimits::default(), NO_RESERVE),
            reserve: NO_RESERVE,
            health: Arc::new(Health::new(dir, NO_RESERVE)),
            started: 0,
            cosigned: 0,
            refused_forks: 0,
            mark_written: None,
            mark_pending: false,
        }))
    }

    fn post(server: &Arc<Mutex<Server>>, body: Vec<u8>) -> (u16, String) {
        post_from(server, body, "127.0.0.1")
    }

    /// A request from `client` (as `http::serve` resolved it).
    fn post_from(server: &Arc<Mutex<Server>>, body: Vec<u8>, client: &str) -> (u16, String) {
        let r = add_checkpoint(
            server,
            &Request {
                method: "POST".into(),
                path: "/add-checkpoint".into(),
                body,
                peer: "127.0.0.1:9".parse().unwrap(),
                client: client.parse().unwrap(),
                host: None,
                origin: None,
                client_headers: Default::default(),
            },
        );
        (r.status, String::from_utf8_lossy(&r.body).into_owned())
    }

    fn health_of(server: &Arc<Mutex<Server>>) -> (u16, String) {
        let r = server.lock().unwrap().health.response();
        (r.status, String::from_utf8_lossy(&r.body).into_owned())
    }

    /// An operator's test: witness.key and witness.json copied next to an
    /// empty logs/, `serve` started, and the witness cosigned a fork of a
    /// log the key had already cosigned. witness.json now carries how far
    /// the key has cosigned, and a logs/ behind that is refused at start.
    #[test]
    fn a_key_restored_without_its_memory_is_caught_at_start() {
        let dir = witness_dir("restore");
        let srv = server(&dir, 8, 100);
        let a = TestLog::new(1, &["a0", "a1", "a2"]);
        let b = TestLog::new(2, &["b0"]);
        assert_eq!(post(&srv, a.body(0)).0, 200);
        assert_eq!(post(&srv, b.body(0)).0, 200);
        // Within the second the second mark waits; a clean stop writes it.
        {
            let mut s = srv.lock().unwrap();
            assert!(s.mark_pending);
            s.write_mark();
        }
        drop(srv);
        let mark = load_config(&dir).unwrap().cosigned.expect("written");
        assert_eq!((mark.logs, mark.last_size), (2, 1));
        assert_eq!(mark.last_origin, b.origin());
        let check = || check_memory(&mark, &mut LogStore::open(&dir, 8).unwrap());
        assert_eq!(check(), Ok(()));

        // The tester's restore: the key's files, an empty logs/.
        fs::rename(dir.join("logs"), dir.join("logs.real")).unwrap();
        fs::create_dir(dir.join("logs")).unwrap();
        let e = check().unwrap_err();
        assert!(
            e.contains("holds 0 log records") && e.contains("for 2 logs"),
            "{e}"
        );

        // An older logs/: every log is there, the last one cosigned is behind.
        fs::remove_dir(dir.join("logs")).unwrap();
        fs::rename(dir.join("logs.real"), dir.join("logs")).unwrap();
        let older = KnownLog::new(
            &b.origin(),
            VerifierKey::for_ed25519(&b.origin(), &b.key.verifying_key()),
        );
        persist_record(&dir, &older).unwrap();
        let e = check().unwrap_err();
        assert!(e.contains("is at size 0") && e.contains("at size 1"), "{e}");

        // Records ahead of a lagging mark (a crash within the second after
        // a cosignature) are fine: b advances, the mark is not rewritten.
        let srv = server(&dir, 8, 100);
        srv.lock().unwrap().mark_written = Some(Instant::now());
        assert_eq!(post(&srv, TestLog::new(2, &["b0", "b1"]).body(0)).0, 200);
        drop(srv);
        assert_eq!(load_config(&dir).unwrap().cosigned.unwrap(), mark);
        assert_eq!(check(), Ok(()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trusted_proxy_flags() {
        let a = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let t = proxy_trust(&a(&[
            "d",
            "--trusted-proxy",
            "10.0.0.0/8",
            "--trusted-proxy",
            "fdaa::/16",
        ]))
        .unwrap();
        assert_eq!(t.ranges.len(), 2);
        assert_eq!(t.header, http::ClientIpHeader::XForwardedFor);
        let t = proxy_trust(&a(&[
            "d",
            "--trusted-proxy",
            "172.16.0.0/12",
            "--client-ip-header",
            "fly-client-ip",
        ]))
        .unwrap();
        assert_eq!(t.header, http::ClientIpHeader::FlyClientIp);
        assert!(proxy_trust(&a(&["d"])).unwrap().ranges.is_empty());
        for bad in [
            &["d", "--trusted-proxy", "10.0.0.0/40"][..],
            &["d", "--trusted-proxy"],
            &["d", "--client-ip-header", "fly-client-ip"],
            &[
                "d",
                "--trusted-proxy",
                "10.0.0.0/8",
                "--client-ip-header",
                "x-real-ip",
            ],
        ] {
            assert!(proxy_trust(&a(bad)).is_err(), "{bad:?}");
        }
    }

    /// Two outside audits: each attacker key cost one enrollment and one
    /// same-size fork, a record and an evidence file, with no cap and no
    /// rate limit on the second. Now evidence/ is capped in files and
    /// bytes and kept at most --evidence-rate times a minute per client;
    /// the answer to the fork (422) is the same either way.
    #[test]
    fn evidence_is_capped_and_rate_limited_and_the_answer_does_not_change() {
        let dir = witness_dir("evidence-cap");
        let srv = server(&dir, 8, 100);
        let limits = EvidenceLimits {
            max_bytes: u64::MAX,
            max_files: 3,
            per_minute: 1,
        };
        let off = Reserve {
            min_free_bytes: 0,
            min_free_inodes: 0,
        };
        srv.lock().unwrap().evidence = EvidenceStore::open(&dir, limits, off);
        let fork = |seed: u8, client: &str| {
            let honest = TestLog::new(seed, &["a", "b"]);
            assert_eq!(post_from(&srv, honest.body(0), client).0, 200);
            let other = TestLog::new(seed, &["a", "B"]);
            let (st, body) = post_from(&srv, other.body(2), client);
            assert_eq!(st, 422, "{body}");
            evidence_path(&dir, &honest.origin()).exists()
        };
        assert!(fork(1, "192.0.2.1"), "kept");
        assert!(
            !fork(2, "192.0.2.1"),
            "same client within the minute: not kept"
        );
        assert!(fork(3, "2001:db8:1:1::1"), "kept");
        assert!(
            !fork(4, "2001:db8:1:2::1"),
            "another /64 of the same /48 is the same client"
        );
        assert!(fork(5, "198.51.100.1"), "another client: kept");
        assert!(!fork(6, "203.0.113.1"), "--max-evidence-files reached");
        {
            let s = srv.lock().unwrap();
            assert_eq!(s.refused_forks, 6);
            assert_eq!(s.evidence.files(), 3);
            assert_eq!(s.evidence.not_recorded, 3);
        }
        // A restart counts what evidence/ holds; the cap still applies.
        let again = EvidenceStore::open(&dir, limits, off);
        assert_eq!(again.files(), 3);
        drop(srv);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Below the disk reserve the witness refuses new logs and new
    /// evidence, keeps advancing the logs it already holds, and says so on
    /// /health.
    #[cfg(unix)]
    #[test]
    fn below_the_disk_reserve_known_logs_still_advance() {
        let dir = witness_dir("reserve");
        let srv = server(&dir, 8, 100);
        let a = TestLog::new(1, &["a0"]);
        assert_eq!(post(&srv, a.body(0)).0, 200);
        assert_eq!(health_of(&srv).0, 200);

        let full = Reserve {
            min_free_bytes: u64::MAX,
            min_free_inodes: 0,
        };
        {
            let mut s = srv.lock().unwrap();
            s.reserve = full;
            s.health = Arc::new(Health::new(&dir, full));
            s.evidence = EvidenceStore::open(&dir, EvidenceLimits::default(), full);
        }
        let (st, body) = post(&srv, TestLog::new(2, &["b0"]).body(0));
        assert_eq!(st, 503, "{body}");
        assert!(body.contains("low on disk space"), "{body}");
        let a2 = TestLog::new(1, &["a0", "a1"]);
        assert_eq!(post(&srv, a2.body(1)).0, 200, "a known log advances");
        let fork = TestLog::new(1, &["a0", "x1"]);
        assert_eq!(post(&srv, fork.body(2)).0, 422);
        assert!(
            !evidence_path(&dir, &a.origin()).exists(),
            "no new evidence"
        );
        let (st, body) = health_of(&srv);
        assert_eq!(st, 503);
        assert!(
            body.starts_with("degraded: ") && body.contains("--min-free-mib"),
            "{body}"
        );
        let r = info(&srv);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert!(v["degraded"].as_str().unwrap().contains("--min-free-mib"));
        drop(srv);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A failed state write (the inode-exhaustion case) shows on /health
    /// until a write succeeds again; until 0.7.3 /health said `ok`.
    #[test]
    fn a_failed_state_write_shows_on_health_until_one_succeeds() {
        let dir = witness_dir("persist-fail");
        let srv = server(&dir, 8, 100);
        let a = TestLog::new(1, &["a0"]);
        assert_eq!(post(&srv, a.body(0)).0, 200);
        // Make the next write fail: logs/ is moved aside and a file stands
        // in its place.
        fs::rename(dir.join("logs"), dir.join("logs.aside")).unwrap();
        fs::write(dir.join("logs"), b"").unwrap();
        let (st, _) = post(&srv, TestLog::new(1, &["a0", "a1"]).body(1));
        assert_eq!(st, 500);
        let (st, body) = health_of(&srv);
        assert_eq!(st, 503);
        assert!(body.contains("the last state write failed"), "{body}");
        assert!(!body.trim_end().contains('\n'), "one line: {body:?}");
        fs::remove_file(dir.join("logs")).unwrap();
        fs::rename(dir.join("logs.aside"), dir.join("logs")).unwrap();
        assert_eq!(post(&srv, TestLog::new(1, &["a0", "a1"]).body(1)).0, 200);
        assert_eq!(health_of(&srv), (200, "ok\n".to_string()));
        drop(srv);
        let _ = fs::remove_dir_all(&dir);
    }

    /// `logs` as `GET /` reports it.
    fn info_logs(server: &Arc<Mutex<Server>>) -> u64 {
        let r = info(server);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        v["logs"].as_u64().unwrap()
    }

    fn evidence_path(dir: &Path, origin: &str) -> PathBuf {
        dir.join("evidence").join(format!(
            "{}.json",
            hex::encode(Sha256::digest(origin.as_bytes()))
        ))
    }

    #[test]
    fn a_log_evicted_from_the_cache_still_refuses_forks() {
        let dir = witness_dir("evict");
        let srv = server(&dir, 1, 100);
        let a = TestLog::new(1, &["a0", "a1", "a2"]);
        let (b, c) = (TestLog::new(2, &["b0"]), TestLog::new(3, &["c0"]));
        assert_eq!(post(&srv, a.body(0)).0, 200);
        assert_eq!(post(&srv, b.body(0)).0, 200, "evicts a");
        assert_eq!(srv.lock().unwrap().logs.cached(), 1);

        // Same size, different root: refused from the record on disk, and
        // the two log-signed notes are kept as proof.
        let same = TestLog::new(1, &["a0", "rewritten", "a2"]);
        let (st, body) = post(&srv, same.body(3));
        assert_eq!(st, 422, "{body}");
        let doc: serde_json::Value =
            serde_json::from_slice(&fs::read(evidence_path(&dir, &a.origin())).unwrap()).unwrap();
        let proof: EquivocationProof = serde_json::from_value(doc["proof"].clone()).unwrap();
        assert!(proof.verify(), "evidence must verify independently");

        // Evict a again; a growing fork is refused too (not provable, so
        // no new evidence), and the honest history still advances.
        assert_eq!(post(&srv, c.body(0)).0, 200, "evicts a");
        let grow = TestLog::new(1, &["a0", "rewritten", "a2", "a3"]);
        assert_eq!(post(&srv, grow.body(3)).0, 422);
        assert_eq!(post(&srv, c.body(1)).0, 200, "evicts a");
        let honest = TestLog::new(1, &["a0", "a1", "a2", "a3"]);
        assert_eq!(post(&srv, honest.body(3)).0, 200);
        {
            let s = srv.lock().unwrap();
            assert_eq!((s.refused_forks, s.refused_unproven), (1, 1));
            assert_eq!(s.logs.count(), 3);
            assert!(s.logs.cached() <= 1);
        }
        let rec: serde_json::Value =
            serde_json::from_slice(&fs::read(record_path(&dir, &a.origin())).unwrap()).unwrap();
        assert_eq!(rec["tree_size"], 4);
        drop(srv);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_requests_for_one_origin_are_serialized() {
        let dir = witness_dir("race");
        // No cache: every request reads the record from disk, so the read,
        // the decision and the persist must all sit under the one mutex.
        let srv = server(&dir, 0, 100);
        let race = |logs: &[TestLog], old: u64| -> Vec<u16> {
            std::thread::scope(|sc| {
                let hs: Vec<_> = logs
                    .iter()
                    .map(|l| {
                        let srv = &srv;
                        sc.spawn(move || post(srv, l.body(old)).0)
                    })
                    .collect();
                hs.into_iter().map(|h| h.join().unwrap()).collect()
            })
        };
        // Sixteen different first histories for one identity.
        let firsts: Vec<TestLog> = (0..16)
            .map(|i| TestLog::new(7, &["shared", &format!("v{i}")]))
            .collect();
        let st = race(&firsts, 0);
        assert_eq!(st.iter().filter(|&&s| s == 200).count(), 1, "{st:?}");
        assert!(st.iter().all(|&s| s == 200 || s == 409), "{st:?}");
        let winner = st.iter().position(|&s| s == 200).unwrap();

        // Sixteen different extensions of the cosigned head.
        let nexts: Vec<TestLog> = (0..16)
            .map(|i| TestLog::new(7, &["shared", &format!("v{winner}"), &format!("n{i}")]))
            .collect();
        let st = race(&nexts, 2);
        assert_eq!(st.iter().filter(|&&s| s == 200).count(), 1, "{st:?}");
        assert!(st.iter().all(|&s| s == 200 || s == 409), "{st:?}");
        let won = st.iter().position(|&s| s == 200).unwrap();
        let rec: serde_json::Value =
            serde_json::from_slice(&fs::read(record_path(&dir, &firsts[0].origin())).unwrap())
                .unwrap();
        assert_eq!(rec["root_hash"], hex::encode(nexts[won].tree().root()));
        assert_eq!(srv.lock().unwrap().logs.count(), 1);
        drop(srv);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_count_and_max_logs_come_from_names_not_contents() {
        let dir = witness_dir("count");
        // Fifty records `serve` must not read at startup: unparsable on
        // purpose, so reading any of them would refuse to start.
        for i in 0..50 {
            let name = hex::encode(Sha256::digest(format!("filler-{i}").as_bytes()));
            fs::write(dir.join("logs").join(format!("{name}.json")), b"not json").unwrap();
        }
        let srv = server(&dir, 8, 52);
        assert_eq!(info_logs(&srv), 50);
        assert_eq!(srv.lock().unwrap().logs.cached(), 0);

        // A 422 on first contact enrolls nothing.
        let junk = TestLog::new(3, &["x"]).request(0, vec![[0u8; 32]]);
        assert_eq!(post(&srv, junk).0, 422);
        assert_eq!(info_logs(&srv), 50);

        assert_eq!(post(&srv, TestLog::new(4, &["y"]).body(0)).0, 200);
        assert_eq!(post(&srv, TestLog::new(5, &["z"]).body(0)).0, 200);
        assert_eq!(info_logs(&srv), 52);
        // At --max-logs: no new log, but known logs are still served.
        assert_eq!(post(&srv, TestLog::new(6, &["w"]).body(0)).0, 503);
        assert_eq!(post(&srv, TestLog::new(4, &["y", "y1"]).body(1)).0, 200);
        assert_eq!(info_logs(&srv), 52);

        // A restart counts the same, again without reading a record.
        drop(srv);
        let srv = server(&dir, 8, 52);
        assert_eq!(info_logs(&srv), 52);
        drop(srv);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_record_is_refused_not_enrolled_afresh() {
        let dir = witness_dir("garbage");
        let a = TestLog::new(9, &["a0", "a1"]);
        let path = record_path(&dir, &a.origin());
        for broken in [&b"{ \"origin\": \"trunc"[..], b""] {
            fs::write(&path, broken).unwrap();
            let srv = server(&dir, 8, 100);
            assert_eq!(info_logs(&srv), 1);
            for old in [0, 2] {
                let (st, body) = post(&srv, a.body(old));
                assert_eq!(st, 500, "{body}");
                assert!(body.contains("unreadable"), "{body}");
            }
            assert_eq!(fs::read(&path).unwrap(), broken, "left as it was");
            let s = srv.lock().unwrap();
            assert_eq!((s.cosigned, s.logs.count()), (0, 1));
            drop(s);
            drop(srv);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
