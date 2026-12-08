//! What keeps one client, or many, from using up a witness's disk.
//!
//! Every record and every evidence file is a file: an inode and at least a
//! block. With open enrollment each new key costs an attacker one
//! enrollment and, with one same-size fork, one evidence file. Through
//! 0.7.2 evidence had no cap here and equivocations no rate limit, and the
//! platform disks the one-click deployments use (1 GB, 65,536 inodes) run
//! out of inodes long before `--max-logs` (100,000). Once they had, every
//! atomic write failed, including the one that advances an established,
//! honest log, so the witness stopped cosigning for everyone while
//! `/health` still said `ok` (found by two outside audits).
//!
//! - [`Reserve`]: below a free-space or free-inode floor on the state
//!   disk, new logs and new evidence are refused; logs already enrolled
//!   keep advancing (one record rewrite needs one inode for a moment and a
//!   few KiB).
//! - [`EvidenceStore`]: `evidence/` is capped in bytes and files, and
//!   recording is rate-limited per client like enrollment. A proof that is
//!   not kept changes nothing about the answer: the fork is refused (422)
//!   either way.
//! - [`Health`]: `GET /health` answers 503 with a short reason after a
//!   failed state write, until one succeeds again, and while the disk is
//!   below the reserve.

use crate::witness_cmd::atomic_write;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use witness_log_network::tlog_witness::EquivocationProof;

const MIB: u64 = 1024 * 1024;

/// Default `--max-evidence-mib`.
pub(crate) const DEFAULT_MAX_EVIDENCE_MIB: u64 = 64;
/// Default `--max-evidence-files`.
pub(crate) const DEFAULT_MAX_EVIDENCE_FILES: u64 = 10_000;
/// Default `--evidence-rate`: proofs kept per client per minute.
pub(crate) const DEFAULT_EVIDENCE_PER_MINUTE: usize = 60;
/// Default `--min-free-mib`.
pub(crate) const DEFAULT_MIN_FREE_MIB: u64 = 64;
/// Default `--min-free-inodes`.
pub(crate) const DEFAULT_MIN_FREE_INODES: u64 = 4096;

/// A per-client budget of events per minute (new logs, kept proofs),
/// keyed on [`crate::http::enroll_key`].
pub(crate) struct RateLimit {
    per_minute: usize,
    slots: HashMap<IpAddr, (Instant, usize)>,
}

impl RateLimit {
    pub(crate) fn new(per_minute: usize) -> Self {
        Self {
            per_minute,
            slots: HashMap::new(),
        }
    }

    /// `Err(seconds until the client's window resets)` when `key` has
    /// used its budget for this minute. Spends nothing.
    pub(crate) fn check(&mut self, key: IpAddr) -> Result<(), u64> {
        let now = Instant::now();
        // Keep the table bounded.
        if self.slots.len() > 10_000 {
            self.slots
                .retain(|_, (t, _)| now.duration_since(*t) <= Duration::from_secs(60));
        }
        let slot = self.slots.entry(key).or_insert((now, 0));
        if now.duration_since(slot.0) > Duration::from_secs(60) {
            *slot = (now, 0);
        }
        if slot.1 >= self.per_minute {
            return Err(60u64
                .saturating_sub(now.duration_since(slot.0).as_secs())
                .max(1));
        }
        Ok(())
    }

    /// Count one event for `key` (after [`check`](Self::check) allowed it).
    pub(crate) fn spend(&mut self, key: IpAddr) {
        if let Some(slot) = self.slots.get_mut(&key) {
            slot.1 = slot.1.saturating_add(1);
        }
    }
}

/// The free space and free inodes the state disk must keep for logs
/// already enrolled (`--min-free-mib`, `--min-free-inodes`). Zero turns a
/// check off.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reserve {
    pub min_free_bytes: u64,
    pub min_free_inodes: u64,
}

impl Default for Reserve {
    fn default() -> Self {
        Self {
            min_free_bytes: DEFAULT_MIN_FREE_MIB * MIB,
            min_free_inodes: DEFAULT_MIN_FREE_INODES,
        }
    }
}

impl Reserve {
    /// Why the disk holding `dir` is below the reserve, or `None`. Also
    /// `None` where free space cannot be read (not Unix), and for inodes
    /// on a filesystem that has no fixed number of them (btrfs reports 0).
    pub(crate) fn shortfall(&self, dir: &Path) -> Option<String> {
        let (bytes, inodes) = disk_free(dir)?;
        if bytes < self.min_free_bytes {
            return Some(format!(
                "{} MiB free on the state disk, below --min-free-mib {}",
                bytes / MIB,
                self.min_free_bytes / MIB
            ));
        }
        match inodes {
            Some(n) if n < self.min_free_inodes => Some(format!(
                "{n} inodes free on the state disk, below --min-free-inodes {}",
                self.min_free_inodes
            )),
            _ => None,
        }
    }
}

/// Bytes and inodes an unprivileged process can still use on the
/// filesystem holding `dir`. Inodes are `None` where the filesystem has no
/// fixed number of them.
#[cfg(unix)]
// The statvfs field types differ between platforms (u32 on some, u64 on
// others): the conversions below are identities on some targets only.
#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
fn disk_free(dir: &Path) -> Option<(u64, Option<u64>)> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statvfs` writes into a zeroed struct of the right type and
    // reads only the NUL-terminated path, both of which outlive the call.
    let st = unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut st) != 0 {
            return None;
        }
        st
    };
    let bytes = (st.f_bavail as u64).saturating_mul(st.f_frsize as u64);
    let inodes = if st.f_files as u64 == 0 {
        None
    } else {
        Some(st.f_favail as u64)
    };
    Some((bytes, inodes))
}

#[cfg(not(unix))]
fn disk_free(_dir: &Path) -> Option<(u64, Option<u64>)> {
    None
}

/// What `GET /health` reports, readable without the server's mutex.
pub(crate) struct Health {
    dir: PathBuf,
    reserve: Reserve,
    persist_error: Mutex<Option<String>>,
}

impl Health {
    pub(crate) fn new(dir: &Path, reserve: Reserve) -> Self {
        Self {
            dir: dir.to_path_buf(),
            reserve,
            persist_error: Mutex::new(None),
        }
    }

    /// A state write failed (`Some`), or one succeeded (`None`).
    pub(crate) fn set_persist_error(&self, e: Option<&std::io::Error>) {
        *self.persist_error.lock().unwrap_or_else(|p| p.into_inner()) =
            e.map(|e| witness_log_core::echo::bounded(&e.to_string()));
    }

    /// Why the witness is degraded, or `None` when it is healthy.
    pub(crate) fn degraded(&self) -> Option<String> {
        let persist = self
            .persist_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(e) = persist {
            return Some(format!(
                "the last state write failed ({e}); a log whose state cannot be written gets 500 \
                 and no cosignature"
            ));
        }
        self.reserve.shortfall(&self.dir).map(|why| {
            format!("{why}; new logs and new evidence are refused, known logs are still served")
        })
    }

    /// `GET /health`: 200 `ok`, or 503 `degraded: <reason>`.
    pub(crate) fn response(&self) -> crate::http::Response {
        match self.degraded() {
            None => crate::http::Response::text(200, "ok\n"),
            Some(why) => crate::http::Response::text(503, format!("degraded: {why}\n")),
        }
    }
}

/// Caps on `evidence/`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EvidenceLimits {
    pub max_bytes: u64,
    pub max_files: u64,
    pub per_minute: usize,
}

impl Default for EvidenceLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_EVIDENCE_MIB * MIB,
            max_files: DEFAULT_MAX_EVIDENCE_FILES,
            per_minute: DEFAULT_EVIDENCE_PER_MINUTE,
        }
    }
}

/// `evidence/<sha256(origin)>.json`: one proof per log, first proof wins,
/// within [`EvidenceLimits`] and the disk [`Reserve`].
pub(crate) struct EvidenceStore {
    dir: PathBuf,
    state_dir: PathBuf,
    limits: EvidenceLimits,
    reserve: Reserve,
    rate: RateLimit,
    files: u64,
    bytes: u64,
    /// Proven equivocations not written since start (a cap, the rate, the
    /// reserve or a failed write).
    pub(crate) not_recorded: u64,
}

impl EvidenceStore {
    /// Count what `state_dir/evidence` already holds (names and sizes, no
    /// contents).
    pub(crate) fn open(state_dir: &Path, limits: EvidenceLimits, reserve: Reserve) -> Self {
        let dir = state_dir.join("evidence");
        let (mut files, mut bytes) = (0u64, 0u64);
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                if let Ok(m) = e.metadata() {
                    if m.is_file() {
                        files += 1;
                        bytes = bytes.saturating_add(m.len());
                    }
                }
            }
        }
        Self {
            dir,
            state_dir: state_dir.to_path_buf(),
            limits,
            reserve,
            rate: RateLimit::new(limits.per_minute),
            files,
            bytes,
            not_recorded: 0,
        }
    }

    pub(crate) fn files(&self) -> u64 {
        self.files
    }

    /// Keep `proof` unless this log's proof is already kept or a limit
    /// says no. `client` is the request's [`crate::http::enroll_key`];
    /// `None` skips the rate limit. Never changes the response.
    pub(crate) fn record(&mut self, proof: &EquivocationProof, client: Option<IpAddr>) {
        let path = self.dir.join(format!(
            "{}.json",
            hex::encode(Sha256::digest(proof.origin.as_bytes()))
        ));
        if path.exists() {
            return;
        }
        let doc = serde_json::json!({
            "observed_unix": crate::witness_cmd::now_s(),
            "kind": "equivocation",
            "proof": proof,
        });
        let bytes = match serde_json::to_vec_pretty(&doc) {
            Ok(b) => b,
            Err(e) => return self.skip(proof, &format!("could not serialize it: {e}")),
        };
        if let Some(k) = client {
            if self.rate.check(k).is_err() {
                return self.skip(
                    proof,
                    &format!(
                        "{k} sent more than --evidence-rate {} this minute",
                        self.limits.per_minute
                    ),
                );
            }
        }
        if self.files >= self.limits.max_files
            || self.bytes.saturating_add(bytes.len() as u64) > self.limits.max_bytes
        {
            return self.skip(
                proof,
                &format!(
                    "evidence/ is at its cap ({} files, {} bytes; --max-evidence-files {}, \
                     --max-evidence-mib {})",
                    self.files,
                    self.bytes,
                    self.limits.max_files,
                    self.limits.max_bytes / MIB
                ),
            );
        }
        if let Some(why) = self.reserve.shortfall(&self.state_dir) {
            return self.skip(proof, &why);
        }
        let res = fs::create_dir_all(&self.dir).and_then(|_| atomic_write(&path, &bytes));
        match res {
            Ok(()) => {
                self.files += 1;
                self.bytes = self.bytes.saturating_add(bytes.len() as u64);
                if let Some(k) = client {
                    self.rate.spend(k);
                }
                eprintln!(
                    "EQUIVOCATION by {}: two signed roots for one size; proof in {}",
                    proof.origin,
                    path.display()
                );
            }
            Err(e) => self.skip(proof, &format!("could not write it: {e}")),
        }
    }

    /// One line for the first proof not kept and every 1,000th after it:
    /// enough to see it happening without letting a flood of forks flood
    /// the log too.
    fn skip(&mut self, proof: &EquivocationProof, why: &str) {
        self.not_recorded += 1;
        if self.not_recorded == 1 || self.not_recorded % 1000 == 0 {
            eprintln!(
                "equivocation by {} refused but its proof not kept: {why} ({} not kept since start)",
                proof.origin, self.not_recorded
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_counts_only_what_is_spent() {
        let mut r = RateLimit::new(2);
        let k: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(r.check(k).is_ok());
        r.spend(k);
        assert!(r.check(k).is_ok(), "a check alone spends nothing");
        r.spend(k);
        let wait = r.check(k).unwrap_err();
        assert!((1..=60).contains(&wait), "{wait}");
        assert!(r.check("192.0.2.2".parse().unwrap()).is_ok(), "per client");
    }

    #[cfg(unix)]
    #[test]
    fn the_reserve_reads_the_disk_and_zero_turns_it_off() {
        let dir = std::env::temp_dir();
        let (bytes, _) = disk_free(&dir).expect("statvfs works on the temp dir");
        assert!(bytes > 0);
        let off = Reserve {
            min_free_bytes: 0,
            min_free_inodes: 0,
        };
        assert_eq!(off.shortfall(&dir), None);
        let huge = Reserve {
            min_free_bytes: u64::MAX,
            min_free_inodes: 0,
        };
        assert!(huge.shortfall(&dir).unwrap().contains("--min-free-mib"));
    }
}
