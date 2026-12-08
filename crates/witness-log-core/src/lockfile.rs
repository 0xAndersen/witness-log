//! One process per resource: a lock file held with an OS lock for as long
//! as the process runs.
//!
//! A lock file that only names a PID cannot tell a crashed holder from a
//! live one: a PID is only meaningful inside one PID namespace, and in a
//! container every server is PID 1. Two containers on one volume each saw
//! the other's lock naming "their own" PID, took it for a leftover of an
//! earlier run, and both served one state directory (two auditors
//! reproduced a witness cosigning two forks at one size that way).
//!
//! So the file is also locked with the operating system's own file lock
//! (`flock` on Unix, `LockFileEx` on Windows), on the open handle that
//! [`LockFile`] keeps until it is dropped. The kernel releases that lock
//! when the holder exits, however it exits (SIGKILL, OOM, power loss
//! excepted only in that nothing runs at all), so:
//!
//! - a lock file whose OS lock is held belongs to a running process,
//!   whatever PID it names and whichever namespace that process is in:
//!   [`LockError::Held`];
//! - a lock file nobody holds an OS lock on was left by a process that is
//!   gone, and is taken over without anyone deleting it by hand.
//!
//! The file holds `<pid> <random token>`. The PID is for people reading
//! it; the token is how a holder checks, with [`LockFile::still_ours`],
//! that the file at the path is still the one it locked (an operator who
//! deleted it, or a process that does not take the OS lock, would
//! otherwise go unnoticed).
//!
//! On a filesystem without OS locks (some network filesystems), creating
//! the file exclusively still keeps a second process out, but a lock left
//! by a crash can no longer be told from a live one: that case is
//! [`LockError::Unverifiable`], and a person removes the file.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// A held lock. Dropping it releases the lock and removes the file (if it
/// is still this process's).
#[derive(Debug)]
pub struct LockFile {
    path: PathBuf,
    /// `<pid> <random hex>`, what this process wrote into the file.
    token: String,
    /// The handle the OS lock is held on. Closing it releases the lock.
    _file: File,
    os_lock: bool,
}

/// A lock this process did not get.
#[derive(Debug)]
pub enum LockError {
    /// A running process holds the OS lock on the file. `pid` is the PID
    /// the file names (in that process's namespace; empty if it names none).
    Held { pid: String },
    /// The file exists, and this filesystem does not support OS file locks,
    /// so whether the process it names is still running cannot be told.
    Unverifiable { pid: String, cause: io::Error },
    /// The lock file could not be created, opened, read or written.
    Io(io::Error),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held { pid } => write!(f, "held by pid {}, a running process", shown(pid)),
            Self::Unverifiable { pid, cause } => write!(
                f,
                "left by pid {}, and this filesystem does not support file locks ({cause}), so \
                 whether that process is still running cannot be told",
                shown(pid)
            ),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LockError {}

fn shown(pid: &str) -> &str {
    if pid.is_empty() {
        "(none recorded)"
    } else {
        pid
    }
}

/// What [`LockFile::acquire`] got.
#[derive(Debug)]
pub struct Acquired {
    pub lock: LockFile,
    /// The PID a lock file left by a process that is gone named, when this
    /// one took it over (empty if it named none). `None` when there was no
    /// file or an empty one.
    pub stale_pid: Option<String>,
}

/// The PID a lock file's contents name: its first word, if that is a
/// number. Old versions wrote the PID alone, this one `<pid> <token>`.
fn pid_in(contents: &str) -> String {
    contents
        .split_whitespace()
        .next()
        .filter(|w| !w.is_empty() && w.len() <= 20 && w.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_default()
        .to_string()
}

/// The PID of a lock file written before 0.7.3: one number and nothing
/// else (this version writes `<pid> <token>`).
fn legacy_pid(contents: &str) -> Option<u32> {
    let mut words = contents.split_whitespace();
    let first = words.next()?;
    if words.next().is_some() || first.len() > 10 || !first.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    first.parse().ok()
}

impl LockFile {
    /// Take the lock file at `path` for this process: create it, or take
    /// over one that no running process holds. Never waits.
    pub fn acquire(path: &Path) -> Result<Acquired, LockError> {
        let token = {
            use rand::RngCore;
            let mut nonce = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            format!("{} {}", std::process::id(), hex::encode(nonce))
        };
        // A few rounds: a holder that releases removes the file while it
        // still holds the OS lock, so the handle opened here can end up
        // locking a file that is no longer at `path`; that is noticed
        // below and the open is simply done again.
        for _ in 0..8 {
            let (mut file, created) = match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(f) => (f, true),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    match OpenOptions::new().read(true).write(true).open(path) {
                        Ok(f) => (f, false),
                        // Released between the two opens: start again.
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(LockError::Io(e)),
                    }
                }
                Err(e) => return Err(LockError::Io(e)),
            };
            let previous = {
                let mut raw = Vec::new();
                let _ = (&file).take(256).read_to_end(&mut raw);
                String::from_utf8_lossy(&raw).into_owned()
            };
            let os_lock = match sys::try_lock(&file) {
                Ok(true) => true,
                Ok(false) => {
                    return Err(LockError::Held {
                        pid: pid_in(&previous),
                    })
                }
                // No OS locks on this filesystem. A file this process just
                // created exclusively is still its own; anyone else's
                // cannot be judged.
                Err(_) if created => false,
                Err(cause) => {
                    return Err(LockError::Unverifiable {
                        pid: pid_in(&previous),
                        cause,
                    })
                }
            };
            // Before 0.7.3 a lock file held only a PID and no OS lock, so a
            // free OS lock on such a file does not mean its holder is gone:
            // a 0.7.2 process may still be serving this directory. Refuse
            // while that process is alive (upgrade: stop 0.7.2 first).
            if !created {
                if let Some(pid) = legacy_pid(&previous) {
                    if pid != std::process::id() && sys::process_alive(pid) {
                        return Err(LockError::Held {
                            pid: pid.to_string(),
                        });
                    }
                }
            }
            // Ours: record who holds it.
            let written = file
                .set_len(0)
                .and_then(|_| file.seek(SeekFrom::Start(0)))
                .and_then(|_| file.write_all(format!("{token}\n").as_bytes()))
                .and_then(|_| file.sync_all());
            if let Err(e) = written {
                return Err(LockError::Io(e));
            }
            let lock = LockFile {
                path: path.to_path_buf(),
                token: token.clone(),
                _file: file,
                os_lock,
            };
            if !lock.still_ours() {
                // The file at `path` is not the one locked (it was removed
                // or replaced meanwhile). Dropping `lock` leaves the path
                // alone, since it does not hold our token.
                continue;
            }
            let stale_pid = if created || previous.trim().is_empty() {
                None
            } else {
                Some(pid_in(&previous))
            };
            return Ok(Acquired { lock, stale_pid });
        }
        Err(LockError::Io(io::Error::other(format!(
            "{}: the lock file kept changing while it was being taken",
            path.display()
        ))))
    }

    /// True while the file at the path still carries what this process
    /// wrote into it. Servers check it before every irreversible step: a
    /// lock file deleted by hand and recreated by another process means
    /// two processes believe they hold the directory.
    pub fn still_ours(&self) -> bool {
        std::fs::read(&self.path)
            .map(|raw| String::from_utf8_lossy(&raw).trim() == self.token)
            .unwrap_or(false)
    }

    /// Whether the OS lock is held (false only on a filesystem without
    /// file locks, where the exclusive create alone keeps others out).
    pub fn os_locked(&self) -> bool {
        self.os_lock
    }

    /// The lock file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Remove the lock file if it is still this process's. Idempotent. The
    /// OS lock itself is released when this value is dropped (or the
    /// process exits): the file is removed first, while it is still held,
    /// so no other process can take over the file being removed.
    pub fn release(&self) {
        if self.still_ours() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(unix)]
mod sys {
    use std::fs::File;
    use std::io;
    use std::os::raw::c_int;
    use std::os::unix::io::AsRawFd;

    extern "C" {
        fn flock(fd: c_int, operation: c_int) -> c_int;
        fn kill(pid: c_int, sig: c_int) -> c_int;
    }
    // EPERM: the process exists but belongs to another user.
    const EPERM: i32 = 1;

    /// Whether a process with this PID exists (signal 0 checks without
    /// sending anything). Unknown counts as alive.
    pub(super) fn process_alive(pid: u32) -> bool {
        let Ok(pid) = c_int::try_from(pid) else {
            return false;
        };
        if pid <= 0 {
            return false;
        }
        // SAFETY: `kill` with signal 0 only checks that `pid` exists and may
        // be signalled; it takes two integers and touches no memory.
        if unsafe { kill(pid, 0) } == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(EPERM)
    }
    // The same values on Linux, the BSDs, macOS and illumos.
    const LOCK_EX: c_int = 2;
    const LOCK_NB: c_int = 4;

    /// An exclusive `flock` on `f`'s open file description, without
    /// waiting: `Ok(false)` if another description holds it.
    pub(super) fn try_lock(f: &File) -> io::Result<bool> {
        loop {
            // SAFETY: `flock` reads only its two integer arguments; the
            // descriptor is owned by `f`, which outlives the call.
            let r = unsafe { flock(f.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if r == 0 {
                return Ok(true);
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::WouldBlock => return Ok(false),
                io::ErrorKind::Interrupted => continue,
                _ => return Err(e),
            }
        }
    }
}

#[cfg(windows)]
mod sys {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;

    // OVERLAPPED. Only the offset fields are set here; the others belong
    // to the system.
    #[repr(C)]
    #[allow(dead_code)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            file: *mut c_void,
            flags: u32,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn GetExitCodeProcess(process: *mut c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: i32 = 5;

    /// Whether a process with this PID is running. A process this user may
    /// not query counts as alive.
    pub(super) fn process_alive(pid: u32) -> bool {
        // SAFETY: OpenProcess takes plain integers; a null result is an
        // error, handled below.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED);
        }
        let mut code = 0u32;
        // SAFETY: `h` is a valid process handle until CloseHandle below,
        // and `code` outlives the call.
        let ok = unsafe { GetExitCodeProcess(h, &mut code) };
        // SAFETY: `h` was returned by OpenProcess and is closed once.
        unsafe { CloseHandle(h) };
        ok == 0 || code == STILL_ACTIVE
    }
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
    const ERROR_LOCK_VIOLATION: i32 = 33;

    /// An exclusive `LockFileEx` on one byte far past the end of the file,
    /// without waiting. Windows byte-range locks are mandatory, so locking
    /// the contents would stop anyone, the holder's own `still_ours`
    /// included, from reading the PID in it.
    pub(super) fn try_lock(f: &File) -> io::Result<bool> {
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0x4000_0000,
            h_event: std::ptr::null_mut(),
        };
        // SAFETY: the handle is owned by `f`, which outlives the call, and
        // `ov` is a zeroed OVERLAPPED (with the lock offset) that lives
        // until the call returns; a handle opened without
        // FILE_FLAG_OVERLAPPED completes the call synchronously.
        let ok = unsafe {
            LockFileEx(
                f.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
            Ok(false)
        } else {
            Err(e)
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod sys {
    pub(super) fn process_alive(_pid: u32) -> bool {
        true
    }
    pub(super) fn try_lock(_f: &std::fs::File) -> std::io::Result<bool> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no file locks on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "wl-lockfile-{tag}-{}-{}.lock",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn a_fresh_lock_is_taken_and_removed_on_drop() {
        let p = tmp("fresh");
        let a = LockFile::acquire(&p).unwrap();
        assert!(a.stale_pid.is_none());
        assert!(a.lock.os_locked());
        assert!(a.lock.still_ours());
        let text = std::fs::read_to_string(&p).unwrap();
        assert_eq!(pid_in(&text), std::process::id().to_string());
        drop(a);
        assert!(!p.exists());
    }

    /// The bug: a lock naming this process's own PID (every container
    /// server is PID 1) was taken for a leftover. Held by another open
    /// handle, it is refused, whatever PID it names.
    #[test]
    fn a_held_lock_is_refused_even_when_it_names_our_pid() {
        let p = tmp("held");
        let first = LockFile::acquire(&p).unwrap();
        // Same PID, another token: what a second container would see.
        let err = LockFile::acquire(&p).unwrap_err();
        match &err {
            LockError::Held { pid } => assert_eq!(*pid, std::process::id().to_string()),
            other => panic!("expected Held, got {other:?}"),
        }
        assert!(
            first.lock.still_ours(),
            "the refused attempt changed nothing"
        );
        drop(first);
        assert!(LockFile::acquire(&p).is_ok());
    }

    /// A file nobody holds the OS lock on was left by a process that is
    /// gone: taken over, in either format, and the PID it named reported.
    #[test]
    fn a_lock_nobody_holds_is_taken_over() {
        for (contents, pid) in [
            ("4194304\n".to_string(), "4194304"),
            (format!("{} deadbeef\n", std::process::id()), ""),
            ("not a pid".to_string(), ""),
        ] {
            let p = tmp("stale");
            std::fs::write(&p, &contents).unwrap();
            let a = LockFile::acquire(&p).unwrap();
            let want = if pid.is_empty() {
                pid_in(&contents)
            } else {
                pid.to_string()
            };
            assert_eq!(a.stale_pid.as_deref(), Some(want.as_str()));
            assert!(a.lock.still_ours());
            drop(a);
            assert!(!p.exists());
        }
    }

    /// A lock file left in the pre-0.7.3 format (a PID alone, no OS lock)
    /// by a process that is still running is not taken over: that 0.7.2
    /// process may still be serving the directory. Once it has exited, the
    /// same file is taken over.
    #[cfg(unix)]
    #[test]
    fn a_legacy_lock_of_a_live_process_is_refused_until_it_exits() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let p = tmp("legacy-live");
        std::fs::write(&p, format!("{}\n", child.id())).unwrap();
        match LockFile::acquire(&p) {
            Err(LockError::Held { pid }) => assert_eq!(pid, child.id().to_string()),
            other => panic!("expected Held, got {other:?}"),
        }
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            format!("{}\n", child.id()),
            "the refused attempt left the file as it was"
        );
        child.kill().unwrap();
        child.wait().unwrap();
        let a = LockFile::acquire(&p).unwrap();
        assert_eq!(
            a.stale_pid.as_deref(),
            Some(child.id().to_string().as_str())
        );
    }

    #[test]
    fn legacy_lock_files_are_recognised() {
        assert_eq!(legacy_pid("123\n"), Some(123));
        assert_eq!(legacy_pid("123 abc\n"), None);
        assert_eq!(legacy_pid("x"), None);
        assert_eq!(legacy_pid(""), None);
        // A file naming this process is not another live process.
        let p = tmp("legacy-self");
        std::fs::write(&p, format!("{}\n", std::process::id())).unwrap();
        assert!(LockFile::acquire(&p).is_ok());
    }

    // Unix: a file Windows has open cannot be replaced under the same name.
    #[cfg(unix)]
    #[test]
    fn a_replaced_file_is_noticed_and_not_removed() {
        let p = tmp("replaced");
        let a = LockFile::acquire(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, "1 someone-else\n").unwrap();
        assert!(!a.lock.still_ours());
        a.lock.release();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "1 someone-else\n");
        drop(a);
        assert!(p.exists(), "never removes a file that is not its own");
        let _ = std::fs::remove_file(&p);
    }
}
