//! `witness-log hook`: the native client of `witness-log-hookd`, a drop-in
//! for the Python `witness-log-hook` on its fast path.
//!
//! A coding agent's host runs a hook command twice per tool call (before
//! and after), each a fresh process. The Python hook pays an interpreter
//! start for that every time; this one does not. It takes the same flags,
//! applies the same checks (the socket path's length, the per-user fallback
//! directory, the socket file's owner and the listening process's uid), and
//! sends the text it read from stdin to the daemon's `event` op, which
//! turns it into a leaf with the one implementation both clients share
//! (`witness_log._hook_event`). So the leaves, exit codes and messages are
//! the Python hook's: exit 0 whatever happens, 2 with `--strict` when the
//! event was not recorded, 2 with `--require-witnessed` unless the daemon
//! reports the event covered (`covered: true`) or, explicitly, needing no
//! witness (`needs_witness: false`). One deadline (`--timeout`) bounds the
//! run. Like any hook it binds an agent only where the agent cannot kill
//! it or edit its configuration (docs/wiki/Hooks.md).
//!
//! What it does not do is start the daemon: with `--autostart` and no
//! daemon answering, it executes the Python hook with the same arguments
//! and stdin (`--python-hook`, else `witness-log-hook` beside this binary
//! or on PATH), so only a cold start pays the Python cost. The hand-over
//! sets `WITNESS_LOG_HOOK_HANDOVER` in the child's environment, and a
//! native client that finds it set never hands over again. A daemon older
//! than the `event` op (0.7.3 and before) is handed over the same way, with
//! the event on the child's stdin.
//!
//! Everything it prints goes through `term` (the daemon's error text, an
//! identity from its status); replies are read up to 1 MiB, and
//! connecting, sending and reading each time out (10 s; a
//! `--require-witnessed` reply up to 310 s, the daemon's longest
//! `--witness-timeout` and some).

use std::process::ExitCode;

pub(crate) const USAGE: &str = "usage: witness-log hook [--socket PATH] [--autostart --journal PATH [--python-hook PATH]]
                        [--directory D] [--submit-every N] [--min-witnesses N] [--expect-identity HEX]
                        [--kind intent|result|memory] [--strict] [--daemon-user USER]
                        [--require-witnessed] [--timeout SECONDS]  < event.json
      The native client of witness-log-hookd for coding-agent hooks: reads one JSON event
      (Claude Code, Cursor, Codex or generic) on stdin and records it, with no Python start.
      A drop-in for the Python witness-log-hook: same flags, same leaves, same exit codes.
      --socket PATH        the daemon's socket (default $XDG_RUNTIME_DIR/witness-log-hookd.sock,
                           else <tmpdir>/witness-log-<uid>/hookd.sock)
      --autostart          with no daemon answering, hand the event to the Python
                           witness-log-hook, which starts one (--journal and the witnessing
                           flags are passed on); every later event stays native
      --python-hook PATH   the Python witness-log-hook for that (default: beside this binary,
                           else on PATH)
      --expect-identity HEX  record only into a journal bound to this identity
      --kind K             override the leaf kind
      --strict             exit 2 when the event was not recorded (the host then blocks the tool)
      --daemon-user USER   the daemon is a recorder in this account (witness-log-hookd
                           --allow-client): its socket and process must be USER's, not yours;
                           needs --socket, refuses --autostart
      --require-witnessed  exit 2 unless witnesses cosigned a checkpoint covering this event
                           (any event not certainly a result or memory; the daemon needs
                           --directory); implies --strict
      --timeout SECONDS    the deadline for the whole run (default 30): keep it below the
                           host's hook timeout, so this hook decides, not the host killing it
      Exit 0 recorded (or, without --strict, not recorded: a warning on stderr), 2 not recorded
      with --strict, an unwitnessed intent with --require-witnessed, or a usage error. Unix only.";

#[cfg(not(unix))]
pub fn run(args: &[String]) -> ExitCode {
    if crate::asks_help(args) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    eprintln!("witness-log hook needs Unix domain sockets; on this platform use the Python witness-log-hook (pip install witness-log)");
    ExitCode::from(2)
}

#[cfg(unix)]
pub fn run(args: &[String]) -> ExitCode {
    imp::run(args)
}

#[cfg(unix)]
mod imp {
    use super::USAGE;
    use serde_json::{json, Map, Value};
    use std::ffi::CString;
    use std::io::{self, Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitCode, Stdio};
    use std::time::{Duration, Instant};

    /// Every message starts as the Python hook's does, so whatever a host
    /// or a person greps for keeps matching.
    const PROG: &str = "witness-log-hook";
    /// Set in the environment of the Python hook this client hands an
    /// event to (`witness_log.hook.NATIVE_HANDOVER_ENV`).
    pub(super) const HANDOVER_ENV: &str = "WITNESS_LOG_HOOK_HANDOVER";
    /// The longest reply read from the daemon: `status` and `event`
    /// replies are a few hundred bytes.
    pub(super) const MAX_REPLY: u64 = 1 << 20;
    /// `hookd.MAX_REQUEST_BYTES`: the daemon refuses a longer request line.
    const MAX_REQUEST: usize = 4_000_000;
    /// Connect, send and each read, at most (the Python hook's default).
    const STEP_TIMEOUT: Duration = Duration::from_secs(10);
    /// `--timeout`: the whole run, by default (`hook.DEFAULT_TIMEOUT`),
    /// well below a host's usual hook timeout (Claude Code: 60 s), so the
    /// hook decides, not the host killing it.
    const DEFAULT_TIMEOUT: f64 = 30.0;
    /// `sockaddr_un.sun_path`, with the terminating NUL.
    const SUN_PATH_MAX: usize = if cfg!(any(target_os = "linux", target_os = "android")) {
        108
    } else {
        104
    };
    /// `len("/.hookd-XXXXXXXX/s")`: the daemon binds a staged name first.
    const STAGED_EXTRA: usize = 18;

    #[derive(Default, Debug)]
    struct Opts {
        socket: Option<String>,
        journal: Option<String>,
        autostart: bool,
        directory: Option<String>,
        expect_identity: Option<String>,
        kind: Option<String>,
        strict: bool,
        daemon_user: Option<String>,
        daemon_uid: Option<u32>,
        require_witnessed: bool,
        python_hook: Option<String>,
        /// `--timeout`: the deadline for the whole run.
        timeout: Option<Duration>,
    }

    pub fn run(args: &[String]) -> ExitCode {
        // main() restores the default SIGPIPE for printing to a closed pipe.
        // Here a write to a recorder that refused and closed must be an
        // error the hook reports (and blocks on), not a signal that kills
        // it: Linux sends with MSG_NOSIGNAL, macOS has no such flag.
        // SAFETY: setting a signal disposition before any thread exists has
        // no preconditions.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
        if crate::asks_help(args) {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        let o = match parse(args) {
            Ok(o) => o,
            Err(msg) => {
                eprintln!("{USAGE}\nwitness-log hook: error: {msg}");
                return ExitCode::from(2);
            }
        };
        let strict = o.strict || o.require_witnessed;
        match record(&o, args) {
            Ok(Done::Recorded) => ExitCode::SUCCESS,
            Ok(Done::HandedOver(code)) => code,
            Ok(Done::Blocked(why)) => {
                eprintln!("{PROG}: BLOCKED: {why}");
                ExitCode::from(2)
            }
            Err(e) => {
                // Every time, --strict or not: exit 0 keeps the agent
                // running, and this line is then the only sign that its
                // audit trail has a gap.
                eprintln!("{PROG}: WARNING: this event was not recorded in the audit trail: {e}");
                ExitCode::from(if strict { 2 } else { 0 })
            }
        }
    }

    /// The Python hook's command line, as argparse reads it: `--flag value`
    /// or `--flag=value`, the last occurrence wins. Option abbreviations
    /// (`--sock`) are not accepted.
    fn parse(args: &[String]) -> Result<Opts, String> {
        let mut o = Opts::default();
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
                _ => (arg, None),
            };
            match name {
                "--autostart" | "--strict" | "--require-witnessed" => {
                    if let Some(v) = inline {
                        return Err(format!("argument {name}: ignored explicit argument '{v}'"));
                    }
                    match name {
                        "--autostart" => o.autostart = true,
                        "--strict" => o.strict = true,
                        _ => o.require_witnessed = true,
                    }
                    i += 1;
                }
                "--socket" | "--journal" | "--directory" | "--submit-every" | "--min-witnesses"
                | "--expect-identity" | "--kind" | "--daemon-user" | "--python-hook"
                | "--timeout" => {
                    let value = match inline {
                        Some(v) => {
                            i += 1;
                            v
                        }
                        None => match args.get(i + 1) {
                            Some(v) if !looks_like_flag(v) => {
                                i += 2;
                                v.clone()
                            }
                            _ => return Err(format!("argument {name}: expected one argument")),
                        },
                    };
                    match name {
                        "--socket" => o.socket = Some(value),
                        "--journal" => o.journal = Some(value),
                        "--directory" => o.directory = Some(value),
                        "--submit-every" | "--min-witnesses" => {
                            if value.trim().parse::<i64>().is_err() {
                                return Err(format!(
                                    "argument {name}: invalid int value: '{value}'"
                                ));
                            }
                        }
                        "--expect-identity" => o.expect_identity = Some(value),
                        "--kind" => {
                            if !matches!(value.as_str(), "intent" | "result" | "memory") {
                                return Err(format!(
                                    "argument --kind: invalid choice: '{value}' (choose from 'intent', 'result', 'memory')"
                                ));
                            }
                            o.kind = Some(value);
                        }
                        "--daemon-user" => o.daemon_user = Some(value),
                        "--timeout" => match value.trim().parse::<f64>() {
                            Ok(t) if t > 0.0 && t <= 3600.0 => {
                                o.timeout = Some(Duration::from_secs_f64(t))
                            }
                            Ok(_) => return Err(
                                "argument --timeout: must be more than 0 and at most 3600 seconds"
                                    .into(),
                            ),
                            Err(_) => {
                                return Err(format!(
                                    "argument --timeout: invalid float value: '{value}'"
                                ))
                            }
                        },
                        _ => o.python_hook = Some(value),
                    }
                }
                "install" => {
                    return Err(
                        "`install` is the Python hook's: run `witness-log-hook install <host>` \
                                (pip install witness-log); it prints this native command when this \
                                binary is on PATH"
                            .into(),
                    )
                }
                _ => return Err(format!("unrecognized arguments: {arg}")),
            }
        }
        if o.autostart && o.journal.is_none() {
            return Err("--autostart needs --journal".into());
        }
        if let Some(user) = &o.daemon_user {
            if o.autostart {
                return Err("--autostart cannot be used with --daemon-user: a recorder in another account is a \
                            system service (see docs/wiki/Hooks.md, 'Recorder in a separate account')"
                    .into());
            }
            if o.socket.is_none() {
                return Err("--daemon-user needs --socket: the recorder's socket (e.g. \
                            /run/witness-log-recorder/hookd.sock)"
                    .into());
            }
            match resolve_uid(user) {
                Some(uid) => o.daemon_uid = Some(uid),
                None => return Err(format!("--daemon-user: no such user '{user}'")),
            }
        }
        if o.require_witnessed && o.autostart && o.directory.is_none() {
            return Err(
                "--require-witnessed needs a daemon that witnesses: add --directory <trusted.json>"
                    .into(),
            );
        }
        Ok(o)
    }

    /// argparse takes a word starting with `-` for an option, unless it
    /// is a negative number.
    fn looks_like_flag(v: &str) -> bool {
        v.starts_with('-') && v.len() > 1 && v[1..].parse::<f64>().is_err()
    }

    enum Done {
        Recorded,
        /// The Python hook took the event; its exit status.
        HandedOver(ExitCode),
        Blocked(String),
    }

    fn record(o: &Opts, args: &[String]) -> Result<Done, String> {
        let deadline = Instant::now()
            + o.timeout
                .unwrap_or_else(|| Duration::from_secs_f64(DEFAULT_TIMEOUT));
        let socket = o.socket.clone().unwrap_or_else(default_socket_path);
        if let Some(problem) = socket_path_problem(&socket) {
            return Err(problem);
        }
        check_socket_dir(&socket)?;
        if let Some(uid) = o.daemon_uid {
            if let Some(problem) = ancestor_problem(&socket, uid) {
                return Err(problem);
            }
        }
        // Connect before reading stdin: a cold start is handed to the
        // Python hook with stdin untouched.
        let mut conn = match Conn::open(&socket, o.daemon_uid, deadline) {
            Ok(c) => c,
            Err(Refusal::NotRunning(why)) if o.autostart => {
                return hand_over(o, args, None).map_err(|e| format!("{why}; {e}"))
            }
            Err(Refusal::NotRunning(why) | Refusal::Other(why)) => return Err(why),
        };
        let raw = read_stdin()?;
        if let Some(expected) = &o.expect_identity {
            let status = conn.request(&json!({"op": "status"}), deadline)?;
            let want = expected.trim().to_lowercase();
            if py_str(
                status
                    .get("identity")
                    .unwrap_or(&Value::String(String::new())),
            )
            .to_lowercase()
                != want
            {
                return Err(format!(
                    "the daemon on {socket} records under identity {}, not the expected {want}; nothing was sent",
                    py_str(status.get("identity").unwrap_or(&Value::Null))
                ));
            }
        }
        let mut req = Map::new();
        req.insert("op".into(), json!("event"));
        req.insert("event_raw".into(), Value::String(raw));
        req.insert(
            "kind".into(),
            o.kind.clone().map_or(Value::Null, Value::String),
        );
        if o.require_witnessed {
            req.insert("require_witnessed".into(), Value::Bool(true));
            // The daemon answers within this (from when the request
            // arrives), so the reply comes before this hook's deadline.
            let left = deadline
                .saturating_duration_since(Instant::now())
                .as_secs_f64();
            req.insert("timeout".into(), json!((left - 1.0).max(0.5)));
        }
        let req = Value::Object(req);
        let reply = conn.request(&req, deadline)?;
        if reply.get("ok") == Some(&Value::Bool(false))
            && reply.get("error").and_then(Value::as_str) == Some("unknown op 'event'")
        {
            // A daemon older than this client: the Python hook builds the
            // leaf itself and sends it with `append`.
            if o.require_witnessed {
                return Err(format!(
                    "the daemon on {socket} is older than this hook (no event op), so it cannot witness an \
                     intent before replying; restart it"
                ));
            }
            drop(conn); // the daemon may serve one connection at a time
            let event = req
                .get("event_raw")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return hand_over(o, args, Some(event.as_bytes()));
        }
        if !truthy(reply.get("ok")) {
            return Err(match reply.get("error") {
                Some(e) => py_str(e),
                None => "daemon refused the append".into(),
            });
        }
        // Fail closed: let it through only when witnesses covered the leaf
        // or the daemon says, explicitly, that this leaf needs none (it is
        // certainly a result or memory event).
        if o.require_witnessed
            && reply.get("covered") != Some(&Value::Bool(true))
            && reply.get("needs_witness") != Some(&Value::Bool(false))
        {
            let why = match reply.get("witness_error") {
                Some(w) if truthy(Some(w)) => py_str(w),
                _ => "not witnessed".into(),
            };
            return Ok(Done::Blocked(format!(
                "{} {} is recorded, but witnesses have not cosigned it, so the tool must not run: {why}",
                py_str(reply.get("leaf").unwrap_or(&Value::Null)),
                py_str(reply.get("index").unwrap_or(&Value::Null))
            )));
        }
        Ok(Done::Recorded)
    }

    /// stdin as the Python hook reads it on POSIX: UTF-8 text, newlines
    /// untouched (CPython's `sys.stdin` splits at `\n` and translates
    /// nothing there), so an event recorded as its raw text is the same
    /// text either way.
    fn read_stdin() -> Result<String, String> {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .take(MAX_REQUEST as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("could not read the event on stdin: {}", py_err(&e, None)))?;
        if bytes.len() > MAX_REQUEST {
            return Err(format!("request over {MAX_REQUEST} bytes"));
        }
        String::from_utf8(bytes).map_err(|e| {
            format!(
                "'utf-8' codec can't decode the event on stdin: invalid UTF-8 at byte {}",
                e.utf8_error().valid_up_to()
            )
        })
    }

    // -------------------------------------------------------------- hand-over

    /// Run the Python hook with this command's arguments: `exec` (stdin
    /// untouched) for a cold start, a child with `event` on its stdin for a
    /// daemon too old for the `event` op.
    /// macOS refuses to set a socket timeout (EINVAL) once the peer has
    /// closed its end, even with a reply still waiting to be read. The read
    /// that follows returns at once in that state, so carry on without the
    /// timeout rather than lose the reply (a recorder that refuses an
    /// account answers and closes before reading anything).
    fn timeout_set(r: io::Result<()>) -> io::Result<()> {
        match r {
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
            other => other,
        }
    }

    fn hand_over(o: &Opts, args: &[String], event: Option<&[u8]>) -> Result<Done, String> {
        if std::env::var_os(HANDOVER_ENV).is_some() {
            return Err(format!(
                "this hook was itself started by a hand-over ({HANDOVER_ENV} is set), so it does not hand over again"
            ));
        }
        let Some(py) = python_hook(o) else {
            return Err("the Python witness-log-hook, which starts the daemon, was not found: pass --python-hook \
                        <its absolute path>, or pip install witness-log"
                .into());
        };
        let mut cmd = Command::new(&py);
        cmd.args(args).env(HANDOVER_ENV, "1");
        match event {
            None => {
                let e = cmd.exec(); // returns only on failure
                Err(format!(
                    "could not run {}: {}",
                    py.display(),
                    py_err(&e, None)
                ))
            }
            Some(bytes) => {
                cmd.stdin(Stdio::piped());
                let mut child = cmd
                    .spawn()
                    .map_err(|e| format!("could not run {}: {}", py.display(), py_err(&e, None)))?;
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(bytes);
                }
                let status = child
                    .wait()
                    .map_err(|e| format!("{}: {}", py.display(), py_err(&e, None)))?;
                Ok(Done::HandedOver(ExitCode::from(
                    status
                        .code()
                        .and_then(|c| u8::try_from(c).ok())
                        .unwrap_or(2),
                )))
            }
        }
    }

    /// `--python-hook`, else `witness-log-hook` beside this binary, else on
    /// PATH.
    fn python_hook(o: &Opts) -> Option<PathBuf> {
        if let Some(p) = &o.python_hook {
            return Some(PathBuf::from(p));
        }
        let beside = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|d| d.join("witness-log-hook")));
        if let Some(b) = beside.filter(|b| is_executable(b)) {
            return Some(b);
        }
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .map(|d| d.join("witness-log-hook"))
            .find(|p| is_executable(p))
    }

    fn is_executable(p: &Path) -> bool {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
    }

    // -------------------------------------------------------------- the socket

    enum Refusal {
        /// Nothing listens: no socket file, or nobody accepts on it.
        NotRunning(String),
        Other(String),
    }

    struct Conn {
        stream: UnixStream,
        /// Bytes read past the last reply (none, in practice).
        pending: Vec<u8>,
    }

    /// What is left until `deadline`; an error once it has passed.
    fn until_deadline(deadline: Instant) -> io::Result<Duration> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        Ok(left)
    }

    /// For connecting and sending: what is left, at most [`STEP_TIMEOUT`].
    /// (Waiting for the reply, a witnessing round say, may take until the
    /// deadline.)
    fn left(deadline: Instant) -> io::Result<Duration> {
        until_deadline(deadline).map(|t| t.min(STEP_TIMEOUT))
    }

    impl Conn {
        /// Connect to `path`, refusing a socket file owned by anyone but
        /// `daemon_uid` (default: this user) and, after connecting, a
        /// listening process running as anyone else (`SO_PEERCRED`,
        /// `getpeereid`), or, with `daemon_uid`, one whose uid cannot be
        /// read. Nothing is sent before these checks pass.
        fn open(path: &str, daemon_uid: Option<u32>, deadline: Instant) -> Result<Conn, Refusal> {
            // SAFETY: getuid has no preconditions and cannot fail.
            let me = unsafe { libc::getuid() };
            let meta = std::fs::metadata(path).map_err(|e| {
                let why = py_err(&e, Some(path));
                if e.kind() == io::ErrorKind::NotFound {
                    Refusal::NotRunning(why)
                } else {
                    Refusal::Other(why)
                }
            })?;
            match daemon_uid {
                None if meta.uid() != me => {
                    return Err(Refusal::Other(format!(
                        "refusing {path}: the socket is owned by uid {}, not you (uid {me}); another user may be \
                         listening for your tool calls",
                        meta.uid()
                    )))
                }
                Some(want) if meta.uid() != want => {
                    return Err(Refusal::Other(format!(
                        "refusing {path}: the socket is owned by uid {}, not the recorder's uid {want} \
                         (--daemon-user); another user may be listening for your tool calls",
                        meta.uid()
                    )))
                }
                _ => {}
            }
            let stream = left(deadline).and_then(|t| connect(path, t)).map_err(|e| {
                let why = py_err(&e, None);
                match e.raw_os_error() {
                    Some(libc::ECONNREFUSED | libc::ENOENT) => Refusal::NotRunning(why),
                    _ => Refusal::Other(why),
                }
            })?;
            match (peer_uid(&stream), daemon_uid) {
                (Err(e), _) => return Err(Refusal::Other(py_err(&e, None))),
                (Ok(None), Some(want)) => {
                    return Err(Refusal::Other(format!(
                        "refusing {path}: this platform cannot tell which user the process listening on it runs \
                         as, and --daemon-user (uid {want}) needs to; nothing was sent"
                    )))
                }
                (Ok(Some(uid)), None) if uid != me => {
                    return Err(Refusal::Other(format!(
                        "refusing {path}: the process listening on it runs as uid {uid}, not you (uid {me}); \
                         nothing was sent"
                    )))
                }
                (Ok(Some(uid)), Some(want)) if uid != want => {
                    return Err(Refusal::Other(format!(
                        "refusing {path}: the process listening on it runs as uid {uid}, not the recorder's uid \
                         {want} (--daemon-user); nothing was sent"
                    )))
                }
                _ => {}
            }
            Ok(Conn {
                stream,
                pending: Vec::new(),
            })
        }

        /// One request and its reply, which must be a JSON object on one
        /// line of at most [`MAX_REPLY`] bytes, all before `deadline`. A
        /// recorder that refuses the connection answers and closes before
        /// reading, so a failed send is followed by a read: the answer may
        /// be waiting.
        fn request(
            &mut self,
            req: &Value,
            deadline: Instant,
        ) -> Result<Map<String, Value>, String> {
            let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
            if line.len() > MAX_REQUEST {
                return Err(format!("request over {MAX_REQUEST} bytes"));
            }
            line.push(b'\n');
            let sent = left(deadline)
                .and_then(|t| timeout_set(self.stream.set_write_timeout(Some(t))))
                .and_then(|()| self.stream.write_all(&line));
            let mut buf = std::mem::take(&mut self.pending);
            let read = loop {
                if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                    self.pending = buf.split_off(nl + 1);
                    break Ok(());
                }
                if buf.len() as u64 > MAX_REPLY {
                    break Ok(());
                }
                let mut chunk = [0u8; 64 * 1024];
                let n = until_deadline(deadline)
                    .and_then(|t| timeout_set(self.stream.set_read_timeout(Some(t))))
                    .and_then(|()| self.stream.read(&mut chunk));
                match n {
                    Ok(0) => break Ok(()),
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => break Err(e),
                }
            };
            if buf.len() as u64 > MAX_REPLY {
                return Err(format!("reply from daemon over {MAX_REPLY} bytes"));
            }
            if !buf.ends_with(b"\n") {
                // No (whole) reply: the send's failure says more, if any.
                return Err(match (sent, read) {
                    (Err(e), _) | (Ok(()), Err(e)) => py_err(&e, None),
                    (Ok(()), Ok(())) => "daemon closed the connection without replying".into(),
                });
            }
            match serde_json::from_slice::<Value>(&buf) {
                Ok(Value::Object(m)) => Ok(m),
                Ok(_) => Err("malformed reply from daemon".into()),
                Err(e) => Err(format!("malformed reply from daemon: {e}")),
            }
        }
    }

    /// A blocking `AF_UNIX` connect that gives up after `timeout` (Linux
    /// applies `SO_SNDTIMEO` to a connect waiting for a full backlog; the
    /// BSDs refuse at once).
    fn connect(path: &str, timeout: Duration) -> io::Result<UnixStream> {
        let bytes = path.as_bytes();
        // SAFETY: an all-zero sockaddr_un is a valid value.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
            *dst = *src as libc::c_char;
        }
        let offset = addr.sun_path.as_ptr() as usize - std::ptr::addr_of!(addr) as usize;
        let len = offset + bytes.len() + 1;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            addr.sun_len = len as u8;
        }
        // SAFETY: plain socket(2); the descriptor is owned by `stream`
        // (closed on drop) from the next statement on.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh socket this function owns.
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: timeout.subsec_micros() as libc::suseconds_t,
        };
        // SAFETY: fcntl/setsockopt/connect on a descriptor we own, with
        // pointers to live values of the sizes passed.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                std::ptr::addr_of!(tv).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            if libc::connect(fd, std::ptr::addr_of!(addr).cast(), len as libc::socklen_t) != 0 {
                let e = io::Error::last_os_error();
                return Err(match e.raw_os_error() {
                    Some(libc::EINPROGRESS | libc::EAGAIN) => {
                        io::Error::from(io::ErrorKind::TimedOut)
                    }
                    _ => e,
                });
            }
        }
        Ok(stream)
    }

    /// The uid of the process at the other end: `SO_PEERCRED` on Linux.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn peer_uid(s: &UnixStream) -> io::Result<Option<u32>> {
        // SAFETY: an all-zero ucred is a valid value.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: getsockopt on a connected socket we own, into a ucred
        // of the length passed.
        let r = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                std::ptr::addr_of_mut!(cred).cast(),
                &mut len,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(cred.uid))
    }

    /// The uid of the process at the other end: `getpeereid` on macOS and
    /// the BSDs.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    fn peer_uid(s: &UnixStream) -> io::Result<Option<u32>> {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: getpeereid on a connected socket we own, into two locals.
        if unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(uid))
    }

    /// Elsewhere the listener's uid cannot be read (as in the Python hook).
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    fn peer_uid(_s: &UnixStream) -> io::Result<Option<u32>> {
        Ok(None)
    }

    /// A user name's uid (`getpwnam_r`), or the number itself.
    fn resolve_uid(user: &str) -> Option<u32> {
        if !user.is_empty() && user.bytes().all(|b| b.is_ascii_digit()) {
            return user.parse().ok();
        }
        let name = CString::new(user).ok()?;
        let mut buf: Vec<libc::c_char> = vec![0; 16 * 1024];
        loop {
            // SAFETY: an all-zero passwd is a valid value to be filled in.
            let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            // SAFETY: getpwnam_r with a NUL-terminated name and a buffer of
            // the length passed; `result` points at `pwd` or is null.
            let r = unsafe {
                libc::getpwnam_r(
                    name.as_ptr(),
                    &mut pwd,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut result,
                )
            };
            if r == libc::ERANGE && buf.len() < (1 << 20) {
                buf.resize(buf.len() * 4, 0);
                continue;
            }
            if r != 0 || result.is_null() {
                return None;
            }
            return Some(pwd.pw_uid);
        }
    }

    // ------------------------------------------------- where the socket lives

    /// `witness_log.hookd.default_socket_path()`.
    fn default_socket_path() -> String {
        if let Some(run) = std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|r| !r.is_empty())
        {
            if Path::new(&run).is_dir() {
                return join(&run, "witness-log-hookd.sock");
            }
        }
        join(&fallback_socket_dir(), "hookd.sock")
    }

    /// `<tmpdir>/witness-log-<uid>`, with `tmpdir` as Python's
    /// `tempfile.gettempdir()` picks it: `$TMPDIR`, `$TEMP`, `$TMP`, then
    /// `/tmp`, `/var/tmp`, `/usr/tmp`, then the working directory; the
    /// first that is a directory this user can write.
    fn fallback_socket_dir() -> String {
        // SAFETY: getuid has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        let mut candidates: Vec<String> = ["TMPDIR", "TEMP", "TMP"]
            .iter()
            .filter_map(|v| std::env::var(v).ok().filter(|d| !d.is_empty()))
            .collect();
        candidates.extend(["/tmp", "/var/tmp", "/usr/tmp"].map(String::from));
        let tmp = candidates
            .into_iter()
            .map(|d| abspath(&d))
            .find(|d| writable_dir(d))
            .unwrap_or_else(|| abspath("."));
        join(&tmp, &format!("witness-log-{uid}"))
    }

    fn writable_dir(d: &str) -> bool {
        let Ok(c) = CString::new(d) else { return false };
        // SAFETY: access(2) with a NUL-terminated path.
        Path::new(d).is_dir() && unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) } == 0
    }

    /// `hookd.socket_path_problem`.
    fn socket_path_problem(socket: &str) -> Option<String> {
        let path = abspath(&expanduser(socket));
        let longest = path.len().max(dirname(&path).len() + STAGED_EXTRA);
        (longest >= SUN_PATH_MAX).then(|| {
            format!(
                "the socket path {path} is too long for a Unix socket ({longest} bytes with the daemon's staging \
                 name; the limit is {}): pass a shorter --socket",
                SUN_PATH_MAX - 1
            )
        })
    }

    /// `hook.check_socket_dir`: the per-user fallback directory, when it
    /// exists, must be this user's own and private.
    fn check_socket_dir(socket: &str) -> Result<(), String> {
        let parent = dirname(&abspath(socket));
        if parent != abspath(&fallback_socket_dir()) {
            return Ok(());
        }
        let st = match std::fs::symlink_metadata(&parent) {
            Ok(st) => st,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(until(py_err(&e, Some(&parent)))),
        };
        // SAFETY: getuid has no preconditions and cannot fail.
        let me = unsafe { libc::getuid() };
        if !st.is_dir() {
            return Err(until(format!(
                "{parent} exists and is not a directory; refusing to put the hook socket there"
            )));
        }
        if st.uid() != me {
            return Err(until(format!(
                "{parent} is owned by uid {}, not you (uid {me}); another user may have created it to receive \
                 your tool calls. Refusing it: remove it, or pass --socket",
                st.uid()
            )));
        }
        if st.mode() & 0o077 != 0 {
            return Err(until(format!(
                "{parent} has mode 0o{:o}; it must be 0700. Refusing it: chmod 700 it, or remove it",
                st.mode() & 0o777
            )));
        }
        Ok(())
    }

    /// `hookd.ancestor_problem`, for `--daemon-user`: why a directory
    /// holding the recorder's socket could let someone other than root or
    /// the recorder replace it, or None. Every directory from the socket's
    /// (resolved) parent up to `/` must be owned by root or the recorder
    /// and not writable by its group or others, unless sticky (`/tmp`).
    fn ancestor_problem(socket: &str, owner: u32) -> Option<String> {
        let parent = Path::new(socket).parent()?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        // A directory that is not there fails at connect, with its reason.
        let real = std::fs::canonicalize(parent).ok()?;
        let mut dir = Some(real.as_path());
        while let Some(d) = dir {
            let st = std::fs::metadata(d).ok()?;
            if st.uid() != 0 && st.uid() != owner {
                return Some(format!(
                    "refusing {socket}: {} is owned by uid {}, neither root nor uid {owner}: whoever owns it can \
                     replace the socket",
                    d.display(),
                    st.uid()
                ));
            }
            if st.mode() & 0o022 != 0 && st.mode() & 0o1000 == 0 {
                return Some(format!(
                    "refusing {socket}: {} has mode 0o{:o}: its group or others can write it, and so replace the \
                     socket",
                    d.display(),
                    st.mode() & 0o7777
                ));
            }
            dir = d.parent();
        }
        None
    }

    fn until(e: String) -> String {
        format!("{e}. Until then no hook event is recorded (set XDG_RUNTIME_DIR, or pass --socket)")
    }

    // ------------------------------------------- Python's os.path, as needed

    fn join(a: &str, b: &str) -> String {
        if a.is_empty() || a.ends_with('/') {
            format!("{a}{b}")
        } else {
            format!("{a}/{b}")
        }
    }

    /// `os.path.expanduser` for `~` and `~/...` (from `$HOME`).
    fn expanduser(p: &str) -> String {
        if p == "~" || p.starts_with("~/") {
            if let Ok(home) = std::env::var("HOME") {
                let home = home.trim_end_matches('/');
                let out = format!("{home}{}", &p[1..]);
                return if out.is_empty() { "/".into() } else { out };
            }
        }
        p.to_string()
    }

    /// `os.path.abspath`: joined to the working directory, then normalised.
    fn abspath(p: &str) -> String {
        if p.starts_with('/') {
            return normpath(p);
        }
        let cwd = std::env::current_dir()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/".into());
        normpath(&join(&cwd, p))
    }

    /// `posixpath.normpath`.
    fn normpath(p: &str) -> String {
        if p.is_empty() {
            return ".".into();
        }
        let slashes = if p.starts_with("//") && !p.starts_with("///") {
            2
        } else if p.starts_with('/') {
            1
        } else {
            0
        };
        let mut comps: Vec<&str> = Vec::new();
        for c in p.split('/') {
            if c.is_empty() || c == "." {
                continue;
            }
            if c != ".." || (slashes == 0 && comps.is_empty()) || comps.last() == Some(&"..") {
                comps.push(c);
            } else if !comps.is_empty() {
                comps.pop();
            }
        }
        let out = format!("{}{}", "/".repeat(slashes), comps.join("/"));
        if out.is_empty() {
            ".".into()
        } else {
            out
        }
    }

    /// `posixpath.dirname`.
    fn dirname(p: &str) -> String {
        let head = match p.rfind('/') {
            Some(i) => &p[..=i],
            None => "",
        };
        if !head.is_empty() && head.bytes().any(|b| b != b'/') {
            head.trim_end_matches('/').to_string()
        } else {
            head.to_string()
        }
    }

    // ---------------------------------------- Python's way of showing things

    /// `str(value)` for what the daemon sent: a string as itself, `null`
    /// as `None`, anything else as JSON.
    fn py_str(v: &Value) -> String {
        match v {
            Value::String(s) => s.clone(),
            Value::Null => "None".into(),
            Value::Bool(true) => "True".into(),
            Value::Bool(false) => "False".into(),
            other => other.to_string(),
        }
    }

    /// Python's truth value of a JSON value (absent is false).
    fn truthy(v: Option<&Value>) -> bool {
        match v {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_f64() != Some(0.0),
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::Object(o)) => !o.is_empty(),
        }
    }

    /// An OS error as Python's `OSError` prints it: `[Errno 2] No such
    /// file or directory: '<path>'`; a timeout as `timed out`.
    fn py_err(e: &io::Error, path: Option<&str>) -> String {
        if matches!(
            e.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) {
            return "timed out".into();
        }
        let Some(n) = e.raw_os_error() else {
            return e.to_string();
        };
        let full = io::Error::from_raw_os_error(n).to_string();
        let msg = full
            .strip_suffix(&format!(" (os error {n})"))
            .unwrap_or(&full)
            .to_string();
        match path {
            Some(p) => format!("[Errno {n}] {msg}: '{p}'"),
            None => format!("[Errno {n}] {msg}"),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn paths_are_normalised_as_python_does() {
            assert_eq!(normpath("/a//b/./c/../d/"), "/a/b/d");
            assert_eq!(normpath("//a/b"), "//a/b");
            assert_eq!(normpath("///a"), "/a");
            assert_eq!(normpath("/.."), "/");
            assert_eq!(normpath("../x/.."), "..");
            assert_eq!(dirname("/a/b/c.sock"), "/a/b");
            assert_eq!(dirname("/c.sock"), "/");
            assert_eq!(dirname("c.sock"), "");
            assert_eq!(dirname("/a//b"), "/a");
            assert_eq!(join("/run/", "x"), "/run/x");
        }

        #[test]
        fn arguments_parse_as_argparse_reads_them() {
            let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            let o = parse(&a(&["--socket=/s", "--kind", "result", "--strict"])).unwrap();
            assert_eq!(o.socket.as_deref(), Some("/s"));
            assert_eq!(o.kind.as_deref(), Some("result"));
            assert!(o.strict && !o.autostart);
            assert!(parse(&a(&["--autostart"]))
                .unwrap_err()
                .contains("--journal"));
            assert!(parse(&a(&["--kind", "bogus"]))
                .unwrap_err()
                .contains("invalid choice"));
            assert!(parse(&a(&["--socket"]))
                .unwrap_err()
                .contains("expected one argument"));
            assert!(parse(&a(&["--socket", "--strict"])).is_err());
            assert!(parse(&a(&["--submit-every", "x"])).is_err());
            assert!(parse(&a(&["--submit-every", "-1"])).is_ok());
            assert!(parse(&a(&["--frobnicate"]))
                .unwrap_err()
                .contains("unrecognized"));
            assert!(parse(&a(&["install", "claude-code"]))
                .unwrap_err()
                .contains("witness-log-hook install"));
            let e =
                parse(&a(&["--daemon-user", "0", "--autostart", "--journal", "j"])).unwrap_err();
            assert!(e.contains("--autostart cannot"), "{e}");
            assert!(parse(&a(&["--daemon-user", "0"]))
                .unwrap_err()
                .contains("--socket"));
            let o = parse(&a(&["--daemon-user", "0", "--socket", "/s"])).unwrap();
            assert_eq!(o.daemon_uid, Some(0));
            let e = parse(&a(&["--daemon-user", "no-such-user-wl", "--socket", "/s"])).unwrap_err();
            assert!(e.contains("no such user"), "{e}");
            assert!(parse(&a(&[
                "--require-witnessed",
                "--autostart",
                "--journal",
                "j"
            ]))
            .is_err());
            assert!(parse(&a(&["--strict=yes"])).is_err());
        }

        #[test]
        fn python_truth_and_str() {
            assert!(!truthy(None) && !truthy(Some(&json!(0))) && !truthy(Some(&json!(""))));
            assert!(truthy(Some(&json!(true))) && truthy(Some(&json!(1))));
            assert_eq!(py_str(&json!(null)), "None");
            assert_eq!(py_str(&json!("x")), "x");
            let e = io::Error::from_raw_os_error(libc::ENOENT);
            assert!(
                py_err(&e, Some("/s")).starts_with("[Errno 2] "),
                "{}",
                py_err(&e, Some("/s"))
            );
            assert!(py_err(&e, Some("/s")).ends_with(": '/s'"));
        }
    }
}
