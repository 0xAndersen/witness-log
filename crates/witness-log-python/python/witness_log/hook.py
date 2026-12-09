"""witness-log-hook: record a coding agent's tool call from a hook.

::

    # as a Claude Code PreToolUse / PostToolUse hook (reads the event on stdin)
    witness-log-hook --autostart --journal ~/.witness-log/claude-code.jsonl

    # with a recorder that runs in its own account (a system service)
    witness-log-hook --socket /run/witness-log-recorder/hookd.sock \\
        --daemon-user witness-log-recorder --strict --require-witnessed

    # print the settings snippet for a host
    witness-log-hook install claude-code
    witness-log-hook install cursor
    witness-log-hook install codex

The hook reads one JSON event from stdin and sends it to
``witness-log-hookd`` over a Unix socket (``--socket``, default
``witness_log.hookd.default_socket_path()``), which turns it into a leaf
(the ``event`` op; see :mod:`witness_log._hook_event`). ``witness-log
hook``, the native client in the Rust CLI, takes the same flags and sends
the same request without starting Python. With ``--autostart`` and
``--journal`` the hook starts the daemon when none is listening. It exits
0 whatever happens, so an audit-trail problem never blocks the agent;
``--strict`` exits 2 instead (Claude Code then blocks the tool call and
shows the reason), for environments where an unrecorded action is worse
than a stopped one. ``--require-witnessed`` (implies ``--strict``) also
exits 2 unless the daemon reports the event covered by a witnessed
checkpoint or, explicitly, needing none: it appends the event, runs a
witnessing round and answers when the round covers it (or fails, or the
time runs out). The whole run has one deadline, ``--timeout`` (default
30 s). These gates hold against failures and against an agent that
leaves its hooks alone; one with a shell in this process's account and
PID namespace can kill it (docs/wiki/Hooks.md, "Against an agent with a
shell").

``--daemon-user USER`` accepts a daemon that runs as USER (a recorder in
another account, ``hookd --allow-client``) instead of requiring your own
uid; the socket's owner and the listening process are both checked
against USER before anything is sent. Such a recorder is a system
service, so ``--autostart`` is refused with it.

Event shapes, in the order they are tried:

* Claude Code: ``hook_event_name`` is present. ``PreToolUse`` becomes an
  intent leaf, ``PostToolUse`` a result leaf; any other event
  (``UserPromptSubmit``, ``Stop``, ``Notification``, ...) a memory leaf.
  The payload is ``{"profile": "hook.claude-code v1", "event",
  "session_id", "tool_name", "tool_input"}`` plus ``"tool_use_id"`` and
  ``"cwd"`` when present and ``"tool_response"`` for ``PostToolUse``;
  ``transcript_path`` is not recorded.
* Generic: ``{"tool": ..., "args": ..., "result": ...}``. With
  ``"result"`` present it is a result leaf, else an intent leaf; a
  ``"kind"`` field (``"intent"``/``"result"``/``"memory"``) or ``--kind``
  overrides. Payload ``{"profile": "hook.generic v1", "tool", "args"}``
  (+ ``"result"``). Hosts whose events carry ``tool_name``/``tool_input``
  (and ``tool_response``/``output``) without ``hook_event_name`` are read
  the same way.
* Anything else is recorded whole as a memory leaf under
  ``{"profile": "hook.generic v1", "event": <the object>}``, so an
  unexpected shape is still on the record.
* An event canonical JSON cannot commit to exactly (``NaN`` or
  ``Infinity``, which Python's ``json`` accepts, or nesting deeper than
  :data:`MAX_DEPTH`) is recorded as ``{"profile", "inexact": <why>,
  "event_raw": <the text read from stdin>}``, so the leaf still binds the
  exact input.

Payloads are committed as RFC 8785 canonical JSON and salted per leaf;
``log.disclose(i)`` on the journal reveals one, ``log.forget(i)`` erases
one.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from ._fs import safe_cwd
from ._hook_event import (  # noqa: F401 -- re-exported: witness_log.hook.normalize & co. are public
    MAX_DEPTH,
    PROFILE_CLAUDE,
    PROFILE_GENERIC,
    _depth,
    classify_event,
    event_leaf,
    exact_payload,
    normalize,
    raw_payload,
)
from .hookd import (  # noqa: F401 -- peer_uid is re-exported
    MAX_REQUEST_BYTES,
    ancestor_problem,
    check_private_dir,
    default_socket_path,
    fallback_socket_dir,
    journal_identity,
    peer_uid,
    resolve_uid,
    socket_path_problem,
)

#: Set in the environment of a Python hook that the native ``witness-log
#: hook`` handed an event to; the native client never hands over twice.
NATIVE_HANDOVER_ENV = "WITNESS_LOG_HOOK_HANDOVER"

#: ``--timeout``: the deadline for a whole hook run, by default. Well below
#: a host's usual hook timeout (Claude Code's is 60 s), so the hook decides
#: (exit 2 under ``--strict``), not the host killing it (a killed hook does
#: not block the tool).
DEFAULT_TIMEOUT = 30.0

#: The ``"timeout"`` the install snippet gives each Claude Code hook entry.
HOST_TIMEOUT = 60


def _check_owner(socket_path: str, daemon_uid: Optional[int] = None) -> None:
    """Refuse a socket file another user owns: whoever listens on it would
    receive every tool call's input and output. With ``daemon_uid`` (the
    recorder's account, ``--daemon-user``) that uid must own it instead."""
    if not hasattr(os, "getuid"):
        return
    st = os.stat(socket_path)
    if daemon_uid is None and st.st_uid != os.getuid():
        raise OSError(
            f"refusing {socket_path}: the socket is owned by uid {st.st_uid}, not you (uid {os.getuid()}); "
            "another user may be listening for your tool calls"
        )
    if daemon_uid is not None and st.st_uid != daemon_uid:
        raise OSError(
            f"refusing {socket_path}: the socket is owned by uid {st.st_uid}, not the recorder's uid {daemon_uid} "
            "(--daemon-user); another user may be listening for your tool calls"
        )


def request(
    socket_path: str,
    req: Dict[str, Any],
    timeout: float = 10.0,
    *,
    daemon_uid: Optional[int] = None,
    deadline: Optional[float] = None,
) -> Dict[str, Any]:
    """One request/reply on the daemon's socket. Raises ``OSError`` when
    nothing is listening, when the socket or (on Linux, macOS and the
    BSDs) the process listening on it belongs to another user than you,
    or with ``daemon_uid`` than that uid, or with ``daemon_uid`` when the
    listener's uid cannot be read (nothing is sent then), and
    ``ValueError`` on a malformed reply. ``timeout`` bounds each step;
    ``deadline`` (``time.monotonic()``) the whole exchange. A recorder that
    refuses the connection answers and closes before reading, so a failed
    send is followed by a read: the answer may be waiting."""
    _check_owner(socket_path, daemon_uid)
    want = os.getuid() if daemon_uid is None else daemon_uid

    def step(capped: bool = True) -> float:
        # Connecting and sending take at most `timeout`; waiting for the
        # reply (a witnessing round, say) may take until the deadline.
        if deadline is None:
            return timeout
        t = deadline - time.monotonic()
        if capped:
            t = min(timeout, t)
        if t <= 0:
            raise socket.timeout("timed out")  # noqa: UP041 -- an alias of TimeoutError only from 3.10
        return t

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(step())
        s.connect(socket_path)
        uid = peer_uid(s)
        if uid is None and daemon_uid is not None:
            raise OSError(
                f"refusing {socket_path}: this platform cannot tell which user the process listening on it runs as, "
                f"and --daemon-user (uid {daemon_uid}) needs to; nothing was sent"
            )
        if uid is not None and uid != want:
            if daemon_uid is None:
                raise OSError(
                    f"refusing {socket_path}: the process listening on it runs as uid {uid}, not you "
                    f"(uid {os.getuid()}); nothing was sent"
                )
            raise OSError(
                f"refusing {socket_path}: the process listening on it runs as uid {uid}, not the recorder's uid "
                f"{daemon_uid} (--daemon-user); nothing was sent"
            )
        sent: Optional[OSError] = None
        try:
            s.settimeout(step())
            s.sendall(json.dumps(req, separators=(",", ":")).encode() + b"\n")
        except OSError as e:
            sent = e
        buf = bytearray()
        try:
            while b"\n" not in buf and len(buf) <= MAX_REQUEST_BYTES:
                s.settimeout(step(capped=False))
                chunk = s.recv(1 << 16)
                if not chunk:
                    break
                buf += chunk
        except OSError:
            if sent is None:
                raise
    finally:
        s.close()
    line, newline, _rest = bytes(buf).partition(b"\n")
    if len(line) > MAX_REQUEST_BYTES:
        raise ValueError(f"reply from daemon over {MAX_REQUEST_BYTES} bytes")
    if not newline:
        if sent is not None:
            raise sent
        raise OSError("daemon closed the connection without replying")
    reply = json.loads(line)
    if not isinstance(reply, dict):
        raise ValueError("malformed reply from daemon")
    return reply


def daemon_command(
    socket_path: str,
    journal: str,
    *,
    directory: Optional[str] = None,
    submit_every: int = 0,
    min_witnesses: Optional[int] = None,
    expect_identity: Optional[str] = None,
) -> List[str]:
    """The command line that starts ``witness-log-hookd``, with every path
    made absolute: the daemon does not run in the caller's directory."""
    cmd = [
        sys.executable,
        "-m",
        "witness_log.hookd",
        "--journal",
        os.path.abspath(os.path.expanduser(journal)),
        "--socket",
        os.path.abspath(os.path.expanduser(socket_path)),
    ]
    if directory:
        # A path, or JSON text (which stays as it is).
        if not directory.lstrip().startswith(("{", "[")):
            directory = os.path.abspath(os.path.expanduser(directory))
        cmd += ["--directory", directory]
    if submit_every:
        cmd += ["--submit-every", str(submit_every)]
    if min_witnesses:
        cmd += ["--min-witnesses", str(min_witnesses)]
    if expect_identity:
        cmd += ["--expect-identity", expect_identity]
    return cmd


def daemon_log_path(socket_path: str) -> str:
    """``<socket>.log``: where an autostarted daemon's stderr goes (0600,
    next to the socket, so as private as it)."""
    return os.path.abspath(os.path.expanduser(socket_path)) + ".log"


def _open_daemon_log(path: str) -> Optional[int]:
    """An append-only descriptor on the daemon log, or None (then stderr
    is discarded): never through a symlink, never a file another user
    owns."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError:
        return None
    if hasattr(os, "getuid") and os.fstat(fd).st_uid != os.getuid():
        os.close(fd)
        return None
    return fd


def _log_tail(path: str, lines: int = 3) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            tail = [line.strip() for line in f.readlines()[-lines:] if line.strip()]
    except OSError:
        return ""
    return " | ".join(tail)


def daemon_environment(environ: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """The daemon's environment: the hook's, with ``PYTHONSAFEPATH=1`` so
    Python 3.11+ puts no directory of the caller's on ``sys.path`` (and
    without the native client's hand-over marker)."""
    env = dict(os.environ if environ is None else environ)
    env.pop(NATIVE_HANDOVER_ENV, None)
    env["PYTHONSAFEPATH"] = "1"
    return env


def ensure_daemon(
    socket_path: str,
    journal: str,
    *,
    directory: Optional[str] = None,
    submit_every: int = 0,
    min_witnesses: Optional[int] = None,
    expect_identity: Optional[str] = None,
    wait: float = 5.0,
) -> Dict[str, Any]:
    """Start ``witness-log-hookd`` detached if nothing answers on
    ``socket_path``, wait until it does, and return its status.

    Hosts run hooks from the agent's project directory, and ``python -m``
    puts the working directory first on ``sys.path``: through 0.7.2 a
    ``tempfile.py`` or ``json.py`` in a cloned repository ran inside the
    long-lived daemon that receives every later tool call. The daemon is
    started in :func:`witness_log._fs.safe_cwd` (``/`` on POSIX) with
    ``PYTHONSAFEPATH=1`` and absolute paths. Its stderr goes to
    :func:`daemon_log_path` (0600), and a daemon that does not come up is
    reported with that path and its last lines (through 0.7.2 its stderr
    was discarded and every failure read "did not come up")."""
    try:
        return request(socket_path, {"op": "status"}, timeout=1.0)
    except (OSError, ValueError):
        pass
    cmd = daemon_command(
        socket_path,
        journal,
        directory=directory,
        submit_every=submit_every,
        min_witnesses=min_witnesses,
        expect_identity=expect_identity,
    )
    log_path = daemon_log_path(socket_path)
    log_fd = _open_daemon_log(log_path)
    try:
        child = subprocess.Popen(  # noqa: S603 -- our own module
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=log_fd if log_fd is not None else subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            cwd=safe_cwd(os.path.dirname(os.path.abspath(os.path.expanduser(socket_path)))),
            env=daemon_environment(),
        )
    finally:
        if log_fd is not None:
            os.close(log_fd)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            return request(socket_path, {"op": "status"}, timeout=1.0)
        except (OSError, ValueError):
            if child.poll() is not None:
                # It exited. A daemon a parallel hook started may still be
                # coming up (ours then lost the race for the journal), so
                # wait a moment for that, not the whole deadline.
                deadline = min(deadline, time.monotonic() + 1.0)
            time.sleep(0.05)
    tail = _log_tail(log_path) if log_fd is not None else ""
    status = child.poll()
    raise OSError(
        (f"witness-log-hookd exited with status {status}" if status is not None else f"witness-log-hookd did not come up on {socket_path} within {wait:g}s")
        + (f"; its log {log_path} says: {tail}" if tail else f"; see {log_path}" if log_fd is not None else "")
    )


def record(
    socket_path: str,
    raw: str,
    kind: Optional[str] = None,
    *,
    require_witnessed: bool = False,
    daemon_uid: Optional[int] = None,
    deadline: Optional[float] = None,
) -> Dict[str, Any]:
    """Send the text a hook read from stdin to the daemon (the ``event``
    op) and return its reply, all before ``deadline``
    (``time.monotonic()``; default: :data:`DEFAULT_TIMEOUT` from now). A
    daemon older than the ``event`` op (0.7.3 and before) gets the leaf
    this package builds itself, with ``append``; it cannot witness before
    replying, so ``require_witnessed`` then raises ``RuntimeError``.
    Raises ``ValueError`` for text that is not JSON, as the daemon reports
    it."""
    if deadline is None:
        deadline = time.monotonic() + DEFAULT_TIMEOUT
    req: Dict[str, Any] = {"op": "event", "event_raw": raw, "kind": kind}
    if require_witnessed:
        req["require_witnessed"] = True
        # The daemon answers within this, from when the request arrives,
        # so the reply comes before this hook's deadline.
        req["timeout"] = max(0.5, deadline - time.monotonic() - 1.0)
    reply = request(socket_path, req, timeout=10.0, daemon_uid=daemon_uid, deadline=deadline)
    if reply.get("ok") is False and reply.get("error") == "unknown op 'event'":
        if require_witnessed:
            raise RuntimeError(
                f"the daemon on {socket_path} is older than this hook (no event op), so it cannot witness an intent "
                "before replying; restart it"
            )
        leaf, payload = event_leaf(raw, kind)
        reply = request(
            socket_path, {"op": "append", "leaf": leaf, "payload": payload}, daemon_uid=daemon_uid, deadline=deadline
        )
        if reply.get("ok"):
            reply["leaf"] = leaf
    return reply


# ---------------------------------------------------------------- install


def hook_executable() -> Tuple[str, bool]:
    """The absolute path of the ``witness-log-hook`` script of this
    installation (next to this Python, else on PATH) and whether one was
    found. A bare name fails as "command not found" in a host that does not
    have the virtual environment on its PATH, and hosts treat that as a
    non-blocking hook error: nothing is recorded and nobody notices."""
    name = "witness-log-hook.exe" if os.name == "nt" else "witness-log-hook"
    beside = os.path.join(os.path.dirname(os.path.abspath(sys.executable)), name)
    if os.path.isfile(beside):
        return beside, True
    found = shutil.which("witness-log-hook")
    return (os.path.abspath(found), True) if found else ("witness-log-hook", False)


def native_executable() -> Optional[str]:
    """The absolute path of a ``witness-log`` binary on PATH that has the
    native ``hook`` command (0.7.4+), or None. An older binary on PATH
    would fail every hook call with "unknown command", so it is asked
    (``witness-log hook --help``) before it is printed."""
    if os.name == "nt":
        return None
    found = shutil.which("witness-log")
    if not found:
        return None
    exe = os.path.abspath(found)
    try:
        r = subprocess.run(  # noqa: S603 -- a binary on the user's PATH, run once at install time
            [exe, "hook", "--help"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if r.returncode != 0 or "witness-log hook" not in r.stdout:
        return None
    return exe


def agent_writable(path: str) -> Optional[str]:
    """The first of ``path`` and the directories above it (as given, and
    resolved) that this account can change: it owns it, or its group or
    everyone may write it (a sticky directory such as ``/tmp`` excepted).
    None when there is none, and when running as root (the agent's account
    is then unknown). A hook command found there could be replaced by an
    agent running as this account (``~/.cargo/bin``, a virtual environment
    in your home)."""
    if not hasattr(os, "getuid") or os.getuid() == 0:
        return None
    me = os.getuid()
    groups = set(os.getgroups()) | {os.getgid()}
    for start in (os.path.abspath(path), os.path.realpath(path)):
        p = start
        while True:
            try:
                st = os.stat(p)
            except OSError:
                break
            sticky = stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX
            if st.st_uid == me:
                return p
            if not sticky and (st.st_mode & 0o002 or (st.st_mode & 0o020 and st.st_gid in groups)):
                return p
            parent = os.path.dirname(p)
            if parent == p:
                break
            p = parent
    return None


def _agent_writable_commands(commands: List[str], python_hook: Optional[str]) -> List[Tuple[str, str]]:
    """``(path, where)`` for each command of the snippet this account can change."""
    out = []
    for c in [*commands, *([python_hook] if python_hook else [])]:
        where = agent_writable(c)
        if where is not None:
            out.append((c, where))
    return out


def _snippet(
    host: str,
    journal: str,
    socket_path: Optional[str],
    *,
    strict: bool = False,
    directory: Optional[str] = None,
    submit_every: int = 0,
    expect_identity: Optional[str] = None,
    daemon_user: Optional[str] = None,
    require_witnessed: bool = False,
    native: bool = True,
) -> str:
    # Expand ~ before quoting: a quoted '~' reaches the hook literally, and
    # through 0.6.1 the default journal landed in ./~/.witness-log/ of
    # whatever directory the host ran the hook from.
    exe, found = hook_executable()
    native_exe = native_executable() if native else None
    if host not in ("claude-code", "cursor", "codex"):
        raise ValueError(f"unknown host {host!r}; expected claude-code, cursor or codex")
    journal = os.path.abspath(os.path.expanduser(journal))
    base = f"{shlex.quote(native_exe)} hook" if native_exe else shlex.quote(exe)
    if daemon_user:
        # A recorder in another account is a system service: no autostart,
        # no journal (it is the recorder's), no witnessing flags (its unit
        # has them).
        if not socket_path:
            raise ValueError("--daemon-user needs --socket: the recorder's socket (e.g. /run/witness-log-recorder/hookd.sock)")
        cmd = f"{base} --socket {shlex.quote(os.path.expanduser(socket_path))} --daemon-user {shlex.quote(daemon_user)}"
    else:
        cmd = f"{base} --autostart --journal {shlex.quote(journal)}"
        if socket_path:
            cmd += f" --socket {shlex.quote(os.path.expanduser(socket_path))}"
        if directory:
            cmd += f" --directory {shlex.quote(os.path.abspath(os.path.expanduser(directory)))}"
            if submit_every:
                cmd += f" --submit-every {int(submit_every)}"
        if expect_identity is None:
            try:
                expect_identity = journal_identity(journal)  # pin the identity once the journal exists
            except ValueError:
                expect_identity = None
    if expect_identity:
        # The journal is writable by the agent, and this command runs in a
        # shell on every tool call: only 64 hex characters go into it, and
        # quoted. Anything else is refused, never pasted.
        want = str(expect_identity).strip().lower()
        if len(want) != 64 or any(c not in "0123456789abcdef" for c in want):
            raise ValueError(
                f"identity must be 64 hex characters, got {str(expect_identity)[:80]!r}: "
                "the journal's header is not a witness-log identity"
            )
        cmd += f" --expect-identity {shlex.quote(want)}"
    if require_witnessed:
        cmd += " --require-witnessed"
    if strict:
        cmd += " --strict"
    if native_exe and not daemon_user and found:
        # A cold start (no daemon yet) is handed to the Python hook, which
        # starts the daemon; every later event stays native.
        cmd += f" --python-hook {shlex.quote(exe)}"
    notes = "".join(
        [
            (
                "# Native client (witness-log hook): no Python start per event; it takes the same flags and records the\n"
                "# same leaves as witness-log-hook. Pass --python to install to print the Python command instead.\n"
                if native_exe
                else "# Put witness-log 0.7.4+ (the CLI) on PATH and run install again for the native client, which does not\n"
                "# start Python on every event.\n"
                if os.name != "nt"
                else ""
            ),
            (
                "# witness-log-hook was not found next to this Python or on PATH: replace it with its absolute path.\n"
                if not found and not native_exe
                else "# witness-log-hook (Python) was not found, so a cold start cannot start the daemon: add\n"
                "# --python-hook <its absolute path>, or start witness-log-hookd yourself.\n"
                if not found and native_exe and not daemon_user
                else ""
            ),
            "" if strict or require_witnessed else (
                "# Without --strict the hook FAILS OPEN: when an event cannot be journaled the tool call still runs\n"
                "# (a warning goes to stderr). Add --strict to block the tool call instead.\n"
            ),
            "" if directory or daemon_user else (
                "# Nothing is witnessed without --directory <trusted.json> --submit-every N; only history that\n"
                "# witnesses cosigned survives an agent that can write the journal (see docs/wiki/Hooks.md).\n"
            ),
            "" if not daemon_user or require_witnessed else (
                "# The recorder runs in its own account, a system service this command never starts. Add\n"
                "# --require-witnessed so no tool runs before witnesses cosigned its intent (the recorder needs\n"
                "# --directory).\n"
            ),
            "" if expect_identity else (
                "# Add --expect-identity <the recorder's identity, which witness-log-hookd prints when it starts> so a\n"
                "# recorder with another identity is never used.\n"
                if daemon_user
                else "# Once the journal exists, run install again (or add --expect-identity <its identity>) so a\n"
                "# deleted journal is never silently replaced by a new identity.\n"
            ),
            "".join(
                f"# WARNING: {path} can be changed by this account ({where} is yours, or writable by you): an agent\n"
                "# running as you could replace this hook. For security use, install it root-owned (e.g. in\n"
                "# /usr/local/bin) and run install again.\n"
                for path, where in _agent_writable_commands(
                    [native_exe] if native_exe else [exe] if found else [],
                    exe if native_exe and found and not daemon_user else None,
                )
            ),
            "" if not (strict or require_witnessed or daemon_user) else (
                "# These settings bind only an agent that cannot change them or signal the hook process: for\n"
                "# security use, follow docs/wiki/Hooks.md, 'Against an agent with a shell' (managed settings,\n"
                "# root-owned binaries, tools in a sandbox or another account).\n"
            ),
        ]
    )
    if host == "claude-code":
        # The host's own limit: above the hook's --timeout (default 30 s),
        # so the hook decides (exit 2 under --strict) instead of being killed.
        entry = {"type": "command", "command": cmd, "timeout": HOST_TIMEOUT}
        settings = {
            "hooks": {
                "PreToolUse": [{"matcher": "", "hooks": [entry]}],
                "PostToolUse": [{"matcher": "", "hooks": [dict(entry)]}],
            }
        }
        return (
            "# Claude Code: merge into .claude/settings.json (project) or ~/.claude/settings.json (user).\n"
            "# Every tool call becomes an intent leaf (PreToolUse) and a result leaf (PostToolUse).\n"
            + notes
            + json.dumps(settings, indent=2)
            + "\n"
        )
    if host == "cursor":
        hooks = {
            "version": 1,
            "hooks": {
                "beforeShellExecution": [{"command": cmd + " --kind intent"}],
                "beforeMCPExecution": [{"command": cmd + " --kind intent"}],
                "afterFileEdit": [{"command": cmd + " --kind result"}],
            },
        }
        return (
            "# Cursor: hooks.json (project .cursor/hooks.json or ~/.cursor/hooks.json).\n"
            "# Check the event names against the Cursor hooks documentation for your version;\n"
            "# the hook reads whatever JSON the event delivers (tool_name/command fields are\n"
            "# recorded under the generic profile, unknown shapes as a memory leaf).\n"
            + notes
            + json.dumps(hooks, indent=2)
            + "\n"
        )
    return (
        "# Codex CLI: hook support and its configuration keys depend on the Codex version;\n"
        "# wire any hook that pipes a JSON event to this command:\n"
        f"#   {cmd}\n"
        "# The command accepts Claude Code's hook payload, or the generic shape\n"
        '#   {"tool": "<name>", "args": {...}}            -> intent leaf\n'
        '#   {"tool": "<name>", "args": {...}, "result": ...} -> result leaf\n'
        "# and records anything else whole as a memory leaf. For an MCP-based setup,\n"
        "# witness-log-mcp-proxy wraps the server instead and needs no hook.\n"
        + notes
    )


# ---------------------------------------------------------------------- main


def main(argv: Optional[List[str]] = None, stdin: Any = None, stdout: Any = None) -> int:
    ap = argparse.ArgumentParser(
        prog="witness-log-hook",
        description="Record a tool event from stdin into a witness-log journal via witness-log-hookd.",
    )
    ap.add_argument("--socket", help=f"daemon socket (default {default_socket_path()})")
    ap.add_argument("--journal", help="journal path; required with --autostart")
    ap.add_argument("--autostart", action="store_true", help="start witness-log-hookd if it is not running")
    ap.add_argument("--directory", help="passed to the daemon on autostart: witness directory to submit to")
    ap.add_argument("--submit-every", type=int, default=0, help="passed to the daemon on autostart")
    ap.add_argument("--min-witnesses", type=int, help="passed to the daemon on autostart (default 2)")
    ap.add_argument(
        "--expect-identity",
        metavar="HEX",
        help="record only into a journal bound to this identity public key: the daemon refuses to start under any "
        "other (or to create a new journal), and the hook refuses a running daemon with another identity",
    )
    ap.add_argument("--kind", choices=("intent", "result", "memory"), help="override the leaf kind")
    ap.add_argument("--strict", action="store_true", help="exit 2 when the event could not be recorded")
    ap.add_argument(
        "--daemon-user",
        metavar="USER",
        help="the daemon is a recorder in this account (name or uid; witness-log-hookd --allow-client): require its "
        "socket and process to be that user's instead of yours. Needs --socket; --autostart is refused",
    )
    ap.add_argument(
        "--require-witnessed",
        action="store_true",
        help="exit 2 unless the daemon reports that witnesses cosigned a checkpoint covering this event (an intent, "
        "or any event not certainly a result or memory) or that it needs none; implies --strict. Holds against "
        "failures, and against an agent only where it cannot signal this process (docs/wiki/Hooks.md)",
    )
    ap.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"the deadline for the whole run (default {DEFAULT_TIMEOUT:g}); keep it below the host's hook timeout, "
        "so this hook decides (exit 2 under --strict) rather than the host killing it",
    )
    # The native client's (witness-log hook): where its Python hand-over
    # target is. Accepted here so either command takes the same line.
    ap.add_argument("--python-hook", help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd")
    inst = sub.add_parser("install", help="print the hook configuration for a host (does not write it)")
    inst.add_argument("host", choices=("claude-code", "cursor", "codex"))
    inst.add_argument("--journal", default="~/.witness-log/hooks.jsonl", dest="install_journal")
    inst.add_argument("--socket", dest="install_socket")
    inst.add_argument("--strict", action="store_true", dest="install_strict", help="block tool calls that cannot be journaled")
    inst.add_argument("--directory", dest="install_directory", help="witness directory to submit to")
    inst.add_argument("--submit-every", type=int, default=1, dest="install_submit_every", help="with --directory (default 1)")
    inst.add_argument("--expect-identity", dest="install_identity", help="default: the existing journal's identity")
    inst.add_argument(
        "--daemon-user",
        dest="install_daemon_user",
        metavar="USER",
        help="the recorder runs in this account (needs --socket); see docs/wiki/Hooks.md",
    )
    inst.add_argument(
        "--require-witnessed",
        action="store_true",
        dest="install_require_witnessed",
        help="no tool runs before witnesses cosigned its intent",
    )
    inst.add_argument(
        "--python",
        action="store_true",
        dest="install_python",
        help="print the Python witness-log-hook command even when the native witness-log is on PATH",
    )
    a = ap.parse_args(argv)
    out = stdout if stdout is not None else sys.stdout
    if a.cmd == "install":
        try:
            text = _snippet(
                a.host,
                a.install_journal,
                a.install_socket,
                strict=a.install_strict,
                directory=a.install_directory,
                submit_every=a.install_submit_every,
                expect_identity=a.install_identity,
                daemon_user=a.install_daemon_user,
                require_witnessed=a.install_require_witnessed,
                native=not a.install_python,
            )
        except ValueError as e:
            inst.error(str(e))
        out.write(text)
        return 0
    if a.autostart and not a.journal:
        ap.error("--autostart needs --journal")
    daemon_uid: Optional[int] = None
    if a.daemon_user is not None:
        if a.autostart:
            ap.error(
                "--autostart cannot be used with --daemon-user: a recorder in another account is a system service "
                "(see docs/wiki/Hooks.md, 'Recorder in a separate account')"
            )
        if not a.socket:
            ap.error("--daemon-user needs --socket: the recorder's socket (e.g. /run/witness-log-recorder/hookd.sock)")
        try:
            daemon_uid = resolve_uid(a.daemon_user)
        except ValueError as e:
            ap.error(f"--daemon-user: {e}")
    if a.require_witnessed and a.autostart and not a.directory:
        ap.error("--require-witnessed needs a daemon that witnesses: add --directory <trusted.json>")
    if not 0 < a.timeout <= 3600:
        ap.error("argument --timeout: must be more than 0 and at most 3600 seconds")
    deadline = time.monotonic() + a.timeout
    strict = a.strict or a.require_witnessed
    socket_path = a.socket or default_socket_path()
    src = stdin if stdin is not None else sys.stdin
    try:
        raw = src.read()
        problem = socket_path_problem(socket_path)
        if problem:
            raise OSError(problem)
        check_socket_dir(socket_path)
        if daemon_uid is not None:
            problem = ancestor_problem(socket_path, daemon_uid)
            if problem:
                raise OSError(f"refusing {socket_path}: {problem}")
        status = None
        if a.autostart:
            status = ensure_daemon(
                socket_path,
                a.journal,
                directory=a.directory,
                submit_every=a.submit_every,
                min_witnesses=a.min_witnesses,
                expect_identity=a.expect_identity,
                wait=max(0.1, min(5.0, deadline - time.monotonic() - 1.0)),
            )
        if a.expect_identity:
            status = status or request(socket_path, {"op": "status"}, daemon_uid=daemon_uid, deadline=deadline)
            want = a.expect_identity.strip().lower()
            if str(status.get("identity", "")).lower() != want:
                raise OSError(
                    f"the daemon on {socket_path} records under identity {status.get('identity')}, not the expected "
                    f"{want}; nothing was sent"
                )
        reply = record(
            socket_path, raw, a.kind, require_witnessed=a.require_witnessed, daemon_uid=daemon_uid, deadline=deadline
        )
        if not reply.get("ok"):
            raise RuntimeError(str(reply.get("error", "daemon refused the append")))
    except (OSError, ValueError, RuntimeError) as e:
        # Every time, --strict or not: exit 0 keeps the agent running, and
        # this line is then the only sign that its audit trail has a gap.
        sys.stderr.write(f"witness-log-hook: WARNING: this event was not recorded in the audit trail: {e}\n")
        return 2 if strict else 0
    # Fail closed: let it through only when witnesses covered the leaf or
    # the daemon says, explicitly, that it needs none (it is certainly a
    # result or memory event).
    if a.require_witnessed and reply.get("covered") is not True and reply.get("needs_witness") is not False:
        sys.stderr.write(
            f"witness-log-hook: BLOCKED: {reply.get('leaf')} {reply.get('index')} is recorded, but witnesses have not "
            f"cosigned it, so the tool must not run: {reply.get('witness_error') or 'not witnessed'}\n"
        )
        return 2
    return 0


def check_socket_dir(socket_path: str) -> None:
    """Refuse the per-user fallback directory (``<tmpdir>/witness-log-<uid>``,
    used when ``$XDG_RUNTIME_DIR`` is unset) when it exists but is not
    this user's private directory. Another local user can create it
    before the daemon does; every hook would then fail to connect, or the
    daemon to start, and the reason never reached the user. The directory
    not existing yet is fine: the daemon creates it."""
    parent = os.path.dirname(os.path.abspath(socket_path))
    if parent != os.path.abspath(fallback_socket_dir()) or not os.path.lexists(parent):
        return
    try:
        check_private_dir(parent)
    except OSError as e:
        raise OSError(f"{e}. Until then no hook event is recorded (set XDG_RUNTIME_DIR, or pass --socket)") from e


if __name__ == "__main__":
    sys.exit(main())
