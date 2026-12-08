"""witness-log-hook: record a coding agent's tool call from a hook.

::

    # as a Claude Code PreToolUse / PostToolUse hook (reads the event on stdin)
    witness-log-hook --autostart --journal ~/.witness-log/claude-code.jsonl

    # print the settings snippet for a host
    witness-log-hook install claude-code
    witness-log-hook install cursor
    witness-log-hook install codex

The hook reads one JSON event from stdin, turns it into a leaf and sends
it to ``witness-log-hookd`` over a Unix socket (``--socket``, default
``witness_log.hookd.default_socket_path()``). With ``--autostart`` and
``--journal`` it starts the daemon when none is listening. It exits 0
whatever happens, so an audit-trail problem never blocks the agent;
``--strict`` exits 2 instead (Claude Code then blocks the tool call and
shows the reason), for environments where an unrecorded action is worse
than a stopped one.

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
import struct
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from . import canonical_json
from ._fs import safe_cwd
from .hookd import check_private_dir, default_socket_path, fallback_socket_dir, journal_identity, socket_path_problem

PROFILE_CLAUDE = "hook.claude-code v1"
PROFILE_GENERIC = "hook.generic v1"


def normalize(event: Any, kind: Optional[str] = None) -> Tuple[str, Dict[str, Any]]:
    """``(leaf_kind, payload)`` for a hook event. See the module docstring
    for the shapes."""
    if isinstance(event, dict) and isinstance(event.get("hook_event_name"), str):
        name = event["hook_event_name"]
        payload: Dict[str, Any] = {"profile": PROFILE_CLAUDE, "event": name}
        for k in ("session_id", "tool_name", "tool_input", "tool_use_id", "cwd"):
            if k in event:
                payload[k] = event[k]
        if name == "PreToolUse":
            leaf = "intent"
        elif name == "PostToolUse":
            leaf = "result"
            if "tool_response" in event:
                payload["tool_response"] = event["tool_response"]
        else:
            leaf = "memory"
            for k, v in event.items():
                if k not in payload and k != "transcript_path":
                    payload[k] = v
        return kind or leaf, payload
    if isinstance(event, dict) and ("tool" in event or "tool_name" in event):
        tool = event.get("tool", event.get("tool_name"))
        args = event.get("args", event.get("arguments", event.get("tool_input")))
        payload = {"profile": PROFILE_GENERIC, "tool": tool, "args": args}
        leaf = "intent"
        for k in ("result", "tool_response", "output"):
            if k in event:
                payload["result"] = event[k]
                leaf = "result"
                break
        if isinstance(event.get("kind"), str) and event["kind"] in ("intent", "result", "memory"):
            leaf = event["kind"]
        return kind or leaf, payload
    return kind or "memory", {"profile": PROFILE_GENERIC, "event": event}


#: Deeper payloads are not sent to the daemon as structure (``json`` recurses
#: once per level on both ends); the raw event text is committed instead.
MAX_DEPTH = 400


def raw_payload(raw: str, reason: str, profile: str = PROFILE_GENERIC) -> Dict[str, Any]:
    """The payload for an event whose structure cannot be committed
    exactly: ``{"profile", "inexact": <why>, "event_raw": <the text read
    from stdin>}``. A string is encoded exactly, so the leaf binds the
    exact input."""
    return {"profile": profile, "inexact": reason, "event_raw": raw}


def exact_payload(payload: Dict[str, Any], raw: str) -> Dict[str, Any]:
    """``payload`` when canonical JSON commits to it exactly, else
    :func:`raw_payload`. Python's ``json`` accepts ``NaN`` and
    ``Infinity``, which canonical JSON can only write as strings (then
    indistinguishable from the strings ``"nan"``, ``"inf"``), and very
    deep nesting cannot travel to the daemon; the hook never fails the host
    over either, so it records the raw text instead."""
    if _depth(payload) > MAX_DEPTH:
        return raw_payload(raw, f"nested more than {MAX_DEPTH} levels deep", payload.get("profile", PROFILE_GENERIC))
    try:
        canonical_json(payload, strict=True)
    except (ValueError, TypeError) as e:
        return raw_payload(raw, str(e), payload.get("profile", PROFILE_GENERIC))
    return payload


def _depth(value: Any) -> int:
    """How deeply ``value``'s lists and objects nest (iteratively)."""
    deepest, todo = 0, [(value, 1)]
    while todo:
        v, d = todo.pop()
        if isinstance(v, (dict, list)):
            deepest = max(deepest, d)
            todo.extend((x, d + 1) for x in (v.values() if isinstance(v, dict) else v))
    return deepest


def peer_uid(s: socket.socket) -> Optional[int]:
    """The uid of the process at the other end of a connected Unix
    socket (Linux ``SO_PEERCRED``), or None where it is not available."""
    if not hasattr(socket, "SO_PEERCRED"):
        return None
    _pid, uid, _gid = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return uid


def _check_owner(socket_path: str) -> None:
    """Refuse a socket file another user owns: whoever listens on it would
    receive every tool call's input and output."""
    if not hasattr(os, "getuid"):
        return
    st = os.stat(socket_path)
    if st.st_uid != os.getuid():
        raise OSError(
            f"refusing {socket_path}: the socket is owned by uid {st.st_uid}, not you (uid {os.getuid()}); "
            "another user may be listening for your tool calls"
        )


def request(socket_path: str, req: Dict[str, Any], timeout: float = 10.0) -> Dict[str, Any]:
    """One request/reply on the daemon's socket. Raises ``OSError`` when
    nothing is listening, when the socket or (on Linux) the process
    listening on it belongs to another user (nothing is sent then), and
    ``ValueError`` on a malformed reply."""
    _check_owner(socket_path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect(socket_path)
        uid = peer_uid(s)
        if uid is not None and uid != os.getuid():
            raise OSError(
                f"refusing {socket_path}: the process listening on it runs as uid {uid}, not you "
                f"(uid {os.getuid()}); nothing was sent"
            )
        s.sendall(json.dumps(req, separators=(",", ":")).encode() + b"\n")
        f = s.makefile("rb")
        line = f.readline()
    finally:
        s.close()
    if not line:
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
    Python 3.11+ puts no directory of the caller's on ``sys.path``."""
    env = dict(os.environ if environ is None else environ)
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


def _snippet(
    host: str,
    journal: str,
    socket_path: Optional[str],
    *,
    strict: bool = False,
    directory: Optional[str] = None,
    submit_every: int = 0,
    expect_identity: Optional[str] = None,
) -> str:
    # Expand ~ before quoting: a quoted '~' reaches the hook literally, and
    # through 0.6.1 the default journal landed in ./~/.witness-log/ of
    # whatever directory the host ran the hook from.
    exe, found = hook_executable()
    journal = os.path.abspath(os.path.expanduser(journal))
    cmd = f"{shlex.quote(exe)} --autostart --journal {shlex.quote(journal)}"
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
    if strict:
        cmd += " --strict"
    notes = "".join(
        [
            "" if found else "# witness-log-hook was not found next to this Python or on PATH: replace it with its absolute path.\n",
            "" if strict else (
                "# Without --strict the hook FAILS OPEN: when an event cannot be journaled the tool call still runs\n"
                "# (a warning goes to stderr). Add --strict to block the tool call instead.\n"
            ),
            "" if directory else (
                "# Nothing is witnessed without --directory <trusted.json> --submit-every N; only history that\n"
                "# witnesses cosigned survives an agent that can write the journal (see docs/wiki/Hooks.md).\n"
            ),
            "" if expect_identity else (
                "# Once the journal exists, run install again (or add --expect-identity <its identity>) so a\n"
                "# deleted journal is never silently replaced by a new identity.\n"
            ),
        ]
    )
    if host == "claude-code":
        settings = {
            "hooks": {
                "PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": cmd}]}],
                "PostToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": cmd}]}],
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
    if host == "codex":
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
    raise ValueError(f"unknown host {host!r}; expected claude-code, cursor or codex")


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
    sub = ap.add_subparsers(dest="cmd")
    inst = sub.add_parser("install", help="print the hook configuration for a host (does not write it)")
    inst.add_argument("host", choices=("claude-code", "cursor", "codex"))
    inst.add_argument("--journal", default="~/.witness-log/hooks.jsonl", dest="install_journal")
    inst.add_argument("--socket", dest="install_socket")
    inst.add_argument("--strict", action="store_true", dest="install_strict", help="block tool calls that cannot be journaled")
    inst.add_argument("--directory", dest="install_directory", help="witness directory to submit to")
    inst.add_argument("--submit-every", type=int, default=1, dest="install_submit_every", help="with --directory (default 1)")
    inst.add_argument("--expect-identity", dest="install_identity", help="default: the existing journal's identity")
    a = ap.parse_args(argv)
    out = stdout if stdout is not None else sys.stdout
    if a.cmd == "install":
        out.write(
            _snippet(
                a.host,
                a.install_journal,
                a.install_socket,
                strict=a.install_strict,
                directory=a.install_directory,
                submit_every=a.install_submit_every,
                expect_identity=a.install_identity,
            )
        )
        return 0
    if a.autostart and not a.journal:
        ap.error("--autostart needs --journal")
    socket_path = a.socket or default_socket_path()
    src = stdin if stdin is not None else sys.stdin
    try:
        raw = src.read()
        try:
            event = json.loads(raw) if raw.strip() else {}
        except RecursionError:
            leaf, payload = a.kind or "memory", raw_payload(raw, "nested too deeply to parse")
        else:
            leaf, payload = normalize(event, a.kind)
            payload = exact_payload(payload, raw)
        problem = socket_path_problem(socket_path)
        if problem:
            raise OSError(problem)
        check_socket_dir(socket_path)
        status = None
        if a.autostart:
            status = ensure_daemon(
                socket_path,
                a.journal,
                directory=a.directory,
                submit_every=a.submit_every,
                min_witnesses=a.min_witnesses,
                expect_identity=a.expect_identity,
            )
        if a.expect_identity:
            status = status or request(socket_path, {"op": "status"})
            want = a.expect_identity.strip().lower()
            if str(status.get("identity", "")).lower() != want:
                raise OSError(
                    f"the daemon on {socket_path} records under identity {status.get('identity')}, not the expected "
                    f"{want}; nothing was sent"
                )
        reply = request(socket_path, {"op": "append", "leaf": leaf, "payload": payload})
        if not reply.get("ok"):
            raise RuntimeError(str(reply.get("error", "daemon refused the append")))
    except (OSError, ValueError, RuntimeError) as e:
        # Every time, --strict or not: exit 0 keeps the agent running, and
        # this line is then the only sign that its audit trail has a gap.
        sys.stderr.write(f"witness-log-hook: WARNING: this event was not recorded in the audit trail: {e}\n")
        return 2 if a.strict else 0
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
