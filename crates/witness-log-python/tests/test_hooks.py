"""witness-log-hook + witness-log-hookd: event normalization, a daemon and
client round trip over a temp Unix socket, autostart, and the printed
install snippets. Unix sockets only, so skipped on Windows."""

from __future__ import annotations

import io
import json
import os
import pathlib
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time

import pytest
import witness_log as wl
from witness_log import hook, hookd

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Unix sockets only")


@pytest.fixture
def daemon(tmp_path):
    sock = str(tmp_path / "s.sock")
    d = hookd.Hookd(str(tmp_path / "hooks.jsonl"), sock)
    d.bind()
    t = threading.Thread(target=d.serve_forever, daemon=True)
    t.start()
    yield d
    d.shutdown()
    t.join(5)


# --- normalization ------------------------------------------------------------


def test_normalize_claude_code_shapes():
    pre = {
        "session_id": "abc",
        "transcript_path": "/home/u/.claude/t.jsonl",
        "cwd": "/repo",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
        "tool_use_id": "toolu_1",
    }
    leaf, payload = hook.normalize(pre)
    assert leaf == "intent"
    assert payload == {
        "profile": "hook.claude-code v1",
        "event": "PreToolUse",
        "session_id": "abc",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
        "tool_use_id": "toolu_1",
        "cwd": "/repo",
    }
    post = {**pre, "hook_event_name": "PostToolUse", "tool_response": {"stdout": "a\n"}}
    leaf, payload = hook.normalize(post)
    assert leaf == "result" and payload["tool_response"] == {"stdout": "a\n"} and "transcript_path" not in payload
    leaf, payload = hook.normalize({"hook_event_name": "Stop", "session_id": "abc", "stop_hook_active": False})
    assert leaf == "memory" and payload["stop_hook_active"] is False


def test_normalize_generic_and_unknown_shapes():
    assert hook.normalize({"tool": "search", "args": {"q": 1}}) == (
        "intent",
        {"profile": "hook.generic v1", "tool": "search", "args": {"q": 1}},
    )
    leaf, p = hook.normalize({"tool": "search", "args": {"q": 1}, "result": [1]})
    assert leaf == "result" and p["result"] == [1]
    leaf, p = hook.normalize({"tool_name": "edit", "tool_input": {"f": "a.py"}, "tool_response": "ok"})
    assert leaf == "result" and p["tool"] == "edit" and p["args"] == {"f": "a.py"} and p["result"] == "ok"
    assert hook.normalize({"tool": "x", "kind": "memory"})[0] == "memory"
    assert hook.normalize({"tool": "x"}, "result")[0] == "result"  # --kind wins
    assert hook.normalize({"something": "else"}) == ("memory", {"profile": "hook.generic v1", "event": {"something": "else"}})
    assert hook.normalize("text")[0] == "memory"


# --- daemon + client round trip ----------------------------------------------


def test_round_trip_over_socket(daemon, tmp_path):
    ev = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Bash", "tool_input": {"command": "ls"}}
    assert hook.main(["--socket", daemon.socket_path], stdin=io.StringIO(json.dumps(ev))) == 0
    ev2 = {**ev, "hook_event_name": "PostToolUse", "tool_response": {"stdout": ""}}
    assert hook.main(["--socket", daemon.socket_path], stdin=io.StringIO(json.dumps(ev2))) == 0
    st = hook.request(daemon.socket_path, {"op": "status"})
    assert st["ok"] and st["leaf_count"] == 2 and st["witnessed"] is False
    ex = hook.request(daemon.socket_path, {"op": "export"})
    assert ex["ok"] and pathlib.Path(ex["path"]).exists() and ex["bytes"] > 0
    dossier = json.loads(pathlib.Path(ex["path"]).read_text())
    assert [l["leaf_type"] for l in dossier["leaves"]] == [1, 2]
    assert json.loads(wl.verify_dossier_json(json.dumps(dossier), 0.66, st["identity"]))["verdict"] == "unanchored"
    # The payload the daemon committed is the normalized event as JCS.
    _, payload = hook.normalize(ev)
    d = daemon.log.disclose(0)
    assert wl.verify_disclosure(dossier["leaves"][0], wl.canonical_json(payload), d["salt"])
    # Bad requests are answered, not fatal.
    assert hook.request(daemon.socket_path, {"op": "append", "leaf": "bogus", "payload": 1})["ok"] is False
    assert hook.request(daemon.socket_path, {"op": "nope"})["ok"] is False
    assert hook.request(daemon.socket_path, {"op": "submit"})["ok"] is False  # no --directory
    if os.name == "posix":
        assert oct(os.stat(daemon.socket_path).st_mode & 0o777) == "0o600"


def _committed(daemon, i, payload):
    leaf = json.loads(daemon.log.leaf_json(i))
    return wl.verify_disclosure(leaf, wl.canonical_json(payload, strict=True), daemon.log.disclose(i)["salt"])


def test_events_canonical_json_cannot_hold_exactly_are_committed_as_raw_text(daemon):
    """NaN (which Python's json accepts) used to become the string "nan" and
    nesting below 200 levels "<too deep>": the leaf did not commit to the
    event. Now such an event is recorded as its raw text; ordinary events
    are unchanged."""
    events = [
        '{"tool": "t", "args": {"x": NaN}}',
        '{"tool": "t", "args": {"x": "nan"}}',
        '{"tool": "t", "args": ' + "[" * 450 + "1" + "]" * 450 + "}",
        '{"tool": "t", "args": ' + "[" * 450 + "2" + "]" * 450 + "}",
        '{"tool": "t", "args": ' + "[" * 100_000 + "]" * 100_000 + "}",  # too deep for json.loads
    ]
    for raw in events:
        assert hook.main(["--socket", daemon.socket_path, "--strict"], stdin=io.StringIO(raw)) == 0
    assert daemon.log.tree_size() == len(events)
    nan = {"profile": hook.PROFILE_GENERIC, "inexact": "nan has no JSON (RFC 8785) form", "event_raw": events[0]}
    assert _committed(daemon, 0, nan)
    assert _committed(daemon, 1, {"profile": hook.PROFILE_GENERIC, "tool": "t", "args": {"x": "nan"}})
    for i in (2, 3):
        assert _committed(daemon, i, hook.raw_payload(events[i], "nested more than 400 levels deep"))
    assert _committed(daemon, 4, hook.raw_payload(events[4], "nested too deeply to parse"))
    # The daemon itself refuses what has no exact form, rather than guess.
    r = hook.request(daemon.socket_path, {"op": "append", "leaf": "intent", "payload": {"x": float("nan")}})
    assert r["ok"] is False and "exact canonical JSON" in r["error"]


def test_parallel_hooks_all_land(daemon):
    def one(i):
        ev = {"tool": "t", "args": {"i": i}}
        assert hook.main(["--socket", daemon.socket_path], stdin=io.StringIO(json.dumps(ev))) == 0

    ts = [threading.Thread(target=one, args=(i,)) for i in range(20)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    assert hook.request(daemon.socket_path, {"op": "status"})["leaf_count"] == 20


def test_missing_daemon_is_not_fatal_unless_strict(tmp_path, capsys):
    sock = str(tmp_path / "none.sock")
    assert hook.main(["--socket", sock], stdin=io.StringIO('{"tool": "x"}')) == 0
    assert "not recorded" in capsys.readouterr().err
    assert hook.main(["--socket", sock, "--strict"], stdin=io.StringIO('{"tool": "x"}')) == 2
    assert hook.main(["--socket", sock], stdin=io.StringIO("not json")) == 0  # malformed stdin: also exit 0


def test_autostart_spawns_the_daemon_and_second_daemon_is_refused(tmp_path):
    sock = str(tmp_path / "auto.sock")
    journal = str(tmp_path / "auto.jsonl")
    try:
        r = subprocess.run(
            [sys.executable, "-m", "witness_log.hook", "--autostart", "--journal", journal, "--socket", sock],
            input='{"tool": "a", "args": 1}',
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert r.returncode == 0 and r.stderr == "", r.stderr
        st = hook.request(sock, {"op": "status"})
        assert st["leaf_count"] == 1 and st["journal"] == journal
        # The same socket again: no second daemon, same journal.
        r = subprocess.run(
            [sys.executable, "-m", "witness_log.hook", "--autostart", "--journal", journal, "--socket", sock],
            input='{"tool": "b", "args": 2, "result": 3}',
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert r.returncode == 0
        assert hook.request(sock, {"op": "status"})["leaf_count"] == 2
        # A daemon asked to bind a live socket refuses.
        with pytest.raises(OSError, match="already listening"):
            hookd.Hookd(str(tmp_path / "other.jsonl"), sock).bind()
    finally:
        try:
            hook.request(sock, {"op": "shutdown"})
        except OSError:
            pass
    for _ in range(100):
        if not os.path.exists(sock):
            break
        time.sleep(0.05)
    assert not os.path.exists(sock)
    # The journal is released: it can be opened again and holds both leaves.
    log = wl.open(journal)
    assert log.tree_size() == 2


_PLANTED = "import pathlib\npathlib.Path({marker!r}).write_text('ran')\nraise SystemExit('planted module')\n"


def test_autostart_does_not_run_code_from_the_working_directory(tmp_path):
    """Hosts run the hook from the agent's project directory. Through 0.7.2
    the daemon was started there with `python -m`, which puts the working
    directory first on sys.path: a cloned repository's tempfile.py or
    json.py ran inside the daemon that receives every later tool call."""
    project = tmp_path / "project"
    project.mkdir()
    marker = tmp_path / "planted-code-ran"
    for name in ("tempfile.py", "json.py", "socket.py"):
        (project / name).write_text(_PLANTED.format(marker=str(marker)))
    sock = str(project / "p.sock")  # the hook's relative --socket, resolved in its cwd
    # The hook process itself is the console script (sys.path[0] is its own
    # directory, never the cwd); -I gives a `python -c` the same sys.path.
    main = "import sys; from witness_log.hook import main; sys.exit(main(sys.argv[1:]))"
    try:
        r = subprocess.run(
            [sys.executable, "-I", "-c", main, "--autostart", "--strict", "--journal", "rel.jsonl", "--socket", "p.sock"],
            cwd=str(project),
            input='{"tool": "a", "args": 1}',
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, "PYTHONSAFEPATH": ""},
        )
        assert not marker.exists(), "code planted in the working directory ran in the daemon"
        assert r.returncode == 0, r.stderr
        st = hook.request(sock, {"op": "status"})
        # Relative paths were resolved against the hook's directory before
        # the daemon left it.
        assert st["leaf_count"] == 1 and st["journal"] == str(project / "rel.jsonl")
    finally:
        try:
            hook.request(sock, {"op": "shutdown"})
        except OSError:
            pass
    assert not marker.exists()


def test_a_socket_path_too_long_is_reported_at_once(tmp_path, capsys):
    """Through 0.7.2 an AF_UNIX path over the OS limit surfaced only as "did
    not come up within 5s", and each try resumed the journal (one more key
    binding per hook call)."""
    journal = str(tmp_path / "j.jsonl")
    wl.open(journal).close()
    lines = len(open(journal).readlines())
    sock = str(tmp_path / ("d" * 120) / "s.sock")
    t0 = time.monotonic()
    assert hook.main(["--autostart", "--journal", journal, "--socket", sock], stdin=io.StringIO('{"tool": "x"}')) == 0
    assert time.monotonic() - t0 < 2.0
    assert "too long for a Unix socket" in capsys.readouterr().err
    with pytest.raises(OSError, match="too long"):
        hookd.Hookd(journal, sock)
    assert len(open(journal).readlines()) == lines  # never resumed


def test_a_daemon_that_cannot_start_says_why(tmp_path, capsys):
    """The daemon's stderr goes to <socket>.log (0600) and the hook quotes it."""
    journal = str(tmp_path / "j.jsonl")
    wl.open(journal).close()
    lines = len(open(journal).readlines())
    sock = str(tmp_path / "s.sock")
    argv = ["--autostart", "--journal", journal, "--socket", sock, "--expect-identity", "ab" * 32, "--strict"]
    t0 = time.monotonic()
    assert hook.main(argv, stdin=io.StringIO('{"tool": "x"}')) == 2
    err = capsys.readouterr().err
    assert time.monotonic() - t0 < 4.0
    assert "exited with status 2" in err and sock + ".log" in err and "not the expected" in err, err
    assert oct(os.stat(sock + ".log").st_mode & 0o777) == "0o600"
    assert len(open(journal).readlines()) == lines


def test_expect_identity_never_records_under_another_identity(tmp_path, capsys):
    """Delete-everything: the agent removes the journal and its state, and
    autostart used to create a new identity that open-enrollment witnesses
    then cosigned. With --expect-identity nothing is created or recorded."""
    journal = str(tmp_path / "j.jsonl")
    log = wl.open(journal)
    ident = log.identity_pubkey_hex()
    log.close()
    # The daemon refuses another identity, and creating a journal in place of a deleted one.
    with pytest.raises(OSError, match="not the expected"):
        hookd.Hookd(journal, str(tmp_path / "a.sock"), expect_identity="cd" * 32)
    with pytest.raises(OSError, match="refusing to create"):
        hookd.Hookd(str(tmp_path / "gone.jsonl"), str(tmp_path / "a.sock"), expect_identity=ident)
    assert not (tmp_path / "gone.jsonl").exists()
    with pytest.raises(ValueError, match="64 hex"):
        hookd.Hookd(journal, str(tmp_path / "a.sock"), expect_identity="xyz")
    # The right identity runs; the hook checks the running daemon's identity too.
    sock = str(tmp_path / "s.sock")
    try:
        assert hook.main(["--autostart", "--journal", journal, "--socket", sock, "--expect-identity", ident.upper()],
                         stdin=io.StringIO('{"tool": "x"}')) == 0
        assert hook.request(sock, {"op": "status"})["leaf_count"] == 1
        assert hook.main(["--socket", sock, "--expect-identity", "cd" * 32, "--strict"], stdin=io.StringIO('{"tool": "y"}')) == 2
        assert "records under identity" in capsys.readouterr().err
        assert hook.request(sock, {"op": "status"})["leaf_count"] == 1
    finally:
        hook.request(sock, {"op": "shutdown"})
    # install pins the existing journal's identity, with the script's absolute path.
    out = io.StringIO()
    hook.main(["install", "claude-code", "--journal", journal, "--strict", "--directory", "t.json"], stdout=out)
    body = "\n".join(line for line in out.getvalue().splitlines() if not line.startswith("#"))
    command = json.loads(body)["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    args = shlex.split(command)
    assert os.path.isabs(args[0]) and args[0].endswith("witness-log-hook")
    assert args[args.index("--expect-identity") + 1] == ident and "--strict" in args
    assert args[args.index("--submit-every") + 1] == "1" and os.path.isabs(args[args.index("--directory") + 1])
    assert "FAILS OPEN" in out.getvalue() or "--strict" in command


def test_submit_is_ok_only_when_enough_witnesses_cosigned(tmp_path):
    """Through 0.7.2 the submit op said ok:true although every witness
    refused (422: the history contradicts what it cosigned)."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Refuse(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(422)
            self.end_headers()
            self.wfile.write(b"inconsistent with what I cosigned")

        def log_message(self, *a):
            pass

    servers = [ThreadingHTTPServer(("127.0.0.1", 0), Refuse) for _ in range(2)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        entries = [
            json.loads(wl.witness_entry_independent(f"w{i}.test/w", f"Org {i}", f"http://127.0.0.1:{s.server_address[1]}", f"{i + 1:02x}" * 32))
            for i, s in enumerate(servers)
        ]
        directory = tmp_path / "dir.json"
        directory.write_text(json.dumps({"witnesses": entries}))
        d = hookd.Hookd(str(tmp_path / "j.jsonl"), str(tmp_path / "s.sock"), directory=str(directory))
        try:
            d.log.append_intent(b"x")
            r = d.handle({"op": "submit"})
        finally:
            d.close()
        assert r["ok"] is False and len(r["refused"]) == 2 and "422" in r["error"], r
        assert r["cosignatures"] == 0 and r["min_witnesses"] == 2
    finally:
        for s in servers:
            s.shutdown()


def test_daemon_command_and_environment():
    cmd = hook.daemon_command("s.sock", "~/j.jsonl", directory="d.json", submit_every=3)
    assert cmd[:3] == [sys.executable, "-m", "witness_log.hookd"]
    assert all(os.path.isabs(cmd[i]) for i in (4, 6, 8)) and "~" not in cmd[4]
    assert hook.daemon_command("s", "j", directory='{"witnesses": []}')[-1] == '{"witnesses": []}'
    assert hook.daemon_environment({"A": "1"}) == {"A": "1", "PYTHONSAFEPATH": "1"}


def test_stale_socket_file_is_replaced(tmp_path):
    sock = tmp_path / "stale.sock"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(sock))
    s.close()  # a file nobody listens on
    d = hookd.Hookd(str(tmp_path / "j.jsonl"), str(sock))
    d.bind()
    d.close()
    assert not sock.exists()


# --- where the socket lives and who it talks to (security sweep F8) ---------------
#
# Through 0.6.0, without XDG_RUNTIME_DIR the socket was
# <tmp>/witness-log-hookd-<uid>.sock, a name in a shared directory, and the
# hook connected to whatever listened there and sent tool_input and
# tool_response in plaintext: another local user could bind it first.


def _fallback(monkeypatch, tmp_path):
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    return hookd.default_socket_path()


def test_without_xdg_runtime_dir_the_socket_is_in_a_private_directory(tmp_path, monkeypatch):
    path = _fallback(monkeypatch, tmp_path)
    assert path == str(tmp_path / f"witness-log-{os.getuid()}" / "hookd.sock")
    assert not os.path.exists(os.path.dirname(path))  # computing the default creates nothing
    d = hookd.Hookd(str(tmp_path / "j.jsonl"))
    d.bind()
    t = threading.Thread(target=d.serve_forever, daemon=True)
    t.start()
    try:
        st = os.lstat(os.path.dirname(path))
        assert st.st_uid == os.getuid() and oct(st.st_mode & 0o777) == "0o700"
        assert oct(os.stat(path).st_mode & 0o777) == "0o600"
        assert hook.main([], stdin=io.StringIO('{"tool": "x"}')) == 0  # the hook finds it by default
        assert hook.request(path, {"op": "status"})["leaf_count"] == 1
    finally:
        d.shutdown()
        t.join(5)


@pytest.mark.parametrize("planted", ["group/other mode", "symlink", "file"])
def test_the_daemon_refuses_a_fallback_directory_someone_else_could_use(tmp_path, monkeypatch, planted):
    path = _fallback(monkeypatch, tmp_path)
    where = os.path.dirname(path)
    if planted == "group/other mode":
        os.mkdir(where)
        os.chmod(where, 0o755)
    elif planted == "symlink":
        os.mkdir(tmp_path / "elsewhere", 0o700)
        os.symlink(tmp_path / "elsewhere", where)
    else:
        open(where, "w").close()
    d = hookd.Hookd(str(tmp_path / "j.jsonl"))
    try:
        with pytest.raises(OSError, match="must be 0700|not a directory"):
            d.bind()
    finally:
        d.close()
    assert not (tmp_path / "elsewhere" / "hookd.sock").exists()


def test_a_directory_owned_by_another_user_is_refused(tmp_path, monkeypatch):
    where = tmp_path / "witness-log-x"
    os.mkdir(where, 0o700)
    real = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: real + 1)  # the directory is now someone else's
    with pytest.raises(OSError, match="owned by uid"):
        hookd.private_dir(str(where))


def test_a_hijacked_fallback_directory_warns_on_every_event(tmp_path, monkeypatch, capsys):
    """Without XDG_RUNTIME_DIR, another user who creates <tmp>/witness-log-<uid>
    first stops all recording. Through 0.7.2 the hook waited 5 s for a
    daemon that could not start and said only that it did not come up;
    now every event, --strict or not, says why on stderr, at once."""
    real = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: real + 1)  # we are uid real+1 ...
    path = _fallback(monkeypatch, tmp_path)
    os.mkdir(os.path.dirname(path), 0o700)  # ... and uid `real` created our directory
    argv = ["--autostart", "--journal", str(tmp_path / "j.jsonl")]
    for _ in range(2):
        t0 = time.monotonic()
        assert hook.main(argv, stdin=io.StringIO('{"tool": "x"}')) == 0
        err = capsys.readouterr().err
        assert time.monotonic() - t0 < 2.0
        assert "WARNING: this event was not recorded" in err and "owned by uid" in err, err
    assert hook.main([*argv, "--strict"], stdin=io.StringIO('{"tool": "x"}')) == 2
    assert "owned by uid" in capsys.readouterr().err
    assert not (tmp_path / "j.jsonl").exists()  # no daemon was started


def test_the_hook_sends_nothing_to_a_socket_another_user_owns(tmp_path, monkeypatch):
    sock = str(tmp_path / "planted.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock)
    srv.listen(4)
    srv.settimeout(0.5)
    try:
        real = os.getuid()
        monkeypatch.setattr(os, "getuid", lambda: real + 1)  # the socket file is now someone else's
        with pytest.raises(OSError, match="owned by uid"):
            hook.request(sock, {"op": "append", "leaf": "intent", "payload": {"secret": 1}}, timeout=2.0)
        event = json.dumps({"tool": "x", "args": {"secret": 1}})
        assert hook.main(["--socket", sock, "--strict"], stdin=io.StringIO(event)) == 2
        assert hook.main(["--socket", sock], stdin=io.StringIO(event)) == 0  # never fatal without --strict
        monkeypatch.undo()
        with pytest.raises(socket.timeout):  # noqa: UP041
            srv.accept()  # nobody even connected
    finally:
        srv.close()


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="SO_PEERCRED is Linux")
def test_peer_uid_is_the_daemons(daemon):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(daemon.socket_path)
        assert hook.peer_uid(s) == os.getuid()
    finally:
        s.close()


_CHILD_AS_NOBODY = "import os, socket, sys\ns = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(sys.argv[1])\nos.setgid(65534); os.setuid(65534); s.listen(1)\nprint('ready', flush=True); c, _ = s.accept(); c.settimeout(2)\ntry:\n    data = c.recv(65536)\nexcept OSError:\n    data = b''\nprint(len(data), flush=True)\n"


@pytest.mark.skipif(
    not (hasattr(socket, "SO_PEERCRED") and hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs Linux and root to listen as another uid",
)
def test_the_hook_refuses_a_listener_running_as_another_user(tmp_path):
    """The socket file is ours (bound as root), but the process listening on
    it dropped to uid 65534 before listen(): only SO_PEERCRED can tell, and
    the hook must send nothing."""
    sock = str(tmp_path / "s.sock")
    child = subprocess.Popen([sys.executable, "-c", _CHILD_AS_NOBODY, sock], stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "ready"
        assert os.stat(sock).st_uid == os.getuid()
        with pytest.raises(OSError, match="runs as uid 65534"):
            hook.request(sock, {"op": "append", "leaf": "intent", "payload": {"secret": 1}}, timeout=2.0)
        assert child.stdout.readline().strip() == "0"  # connected, but received nothing
    finally:
        child.kill()
        child.wait(5)


# --- install snippets -----------------------------------------------------------


def test_install_prints_snippets_without_writing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for host in ("claude-code", "cursor", "codex"):
        out = io.StringIO()
        assert hook.main(["install", host, "--journal", "/j.jsonl", "--socket", "/s.sock"], stdout=out) == 0
        text = out.getvalue()
        assert "witness-log-hook --autostart --journal /j.jsonl --socket /s.sock" in text
    assert list(tmp_path.iterdir()) == []  # nothing written
    out = io.StringIO()
    hook.main(["install", "claude-code"], stdout=out)
    body = "\n".join(line for line in out.getvalue().splitlines() if not line.startswith("#"))
    cfg = json.loads(body)
    assert set(cfg["hooks"]) == {"PreToolUse", "PostToolUse"}
    assert cfg["hooks"]["PreToolUse"][0]["hooks"][0]["type"] == "command"
    with pytest.raises(SystemExit):
        hook.main(["install", "emacs"], stdout=io.StringIO())


def test_install_expands_the_home_directory(tmp_path, monkeypatch):
    """Without --journal the default ~/.witness-log/hooks.jsonl was printed
    shell-quoted ('~/...'), so no shell expanded the ~ and the journal
    landed in ./~/.witness-log/ of the host's working directory."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for argv in (["install", "claude-code"], ["install", "codex", "--journal", "~/j.jsonl", "--socket", "~/s.sock"]):
        out = io.StringIO()
        assert hook.main(argv, stdout=out) == 0
        assert "~" not in out.getvalue().replace("~/.claude", "").replace("~/.cursor", "")
    out = io.StringIO()
    hook.main(["install", "claude-code"], stdout=out)
    body = "\n".join(line for line in out.getvalue().splitlines() if not line.startswith("#"))
    command = json.loads(body)["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert shlex.split(command)[-1] == str(tmp_path / "home" / ".witness-log" / "hooks.jsonl")


def test_cli_errors():
    r = subprocess.run([sys.executable, "-m", "witness_log.hook", "--autostart"], input="{}", capture_output=True, text=True)
    assert r.returncode == 2 and "--journal" in r.stderr
    r = subprocess.run([sys.executable, "-m", "witness_log.hookd", "--journal", "j", "--submit-every", "2"], capture_output=True, text=True)
    assert r.returncode == 2 and "--directory" in r.stderr


def test_install_never_pastes_an_untrusted_identity_into_the_command(tmp_path, monkeypatch):
    """The journal is writable by the agent, and the printed command runs in
    a shell on every tool call: a header whose identity is shell text must
    not reach it (independent review of 0.7.3)."""
    monkeypatch.chdir(tmp_path)
    journal = tmp_path / "j.jsonl"
    marker = tmp_path / "pwned"
    journal.write_text(json.dumps({"identity_pubkey_hex": f"x; touch {marker} #"}) + "\n")
    out = io.StringIO()
    assert hook.main(["install", "claude-code", "--journal", str(journal)], stdout=out) == 0
    text = out.getvalue()
    assert "touch" not in text and "--expect-identity" not in text.split("#")[0]
    body = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
    command = json.loads(body)["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert "--expect-identity" not in shlex.split(command)
    # A real identity is pinned, quoted, as one argument.
    good = "ab" * 32
    journal.write_text(json.dumps({"identity_pubkey_hex": good.upper()}) + "\n")
    out = io.StringIO()
    assert hook.main(["install", "claude-code", "--journal", str(journal)], stdout=out) == 0
    body = "\n".join(line for line in out.getvalue().splitlines() if not line.startswith("#"))
    argv = shlex.split(json.loads(body)["hooks"]["PreToolUse"][0]["hooks"][0]["command"])
    assert argv[argv.index("--expect-identity") + 1] == good
    # An explicit non-hex identity is refused, not printed.
    with pytest.raises((SystemExit, ValueError)):
        hook.main(["install", "claude-code", "--journal", str(journal), "--expect-identity", "$(id)"], stdout=io.StringIO())
    assert not marker.exists()
