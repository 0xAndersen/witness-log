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


@pytest.fixture(autouse=True)
def _python_install_snippets(monkeypatch):
    """`install` prints the native `witness-log hook` when a witness-log
    binary is on PATH; the snippets here are the Python hook's unless a test
    asks for the native one, whatever the PATH of whoever runs them."""
    monkeypatch.setattr(hook, "native_executable", lambda: None)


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


# --- 0.7.4: the event op, older daemons, a recorder in another account, -------
# --- --require-witnessed -------------------------------------------------------

PRE = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}
POST = {**PRE, "hook_event_name": "PostToolUse", "tool_response": {"stdout": "a\n"}}


def _serve(d):
    d.bind()
    t = threading.Thread(target=d.serve_forever, daemon=True)
    t.start()
    return t


def test_the_daemon_builds_the_leaf_from_the_raw_event(daemon):
    """The event op carries the text the hook read; the daemon builds the
    leaf, so the Python and the native client share one implementation."""
    cases = [
        (json.dumps(PRE), None, "intent"),
        (json.dumps(POST), None, "result"),
        (json.dumps({"hook_event_name": "Stop", "session_id": "s", "transcript_path": "/t"}), None, "memory"),
        ('{"tool": "t", "args": {"x": NaN}}', None, "intent"),
        ('{"tool": "t", "args": ' + "[" * 450 + "]" * 450 + "}", None, "intent"),
        ("[" * 100_000 + "]" * 100_000, None, "intent"),  # unparseable, unknown shape: never lower than intent
        ("", None, "memory"),
        ('{"tool": "t"}', "result", "result"),
    ]
    for i, (raw, kind, want) in enumerate(cases):
        r = hook.request(daemon.socket_path, {"op": "event", "event_raw": raw, "kind": kind})
        leaf, payload = hook.event_leaf(raw, kind)
        assert r["ok"] and r["index"] == i and r["leaf"] == leaf == want, (raw[:40], r)
        assert _committed(daemon, i, payload)
    bad = hook.request(daemon.socket_path, {"op": "event", "event_raw": "not json"})
    assert bad["ok"] is False and "Expecting value" in bad["error"]
    assert hook.request(daemon.socket_path, {"op": "event", "event_raw": {"tool": "x"}})["ok"] is False
    assert hook.request(daemon.socket_path, {"op": "event", "event_raw": "{}", "kind": "bogus"})["ok"] is False
    assert daemon.log.tree_size() == len(cases)


def _deep(name, n=20_000, **extra):
    """A Claude Code event whose tool input nests ``n`` levels deep, with a
    decoy ``hook_event_name`` inside it (the agent writes tool input)."""
    inner = '{"hook_event_name": "Stop", "x": ' + "[" * n + "]" * n + "}"
    rest = "".join(f", {json.dumps(k)}: {json.dumps(v)}" for k, v in extra.items())
    return (
        '{"session_id": "s", "hook_event_name": ' + json.dumps(name)
        + ', "tool_name": "Bash", "tool_input": ' + inner + rest + "}"
    )


def test_an_events_content_never_lowers_its_kind():
    """Nesting json cannot parse used to make any event a memory leaf, so a
    PreToolUse whose tool input nested 20,000 deep passed
    --require-witnessed unwitnessed (independent review). The kind now
    comes from the top-level members, read without recursion, and such an
    event is never *certainly* a non-intent."""
    from witness_log import _hook_event as ev

    assert ev.classify_event(_deep("PreToolUse"))[::2] == ("intent", False)
    assert ev.classify_event(_deep("PostToolUse", tool_response="ok"))[::2] == ("result", False)
    assert ev.classify_event(_deep("Stop"))[::2] == ("memory", False)
    assert ev.classify_event(_deep("PreToolUse"), "memory")[::2] == ("memory", True)  # --kind is configuration
    assert ev.classify_event("[" * 50_000 + "]" * 50_000)[0] == "intent"
    generic = '{"tool": "t", "args": ' + "[" * 50_000 + "]" * 50_000
    assert ev.classify_event(generic + "}")[0] == "intent"
    assert ev.classify_event(generic + ', "output": 1}')[0] == "result"
    assert ev.classify_event(generic + ', "kind": "memory"}')[0] == "memory"
    assert ev.classify_event(json.dumps(PRE))[::2] == ("intent", True)
    # The scan: top-level members only, strings decoded, the last of a repeated key.
    top = ev.top_level('{"a": "x\\"}{", "b": [1, {"a": "no"}], "c": 2, "a": "y", "d": {"e": "]"}}')
    assert top == {"a": "y", "b": ev.PRESENT, "c": ev.PRESENT, "d": ev.PRESENT}
    for bad in ('{"a": ', "[1]", '"x"', '{"a": "\\x"}', "{" * 10 + "}"):
        assert ev.top_level(bad) is None, bad


@pytest.mark.parametrize("name", ["PreToolUse", "PostToolUse", "Stop"])
def test_require_witnessed_holds_an_event_it_cannot_parse(daemon, capsys, name):
    raw = _deep(name)
    r = hook.request(daemon.socket_path, {"op": "event", "event_raw": raw, "require_witnessed": True})
    assert r["needs_witness"] is True and r["covered"] is False, r
    assert r["leaf"] == {"PreToolUse": "intent", "PostToolUse": "result", "Stop": "memory"}[name]
    assert hook.main(["--socket", daemon.socket_path, "--require-witnessed"], stdin=io.StringIO(raw)) == 2
    assert "BLOCKED" in capsys.readouterr().err
    # What the daemon positively parsed as a result needs no witness.
    r = hook.request(daemon.socket_path, {"op": "event", "event_raw": json.dumps(POST), "require_witnessed": True})
    assert r["needs_witness"] is False and "covered" not in r
    assert json.loads(daemon.log.leaf_json(0))["leaf_type"] == {"PreToolUse": 1, "PostToolUse": 2, "Stop": 0}[name]


def test_require_witnessed_blocks_a_reply_that_does_not_say_witnessed_or_not_needed(daemon, monkeypatch, capsys):
    for reply in ({"ok": True, "leaf": "result", "index": 3}, {"ok": True, "leaf": "memory", "index": 3, "covered": "yes"}):
        monkeypatch.setattr(hook, "record", lambda *a, _r=reply, **k: dict(_r))
        assert hook.main(["--socket", daemon.socket_path, "--require-witnessed"], stdin=io.StringIO("{}")) == 2
        assert "BLOCKED: " + reply["leaf"] + " 3 is recorded" in capsys.readouterr().err


class _Hookd073(hookd.Hookd):
    """A daemon from before the event op (0.7.3)."""

    def handle(self, req, **kw):
        if req.get("op") == "event":
            return {"ok": False, "error": "unknown op 'event'"}
        return super().handle(req, **kw)


def test_a_newer_hook_records_through_an_older_daemon(tmp_path, capsys):
    d = _Hookd073(str(tmp_path / "j.jsonl"), str(tmp_path / "s.sock"))
    t = _serve(d)
    try:
        assert hook.main(["--socket", d.socket_path, "--strict"], stdin=io.StringIO(json.dumps(PRE))) == 0
        assert d.log.tree_size() == 1 and _committed(d, 0, hook.normalize(PRE)[1])
        assert hook.main(["--socket", d.socket_path, "--strict"], stdin=io.StringIO("not json")) == 2
        assert "Expecting value" in capsys.readouterr().err
        # It cannot witness before replying.
        assert hook.main(["--socket", d.socket_path, "--require-witnessed"], stdin=io.StringIO(json.dumps(PRE))) == 2
        assert "older than this hook" in capsys.readouterr().err
        assert d.log.tree_size() == 1
    finally:
        d.shutdown()
        t.join(5)


@pytest.mark.parametrize("op", ["export", "submit", "sync", "shutdown", "forget", None, ["event"]])
def test_a_client_account_is_refused_everything_but_recording(daemon, op):
    r = daemon.handle({"op": op}, privileged=False)
    assert r["ok"] is False and "not allowed for a client account" in r["error"], r
    assert not daemon._stop.is_set()


def test_a_client_account_may_record_and_read_status(daemon):
    assert daemon.handle({"op": "status"}, privileged=False)["ok"]
    assert daemon.handle({"op": "append", "leaf": "memory", "payload": {"a": 1}}, privileged=False)["ok"]
    assert daemon.handle({"op": "event", "event_raw": json.dumps(PRE)}, privileged=False)["leaf"] == "intent"
    assert daemon.log.tree_size() == 2


def test_a_recorder_for_other_accounts_checks_every_peer(tmp_path, monkeypatch):
    """Without root: the daemon's own uid is privileged, an allowed uid is
    a client, anyone else is refused before a request is read. (The
    cross-account test does the same with real users, as root.)"""
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    me, client = os.getuid(), os.getuid() + 4242
    d = hookd.Hookd(str(tmp_path / "j.jsonl"), str(run / "s.sock"), allow_clients=[str(client)], socket_group=os.getgid())
    t = _serve(d)
    try:
        st = os.lstat(run)
        assert oct(st.st_mode & 0o7777) == "0o750" and st.st_gid == os.getgid()
        assert oct(os.lstat(d.socket_path).st_mode & 0o777) == "0o660"
        assert hook.main(["--socket", d.socket_path, "--strict"], stdin=io.StringIO(json.dumps(PRE))) == 0
        assert hook.request(d.socket_path, {"op": "sync"})["ok"]  # the owner may
        monkeypatch.setattr(hookd, "peer_uid", lambda s: client)
        r = hook.request(d.socket_path, {"op": "shutdown"})
        assert r["ok"] is False and "not allowed for a client account" in r["error"]
        assert hook.request(d.socket_path, {"op": "status"})["leaf_count"] == 1
        assert hook.main(["--socket", d.socket_path, "--strict"], stdin=io.StringIO(json.dumps(POST))) == 0
        monkeypatch.setattr(hookd, "peer_uid", lambda s: me + 4243)
        # Refused before the request is read: the client may find its send
        # failed (EPIPE) and must still read the answer (it once flaked).
        big = {"op": "append", "leaf": "memory", "payload": "x" * 3_000_000}
        for req in [{"op": "status"}] * 20 + [big] * 5:
            r = hook.request(d.socket_path, req)
            assert r["ok"] is False and f"uid {me + 4243} is not allowed to use this recorder" in r["error"]

        def broken(s):
            raise OSError(22, "Invalid argument")

        monkeypatch.setattr(hookd, "peer_uid", broken)
        assert hook.request(d.socket_path, {"op": "status"})["ok"] is False
        monkeypatch.setattr(hookd, "peer_uid", hook.peer_uid)
        assert hook.request(d.socket_path, {"op": "status"})["leaf_count"] == 2
        # Each event says which account sent it.
        import pwd

        name = pwd.getpwuid(me).pw_name
        assert _committed(d, 0, {**hook.normalize(PRE)[1], hookd.PEER_FIELD: {"uid": me, "user": name}})
        assert _committed(d, 1, {**hook.normalize(POST)[1], hookd.PEER_FIELD: {"uid": client}})  # no such user
        r = hook.request(d.socket_path, {"op": "append", "leaf": "memory", "payload": {hookd.PEER_FIELD: {"uid": 0}}})
        assert r["ok"] is False and "the recorder's to set" in r["error"]
        r = hook.request(d.socket_path, {"op": "append", "leaf": "memory", "payload": [1, 2]})
        assert _committed(d, r["index"], {"payload": [1, 2], hookd.PEER_FIELD: {"uid": me, "user": name}})
    finally:
        d.shutdown()
        t.join(5)


def test_the_daemon_keeps_serving_past_its_connection_limits(tmp_path):
    """An allowed client could stop the recorder: any accept() error ended
    the loop (EMFILE after ~4,150 idle connections under LimitNOFILE=4096),
    with one thread per connection and no cap (independent review). Now
    connections are capped, extras answered and closed at once, and accept
    errors only slow the loop down."""
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    me = os.getuid()
    d = hookd.Hookd(
        str(tmp_path / "j.jsonl"),
        str(run / "s.sock"),
        allow_clients=[str(me + 4242)],
        socket_group=os.getgid(),
        max_connections=12,
        max_connections_per_user=4,
    )
    t = _serve(d)
    held = []
    try:
        refused = 0
        for _ in range(10):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(0.5)
            s.connect(d.socket_path)
            try:
                line = s.makefile("rb").readline()
            except socket.timeout:  # noqa: UP041 -- admitted: nothing to read
                held.append(s)
                continue
            assert b"too many connections from uid" in line, line
            refused += 1
            s.close()
        assert (len(held), refused) == (4, 6)
        r = hook.request(d.socket_path, {"op": "status"})
        assert r["ok"] is False and "too many connections" in r["error"]
        for s in held:
            s.close()
        for _ in range(100):
            if hook.main(["--socket", d.socket_path, "--strict"], stdin=io.StringIO(json.dumps(PRE))) == 0:
                break
            time.sleep(0.05)
        assert d.log.tree_size() == 1 and t.is_alive()
    finally:
        for s in held:
            s.close()
        d.shutdown()
        t.join(5)


@pytest.mark.skipif(not hasattr(__import__("os"), "fork"), reason="POSIX")
def test_running_out_of_descriptors_does_not_stop_the_daemon(tmp_path):
    import resource

    sock, journal = str(tmp_path / "s.sock"), str(tmp_path / "j.jsonl")

    def few_files():
        resource.setrlimit(resource.RLIMIT_NOFILE, (48, 48))

    proc = subprocess.Popen(
        [sys.executable, "-m", "witness_log.hookd", "--journal", journal, "--socket", sock, "--max-connections", "1000"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        preexec_fn=few_files,  # noqa: PLW1509 -- a resource limit, nothing else
    )
    clients = []
    try:
        for _ in range(200):
            if os.path.exists(sock):
                break
            time.sleep(0.05)
        for _ in range(80):  # more than the daemon has descriptors for
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(0.2)
            try:
                s.connect(sock)
            except OSError:
                s.close()
                continue
            clients.append(s)
        time.sleep(1.5)
        assert proc.poll() is None, proc.stderr.read()
        for s in clients:
            s.close()
        clients = []
        ok = False
        for _ in range(100):
            if hook.main(["--socket", sock, "--strict", "--timeout", "2"], stdin=io.StringIO(json.dumps(PRE))) == 0:
                ok = True
                break
            time.sleep(0.1)
        assert ok and proc.poll() is None
        assert hook.request(sock, {"op": "status"})["leaf_count"] == 1
        hook.request(sock, {"op": "shutdown"})
        assert proc.wait(15) == 0
        assert "accept failed" in proc.stderr.read()
    finally:
        for s in clients:
            s.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(5)


def test_the_hook_meets_its_deadline(tmp_path, capsys):
    """One overall deadline (--timeout, default 30 s, below Claude Code's 60 s
    hook timeout): a daemon that never answers costs that, not 10 s per step
    plus 310 s for a witnessed reply."""
    sock = str(tmp_path / "mute.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock)
    srv.listen(8)
    try:
        t0 = time.monotonic()
        assert hook.main(["--socket", sock, "--strict", "--timeout", "1"], stdin=io.StringIO("{}")) == 2
        assert time.monotonic() - t0 < 3
        assert "timed out" in capsys.readouterr().err
        with pytest.raises(SystemExit):
            hook.main(["--socket", sock, "--timeout", "0"], stdin=io.StringIO("{}"))
    finally:
        srv.close()


def test_the_daemon_answers_within_the_hooks_timeout(tmp_path, capsys):
    """The daemon's wait starts when the request arrives and ends by the
    hook's own deadline, so a slow witness gets a BLOCKED answer in time,
    not a timeout."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Slow(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            time.sleep(4)
            self.send_response(503)
            self.end_headers()

        def log_message(self, *a):
            pass

    servers = [ThreadingHTTPServer(("127.0.0.1", 0), Slow) for _ in range(2)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    entries = [
        json.loads(wl.witness_entry_independent(f"w{i}.test/w", f"Org {i}", f"http://127.0.0.1:{s.server_address[1]}", f"{i + 1:02x}" * 32))
        for i, s in enumerate(servers)
    ]
    directory = tmp_path / "dir.json"
    directory.write_text(json.dumps({"witnesses": entries}))
    d = hookd.Hookd(str(tmp_path / "j.jsonl"), str(tmp_path / "s.sock"), directory=str(directory), witness_timeout=60)
    t = _serve(d)
    try:
        t0 = time.monotonic()
        argv = ["--socket", d.socket_path, "--require-witnessed", "--timeout", "2.5"]
        assert hook.main(argv, stdin=io.StringIO(json.dumps(PRE))) == 2
        assert time.monotonic() - t0 < 3.5
        err = capsys.readouterr().err
        assert "BLOCKED: intent 0" in err and "in time" in err, err
    finally:
        d.shutdown()
        t.join(30)
        for s in servers:
            s.shutdown()


def test_daemon_user_fails_closed_without_peer_credentials(daemon, monkeypatch, capsys):
    monkeypatch.setattr(hook, "peer_uid", lambda s: None)  # a platform that cannot tell
    argv = ["--socket", daemon.socket_path, "--daemon-user", str(os.getuid()), "--strict"]
    assert hook.main(argv, stdin=io.StringIO(json.dumps(PRE))) == 2
    assert "cannot tell which user" in capsys.readouterr().err
    assert daemon.log.tree_size() == 0
    # Without --daemon-user it stays as through 0.7.3 (the socket's owner is checked).
    assert hook.main(["--socket", daemon.socket_path, "--strict"], stdin=io.StringIO(json.dumps(PRE))) == 0


def test_directories_others_can_write_above_the_socket_are_refused(tmp_path, capsys):
    """Whoever can write a directory above the socket can swap the socket's
    directory: the recorder refuses to start there, and the hook with
    --daemon-user refuses to connect. A sticky directory (/tmp) is fine."""
    for mode, refused in ((0o777, True), (0o1777, False), (0o755, False)):
        top = tmp_path / f"top{mode:o}"
        top.mkdir()
        os.chmod(top, mode)
        run = top / "run"
        run.mkdir(mode=0o700)
        journal = tmp_path / f"j{mode:o}.jsonl"
        if refused:
            # Refused before the journal is opened, so a misconfigured
            # unit that restarts forever adds nothing to it.
            with pytest.raises(OSError, match="can write it"):
                hookd.Hookd(str(journal), str(run / "s.sock"), allow_clients=[str(os.getuid() + 1)])
            assert not journal.exists()
            continue
        d = hookd.Hookd(str(journal), str(run / "s.sock"), allow_clients=[str(os.getuid() + 1)])
        t = _serve(d)
        try:
            argv = ["--socket", d.socket_path, "--daemon-user", str(os.getuid()), "--strict"]
            assert hook.main(argv, stdin=io.StringIO("{}")) == 0, capsys.readouterr().err
            os.chmod(top, 0o777)  # opened up afterwards: the hook refuses
            assert hook.main(argv, stdin=io.StringIO("{}")) == 2
            assert f"refusing {d.socket_path}: {top} has mode 0o777" in capsys.readouterr().err
        finally:
            d.shutdown()
            t.join(5)


def test_a_recorder_for_other_accounts_refuses_a_directory_others_could_write(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o770)
    kw = {"allow_clients": [str(os.getuid() + 1)], "socket_group": os.getgid()}
    journal = tmp_path / "j.jsonl"
    with pytest.raises(OSError, match="can write it"):
        hookd.Hookd(str(journal), str(shared / "s.sock"), **kw)
    os.chmod(shared, 0o700)
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)  # the directory is now someone else's
    with pytest.raises(OSError, match="not the recorder"):
        hookd.Hookd(str(journal), str(shared / "s.sock"), **kw)
    monkeypatch.undo()
    assert not journal.exists(), "refused before the journal was opened"
    assert not (shared / "s.sock").exists()
    with pytest.raises(ValueError, match="needs --socket"):
        hookd.Hookd(str(tmp_path / "k.jsonl"), allow_clients=["0"])
    with pytest.raises(ValueError, match="needs --allow-client"):
        hookd.Hookd(str(tmp_path / "k.jsonl"), str(tmp_path / "k.sock"), socket_group="0")
    with pytest.raises(ValueError, match="no such user"):
        hookd.Hookd(str(tmp_path / "k.jsonl"), str(tmp_path / "k.sock"), allow_clients=["no-such-user-wl"])
    assert not (tmp_path / "k.jsonl").exists()  # nothing was opened


def test_daemon_user_accepts_that_accounts_daemon_and_no_other(daemon, capsys):
    ev = io.StringIO(json.dumps(PRE))
    assert hook.main(["--socket", daemon.socket_path, "--daemon-user", str(os.getuid()), "--strict"], stdin=ev) == 0
    assert daemon.log.tree_size() == 1
    ev = io.StringIO(json.dumps(PRE))
    assert hook.main(["--socket", daemon.socket_path, "--daemon-user", str(os.getuid() + 1), "--strict"], stdin=ev) == 2
    # Refused either way: by the peer check, or (when the test's directory
    # belongs to this non-root user) by the check of the socket's parents.
    err = capsys.readouterr().err
    assert "not the recorder's uid" in err or "neither root nor uid" in err, err
    assert daemon.log.tree_size() == 1


@pytest.mark.parametrize(
    "argv, needle",
    [
        (["--daemon-user", "0", "--socket", "/s", "--autostart", "--journal", "j"], "--autostart cannot"),
        (["--daemon-user", "0"], "needs --socket"),
        (["--daemon-user", "no-such-user-wl", "--socket", "/s"], "no such user"),
        (["--require-witnessed", "--autostart", "--journal", "j"], "--directory"),
    ],
)
def test_daemon_user_and_require_witnessed_usage(argv, needle, capsys):
    with pytest.raises(SystemExit) as e:
        hook.main(argv, stdin=io.StringIO("{}"))
    assert e.value.code == 2 and needle in capsys.readouterr().err


def test_require_witnessed_blocks_an_intent_nothing_witnessed(daemon, tmp_path, capsys):
    argv = ["--socket", daemon.socket_path, "--require-witnessed"]
    assert hook.main(argv, stdin=io.StringIO(json.dumps(PRE))) == 2
    err = capsys.readouterr().err
    assert "BLOCKED: intent 0 is recorded" in err and "without --directory" in err, err
    # A result is not gated (the tool already ran); the next intent's round covers it.
    assert hook.main(argv, stdin=io.StringIO(json.dumps(POST))) == 0
    # It implies --strict.
    assert hook.main(["--socket", str(tmp_path / "none.sock"), "--require-witnessed"], stdin=io.StringIO("{}")) == 2


def _witnesses_on_local_ports(cli, root, n):
    """CLI witnesses on loopback ports from 26000 (the range these tests use)."""
    import urllib.request

    out = []
    port = 26000 + (os.getpid() % 400)
    for i in range(n):
        while True:
            with socket.socket() as s:
                try:
                    s.bind(("127.0.0.1", port))
                    break
                except OSError:
                    port += 1
        url, d = f"http://127.0.0.1:{port}", root / f"w{i}"
        init = [cli, "witness", "init", str(d), "--name", f"w{i}.hook.test/w", "--org", f"Hook Org {i}", "--url", url, "--json"]
        entry = json.loads(subprocess.run(init, capture_output=True, text=True, check=True).stdout)["entry"]
        proc = subprocess.Popen(
            [cli, "witness", "serve", str(d), "--listen", f"127.0.0.1:{port}", "--open-enrollment"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        out.append((proc, entry))
        for _ in range(200):
            try:
                urllib.request.urlopen(url + "/health", timeout=1).read()
                break
            except OSError:
                time.sleep(0.05)
        port += 1
    return out


def test_require_witnessed_lets_an_intent_through_once_witnesses_cosigned(tmp_path, capsys):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    from cli_witnesses import find_cli

    cli = find_cli()
    if cli is None:
        pytest.skip("needs the witness-log CLI (cargo build --release -p witness-log-cli)")
    ws = _witnesses_on_local_ports(cli, tmp_path, 3)
    directory = tmp_path / "trusted.json"
    directory.write_text(json.dumps({"witnesses": [e for _, e in ws]}))
    d = hookd.Hookd(str(tmp_path / "j.jsonl"), str(tmp_path / "s.sock"), directory=str(directory), witness_timeout=30)
    t = _serve(d)
    try:
        argv = ["--socket", d.socket_path, "--require-witnessed"]
        assert hook.main(argv, stdin=io.StringIO(json.dumps(PRE))) == 0, capsys.readouterr().err
        st = hook.request(d.socket_path, {"op": "status"})
        assert st["witnessed"] is True and st["last_verdict"] == "witnessed", st
        assert hook.main(argv, stdin=io.StringIO(json.dumps(POST))) == 0
        # Parallel intents share rounds, and every one is covered.
        codes = []

        def one(i):
            codes.append(hook.main(argv, stdin=io.StringIO(json.dumps({**PRE, "tool_use_id": f"t{i}"}))))

        ts = [threading.Thread(target=one, args=(i,)) for i in range(6)]
        for th in ts:
            th.start()
        for th in ts:
            th.join(60)
        assert codes == [0] * 6, capsys.readouterr().err
        assert d._rounds_started <= 1 + 6
        r = hook.request(d.socket_path, {"op": "event", "event_raw": json.dumps(PRE), "require_witnessed": True})
        assert r["covered"] is True and r["cosigned_size"] >= r["index"] + 1
    finally:
        d.shutdown()
        t.join(30)
        for proc, _ in ws:
            proc.terminate()
            proc.wait(10)


def test_require_witnessed_blocks_when_witnesses_refuse_or_are_too_slow(tmp_path, capsys):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Refuse(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.server.slow:
                time.sleep(3)
            self.send_response(422)
            self.end_headers()
            self.wfile.write(b"inconsistent with what I cosigned")

        def log_message(self, *a):
            pass

    for slow, timeout, needle in ((False, 30, "422"), (True, 1, "covered it in time")):
        servers = [ThreadingHTTPServer(("127.0.0.1", 0), Refuse) for _ in range(2)]
        for s in servers:
            s.slow = slow
            threading.Thread(target=s.serve_forever, daemon=True).start()
        entries = [
            json.loads(wl.witness_entry_independent(f"w{i}.test/w", f"Org {i}", f"http://127.0.0.1:{s.server_address[1]}", f"{i + 1:02x}" * 32))
            for i, s in enumerate(servers)
        ]
        directory = tmp_path / f"dir-{slow}.json"
        directory.write_text(json.dumps({"witnesses": entries}))
        d = hookd.Hookd(str(tmp_path / f"j-{slow}.jsonl"), str(tmp_path / f"s{int(slow)}.sock"), directory=str(directory), witness_timeout=timeout)
        t = _serve(d)
        try:
            assert hook.main(["--socket", d.socket_path, "--require-witnessed"], stdin=io.StringIO(json.dumps(PRE))) == 2
            err = capsys.readouterr().err
            assert "BLOCKED: intent 0 is recorded" in err and needle in err, err
            assert d.log.tree_size() == 1  # recorded, not witnessed
        finally:
            d.shutdown()
            t.join(30)
            for s in servers:
                s.shutdown()


def test_install_prints_the_native_command_when_the_cli_is_on_path(monkeypatch):
    monkeypatch.setattr(hook, "native_executable", lambda: "/opt/wl/bin/witness-log")
    out = io.StringIO()
    assert hook.main(["install", "claude-code", "--journal", "/j.jsonl", "--socket", "/s.sock", "--strict"], stdout=out) == 0
    body = "\n".join(line for line in out.getvalue().splitlines() if not line.startswith("#"))
    argv = shlex.split(json.loads(body)["hooks"]["PreToolUse"][0]["hooks"][0]["command"])
    assert argv[:7] == ["/opt/wl/bin/witness-log", "hook", "--autostart", "--journal", "/j.jsonl", "--socket", "/s.sock"]
    assert "--strict" in argv
    py, found = hook.hook_executable()
    if found:  # a cold start is handed to the Python hook
        assert argv[argv.index("--python-hook") + 1] == py
    # --python prints the Python hook regardless.
    out = io.StringIO()
    hook.main(["install", "codex", "--journal", "/j.jsonl", "--python"], stdout=out)
    assert "/opt/wl/bin/witness-log" not in out.getvalue() and "witness-log-hook --autostart" in out.getvalue()
    # A recorder in another account: no autostart, no journal.
    out = io.StringIO()
    argv = ["install", "claude-code", "--daemon-user", "witness-log-recorder", "--socket", "/run/wlr/hookd.sock", "--strict", "--require-witnessed"]
    assert hook.main(argv, stdout=out) == 0
    body = "\n".join(line for line in out.getvalue().splitlines() if not line.startswith("#"))
    argv = shlex.split(json.loads(body)["hooks"]["PreToolUse"][0]["hooks"][0]["command"])
    assert argv == [
        "/opt/wl/bin/witness-log", "hook", "--socket", "/run/wlr/hookd.sock", "--daemon-user", "witness-log-recorder",
        "--require-witnessed", "--strict",
    ]
    with pytest.raises(SystemExit):
        hook.main(["install", "claude-code", "--daemon-user", "x"], stdout=io.StringIO())


@pytest.mark.skipif(not hasattr(__import__("signal"), "SIGTERM"), reason="POSIX signals")
def test_sigterm_stops_the_daemon_cleanly(tmp_path):
    """A service manager stops the daemon with SIGTERM: it used to die on
    the spot, leaving the socket file behind; now it stops as the shutdown
    op does."""
    import signal

    sock, journal = str(tmp_path / "s.sock"), str(tmp_path / "j.jsonl")
    proc = subprocess.Popen(
        [sys.executable, "-m", "witness_log.hookd", "--journal", journal, "--socket", sock],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        for _ in range(200):
            if os.path.exists(sock):
                break
            time.sleep(0.05)
        assert hook.main(["--socket", sock, "--strict"], stdin=io.StringIO(json.dumps(PRE))) == 0
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(15) == 0, proc.stderr.read()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(5)
    assert not os.path.exists(sock)
    log = wl.open(journal)  # the lock is released
    assert log.tree_size() == 1
    log.close()


def test_install_sets_the_hosts_timeout_and_warns_about_commands_this_account_can_change(tmp_path, monkeypatch):
    """A witness-log in ~/.cargo/bin (or a virtual environment in your
    home) can be replaced by an agent running as you: install says so."""
    exe = tmp_path / "bin" / "witness-log"
    exe.parent.mkdir()
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    if os.getuid() == 0:  # root's view is not the agent's: pretend to be an account that owns it
        for p in (exe.parent, exe):
            os.chown(p, 12345, 12345)
        monkeypatch.setattr(os, "getuid", lambda: 12345)
        monkeypatch.setattr(os, "getgid", lambda: 12345)
        monkeypatch.setattr(os, "getgroups", lambda: [12345])
    monkeypatch.setattr(hook, "native_executable", lambda: str(exe))
    out = io.StringIO()
    assert hook.main(["install", "claude-code", "--journal", str(tmp_path / "j.jsonl"), "--strict"], stdout=out) == 0
    text = out.getvalue()
    assert f"# WARNING: {exe} can be changed by this account ({exe} is yours" in text, text
    if os.geteuid() == 0:  # the file root's, its directory still the account's
        os.chown(exe, 0, 0)
        assert hook.agent_writable(str(exe)) == str(exe.parent)
    assert "Against an agent with a shell" in text
    body = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
    for event in ("PreToolUse", "PostToolUse"):
        entry = json.loads(body)["hooks"][event][0]["hooks"][0]
        assert entry["timeout"] == hook.HOST_TIMEOUT > hook.DEFAULT_TIMEOUT
    assert hook.agent_writable("/usr/bin/env") is None  # root-owned


def test_covered_needs_the_directory_verdict_not_only_cosignatures(tmp_path, capsys):
    """One witness cosigning (--min-witnesses 1) is a successful round, but
    not WITNESSED against the directory (two independent operators): the
    intent is not covered."""
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    from cli_witnesses import find_cli

    cli = find_cli()
    if cli is None:
        pytest.skip("needs the witness-log CLI (cargo build --release -p witness-log-cli)")
    ws = _witnesses_on_local_ports(cli, tmp_path, 1)
    directory = tmp_path / "trusted.json"
    directory.write_text(json.dumps({"witnesses": [e for _, e in ws]}))
    d = hookd.Hookd(str(tmp_path / "j.jsonl"), str(tmp_path / "s.sock"), directory=str(directory), min_witnesses=1)
    t = _serve(d)
    try:
        r = hook.request(d.socket_path, {"op": "event", "event_raw": json.dumps(PRE), "require_witnessed": True}, timeout=30)
        assert r["covered"] is False and "not 'witnessed'" in r["witness_error"], r
        assert d.handle({"op": "submit"})["ok"] is True  # the round itself succeeded
    finally:
        d.shutdown()
        t.join(30)
        for proc, _ in ws:
            proc.terminate()
            proc.wait(10)


def test_native_executable_is_found_only_when_it_has_the_hook_command(tmp_path, monkeypatch):
    monkeypatch.undo()  # the real lookup, not the autouse stand-in
    bindir = tmp_path / "bin"
    bindir.mkdir()
    exe = bindir / "witness-log"
    monkeypatch.setenv("PATH", str(bindir))
    exe.write_text("#!/bin/sh\necho 'unknown command: hook' >&2\nexit 2\n")
    exe.chmod(0o755)
    assert hook.native_executable() is None  # an older CLI
    exe.write_text("#!/bin/sh\necho 'usage: witness-log hook [--socket PATH]'\n")
    assert hook.native_executable() == str(exe)
