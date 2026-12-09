"""A recorder in its own account: ``witness-log-hookd --allow-client`` run as
one OS user, hooks (``witness-log-hook --daemon-user``, and the native
``witness-log hook`` when the CLI is built) run as another, end to end.

Needs root on Linux: it creates throwaway users and a group with
``groupadd``/``useradd`` and removes them afterwards, and starts each
process under its own uid. Skipped otherwise (CI runs it under sudo)."""

from __future__ import annotations

import json
import os
import pathlib
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from cli_witnesses import find_cli  # noqa: E402

pytestmark = pytest.mark.skipif(
    not (
        sys.platform.startswith("linux")
        and hasattr(os, "geteuid")
        and os.geteuid() == 0
        and shutil.which("useradd")
        and shutil.which("groupadd")
    ),
    reason="needs root on Linux (creates throwaway users)",
)

PRE = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "rm -rf build"}}
POST = {**PRE, "hook_event_name": "PostToolUse", "tool_response": {"stdout": ""}}

ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8", "PYTHONSAFEPATH": "1"}


def _run(argv):
    subprocess.run(argv, check=True, capture_output=True)


class Account:
    def __init__(self, name: str, groups=()):
        _run(["useradd", "-M", "-U", "-d", "/nonexistent", "-s", "/usr/sbin/nologin", name])
        for g in groups:
            _run(["usermod", "-aG", g, name])
        import grp
        import pwd

        pw = pwd.getpwnam(name)
        self.name, self.uid, self.gid = name, pw.pw_uid, pw.pw_gid
        self.groups = [grp.getgrnam(g).gr_gid for g in groups]

    def run(self, argv, stdin=None, timeout=60):
        return subprocess.run(
            argv,
            input=stdin,
            capture_output=True,
            text=True,
            user=self.uid,
            group=self.gid,
            extra_groups=self.groups,
            cwd="/",
            env=ENV,
            timeout=timeout,
        )

    def popen(self, argv):
        return subprocess.Popen(
            argv,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            user=self.uid,
            group=self.gid,
            extra_groups=self.groups,
            cwd="/",
            env=ENV,
        )

    def py(self, code, *args):
        """Run Python ``code`` as this account; its stdout parsed as JSON."""
        r = self.run([sys.executable, "-c", code, *map(str, args)])
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)


@pytest.fixture(scope="module")
def world():
    tag = secrets.token_hex(3)
    group = f"wlhook{tag}"
    _run(["groupadd", group])
    made = []
    base = tempfile.mkdtemp(prefix="wl-xacct-", dir="/tmp")
    try:
        rec = Account(f"wlrec{tag}", [group])
        made.append(rec)
        cli = Account(f"wlcli{tag}", [group])
        made.append(cli)
        cli2 = Account(f"wlcl2{tag}", [group])  # a second allowed account
        made.append(cli2)
        other = Account(f"wloth{tag}", [group])  # in the socket's group, but not allowed
        made.append(other)
        outsider = Account(f"wlout{tag}")  # not even in the group
        made.append(outsider)
        os.chmod(base, 0o755)
        state, run = os.path.join(base, "state"), os.path.join(base, "run")
        for d in (state, run):
            os.mkdir(d, 0o700)  # as systemd's StateDirectory / RuntimeDirectory leave them
            os.chown(d, rec.uid, rec.gid)
        yield {
            "rec": rec,
            "cli": cli,
            "cli2": cli2,
            "other": other,
            "outsider": outsider,
            "group": group,
            "base": base,
            "journal": os.path.join(state, "hooks.jsonl"),
            "socket": os.path.join(run, "hookd.sock"),
        }
    finally:
        shutil.rmtree(base, ignore_errors=True)
        for a in made:
            subprocess.run(["userdel", a.name], capture_output=True)
            subprocess.run(["groupdel", a.name], capture_output=True)
        subprocess.run(["groupdel", group], capture_output=True)


@pytest.fixture(scope="module")
def recorder(world):
    """hookd as the recorder account, serving the client account."""
    rec = world["rec"]
    proc = rec.popen(
        [
            sys.executable,
            "-m",
            "witness_log.hookd",
            "--journal",
            world["journal"],
            "--socket",
            world["socket"],
            "--allow-client",
            world["cli"].name,
            "--allow-client",
            world["cli2"].name,
            "--socket-group",
            world["group"],
            "--max-connections",
            "64",
            "--max-connections-per-user",
            "8",
        ]
    )
    deadline = time.time() + 15
    while not os.path.exists(world["socket"]):
        assert proc.poll() is None, proc.stderr.read()
        assert time.time() < deadline, "the recorder did not come up"
        time.sleep(0.05)
    yield proc
    rec.py(_REQUEST, world["socket"], "", json.dumps({"op": "shutdown"}))
    proc.wait(10)


# Runs as some account: one request, the reply (or the error) as JSON.
_REQUEST = """
import json, sys
from witness_log import hook
sock, uid, req = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
try:
    print(json.dumps(hook.request(sock, req, daemon_uid=int(uid) if uid else None)))
except OSError as e:
    print(json.dumps({"raised": type(e).__name__, "errno": e.errno, "error": str(e)}))
"""


def _status(world):
    return world["rec"].py(_REQUEST, world["socket"], "", json.dumps({"op": "status"}))


def test_the_socket_and_its_directory_are_for_the_group_only(world, recorder):
    st = os.lstat(os.path.dirname(world["socket"]))
    import grp

    gid = grp.getgrnam(world["group"]).gr_gid
    assert st.st_uid == world["rec"].uid and st.st_gid == gid and stat.S_IMODE(st.st_mode) == 0o750
    st = os.lstat(world["socket"])
    assert stat.S_ISSOCK(st.st_mode) and st.st_uid == world["rec"].uid and st.st_gid == gid
    assert stat.S_IMODE(st.st_mode) == 0o660
    assert stat.S_IMODE(os.stat(world["journal"]).st_mode) == 0o600


def test_the_client_records_through_the_recorder(world, recorder):
    cli, rec = world["cli"], world["rec"]
    before = _status(world)["leaf_count"]
    for ev in (PRE, POST):
        r = cli.run(
            [sys.executable, "-m", "witness_log.hook", "--socket", world["socket"], "--daemon-user", rec.name, "--strict"],
            json.dumps(ev),
        )
        assert r.returncode == 0 and r.stderr == "", r.stderr
    # by uid as well as by name
    r = cli.run(
        [sys.executable, "-m", "witness_log.hook", "--socket", world["socket"], "--daemon-user", str(rec.uid), "--strict"],
        json.dumps({"tool": "x"}),
    )
    assert r.returncode == 0, r.stderr
    st = cli.py(_REQUEST, world["socket"], rec.uid, json.dumps({"op": "status"}))
    assert st["ok"] and st["leaf_count"] == before + 3


def test_the_native_client_records_through_the_recorder(world, recorder):
    built = find_cli()
    if built is None:
        pytest.skip("no witness-log CLI built")
    exe = os.path.join(world["base"], "witness-log")
    shutil.copy(built, exe)
    os.chmod(exe, 0o755)
    cli, rec = world["cli"], world["rec"]
    probe = cli.run([exe, "hook", "--help"])
    if probe.returncode != 0:
        pytest.skip("this witness-log has no hook command")
    before = _status(world)["leaf_count"]
    for ev in (PRE, POST):
        r = cli.run([exe, "hook", "--socket", world["socket"], "--daemon-user", rec.name, "--strict"], json.dumps(ev))
        assert r.returncode == 0 and r.stderr == "", r.stderr
    assert _status(world)["leaf_count"] == before + 2
    # Without --daemon-user it refuses a socket another account owns, as before.
    r = cli.run([exe, "hook", "--socket", world["socket"], "--strict"], json.dumps(PRE))
    assert r.returncode == 2 and "owned by uid" in r.stderr, r.stderr
    r = cli.run([exe, "hook", "--socket", world["socket"], "--daemon-user", world["other"].name, "--strict"], json.dumps(PRE))
    assert r.returncode == 2 and f"neither root nor uid {world['other'].uid}" in r.stderr, r.stderr  # its directory is not theirs
    assert _status(world)["leaf_count"] == before + 2


@pytest.mark.parametrize("op", ["export", "submit", "sync", "shutdown", "forget", "frobnicate", 7])
def test_a_client_account_gets_only_the_recording_ops(world, recorder, op):
    cli, rec = world["cli"], world["rec"]
    r = cli.py(_REQUEST, world["socket"], rec.uid, json.dumps({"op": op}))
    assert r["ok"] is False and "not allowed for a client account" in r["error"], r
    assert recorder.poll() is None  # still running
    assert not os.path.exists(world["journal"] + ".dossier.json")


def test_a_client_account_may_append_and_read_status_and_the_owner_keeps_everything(world, recorder):
    cli, rec = world["cli"], world["rec"]
    st = cli.py(_REQUEST, world["socket"], rec.uid, json.dumps({"op": "status"}))
    assert st["ok"] and len(st["identity"]) == 64
    r = cli.py(_REQUEST, world["socket"], rec.uid, json.dumps({"op": "append", "leaf": "memory", "payload": {"x": 1}}))
    assert r["ok"] and r["index"] == st["leaf_count"]
    raw = json.dumps({"op": "event", "event_raw": json.dumps(PRE), "kind": None})
    r = cli.py(_REQUEST, world["socket"], rec.uid, raw)
    assert r["ok"] and r["leaf"] == "intent"
    # The recorder's own account may still use every op.
    ex = rec.py(_REQUEST, world["socket"], "", json.dumps({"op": "export"}))
    assert ex["ok"] and os.path.exists(ex["path"])
    assert stat.S_IMODE(os.stat(ex["path"]).st_mode) == 0o600
    os.unlink(ex["path"])
    assert rec.py(_REQUEST, world["socket"], "", json.dumps({"op": "sync"}))["ok"]


_RAW_CONNECT = """
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect(sys.argv[1])
except OSError as e:
    print(json.dumps({"connect": type(e).__name__, "errno": e.errno}))
    raise SystemExit
# Nothing is sent: the refusal comes before any request is read.
print(json.dumps({"reply": s.makefile("rb").readline().decode()}))
"""


def test_users_who_are_not_allowed_are_refused_before_a_request_is_read(world, recorder):
    other, outsider, rec = world["other"], world["outsider"], world["rec"]
    before = _status(world)["leaf_count"]
    r = other.py(_RAW_CONNECT, world["socket"])
    reply = json.loads(r["reply"])
    assert reply["ok"] is False and f"uid {other.uid} is not allowed" in reply["error"]
    r = other.py(_REQUEST, world["socket"], rec.uid, json.dumps({"op": "append", "leaf": "intent", "payload": 1}))
    assert r["ok"] is False and "not allowed" in r["error"]
    r = other.run(
        [sys.executable, "-m", "witness_log.hook", "--socket", world["socket"], "--daemon-user", rec.name, "--strict"],
        json.dumps(PRE),
    )
    assert r.returncode == 2 and "not allowed to use this recorder" in r.stderr, r.stderr
    # Not in the group: the socket's mode keeps it out altogether.
    r = outsider.py(_RAW_CONNECT, world["socket"])
    assert r == {"connect": "PermissionError", "errno": 13}, r
    assert _status(world)["leaf_count"] == before
    assert recorder.poll() is None


_TRY = """
import json, os, signal, sys
journal, pid, sock = sys.argv[1], int(sys.argv[2]), sys.argv[3]
out = {}
def attempt(name, fn):
    try:
        fn()
        out[name] = "allowed"
    except OSError as e:
        out[name] = type(e).__name__
attempt("read journal", lambda: open(journal, "rb").read())
attempt("list state dir", lambda: os.listdir(os.path.dirname(journal)))
attempt("read payload salts", lambda: open(journal + ".salts", "rb").read())
attempt("read daemon environment", lambda: open(f"/proc/{pid}/environ", "rb").read())
attempt("kill daemon", lambda: os.kill(pid, signal.SIGTERM))
attempt("remove socket", lambda: os.unlink(sock))
attempt("plant file next to socket", lambda: open(os.path.join(os.path.dirname(sock), "x"), "w").close())
print(json.dumps(out))
"""


def test_the_client_account_cannot_read_stop_or_rewrite_the_recorder(world, recorder):
    """What the separate account is for: the agent's account no longer
    reads the identity seed (in the journal header, or in the daemon's
    environment when sealed), stops the daemon, or touches the journal."""
    cli = world["cli"]
    r = cli.py(_TRY, world["journal"], recorder.pid, world["socket"])
    assert r == {
        "read journal": "PermissionError",
        "list state dir": "PermissionError",
        "read payload salts": "PermissionError",
        "read daemon environment": "PermissionError",
        "kill daemon": "PermissionError",
        "remove socket": "PermissionError",
        "plant file next to socket": "PermissionError",
    }, r
    assert recorder.poll() is None and os.path.exists(world["socket"])


def test_the_hook_without_daemon_user_still_refuses_another_accounts_daemon(world, recorder):
    cli, rec = world["cli"], world["rec"]
    r = cli.run([sys.executable, "-m", "witness_log.hook", "--socket", world["socket"], "--strict"], json.dumps(PRE))
    assert r.returncode == 2 and "owned by uid" in r.stderr, r.stderr
    r = cli.run(
        [sys.executable, "-m", "witness_log.hook", "--socket", world["socket"], "--daemon-user", world["other"].name, "--strict"],
        json.dumps(PRE),
    )
    assert r.returncode == 2 and f"neither root nor uid {world['other'].uid}" in r.stderr, r.stderr  # its directory is not theirs
    r = cli.run(
        [sys.executable, "-m", "witness_log.hook", "--socket", world["socket"], "--daemon-user", rec.name, "--autostart", "--journal", "/tmp/j"],
        json.dumps(PRE),
    )
    assert r.returncode == 2 and "--autostart cannot" in r.stderr, r.stderr


def test_the_recorder_refuses_a_socket_directory_that_is_not_its_own(world):
    rec = world["rec"]
    shared = os.path.join(world["base"], "shared")
    os.mkdir(shared, 0o1777)
    os.chmod(shared, 0o1777)
    try:
        r = rec.run(
            [
                sys.executable,
                "-m",
                "witness_log.hookd",
                "--journal",
                os.path.join(world["base"], "state", "other.jsonl"),
                "--socket",
                os.path.join(shared, "hookd.sock"),
                "--allow-client",
                world["cli"].name,
            ],
            timeout=30,
        )
        assert r.returncode == 2 and "not the recorder" in r.stderr, r.stderr
        assert os.listdir(shared) == []
    finally:
        os.rmdir(shared)
    # Its own directory, but under one the agent's account could rename.
    opened = os.path.join(world["base"], "opened")
    os.mkdir(opened)
    os.chown(opened, world["cli"].uid, world["cli"].gid)
    run = os.path.join(opened, "run")
    os.mkdir(run, 0o700)
    os.chown(run, rec.uid, rec.gid)
    try:
        r = rec.run(
            [sys.executable, "-m", "witness_log.hookd", "--journal", os.path.join(world["base"], "state", "other.jsonl"),
             "--socket", os.path.join(run, "hookd.sock"), "--allow-client", world["cli"].name],
            timeout=30,
        )
        assert r.returncode == 2 and f"{opened} is owned by uid {world['cli'].uid}" in r.stderr, r.stderr
    finally:
        shutil.rmtree(opened)


_FLOOD = """
import json, socket, sys, time
sock, n = sys.argv[1], int(sys.argv[2])
held, refused = [], 0
for _ in range(n):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(0.3)
    try:
        s.connect(sock)
        line = s.makefile("rb").readline()
    except socket.timeout:
        held.append(s)
        continue
    except OSError:
        s.close()
        continue
    refused += b"too many connections" in line
    s.close()
print(json.dumps({"held": len(held), "refused": refused}), flush=True)
sys.stdin.read()  # hold them until told
"""


def test_a_client_flooding_connections_cannot_stop_the_recorder_or_lock_out_another(world, recorder):
    """Independent review: idle connections from an allowed client used to
    run the daemon out of descriptors, and any accept() error stopped it.
    Now one account gets at most --max-connections-per-user (8 here); the
    rest are answered and closed at once, and other accounts still record."""
    cli, cli2, rec = world["cli"], world["cli2"], world["rec"]
    flood = subprocess.Popen(
        [sys.executable, "-c", _FLOOD, world["socket"], "200"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        user=cli.uid, group=cli.gid, extra_groups=cli.groups, cwd="/", env=ENV,
    )
    try:
        got = json.loads(flood.stdout.readline())
        assert got == {"held": 8, "refused": 192}, (got, flood.stderr.read() if flood.poll() is not None else "")
        before = _status(world)["leaf_count"]
        r = cli2.run([sys.executable, "-m", "witness_log.hook", "--socket", world["socket"], "--daemon-user", rec.name, "--strict"], json.dumps(PRE))
        assert r.returncode == 0, r.stderr
        r = cli.run([sys.executable, "-m", "witness_log.hook", "--socket", world["socket"], "--daemon-user", rec.name, "--strict"], json.dumps(PRE))
        assert r.returncode == 2 and "too many connections from uid" in r.stderr, r.stderr
        assert _status(world)["leaf_count"] == before + 1 and recorder.poll() is None
    finally:
        flood.stdin.close()
        flood.wait(15)
    # Released: the flooding account records again.
    for _ in range(50):
        r = cli.run([sys.executable, "-m", "witness_log.hook", "--socket", world["socket"], "--daemon-user", rec.name, "--strict"], json.dumps(PRE))
        if r.returncode == 0:
            break
        time.sleep(0.1)
    assert r.returncode == 0, r.stderr
    # The events say which account sent them (owner's export shows nothing of
    # payloads; the field is checked in test_hooks.py by disclosure).


def test_as_the_systemd_unit_runs_it(world):
    """deploy/hooks/witness-log-recorder.service: Group= is the socket group
    (no chown needed, so its system-call filter can deny @chown) and
    RuntimeDirectory= leaves the directory 0750 with that group."""
    import grp

    rec, cli = world["rec"], world["cli"]
    gid = grp.getgrnam(world["group"]).gr_gid
    run = os.path.join(world["base"], "run-unit")
    os.mkdir(run, 0o750)
    os.chown(run, rec.uid, gid)
    os.chmod(run, 0o750)
    sock = os.path.join(run, "hookd.sock")
    journal = os.path.join(world["base"], "state", "unit.jsonl")
    proc = subprocess.Popen(
        [sys.executable, "-m", "witness_log.hookd", "--journal", journal, "--socket", sock,
         "--allow-client", cli.name, "--socket-group", world["group"]],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        user=rec.uid, group=gid, extra_groups=[], cwd="/", env=ENV, umask=0o077,
    )
    try:
        deadline = time.time() + 15
        while not os.path.exists(sock):
            assert proc.poll() is None, proc.stderr.read()
            assert time.time() < deadline
            time.sleep(0.05)
        st = os.lstat(sock)
        assert st.st_gid == gid and stat.S_IMODE(st.st_mode) == 0o660
        r = cli.run([sys.executable, "-m", "witness_log.hook", "--socket", sock, "--daemon-user", rec.name, "--strict"], json.dumps(PRE))
        assert r.returncode == 0, r.stderr
        st = os.stat(journal)
        assert stat.S_IMODE(st.st_mode) == 0o600 and st.st_gid == gid  # the group, but no group bits
        proc.send_signal(15)  # as systemctl stop: a clean shutdown
        assert proc.wait(15) == 0
        assert not os.path.exists(sock)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(5)


def test_a_recorder_with_allowed_clients_needs_an_explicit_socket_and_known_users(world):
    rec = world["rec"]
    for extra, needle in (
        (["--allow-client", world["cli"].name], "needs --socket"),
        (["--socket", world["socket"] + "2", "--allow-client", "no-such-user-wl"], "no such user"),
        (["--socket", world["socket"] + "2", "--allow-client", world["cli"].name, "--socket-group", "no-such-group-wl"], "no such group"),
    ):
        r = rec.run([sys.executable, "-m", "witness_log.hookd", "--journal", os.path.join(world["base"], "state", "x.jsonl"), *extra])
        assert r.returncode == 2 and needle in r.stderr, (extra, r.stderr)
    assert not os.path.exists(os.path.join(world["base"], "state", "x.jsonl"))  # never opened
