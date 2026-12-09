"""witness-log-hookd: holds one journal open behind a Unix socket so
short-lived hook processes (``witness-log-hook``, ``witness-log hook``) can
append to it.

::

    witness-log-hookd --journal ~/.witness-log/claude-code.jsonl
    witness-log-hookd --journal agent.jsonl --socket /run/user/1000/wl.sock \\
        --directory trusted.json --submit-every 50

    # a recorder in its own account, which the account "alice" may use
    witness-log-hookd --journal /var/lib/witness-log-recorder/hooks.jsonl \\
        --socket /run/witness-log-recorder/hookd.sock \\
        --allow-client alice --socket-group witness-log-hook \\
        --directory /etc/witness-log/trusted.json --submit-every 1

A journal admits one writer, and a hook runs as a fresh process per tool
call, so without a daemon two hooks firing at once (parallel tool calls)
fight over the lock and resuming the journal per call mints a session
key each time. The daemon resumes once and serves appends over the
socket; the socket is created 0600 and the journal is sealed when
``WITNESS_LOG_IDENTITY_SEED_ENV`` is set (see ``witness_log.open``).

The socket carries every tool call's input and output in plaintext, so
it lives where only this user can reach it: ``$XDG_RUNTIME_DIR``, or
else a ``witness-log-<uid>`` directory under the system temp directory
that the daemon creates 0700 and refuses to use if it exists owned by
someone else, is not a directory, or grants group or other access.
``witness-log-hook`` checks the socket's owner, and the daemon's uid
(``SO_PEERCRED`` on Linux, ``getpeereid`` on macOS and the BSDs), before
it sends anything.

**A recorder in another account** (``--allow-client USER``, repeatable):
the agent's account can then no longer read the identity seed or the
journal, stop the daemon, or rewrite what it recorded. ``--socket`` is
required; its directory must be the daemon's own and writable by no one
else, and the daemon sets it to mode 0750 and the socket to 0660, both
with group ``--socket-group`` (default: the daemon's primary group), the
group the allowed users are in. Nothing is world-accessible, and every
directory above the socket's must be owned by root or the recorder and
writable by no one else (sticky directories excepted). Every
connection's peer uid must be the daemon's own or an allowed client's;
any other connection is answered with an error and closed before a
request is read. Every event recorded then carries ``"recorded_from":
{"uid", "user"}``, the account the kernel says sent it. Connections are
capped (``--max-connections``, and ``--max-connections-per-user`` per
account; extras get an error and are closed at once), each request must
arrive within 10 s, and no accept error stops the daemon: only
``shutdown`` or SIGTERM does. A client account gets a restricted set of
ops:

==============  ===========  ==============  =============================================
op              own account  allowed client  why
==============  ===========  ==============  =============================================
``event``       yes          yes             what hooks send (0.7.4+)
``append``      yes          yes             what hooks sent through 0.7.3
``status``      yes          yes             read-only; the hook's ``--expect-identity``
                                             check needs it
``export``      yes          no              writes ``<journal>.dossier.json`` and hands
                                             out the record: the operator's call
``submit``      yes          no              witnessing rounds on demand; a client's own
                                             intents are witnessed through ``event`` with
                                             ``require_witnessed``
``sync``        yes          no              nothing a client needs: every append is
                                             fsynced before its reply
``shutdown``    yes          no              stopping the recorder is what the agent must
                                             not be able to do
anything else   (unknown)    no              default deny: a new op is the owner's until
                                             it is added to :data:`CLIENT_OPS`
==============  ===========  ==============  =============================================

Protocol (one JSON object per line, one reply per request)::

    {"op": "event", "event_raw": <the text the hook read from stdin>,
     "kind": null|"intent"|"result"|"memory", "require_witnessed": false,
     "timeout": <seconds, optional>}
        -> {"ok": true, "index": n, "tree_size": n, "root": hex, "leaf": kind}
    {"op": "append", "leaf": "intent"|"result"|"memory", "payload": <JSON>}
        -> {"ok": true, "index": n, "tree_size": n, "root": hex}
    {"op": "status"}  -> {"ok": true, "leaf_count", "root", "identity", "journal",
                          "witnessed", "last_verdict"}
    {"op": "export"}  -> {"ok": true, "path", "sha256", "bytes"}   (<journal>.dossier.json)
    {"op": "submit"}  -> {"ok": true, "verdict", ...}               (needs --directory)
    {"op": "sync"}    -> {"ok": true}
    {"op": "shutdown"} -> {"ok": true}; the daemon exits

``event`` turns the host's event into a leaf here, with
:func:`witness_log._hook_event.classify_event`, so every hook client (the
Python one and the native ``witness-log hook``) records the same leaf for
the same input; text that is not JSON is answered with the parser's
message and not recorded. With ``"require_witnessed": true`` the reply
says ``"needs_witness"``: true for an intent and for any event not
*certainly* a result or memory event (one too deeply nested to parse, say:
its content must not decide that it escapes the gate). For those it waits,
until ``--witness-timeout`` (or the request's shorter ``"timeout"``) after
the request arrived, for a witnessing round that covers the leaf, and adds
``"covered"`` (at least ``--min-witnesses`` cosigned a head that includes
it AND that checkpoint verifies WITNESSED against ``--directory``:
independent operators, ``--subject-org``'s own witnesses not counted),
``"cosigned_size"``, ``"verdict"`` and, when not covered,
``"witness_error"``. Parallel requests share rounds. Hook clients block
unless ``covered`` is true or ``needs_witness`` is false.

Errors: ``{"ok": false, "error": "..."}``. The payload is committed as RFC
8785 canonical JSON (``witness_log.canonical_json``) and fsynced before
the reply, so a hook that got ``ok`` knows the leaf is on disk.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import signal
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple, Union

from . import _core, canonical_json, identity_seed_from_env, normalize_label
from . import open as open_journal
from ._fs import write_private
from ._hook_event import LEAF_KINDS, classify_event

MAX_REQUEST_BYTES = 4_000_000

#: How long a connection may take to deliver each request: idle or
#: trickling clients do not hold connections (or threads) open.
REQUEST_TIMEOUT = 10.0

#: Each event a recorder with allowed clients records carries
#: ``{"uid": n, "user": name}`` of the account that sent it under this key.
PEER_FIELD = "recorded_from"

#: The ops an allowed client account (``--allow-client``) may use; any
#: other op is the recorder's own account's. See the module docstring.
CLIENT_OPS: FrozenSet[str] = frozenset({"event", "append", "status"})

#: The longest ``--witness-timeout``: a host kills a hook that runs too long,
#: and a killed hook may not block the tool call it was meant to gate.
MAX_WITNESS_TIMEOUT = 300.0


def fallback_socket_dir() -> str:
    """``<tmpdir>/witness-log-<uid>``: the per-user directory the socket
    lives in when there is no ``$XDG_RUNTIME_DIR``."""
    uid = os.getuid() if hasattr(os, "getuid") else 0
    return os.path.join(tempfile.gettempdir(), f"witness-log-{uid}")


def default_socket_path() -> str:
    """``$XDG_RUNTIME_DIR/witness-log-hookd.sock`` when that directory
    exists (per-user, 0700, cleaned at logout), else
    ``<tmpdir>/witness-log-<uid>/hookd.sock`` (see
    :func:`private_dir`). Through 0.6.0 the fallback was
    ``<tmpdir>/witness-log-hookd-<uid>.sock``, a name in a shared
    directory that another local user could bind first and so receive
    every tool call. No side effects: the daemon creates the directory."""
    run = os.environ.get("XDG_RUNTIME_DIR")
    if run and os.path.isdir(run):
        return os.path.join(run, "witness-log-hookd.sock")
    return os.path.join(fallback_socket_dir(), "hookd.sock")


def private_dir(path: str) -> str:
    """Create ``path`` mode 0700, or accept it if it already is a
    directory (not a symlink) owned by this user with no group or other
    permissions. Raises ``OSError`` otherwise: in a shared temp directory
    someone else may have created it to receive the hook's traffic."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    return check_private_dir(path)


def check_private_dir(path: str) -> str:
    """:func:`private_dir` without creating anything: raises ``OSError``
    unless ``path`` is a directory (not a symlink) owned by this user with
    no group or other permissions."""
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f"{path} exists and is not a directory; refusing to put the hook socket there")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise OSError(
            f"{path} is owned by uid {st.st_uid}, not you (uid {os.getuid()}); another user may have "
            "created it to receive your tool calls. Refusing it: remove it, or pass --socket"
        )
    if st.st_mode & 0o077:
        raise OSError(f"{path} has mode {oct(st.st_mode & 0o777)}; it must be 0700. Refusing it: chmod 700 it, or remove it")
    return path


def shared_dir(path: str, gid: int) -> str:
    """The socket directory of a recorder that serves other accounts:
    create ``path`` (mode 0750, group ``gid``), or accept a directory (not
    a symlink) that this user owns and that neither its group nor others
    can write, then give it group ``gid`` and mode 0750. Raises
    ``OSError`` otherwise: whoever can write the directory can replace the
    socket."""
    try:
        os.mkdir(path, 0o750)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f"{path} exists and is not a directory; refusing to put the recorder's socket there")
    if st.st_uid != os.geteuid():
        raise OSError(
            f"{path} is owned by uid {st.st_uid}, not the recorder (uid {os.geteuid()}): the directory of a socket other "
            "accounts use must be the recorder's own (systemd: RuntimeDirectory=)"
        )
    if st.st_mode & 0o022:
        raise OSError(
            f"{path} has mode {oct(st.st_mode & 0o777)}: its group or others can write it, and so replace the socket. "
            "Refusing it: it must be 0750"
        )
    try:
        if st.st_gid != gid:
            os.chown(path, -1, gid)
        if st.st_mode & 0o7777 != 0o750:
            os.chmod(path, 0o750)
    except OSError as e:
        raise OSError(
            f"cannot give {path} group {gid} and mode 0750 ({e}); the recorder must be a member of --socket-group "
            "(systemd: SupplementaryGroups=)"
        ) from e
    return path


def ancestor_problem(path: str, owner: int) -> Optional[str]:
    """Why a directory holding ``path`` could let someone other than root
    or uid ``owner`` replace it, or None: every directory from ``path``'s
    resolved parent up to ``/`` must be owned by root or ``owner`` and not
    writable by its group or others, unless sticky (as ``/tmp``: nobody
    renames there what they do not own). The recorder checks its socket's
    directories at start, and the hook with ``--daemon-user`` before it
    connects (the native client words it the same). A directory that does
    not exist is not a problem here: connecting fails, with its reason."""
    d = os.path.realpath(os.path.dirname(os.path.abspath(path)))
    if not os.path.isdir(d):
        return None
    while True:
        st = os.stat(d)
        if st.st_uid not in (0, owner):
            return f"{d} is owned by uid {st.st_uid}, neither root nor uid {owner}: whoever owns it can replace the socket"
        if st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
            return f"{d} has mode {oct(st.st_mode & 0o7777)}: its group or others can write it, and so replace the socket"
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


@functools.lru_cache(maxsize=1)
def _getpeereid() -> Optional[Callable[..., int]]:
    """libc's ``getpeereid`` (macOS and the BSDs), or None. Linux has
    ``SO_PEERCRED`` instead."""
    if sys.platform.startswith(("linux", "win", "cygwin")):
        return None
    try:
        import ctypes
        import ctypes.util
    except ImportError:
        return None
    for name in (None, ctypes.util.find_library("c")):
        try:
            fn = ctypes.CDLL(name, use_errno=True).getpeereid
        except (OSError, AttributeError, TypeError):
            continue
        fn.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)]
        fn.restype = ctypes.c_int
        return fn  # type: ignore[no-any-return]
    return None


def peer_credentials_available() -> bool:
    """Whether :func:`peer_uid` can tell who is at the other end here."""
    return (sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED")) or _getpeereid() is not None


def peer_uid(s: socket.socket) -> Optional[int]:
    """The uid of the process at the other end of a connected Unix
    socket: ``SO_PEERCRED`` on Linux, ``getpeereid`` on macOS and the BSDs,
    None where neither is available. Raises ``OSError`` when the call
    fails."""
    if sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"):
        _pid, uid, _gid = struct.unpack("iII", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII")))
        return int(uid)
    fn = _getpeereid()
    if fn is None:
        return None
    import ctypes

    uid, gid = ctypes.c_uint32(), ctypes.c_uint32()
    if fn(s.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return int(uid.value)


def resolve_uid(user: Union[str, int]) -> int:
    """The uid of a user name or a numeric uid. Raises ``ValueError`` for
    a name with no account."""
    if isinstance(user, int) or str(user).isdigit():
        return int(user)
    import pwd

    try:
        return pwd.getpwnam(str(user)).pw_uid
    except KeyError:
        raise ValueError(f"no such user {user!r}") from None


def resolve_gid(group: Union[str, int]) -> int:
    """The gid of a group name or a numeric gid. Raises ``ValueError`` for
    an unknown name."""
    if isinstance(group, int) or str(group).isdigit():
        return int(group)
    import grp

    try:
        return grp.getgrnam(str(group)).gr_gid
    except KeyError:
        raise ValueError(f"no such group {group!r}") from None


#: sockaddr_un.sun_path: 108 bytes on Linux, 104 on macOS and the BSDs,
#: including the terminating NUL.
SUN_PATH_MAX = 108 if sys.platform.startswith("linux") else 104
# bind() first binds a staged name, <dir>/.hookd-XXXXXXXX/s, then renames it.
_STAGED_EXTRA = len("/.hookd-XXXXXXXX/s")


def socket_path_problem(socket_path: str) -> Optional[str]:
    """Why ``socket_path`` cannot be bound, or None. A Unix socket path is
    limited to :data:`SUN_PATH_MAX` bytes (with the NUL): through 0.7.2 a
    longer one surfaced only as the daemon "did not come up"."""
    path = os.path.abspath(os.path.expanduser(socket_path))
    longest = max(len(os.fsencode(path)), len(os.fsencode(os.path.dirname(path))) + _STAGED_EXTRA)
    if longest >= SUN_PATH_MAX:
        return (
            f"the socket path {path} is too long for a Unix socket ({longest} bytes with the daemon's staging name; "
            f"the limit is {SUN_PATH_MAX - 1}): pass a shorter --socket"
        )
    return None


def _refuse_live_socket(socket_path: str) -> None:
    """Raise if a daemon already answers on ``socket_path``."""
    if not os.path.exists(socket_path):
        return
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.5)
        probe.connect(socket_path)
    except OSError:
        return  # stale: bind() replaces it
    finally:
        probe.close()
    raise OSError(f"another witness-log-hookd is already listening on {socket_path}")


def journal_identity(journal: str) -> Optional[str]:
    """The identity public key (hex) ``journal`` is bound to, read from its
    header line without resuming it (a resume appends a key binding), or
    None when there is no journal. Raises ``ValueError`` for a header that
    does not parse."""
    try:
        with open(journal, "rb") as f:
            first = f.readline()
    except FileNotFoundError:
        return None
    try:
        head = json.loads(first)
        if head.get("identity_pubkey_hex"):
            have = str(head["identity_pubkey_hex"]).lower()
            if len(have) != 64 or any(c not in "0123456789abcdef" for c in have):
                raise ValueError(f"identity_pubkey_hex is not 64 hex characters: {have[:80]!r}")
            return have
        return _core.WitnessLog.resume(bytes.fromhex(head["identity_bytes_hex"]), 0).identity_pubkey_hex()
    except (ValueError, KeyError, TypeError, AttributeError, _core.WitnessLogError) as e:
        raise ValueError(f"{journal}: unreadable journal header ({e})") from e


def check_expected_identity(journal: str, expected: Optional[str]) -> Optional[str]:
    """With ``expected`` (64 hex), refuse a journal bound to another
    identity, and refuse to create one unless the identity seed configured
    in the environment (``WITNESS_LOG_IDENTITY_SEED_ENV``) is that identity:
    an agent that deleted the journal and its state must not get a fresh
    identity that witnesses with open enrollment then cosign. Returns the
    normalised expectation."""
    if not expected:
        return None
    want = expected.strip().lower()
    if len(want) != 64 or any(c not in "0123456789abcdef" for c in want):
        raise ValueError(f"--expect-identity must be 64 hex characters, got {expected!r}")
    have = journal_identity(journal)
    if have is None:
        seed = identity_seed_from_env()
        have = _core.WitnessLog.resume(seed, 0).identity_pubkey_hex() if seed is not None else None
        if have != want:
            raise OSError(
                f"refusing to create {journal}: it does not exist, and a new journal would get a new identity, not "
                f"the expected {want}. If the journal was deleted, restore it (its witnessed history is what "
                "counts); start without --expect-identity only to begin a new identity on purpose"
            )
    elif have != want:
        raise OSError(f"refusing {journal}: it is bound to identity {have}, not the expected {want}")
    return want


class Hookd:
    """The daemon. ``serve_forever()`` blocks; ``shutdown()`` from another
    thread (or the ``shutdown`` op) stops it.

    ``allow_clients`` (user names or uids) makes it a recorder other
    accounts may use, with the restricted op set :data:`CLIENT_OPS`; it
    needs an explicit ``socket_path`` (see the module docstring)."""

    def __init__(
        self,
        journal: str,
        socket_path: Optional[str] = None,
        *,
        directory: Optional[str] = None,
        submit_every: int = 0,
        subject_org: Optional[str] = None,
        min_witnesses: int = 2,
        expect_identity: Optional[str] = None,
        allow_clients: Optional[Sequence[Union[str, int]]] = None,
        socket_group: Optional[Union[str, int]] = None,
        witness_timeout: float = 15.0,
        max_connections: int = 256,
        max_connections_per_user: int = 32,
    ) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise OSError("witness-log-hookd needs Unix domain sockets")
        if int(max_connections) < 1 or int(max_connections_per_user) < 1:
            raise ValueError("--max-connections and --max-connections-per-user must be at least 1")
        self.max_connections = int(max_connections)
        self.max_connections_per_user = int(max_connections_per_user)
        self.journal = journal
        self.directory = directory
        self.submit_every = submit_every
        self.min_witnesses = max(1, int(min_witnesses))
        # The organisation that operates this journal: its own witnesses
        # never count as independent of it (as `verify --subject-org`).
        self.subject_org = subject_org if subject_org and normalize_label(subject_org) else None
        if not 0 < float(witness_timeout) <= MAX_WITNESS_TIMEOUT:
            raise ValueError(f"--witness-timeout must be more than 0 and at most {MAX_WITNESS_TIMEOUT:g} seconds")
        self.witness_timeout = float(witness_timeout)
        # Everything that can fail is checked before the journal is opened:
        # opening resumes it, and every resume appends a key binding (a
        # daemon retried per hook call used to add one per failed start).
        self.uid: Optional[int] = os.geteuid() if hasattr(os, "geteuid") else None
        self.allowed_uids: Optional[FrozenSet[int]] = None
        self.socket_gid: Optional[int] = None
        if allow_clients:
            if not socket_path:
                raise ValueError(
                    "--allow-client needs --socket: a directory of the recorder's own for the socket "
                    "(e.g. /run/witness-log-recorder/hookd.sock)"
                )
            if not peer_credentials_available():
                raise OSError(
                    "--allow-client needs the uid of each connecting process (SO_PEERCRED or getpeereid), "
                    "which this platform does not provide"
                )
            self.allowed_uids = frozenset(resolve_uid(u) for u in allow_clients)
            self.socket_gid = resolve_gid(socket_group) if socket_group is not None else os.getegid()
        elif socket_group is not None:
            raise ValueError("--socket-group needs --allow-client")
        self.socket_path = socket_path or default_socket_path()
        problem = socket_path_problem(self.socket_path)
        if problem:
            raise OSError(problem)
        if self.allowed_uids is not None:
            # The socket's directories are checked here, before the journal
            # is opened: a misconfigured unit that restarts forever must not
            # append a key binding on every attempt.
            assert self.socket_gid is not None
            shared_dir(os.path.dirname(os.path.abspath(self.socket_path)), self.socket_gid)
            problem = ancestor_problem(self.socket_path, os.geteuid())
            if problem:
                raise OSError(f"refusing {self.socket_path}: {problem}")
        _refuse_live_socket(self.socket_path)
        self.expect_identity = check_expected_identity(journal, expect_identity)
        self.log = open_journal(journal)
        got = self.log.identity_pubkey_hex()
        if self.expect_identity and got != self.expect_identity:
            self.log.close()
            raise OSError(f"refusing {journal}: it is bound to identity {got}, not the expected {self.expect_identity}")
        self._lock = threading.RLock()
        # Witnessing rounds run one at a time: each reads and writes
        # <journal>.witnesses.json. Never held while waiting for _lock.
        self._submit_lock = threading.Lock()
        self._since_submit = 0
        self.last_verdict: Optional[str] = None
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        # require_witnessed: the largest tree size this process got
        # cosigned by at least min_witnesses, and the rounds run for waiters.
        self._wcond = threading.Condition()
        self._covered = 0
        self._round_wanted = False
        self._rounds_started = 0
        self._rounds_finished = 0
        self._round_error: Optional[str] = None
        self._worker: Optional[threading.Thread] = None
        # Open connections, in all and per peer uid (allowed clients).
        self._conn_lock = threading.Lock()
        self._open = 0
        self._open_by_uid: Dict[Optional[int], int] = {}
        self._peer_names: Dict[int, Optional[str]] = {}
        self._last_accept_error = 0.0

    def client_group_problems(self) -> List[str]:
        """Allowed clients that are not in the socket's group, and so
        cannot open the socket (the daemon starts anyway; they are told
        why at connect, as permission denied)."""
        if self.allowed_uids is None or self.socket_gid is None:
            return []
        import grp
        import pwd

        try:
            members = set(grp.getgrgid(self.socket_gid).gr_mem)
        except KeyError:
            members = set()
        out = []
        for uid in sorted(self.allowed_uids):
            try:
                pw = pwd.getpwuid(uid)
            except KeyError:
                out.append(f"uid {uid} has no account")
                continue
            if pw.pw_gid != self.socket_gid and pw.pw_name not in members:
                out.append(
                    f"{pw.pw_name} (uid {uid}) is not in group {self.socket_gid}, so it cannot open the socket "
                    f"(usermod -aG <group> {pw.pw_name}, then log in again)"
                )
        return out

    # -- requests ---------------------------------------------------------------

    def handle(self, req: Dict[str, Any], *, privileged: bool = True, peer: Optional[int] = None) -> Dict[str, Any]:
        """One request. ``privileged`` is False for an allowed client
        account, which may only use :data:`CLIENT_OPS`. ``peer`` is the
        sending process's uid (a recorder with allowed clients reads it),
        recorded with every event as :data:`PEER_FIELD`."""
        arrived = time.monotonic()
        op = req.get("op")
        if not privileged and not (isinstance(op, str) and op in CLIENT_OPS):
            return {
                "ok": False,
                "error": f"op {op!r} is not allowed for a client account of this recorder; only its own account "
                f"(uid {self.uid}) may use it",
            }
        if op == "event":
            raw = req.get("event_raw")
            if not isinstance(raw, str):
                return {"ok": False, "error": "event_raw must be the text the hook read from stdin, as a string"}
            kind = req.get("kind")
            if kind is not None and kind not in LEAF_KINDS:
                return {"ok": False, "error": f'kind must be "intent", "result", "memory" or null, got {kind!r}'}
            try:
                leaf, payload, certain = classify_event(raw, kind)
            except ValueError as e:
                # Not JSON: not recorded, and the hook prints this message
                # (the one witness-log-hook printed itself through 0.7.3).
                return {"ok": False, "error": str(e)}
            if peer is not None:
                payload = {**payload, PEER_FIELD: self._peer_record(peer)}
            gate = req.get("require_witnessed") is True
            # Witness every leaf not certainly a result or memory event:
            # what the agent wrote must not decide that it needs no witness.
            needs = gate and (leaf == "intent" or not certain)
            wait = self.witness_timeout
            asked = req.get("timeout")
            if isinstance(asked, (int, float)) and not isinstance(asked, bool) and asked > 0:
                wait = min(wait, float(asked))
            out = self._append(leaf, payload, witness=needs, deadline=arrived + wait)
            if out.get("ok"):
                out["leaf"] = leaf
                if gate:
                    out["needs_witness"] = needs
            return out
        if op == "append":
            leaf = req.get("leaf", "intent")
            if leaf not in LEAF_KINDS:
                return {"ok": False, "error": f'leaf must be "intent", "result" or "memory", got {leaf!r}'}
            payload = req.get("payload")
            if peer is not None:
                if isinstance(payload, dict) and PEER_FIELD in payload:
                    return {"ok": False, "error": f"{PEER_FIELD} is the recorder's to set"}
                who = self._peer_record(peer)
                payload = {**payload, PEER_FIELD: who} if isinstance(payload, dict) else {"payload": payload, PEER_FIELD: who}
            return self._append(leaf, payload)
        if op == "status":
            with self._lock:
                size = self.log.tree_size()
                return {
                    "ok": True,
                    "leaf_count": size,
                    "root": self.log.root_hex(),
                    "identity": self.log.identity_pubkey_hex(),
                    "journal": self.log.path(),
                    "witnessed": self._witnessed(size),
                    "last_verdict": self.last_verdict,
                }
        if op == "export":
            with self._lock:
                self.log.sync()
                if self.directory is not None and self._since_submit > 0:
                    self._submit()  # the export is what gets handed on; witness the head first
                dossier = self.log.to_dossier_json()
                witnessed = self.log.witnessed_dossier_json()
                if witnessed and json.loads(witnessed).get("checkpoint", {}).get("tree_size") == self.log.tree_size():
                    dossier = witnessed
                data = dossier.encode()
            path = self.log.path() + ".dossier.json"
            write_private(path, data)
            return {"ok": True, "path": path, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
        if op == "submit":
            if self.directory is None:
                return {"ok": False, "error": "the daemon was started without --directory"}
            r = self._submit()
            if r is None:
                return {"ok": False, "error": self.last_verdict or "submit failed"}
            return r
        if op == "sync":
            with self._lock:
                self.log.sync()
            return {"ok": True}
        if op == "shutdown":
            self._stop.set()
            return {"ok": True}
        return {"ok": False, "error": f"unknown op {op!r}"}

    def _peer_record(self, uid: int) -> Dict[str, Any]:
        """``{"uid", "user"}`` for a peer: the account the kernel says sent
        an event (``user`` when the uid has a name)."""
        if uid not in self._peer_names:
            try:
                import pwd

                self._peer_names[uid] = pwd.getpwuid(uid).pw_name
            except (ImportError, KeyError):
                self._peer_names[uid] = None
        name = self._peer_names[uid]
        return {"uid": uid, "user": name} if name else {"uid": uid}

    def _append(self, leaf: str, payload: Any, *, witness: bool = False, deadline: Optional[float] = None) -> Dict[str, Any]:
        try:
            # Strict: a NaN would be committed as the string "nan", the
            # same bytes as that string. The hook clients send such an
            # event as its raw text instead (_hook_event.exact_payload).
            data = canonical_json(payload, strict=True)
        except (ValueError, TypeError) as e:
            return {"ok": False, "error": f"payload has no exact canonical JSON form: {e}"}
        with self._lock:
            idx = getattr(self.log, f"append_{leaf}")(data)
            self.log.sync()
            out: Dict[str, Any] = {"ok": True, "index": idx, "tree_size": self.log.tree_size(), "root": self.log.root_hex()}
            self._since_submit += 1
            # A leaf that waits for its own round is witnessed by it.
            due = not witness and self.directory is not None and 0 < self.submit_every <= self._since_submit
        if due:
            self._submit()
        if witness:
            out.update(self._await_witnessed(idx, deadline if deadline is not None else time.monotonic() + self.witness_timeout))
        return out

    def _await_witnessed(self, index: int, deadline: float) -> Dict[str, Any]:
        """Wait, until ``deadline`` (``time.monotonic()``; the request's
        arrival plus ``--witness-timeout`` or the client's shorter
        ``timeout``), for a round that covers leaf ``index``: at least
        ``min_witnesses`` cosigned it and its checkpoint verifies WITNESSED
        against ``--directory``. Only a round that starts after the leaf was
        appended can: it fails the wait if it does not cover it, and
        parallel waiters share it."""
        if self.directory is None:
            return {
                "covered": False,
                "cosigned_size": 0,
                "witness_error": "the daemon was started without --directory, so nothing can be witnessed",
            }
        need = index + 1
        with self._wcond:
            if self._worker is None:
                self._worker = threading.Thread(target=self._witness_worker, name="hookd-witness", daemon=True)
                self._worker.start()
            mine = self._rounds_started + 1
            if self._covered < need:
                self._round_wanted = True
                self._wcond.notify_all()
            while self._covered < need:
                why = None
                if self._rounds_finished >= mine:
                    why = self._round_error or "the witnessing round did not cover it"
                elif self._stop.is_set():
                    why = "the daemon is shutting down"
                elif time.monotonic() >= deadline:
                    why = "no witnessing round covered it in time (--witness-timeout, or the hook's --timeout)"
                if why is not None:
                    return {"covered": False, "cosigned_size": self._covered, "verdict": self.last_verdict, "witness_error": why}
                self._wcond.wait(min(0.5, max(0.0, deadline - time.monotonic())))
            return {"covered": True, "cosigned_size": self._covered, "verdict": self.last_verdict}

    def _witness_worker(self) -> None:
        """Runs a round whenever a waiter asks for one."""
        while True:
            with self._wcond:
                while not self._round_wanted and not self._stop.is_set():
                    self._wcond.wait(0.5)
                if self._stop.is_set():
                    return
                self._round_wanted = False
                self._rounds_started += 1
            r = self._submit()
            with self._wcond:
                if r is None or not r.get("ok"):
                    self._round_error = (r or {}).get("error") or self.last_verdict or "the witnessing round failed"
                elif r.get("verdict") != "witnessed":
                    self._round_error = (
                        f"{r.get('cosignatures')} witnesses cosigned size {r.get('tree_size')}, but that checkpoint "
                        f"verifies {r.get('verdict')!r} against --directory, not 'witnessed' (it needs independent "
                        "operators)"
                    )
                self._rounds_finished += 1
                self._wcond.notify_all()

    def _witnessed(self, size: int) -> bool:
        try:
            with open(self.log.path() + ".witnesses.json", encoding="utf-8") as f:
                st = json.load(f)
            n = int(st.get("cosigned_size") or 0)
            return n == size and self.log.root_hex_at(n) == str(st.get("cosigned_root", "")).lower()
        except (OSError, ValueError, TypeError):
            return False

    def _submit(self) -> Optional[Dict[str, Any]]:
        """One witnessing round. The result's ``ok`` is whether at least
        ``min_witnesses`` cosigned (through 0.7.2 the ``submit`` op said
        ok whatever the witnesses answered, even when all of them refused);
        ``refused`` lists the witnesses that answered 422, which means
        this journal contradicts what they already cosigned for this
        identity. A failed round is logged to stderr. Rounds run one at a
        time."""
        with self._lock:
            self._since_submit = 0
        with self._submit_lock:
            try:
                out = self.log.submit(self.directory, min=self.min_witnesses, subject_org=self.subject_org)
            except Exception as e:  # noqa: BLE001 -- witnessing must not take the daemon down
                self.last_verdict = f"error: {type(e).__name__}: {e}"
                sys.stderr.write(f"witness-log-hookd: submit failed: {e}\n")
                return None
        out = {k: v for k, v in out.items() if k != "dossier"}
        self.last_verdict = out.get("verdict")
        refused = [o.get("witness") for o in out.get("outcomes", []) if o.get("status") == 422]
        out["ok"] = int(out.get("cosignatures") or 0) >= self.min_witnesses
        out["min_witnesses"] = self.min_witnesses
        out["refused"] = refused
        if out["ok"]:
            if out.get("verdict") == "witnessed":
                # Covered, for require_witnessed: enough cosignatures AND
                # the verdict the directory gives them (independent
                # operators, --subject-org's own witnesses not counted).
                with self._wcond:
                    self._covered = max(self._covered, int(out.get("tree_size") or 0))
                    self._wcond.notify_all()
        else:
            why = f"{out.get('cosignatures', 0)}/{out.get('contacted', 0)} witnesses cosigned size {out.get('tree_size')}; need {self.min_witnesses}"
            if refused:
                why += (
                    f"; {len(refused)} refused it (422: this journal contradicts what they already cosigned for this "
                    "identity: it was rewritten, truncated or replaced)"
                )
            out["error"] = why
            sys.stderr.write(f"witness-log-hookd: submit failed: {why}\n")
        return out

    # -- socket -------------------------------------------------------------------

    def bind(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.socket_path))
        shared = self.allowed_uids is not None and self.socket_gid is not None
        if shared:
            assert self.socket_gid is not None
            shared_dir(parent, self.socket_gid)
            problem = ancestor_problem(self.socket_path, os.geteuid())
            if problem:
                raise OSError(f"refusing {self.socket_path}: {problem}")
        elif parent == os.path.abspath(fallback_socket_dir()):
            private_dir(parent)
        if os.path.exists(self.socket_path):
            # A live daemon answers; a stale socket file does not.
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.settimeout(0.5)
                probe.connect(self.socket_path)
            except OSError:
                os.unlink(self.socket_path)
            else:
                probe.close()
                raise OSError(f"another witness-log-hookd is already listening on {self.socket_path}")
            finally:
                probe.close()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # Bind inside a private 0700 directory, set the mode, then move the
        # socket into place: no moment where it is reachable with a wider
        # mode, and no umask change (umask is process-wide; the in-process
        # daemon of a 100,000-agent run made sibling threads' CLI output 0600).
        private = tempfile.mkdtemp(prefix=".hookd-", dir=os.path.dirname(os.path.abspath(self.socket_path)) or ".")
        staged = os.path.join(private, "s")
        try:
            s.bind(staged)
            if shared:
                # Group members may connect (a Unix socket needs write
                # permission); who they are is checked per connection. A
                # recorder whose primary group is the socket group (systemd
                # Group=) needs no chown.
                if os.stat(staged).st_gid != self.socket_gid:
                    os.chown(staged, -1, self.socket_gid)
                os.chmod(staged, 0o660)
            else:
                os.chmod(staged, 0o600)
            os.rename(staged, self.socket_path)
        except OSError:
            s.close()
            raise
        finally:
            try:
                os.rmdir(private)
            except OSError:
                pass
        s.listen(64)
        s.settimeout(0.5)
        self._sock = s

    def serve_forever(self) -> None:
        if self._sock is None:
            self.bind()
        assert self._sock is not None
        backoff = 0.0
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = self._sock.accept()
                except socket.timeout:  # noqa: UP041 -- an alias of TimeoutError only from 3.10
                    continue
                except OSError as e:
                    # Out of descriptors (EMFILE), memory, a connection that
                    # went away: never a reason to stop recording. Only
                    # shutdown ends this loop.
                    if self._stop.is_set():
                        break
                    backoff = min(1.0, max(0.05, backoff * 2))
                    self._note(f"accept failed ({e}); still serving, retrying in {backoff:g}s")
                    self._stop.wait(backoff)
                    continue
                backoff = 0.0
                self._admit(conn)
        finally:
            self.close()

    def _note(self, msg: str) -> None:
        """A line on stderr, at most one a second."""
        now = time.monotonic()
        if now - self._last_accept_error >= 1.0:
            self._last_accept_error = now
            sys.stderr.write(f"witness-log-hookd: {msg}\n")

    @staticmethod
    def _refuse(conn: socket.socket, why: str) -> None:
        """Answer ``why`` and close, without reading anything."""
        try:
            conn.settimeout(0.2)
            conn.sendall(json.dumps({"ok": False, "error": why}).encode() + b"\n")
        except OSError:
            pass
        finally:
            conn.close()

    def _admit(self, conn: socket.socket) -> None:
        """Check the peer and the connection limits, then serve the
        connection on a thread of its own. Over a limit, or with no thread
        to spare, the connection gets a short error and is closed at once:
        one account opening connections cannot take the others' (with
        allowed clients the limit per uid applies) or stop the daemon."""
        privileged, uid = self._peer_access(conn)
        if privileged is None:
            self._refuse(conn, f"uid {uid} is not allowed to use this recorder (--allow-client)")
            return
        per_user = uid is not None and self.allowed_uids is not None
        with self._conn_lock:
            if self._open >= self.max_connections:
                why: Optional[str] = f"too many connections to this recorder ({self.max_connections}); try again"
            elif per_user and self._open_by_uid.get(uid, 0) >= self.max_connections_per_user:
                why = f"too many connections from uid {uid} ({self.max_connections_per_user}); try again"
            else:
                why = None
                self._open += 1
                self._open_by_uid[uid] = self._open_by_uid.get(uid, 0) + 1
        if why is not None:
            self._note(why)
            self._refuse(conn, why)
            return
        try:
            threading.Thread(target=self._serve_conn, args=(conn, privileged, uid), daemon=True).start()
        except RuntimeError as e:  # can't start new thread
            self._release(uid)
            self._note(f"cannot start a thread ({e})")
            self._refuse(conn, "the recorder is out of threads; try again")

    def _release(self, uid: Optional[int]) -> None:
        with self._conn_lock:
            self._open -= 1
            left = self._open_by_uid.get(uid, 1) - 1
            if left > 0:
                self._open_by_uid[uid] = left
            else:
                self._open_by_uid.pop(uid, None)

    def _peer_access(self, conn: socket.socket) -> Tuple[Optional[bool], Optional[int]]:
        """``(privileged, uid)`` for a connection. With allowed clients:
        True for the daemon's own uid, False for an allowed client, None
        for anyone else and for a peer whose uid cannot be read. Without:
        always True (the 0600 socket in a private directory is the gate,
        as through 0.7.3)."""
        if self.allowed_uids is None:
            return True, None
        try:
            uid = peer_uid(conn)
        except OSError:
            return None, None
        if uid is not None and uid == self.uid:
            return True, uid
        if uid is not None and uid in self.allowed_uids:
            return False, uid
        return None, uid

    def _serve_conn(self, conn: socket.socket, privileged: bool = True, uid: Optional[int] = None) -> None:
        try:
            with conn:
                buf = bytearray()
                while True:
                    try:
                        line = self._read_request(conn, buf)
                    except ValueError as e:  # over MAX_REQUEST_BYTES: answered, then closed
                        conn.sendall(json.dumps({"ok": False, "error": str(e)}).encode() + b"\n")
                        return
                    if line is None:
                        return
                    try:
                        req = json.loads(line)
                        if not isinstance(req, dict):
                            raise ValueError("request must be a JSON object")
                        reply = self.handle(req, privileged=privileged, peer=uid)
                    except (ValueError, OSError, RecursionError) as e:
                        reply = {"ok": False, "error": f"{type(e).__name__}: {e}"}
                    conn.settimeout(REQUEST_TIMEOUT)
                    conn.sendall(json.dumps(reply).encode() + b"\n")
                    if self._stop.is_set():
                        return
        except OSError:
            return
        finally:
            self._release(uid)

    @staticmethod
    def _read_request(conn: socket.socket, buf: bytearray) -> Optional[bytes]:
        """The next request line, or None at end of input or when it does
        not arrive within :data:`REQUEST_TIMEOUT` (a connection is not
        held open by an idle or trickling client). Raises ``ValueError``
        for a line over :data:`MAX_REQUEST_BYTES`."""
        deadline = time.monotonic() + REQUEST_TIMEOUT
        start = 0
        while True:
            nl = buf.find(b"\n", start)
            if nl >= 0:
                line = bytes(buf[:nl])
                del buf[: nl + 1]
                return line
            if len(buf) > MAX_REQUEST_BYTES:
                raise ValueError(f"request over {MAX_REQUEST_BYTES} bytes")
            start = len(buf)
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            conn.settimeout(left)
            try:
                chunk = conn.recv(1 << 16)
            except socket.timeout:  # noqa: UP041
                return None
            if not chunk:
                return None
            buf += chunk

    def shutdown(self) -> None:
        self._stop.set()

    def close(self) -> None:
        """Stop accepting, release the journal, then remove the socket file.
        The order matters: a client that waits for the socket to disappear
        and then opens the journal must not find the lock still held."""
        self._stop.set()
        with self._wcond:
            self._wcond.notify_all()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        try:
            if self.directory is not None and self._since_submit > 0:
                self._submit()
            # A round already running (for a waiting event) finishes first.
            got = self._submit_lock.acquire(timeout=20.0)
            try:
                self.log.sync()
                self.log.close()
            finally:
                if got:
                    self._submit_lock.release()
        except OSError:
            pass
        try:
            os.unlink(self.socket_path)
        except OSError:
            pass


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="witness-log-hookd",
        description="Hold a witness-log journal open behind a Unix socket for witness-log-hook.",
    )
    ap.add_argument("--journal", required=True, help="journal path (created or resumed)")
    ap.add_argument("--socket", help=f"Unix socket path (default {default_socket_path()})")
    ap.add_argument("--directory", help="witness directory JSON file you trust; enables witnessing")
    ap.add_argument("--submit-every", type=int, default=0, help="submit to witnesses every N appends")
    ap.add_argument(
        "--subject-org",
        default=os.environ.get("WITNESS_LOG_SUBJECT_ORG"),
        help="the organisation that operates this journal; its own witnesses never count as independent operators "
        "(default: $WITNESS_LOG_SUBJECT_ORG)",
    )
    ap.add_argument("--min-witnesses", type=int, default=2, help="cosignatures a submit needs to count as ok (default 2)")
    ap.add_argument(
        "--expect-identity",
        metavar="HEX",
        help="refuse to start unless the journal is bound to this identity public key; never create a new journal "
        "(with a new identity) in place of a deleted one",
    )
    ap.add_argument(
        "--allow-client",
        action="append",
        metavar="USER",
        help="a user (name or uid) whose hooks may record here, with a restricted set of ops (repeatable); the "
        "daemon then runs as a recorder in its own account: needs --socket, socket 0660 and directory 0750 with "
        "--socket-group",
    )
    ap.add_argument(
        "--socket-group",
        metavar="GROUP",
        help="with --allow-client: the group (name or gid) of the socket and its directory, which the allowed users "
        "are in (default: the daemon's primary group)",
    )
    ap.add_argument(
        "--witness-timeout",
        type=float,
        default=15.0,
        metavar="SECONDS",
        help="how long an event sent with require_witnessed (witness-log-hook --require-witnessed) waits for a "
        "witnessing round that covers it, from when it arrives (default 15; the hook's --timeout may shorten it)",
    )
    ap.add_argument(
        "--max-connections",
        type=int,
        default=256,
        metavar="N",
        help="open connections at most; more are answered with an error and closed (default 256)",
    )
    ap.add_argument(
        "--max-connections-per-user",
        type=int,
        default=32,
        metavar="N",
        help="with --allow-client: open connections per account at most (default 32)",
    )
    a = ap.parse_args(argv)
    if a.submit_every and not a.directory:
        ap.error("--submit-every needs --directory")
    try:
        d = Hookd(
            a.journal,
            a.socket,
            directory=a.directory,
            submit_every=a.submit_every,
            subject_org=a.subject_org,
            min_witnesses=a.min_witnesses,
            expect_identity=a.expect_identity,
            allow_clients=a.allow_client,
            socket_group=a.socket_group,
            witness_timeout=a.witness_timeout,
            max_connections=a.max_connections,
            max_connections_per_user=a.max_connections_per_user,
        )
        d.bind()
    except (OSError, ValueError) as e:
        sys.stderr.write(f"witness-log-hookd: {e}\n")
        return 2
    sys.stderr.write(f"witness-log-hookd: {d.log.path()} on {d.socket_path} (identity {d.log.identity_pubkey_hex()})\n")
    if d.allowed_uids is not None:
        sys.stderr.write(
            f"witness-log-hookd: recorder for uid(s) {', '.join(str(u) for u in sorted(d.allowed_uids))} "
            f"(restricted ops); socket group {d.socket_gid}, mode 0660\n"
        )
        for problem in d.client_group_problems():
            sys.stderr.write(f"witness-log-hookd: WARNING: {problem}\n")
    # A service manager stops the daemon with SIGTERM: finish the way the
    # shutdown op does (a last witnessing round when one is due, the
    # journal released, the socket removed).
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: d.shutdown())
    try:
        d.serve_forever()
    except KeyboardInterrupt:
        d.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
