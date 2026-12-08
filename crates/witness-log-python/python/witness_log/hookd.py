"""witness-log-hookd: holds one journal open behind a Unix socket so
short-lived hook processes (``witness-log-hook``) can append to it.

::

    witness-log-hookd --journal ~/.witness-log/claude-code.jsonl
    witness-log-hookd --journal agent.jsonl --socket /run/user/1000/wl.sock \\
        --directory trusted.json --submit-every 50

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
``witness-log-hook`` checks the socket's owner, and on Linux the
daemon's uid (``SO_PEERCRED``), before it sends anything.

Protocol (one JSON object per line, one reply per request)::

    {"op": "append", "leaf": "intent"|"result"|"memory", "payload": <JSON>}
        -> {"ok": true, "index": n, "tree_size": n, "root": hex}
    {"op": "status"}  -> {"ok": true, "leaf_count", "root", "identity", "journal",
                          "witnessed", "last_verdict"}
    {"op": "export"}  -> {"ok": true, "path", "sha256", "bytes"}   (<journal>.dossier.json)
    {"op": "submit"}  -> {"ok": true, "verdict", ...}               (needs --directory)
    {"op": "sync"}    -> {"ok": true}
    {"op": "shutdown"} -> {"ok": true}; the daemon exits

Errors: ``{"ok": false, "error": "..."}``. The payload is committed as RFC
8785 canonical JSON (``witness_log.canonical_json``) and fsynced before
the reply, so a hook that got ``ok`` knows the leaf is on disk.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import stat
import sys
import tempfile
import threading
from typing import Any, Dict, List, Optional

from . import _core, canonical_json, identity_seed_from_env, normalize_label
from . import open as open_journal
from ._fs import write_private

MAX_REQUEST_BYTES = 4_000_000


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
    thread (or the ``shutdown`` op) stops it."""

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
    ) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise OSError("witness-log-hookd needs Unix domain sockets")
        self.journal = journal
        self.socket_path = socket_path or default_socket_path()
        self.directory = directory
        self.submit_every = submit_every
        self.min_witnesses = max(1, int(min_witnesses))
        # The organisation that operates this journal: its own witnesses
        # never count as independent of it (as `verify --subject-org`).
        self.subject_org = subject_org if subject_org and normalize_label(subject_org) else None
        # Everything that can fail is checked before the journal is opened:
        # opening resumes it, and every resume appends a key binding (a
        # daemon retried per hook call used to add one per failed start).
        problem = socket_path_problem(self.socket_path)
        if problem:
            raise OSError(problem)
        _refuse_live_socket(self.socket_path)
        self.expect_identity = check_expected_identity(journal, expect_identity)
        self.log = open_journal(journal)
        got = self.log.identity_pubkey_hex()
        if self.expect_identity and got != self.expect_identity:
            self.log.close()
            raise OSError(f"refusing {journal}: it is bound to identity {got}, not the expected {self.expect_identity}")
        self._lock = threading.RLock()
        self._since_submit = 0
        self.last_verdict: Optional[str] = None
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None

    # -- requests ---------------------------------------------------------------

    def handle(self, req: Dict[str, Any]) -> Dict[str, Any]:
        op = req.get("op")
        if op == "append":
            leaf = req.get("leaf", "intent")
            if leaf not in ("intent", "result", "memory"):
                return {"ok": False, "error": f'leaf must be "intent", "result" or "memory", got {leaf!r}'}
            try:
                # Strict: a NaN would be committed as the string "nan", the
                # same bytes as that string. witness-log-hook sends such an
                # event as its raw text instead (hook.exact_payload).
                payload = canonical_json(req.get("payload"), strict=True)
            except (ValueError, TypeError) as e:
                return {"ok": False, "error": f"payload has no exact canonical JSON form: {e}"}
            with self._lock:
                idx = getattr(self.log, f"append_{leaf}")(payload)
                self.log.sync()
                out = {"ok": True, "index": idx, "tree_size": self.log.tree_size(), "root": self.log.root_hex()}
                self._since_submit += 1
                due = self.directory is not None and 0 < self.submit_every <= self._since_submit
            if due:
                self._submit()
            return out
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
        identity. A failed round is logged to stderr."""
        with self._lock:
            self._since_submit = 0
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
        if not out["ok"]:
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
        if parent == os.path.abspath(fallback_socket_dir()):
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
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = self._sock.accept()
                except socket.timeout:  # noqa: UP041 -- an alias of TimeoutError only from 3.10
                    continue
                except OSError:
                    break
                threading.Thread(target=self._serve_conn, args=(conn,), daemon=True).start()
        finally:
            self.close()

    def _serve_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(30.0)
            f = conn.makefile("rb")
            try:
                while True:
                    line = f.readline(MAX_REQUEST_BYTES + 1)
                    if not line:
                        return
                    if len(line) > MAX_REQUEST_BYTES:
                        reply = {"ok": False, "error": f"request over {MAX_REQUEST_BYTES} bytes"}
                    else:
                        try:
                            req = json.loads(line)
                            if not isinstance(req, dict):
                                raise ValueError("request must be a JSON object")
                            reply = self.handle(req)
                        except (ValueError, OSError, RecursionError) as e:
                            reply = {"ok": False, "error": f"{type(e).__name__}: {e}"}
                    conn.sendall(json.dumps(reply).encode() + b"\n")
                    if self._stop.is_set():
                        return
            except OSError:
                return

    def shutdown(self) -> None:
        self._stop.set()

    def close(self) -> None:
        """Stop accepting, release the journal, then remove the socket file.
        The order matters: a client that waits for the socket to disappear
        and then opens the journal must not find the lock still held."""
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        try:
            if self.directory is not None and self._since_submit > 0:
                self._submit()
            self.log.sync()
            self.log.close()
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
        )
        d.bind()
    except (OSError, ValueError) as e:
        sys.stderr.write(f"witness-log-hookd: {e}\n")
        return 2
    sys.stderr.write(f"witness-log-hookd: {d.log.path()} on {d.socket_path} (identity {d.log.identity_pubkey_hex()})\n")
    try:
        d.serve_forever()
    except KeyboardInterrupt:
        d.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
