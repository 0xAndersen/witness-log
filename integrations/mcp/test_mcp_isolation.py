"""What one caller of the MCP server can do to sessions that are not its
own, and what a directory in a tool call can make the server contact.

Through 0.7.2 a session id was only a directory name: any caller could
append under another agent's identity or erase another session's salts,
and session_id="witnesses.json" created a directory over the operator's
default witness directory. A directory passed to submit_to_witnesses had
its hosts resolved before any policy check. Run:
`pytest -q integrations/mcp -p anyio`."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import stat
import sys

import pytest

try:
    from mcp.client.client import Client
    from mcp.client.stdio import StdioServerParameters
except ImportError:  # pragma: no cover
    pytest.skip("mcp>=2 not installed", allow_module_level=True)

import witness_log as wl
from witness_log import mcp_server as ms


@pytest.fixture
def server(tmp_path, monkeypatch):
    """The server's tools in this process, with a fresh home and nothing
    pinned or allowed."""
    monkeypatch.setattr(ms, "HOME", tmp_path / "home")
    monkeypatch.setattr(ms, "_sessions", {})
    monkeypatch.setattr(ms, "_locks", {})
    monkeypatch.setattr(ms, "_initialised", set())
    monkeypatch.setattr(ms, "_registry_lock", asyncio.Lock())
    monkeypatch.setattr(ms, "_served", {"loaded": True, "ids": None})
    monkeypatch.setattr(ms, "_caller_dirs", {"loaded": True, "allowed": False})
    monkeypatch.setattr(ms, "_pin", {"loaded": True, "path": None, "directory": None})
    monkeypatch.setattr(ms, "_subject", {"loaded": True, "org": None})
    yield ms
    for log in list(ms._sessions.values()):
        log.close()


def run(coro):
    return asyncio.run(coro)


def refused(coro, *needles):
    with pytest.raises(ms.ToolError) as e:
        run(coro)
    for n in needles:
        assert n in str(e.value), str(e.value)
    return str(e.value)


# --- (a) a session id never names the server's own files ----------------------------


def test_reserved_names_and_non_directories_are_refused(server, tmp_path):
    home = server.HOME
    home.mkdir()
    default = home / "witnesses.json"
    default.write_text('{"witnesses": []}')
    for sid in ("witnesses.json", "Witnesses.JSON"):
        refused(server.initialize_witness_chain(sid), "reserved")
    assert default.is_file() and default.read_text() == '{"witnesses": []}'
    (home / "notes.txt").write_text("x")
    refused(server.initialize_witness_chain("notes.txt"), "not a session directory")
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", home / "linked")
    refused(server.initialize_witness_chain("linked"), "not a session directory")
    assert list((tmp_path / "elsewhere").iterdir()) == []
    assert run(server.initialize_witness_chain("agent-1"))["resumed"] is False
    with pytest.raises(ValueError, match="reserved"):
        server.serve_sessions(["witnesses.json"])


# --- (b) the operator pins the sessions a server serves ------------------------------


def test_pinned_sessions_are_the_only_ones_served(server):
    server.serve_sessions(["agent-a, agent-b", "agent-c"])
    for sid in ("agent-a", "agent-b", "agent-c"):
        run(server.initialize_witness_chain(sid))
    run(server.append_audit_step("agent-a", "x", "t"))
    for call in (
        server.initialize_witness_chain("agent-z"),
        server.append_audit_step("agent-z", "x", "t"),
        server.redact_audit_entry("agent-z", 0),
        server.export_dossier("agent-z"),
    ):
        refused(call, "refused", "serves only agent-a, agent-b, agent-c", "WITNESS_LOG_MCP_SESSIONS")
    assert not (server.HOME / "agent-z").exists()
    with pytest.raises(ValueError, match="session_id must be"):
        server.serve_sessions(["../etc"])


def _params(home, *args, **env):
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "witness_log.mcp_server", *args],
        env={**os.environ, "WITNESS_LOG_HOME": str(home), **env},
    )


def _text(result) -> str:
    return "".join(getattr(c, "text", "") for c in result.content)


def _is_error(result) -> bool:
    return bool(getattr(result, "is_error", None) or getattr(result, "isError", False))


@pytest.mark.anyio
@pytest.mark.parametrize("how", ["flag", "env"])
async def test_the_flag_and_the_environment_pin_sessions(tmp_path, how):
    params = (
        _params(tmp_path / "home", "--session", "mine", "--session", "also-mine")
        if how == "flag"
        else _params(tmp_path / "home", WITNESS_LOG_MCP_SESSIONS="mine,also-mine")
    )
    async with Client(params) as c:
        assert not _is_error(await c.call_tool("initialize_witness_chain", {"session_id": "mine"}))
        assert not _is_error(await c.call_tool("initialize_witness_chain", {"session_id": "also-mine"}))
        r = await c.call_tool("append_audit_step", {"session_id": "theirs", "intent": "x", "tool_name": "t"})
        assert _is_error(r) and "serves only also-mine, mine" in _text(r), _text(r)


# --- (c) a journal another live process holds ----------------------------------------


@pytest.mark.anyio
async def test_a_second_process_cannot_write_a_session_another_holds(tmp_path, server):
    async with Client(_params(server.HOME)) as c:
        assert not _is_error(await c.call_tool("initialize_witness_chain", {"session_id": "s"}))
        assert not _is_error(await c.call_tool("append_audit_step", {"session_id": "s", "intent": "x", "tool_name": "t"}))
        # This test process is the second server, on the same home.
        for call in (
            server.initialize_witness_chain("s"),
            server.append_audit_step("s", "y", "t"),
            server.redact_audit_entry("s", 1),
        ):
            with pytest.raises(ms.ToolError, match="locked by another process"):
                await call
        a = await c.call_tool("audit_this_session", {"session_id": "s"})
        assert json.loads(_text(a))["leaf_count"] == 1  # nothing landed from the second process


# --- (d) redaction only on sessions this process initialised -------------------------


def test_redaction_needs_initialize_in_this_process(server):
    (server.HOME / "s").mkdir(parents=True)
    log = wl.open(str(server.HOME / "s" / "journal.jsonl"))
    log.append_intent(b'{"secret": 1}')
    log.sync()
    log.close()
    run(server.append_audit_step("s", "x", "t"))  # resumed lazily by an append
    refused(server.redact_audit_entry("s", 0), "initialize_witness_chain")
    assert run(server.initialize_witness_chain("s"))["resumed"] is True
    assert run(server.redact_audit_entry("s", 0))["erased"] is True


# --- L1: a directory in a tool call --------------------------------------------------


def _lookups(monkeypatch):
    seen = []
    real = socket.getaddrinfo

    def recording(host, *a, **kw):
        seen.append(host)
        return real(host, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", recording)
    return seen


def _entry(url, n=0):
    return json.loads(wl.witness_entry_independent(f"x{n}.test/w", f"Org X{n}", url, f"{n:02x}" * 32))


def test_a_callers_directory_is_refused_before_any_lookup(server, monkeypatch):
    run(server.initialize_witness_chain("s"))
    run(server.append_audit_step("s", "x", "t"))
    seen = _lookups(monkeypatch)
    d = {"witnesses": [_entry("http://c2VjcmV0.exfil.example.com"), _entry("http://other.example.net", 1)]}
    refused(server.submit_to_witnesses("s", directory=d), "`directory` refused", "WITNESS_LOG_ALLOW_CALLER_DIRECTORIES")
    assert seen == []
    # Opted in: a name only a local resolver answers is refused unresolved,
    # and the outcome says why; nothing is sent.
    server.allow_caller_directories(True)
    d = {"witnesses": [_entry("http://secret-data.local"), _entry("http://bad_name!.example.com", 1)]}
    out = run(server.submit_to_witnesses("s", directory=d))
    assert seen == [] and out["cosignatures_accepted"] == 0
    assert [o["status"] for o in out["outcomes"]] == [0, 0], out["outcomes"]
    assert any("local name" in o["error"] for o in out["outcomes"]) and any("not a valid DNS host name" in o["error"] for o in out["outcomes"])


def test_the_operators_default_directory_needs_no_switch(server, tmp_path):
    run(server.initialize_witness_chain("s"))
    server.HOME.joinpath("witnesses.json").write_text(json.dumps({"witnesses": [_entry("http://127.0.0.1:9")]}))
    out = run(server.submit_to_witnesses("s"))
    assert out["directory_source"] == "default" and out["witnesses_contacted"] == 1


# --- L4, L3, L2 in the server ---------------------------------------------------------


class _Counting:
    def __init__(self, log):
        self._log = log
        self.full_reads = 0

    def leaves_json(self):
        self.full_reads += 1
        return self._log.leaves_json()

    def __getattr__(self, name):
        return getattr(self._log, name)


def test_handoff_and_authorization_read_one_leaf_not_the_tree(server):
    import hashlib

    run(server.initialize_witness_chain("s"))
    counting = _Counting(server._sessions["s"])
    server._sessions["s"] = counting
    other = "cd" * 32
    h = run(server.record_handoff("s", "sent", other, {"task": "t"}))
    assert h["handoff_state_hash"] == hashlib.sha256(wl.canonical_json({"task": "t"})).hexdigest()
    a = run(server.record_authorization("s", "granted_by_me", other, "mandate-ref"))
    assert a["authorization_scope_hash"] == hashlib.sha256(b"mandate-ref").hexdigest()
    assert counting.full_reads == 0
    server._sessions["s"] = counting._log


def test_a_payload_with_no_exact_form_is_a_clear_error(server):
    run(server.initialize_witness_chain("s"))
    refused(server.append_audit_step("s", "x", "t", payload={"v": float("nan")}), "RFC 8785")
    run(server.append_audit_step("s", "x", "t", payload={"deep": json.loads("[" * 300 + "]" * 300)}))


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks and modes")
def test_exports_never_write_through_a_planted_symlink(server, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    run(server.initialize_witness_chain("s"))
    sdir = server.HOME / "s"
    os.symlink(victim, sdir / "dossier.json.tmp")
    os.symlink(victim, sdir / "journal.jsonl.witnessed.tmp")
    out = run(server.export_dossier("s"))
    assert victim.read_text() == "keep"
    st = os.lstat(out["path"])
    assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
