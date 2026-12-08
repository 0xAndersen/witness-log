"""Every file this package replaces is written through a fresh temporary
file: an unpredictable name, created exclusively, mode 0600, then renamed.

Through 0.7.2 the temporary names were predictable (``<path>.tmp``,
``.<name>.tmp-<pid>``, ``.<name>.<pid>.<tid>.tmp``) and opened with
create+truncate, so a symlink planted under that name was written
through: whoever could write the directory could make the process
overwrite any file it can write. Each test plants that symlink (and one at
the destination) and checks the victim is untouched."""

from __future__ import annotations

import json
import os
import pathlib
import stat
import sys
import threading

import pytest
import witness_log as wl
from witness_log import _fs, hookd, mcp_proxy, witnessing
from witness_log.profiles import ap2

pytestmark = pytest.mark.skipif(not hasattr(os, "symlink") or os.name != "posix", reason="POSIX symlinks and modes")

VICTIM_TEXT = "do not overwrite me\n"


def _victim(tmp_path: pathlib.Path) -> pathlib.Path:
    v = tmp_path / "victim.txt"
    v.write_text(VICTIM_TEXT)
    return v


def _plant(link: pathlib.Path, victim: pathlib.Path) -> None:
    os.symlink(victim, link)


def _private_regular_file(p: pathlib.Path) -> None:
    st = os.lstat(p)
    assert stat.S_ISREG(st.st_mode), f"{p} is not a regular file"
    assert stat.S_IMODE(st.st_mode) == 0o600, oct(st.st_mode)


def test_write_private_replaces_a_symlink_and_never_follows_one(tmp_path):
    victim = _victim(tmp_path)
    dest = tmp_path / "out.json"
    _plant(tmp_path / "out.json.tmp", victim)
    _plant(dest, victim)
    _fs.write_private(dest, '{"a": 1}')
    assert victim.read_text() == VICTIM_TEXT
    _private_regular_file(dest)
    assert dest.read_text() == '{"a": 1}'
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.json", "out.json.tmp", "victim.txt"]  # no temp left


def test_hookd_export(tmp_path):
    victim = _victim(tmp_path)
    journal = tmp_path / "hooks.jsonl"
    _plant(tmp_path / "hooks.jsonl.dossier.json.tmp", victim)
    d = hookd.Hookd(str(journal), str(tmp_path / "s.sock"))
    try:
        assert d.handle({"op": "append", "leaf": "intent", "payload": {"x": 1}})["ok"]
        out = d.handle({"op": "export"})
    finally:
        d.close()
    assert victim.read_text() == VICTIM_TEXT
    _private_regular_file(pathlib.Path(out["path"]))


def test_mcp_proxy_export(tmp_path):
    victim = _victim(tmp_path)
    journal = tmp_path / "p.wlog"
    _plant(tmp_path / "p.wlog.dossier.json.tmp", victim)
    p = mcp_proxy.Proxy([sys.executable, "-c", "pass"], str(journal), "t")
    try:
        out = p._export()
    finally:
        p.log.close()
    assert victim.read_text() == VICTIM_TEXT
    _private_regular_file(pathlib.Path(out["path"]))


def test_witness_state_file(tmp_path):
    victim = _victim(tmp_path)
    state = tmp_path / "j.jsonl.witnesses.json"
    _plant(tmp_path / f".j.jsonl.witnesses.json.{os.getpid()}.{threading.get_ident()}.tmp", victim)
    witnessing.save_state(str(state), {"sizes": {}, "cosigned_size": 0, "cosigned_root": ""})
    assert victim.read_text() == VICTIM_TEXT
    _private_regular_file(state)


def test_payload_store_forget(tmp_path):
    victim = _victim(tmp_path)
    log = wl.open(str(tmp_path / "j.jsonl"), store_payloads=True)
    i = log.append_intent(b'{"secret": 1}')
    log.append_intent(b'{"other": 2}')
    log.sync()
    _plant(tmp_path / f".j.jsonl.payloads.tmp-{os.getpid()}", victim)
    assert log.forget(i)
    assert victim.read_text() == VICTIM_TEXT
    _private_regular_file(tmp_path / "j.jsonl.payloads")
    assert log.payload(i) is None and log.payload(1) == b'{"other": 2}'
    log.close()


def test_witness_service_state(tmp_path):
    victim = _victim(tmp_path)
    _plant(tmp_path / f".witness-state.tmp-{os.getpid()}", victim)
    state = tmp_path / "witness-state.json"
    wl.WitnessService.create_state(str(state))
    assert victim.read_text() == VICTIM_TEXT
    _private_regular_file(state)
    assert json.loads(state.read_text()) is not None


def test_dispute_bundle_is_private(tmp_path):
    victim = _victim(tmp_path)
    log = wl.open(str(tmp_path / "j.jsonl"))
    payload = wl.canonical_json({"tool": "pay", "card": "4242"})
    i = log.append_intent(payload)
    log.sync()
    out = tmp_path / "bundle"
    out.mkdir(mode=0o700)
    _plant(out / "disclosures.json", victim)
    ap2.dispute_export(log, [i], str(out), journal_path=log.path(), payloads={i: payload})
    assert victim.read_text() == VICTIM_TEXT
    for name in ("dossier.json", "disclosures.json", "bindings.json", "MANIFEST.sha256"):
        _private_regular_file(out / name)
    fresh = tmp_path / "fresh-bundle"
    ap2.dispute_export(log, [i], str(fresh), journal_path=log.path(), payloads={i: payload})
    assert stat.S_IMODE(os.stat(fresh).st_mode) == 0o700
    log.close()
