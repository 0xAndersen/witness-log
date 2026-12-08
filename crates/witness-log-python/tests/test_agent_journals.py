"""``witness_log.integrations.AgentJournals`` / ``Sink`` / ``Recorder``
without any framework: one journal per agent, handoffs on both sides,
kept payloads, disclosure, forgetting, resume."""

from __future__ import annotations

import json
import os
import threading

import pytest

import witness_log as wl
from witness_log.integrations import AgentJournals, Recorder, Sink, handoff_state
from witness_log.profiles.ap2 import bind_dossiers


def test_recorder_keeps_payloads_and_pairs_results(tmp_path):
    log = wl.open(str(tmp_path / "a.jsonl"))
    rec = Recorder(log)
    i = rec.intent("search", {"q": "x"}, call_id="c1")
    j = rec.result("search", i, {"hits": 3}, call_id="c1")
    assert (i, j) == (0, 1) and rec.errors == []
    assert json.loads(rec.payloads[0])["args"] == {"q": "x"} and json.loads(rec.payloads[1])["intent_index"] == 0
    rec2 = Recorder(log, keep_payloads=False, record_output=False)
    k = rec2.result("search", None, {"big": "output"})
    assert k == 2 and rec2.payloads == {} and "value" not in json.loads(wl.canonical_json({}))  # sanity
    log.close()
    # Append failures are kept, not raised, unless asked.
    rec3 = Recorder(log)
    assert rec3.intent("x", {}) is None and rec3.errors and "closed" in rec3.errors[0]
    with pytest.raises(OSError):
        Recorder(log, raise_on_error=True).intent("x", {})


def test_journals_handoff_binds_and_resumes(tmp_path):
    seeds = {}
    j = AgentJournals(str(tmp_path / "audit"), seed_for=lambda n: seeds.setdefault(n, os.urandom(32)))
    assert j.sealed is True
    j.recorder("a").intent("t", {})
    state = handoff_state("a", "b", seq=1)
    sent, recv = j.handoff("a", "b", state)
    assert (sent, recv) == (1, 0)
    j.recorder("b").intent("u", {})
    j.recorder("b").result("u", 1, "ok")
    assert sorted(j.names()) == ["a", "b"] and j.errors == []
    docs = j.export_dossiers()
    rep = bind_dossiers(docs["a"], docs["b"])
    assert rep["exit"] == 0 and rep["bound"][0] == {
        "kind": "handoff", "sender": j.identity("a"), "sender_leaf": 1, "receiver": j.identity("b"), "receiver_leaf": 0,
        "state_hash": json.loads(docs["a"])["leaves"][1]["handoff_state_hash"],
    }
    assert os.path.exists(tmp_path / "audit" / "a.dossier.json")
    ids = {n: j.identity(n) for n in j.names()}
    j.close()
    # Sealed journals resume with the same identities when the seeds are supplied.
    j2 = AgentJournals(str(tmp_path / "audit"), seed_for=lambda n: seeds[n])
    assert j2.identity("a") == ids["a"] and j2.log("b").tree_size() == 3
    j2.close()


def test_journals_unsealed_default_and_bad_arguments(tmp_path):
    with pytest.raises(ValueError):
        AgentJournals(str(tmp_path / "x"), sealed=True)
    j = AgentJournals(str(tmp_path / "audit"))
    assert j.sealed is False
    j.recorder("ops/agent 1").intent("t", {})
    assert j.path("ops/agent 1").endswith("ops_agent_1.jsonl") and os.path.exists(j.path("ops/agent 1"))
    with pytest.raises(IndexError):
        j.disclose(5)
    d = j.disclose(0)
    assert d["verified"] is True
    assert j.forget(0) and j.forget(0) is False
    assert not j.disclose(0)["complete"]
    j.close()


def test_journals_handoff_failure_is_kept_not_raised(tmp_path):
    j = AgentJournals(str(tmp_path / "audit"))
    j.log("a").close()
    assert j.handoff("a", "b", b"s") == (None, None)
    assert any("handoff a->b" in e for e in j.errors)
    j2 = AgentJournals(str(tmp_path / "audit2"), raise_on_error=True)
    j2.log("a").close()
    with pytest.raises(OSError):
        j2.handoff("a", "b", b"s")


def test_journals_are_thread_safe(tmp_path):
    j = AgentJournals(str(tmp_path / "audit"))

    def work(n):
        rec = j.recorder("a" if n % 2 else "b")
        for k in range(20):
            i = rec.intent("t", {"n": n, "k": k})
            rec.result("t", i, k)

    ts = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert j.errors == []
    assert j.log("a").tree_size() == 4 * 40 and j.log("b").tree_size() == 4 * 40
    for n in j.names():
        rep = json.loads(wl.verify_dossier_json(j.log(n).to_dossier_json(), 0.66, j.identity(n)))
        assert rep["internally_consistent"]
    j.close()


def test_sink_single_log_vs_journals(tmp_path):
    log = wl.open(str(tmp_path / "one.jsonl"))
    s = Sink(log)
    assert s.recorder("anything") is s.recorder("else")
    assert s.handoff("a", "b", b"x") == (None, None)  # no counterparty identity in one log
    s.recorder().intent("t", {})
    assert 0 in s.payloads and s.errors == []
    j = AgentJournals(str(tmp_path / "audit"))
    s2 = Sink(j)
    assert s2.recorder("a") is not s2.recorder("b")
    with pytest.raises(AttributeError):
        s2.payloads
    j.close()


# --- kept payloads and forgetting (M3) --------------------------------------------
#
# Through 0.7.2 a Recorder kept every payload in memory for its lifetime,
# and log.forget(i) left the copy there, where dispute_export disclosed it.


@pytest.mark.parametrize("kind", ["journal", "memory"])
def test_forgetting_a_leaf_drops_every_kept_copy(tmp_path, kind):
    log = wl.open(str(tmp_path / "a.jsonl")) if kind == "journal" else wl.WitnessLog.generate()
    rec, other = Recorder(log), Sink(log)
    i = rec.intent("pay", {"card": "4242"})
    j = rec.result("pay", i, "ok")
    k = other.recorder().intent("t", {"x": 1})
    assert log.forget(i) is True  # straight on the log, not through the Recorder
    assert i not in rec.payloads and j in rec.payloads and k in other.payloads
    assert rec.forget(j) is True and rec.payloads == {} and rec._kept_bytes == 0
    other.recorder().forget(k)
    assert other.payloads == {}


def test_agent_journals_forget_and_disclose(tmp_path):
    jn = AgentJournals(str(tmp_path / "audit"))
    i = jn.recorder("a").intent("pay", {"card": "4242"})
    assert jn.disclose(i)["complete"] is True
    assert jn.forget(i) is True
    d = jn.disclose(i)
    assert d["complete"] is False and "payload" not in d and "salt" not in d
    with pytest.raises(IndexError):
        jn.disclose(99)
    jn.close()


def test_dispute_export_refuses_the_payload_of_a_forgotten_leaf(tmp_path):
    from witness_log.profiles import ap2

    log = wl.open(str(tmp_path / "a.jsonl"))
    rec = Recorder(log)
    i = rec.intent("pay", {"card": "4242"})
    stale = dict(rec.payloads)  # a copy taken before the erasure
    before = log.to_dossier_json()
    log.forget(i)
    for dossier in (None, before):  # also against a dossier from before the forget
        with pytest.raises(ValueError, match="forgotten"):
            ap2.dispute_export(log, [i], str(tmp_path / "b"), journal_path=log.path(), payloads=stale, dossier_json=dossier)
    ap2.dispute_export(log, [i], str(tmp_path / "b"), journal_path=log.path(), payloads=rec.payloads)
    rec_ = json.loads((tmp_path / "b" / "disclosures.json").read_text())[0]
    assert "payload" not in rec_ and b"4242" not in (tmp_path / "b" / "disclosures.json").read_bytes()
    log.close()


def test_kept_payloads_are_bounded(tmp_path):
    log = wl.open(str(tmp_path / "a.jsonl"))
    rec = Recorder(log, max_payload_bytes=2_000)
    idx = [rec.intent("t", {"blob": "x" * 200, "n": n}) for n in range(50)]
    assert sum(len(p) for p in rec.payloads.values()) <= 2_000 and rec.payloads_dropped > 0
    assert idx[-1] in rec.payloads and idx[0] not in rec.payloads  # the oldest go first
    assert Recorder.DEFAULT_MAX_PAYLOAD_BYTES == 64 << 20
    log.close()


def test_payloads_on_disk_instead_of_in_memory(tmp_path):
    """The documented alternative for long runs: the journal's own payload
    store, which dispute_export reads, and nothing kept in memory."""
    from witness_log.profiles import ap2

    log = wl.open(str(tmp_path / "a.jsonl"), store_payloads=True)
    rec = Recorder(log, keep_payloads=False)
    i = rec.intent("pay", {"amount": 5})
    assert rec.payloads == {}
    ap2.dispute_export(log, [i], str(tmp_path / "b"), journal_path=log.path())
    d = json.loads((tmp_path / "b" / "disclosures.json").read_text())[0]
    assert d["complete"] is True and d["verified"] is True
    log.close()
