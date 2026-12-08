"""AP2 (Agent Payments Protocol) profile: record a mandate, record its
settlement, bind the two sides, export a dispute bundle.

::

    from witness_log.profiles import ap2

    h = ap2.mandate_hash(payment_mandate)                 # SHA-256(JCS(mandate))
    ap2.record_grant(shopper, payment_mandate, counterparty=M, scope="granted_by_me")
    ap2.record_grant(merchant, payment_mandate, counterparty=S, scope="granted_to_me")
    ...                                                   # intent / result leaves as usual
    ap2.record_receipt(merchant, settlement, chain_id="eip155:8453",
                       account="eip155:8453:0xabc...", tx_ref="0x...",
                       anchor_url="https://processor.example/receipts/...", mandate=payment_mandate)
    report = ap2.bind_profile_ap2(shopper_dossier, merchant_dossier, mandate=payment_mandate)
    assert report["ap2"]["ok"]

The mandate is any JSON object both parties hold (a PaymentMandate, a
CartMandate, an IntentMandate). The two sides hash the *same JSON*, not
the same Python object: RFC 8785 fixes key order, number format and
escaping, so a counterparty in another language gets the same bytes.

Logging only, as everywhere in witness-log: nothing here checks
``user_authorization`` or ``merchant_signature``, evaluates amounts, or
blocks a payment.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from collections import Counter
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .. import _core
from .._fs import write_private
from . import _disclose, _jcs

__all__ = [
    "mandate_hash",
    "mandate_bytes",
    "grant_scope_bytes",
    "record_grant",
    "receipt_proof",
    "record_receipt",
    "settlement_commitment",
    "forget_receipt",
    "read_openings",
    "bind_dossiers",
    "bind_profile_ap2",
    "dispute_export",
    "GRANT_KINDS",
]

GRANT_KINDS = (
    "granted_by_me",
    "granted_to_me",
    "revoked_by_me",
    "revoked_to_me",
    "scope_changed_by_me",
    "scope_changed_to_me",
)

# CAIP-2 chain id and CAIP-10 account id (namespace:reference[:address]).
_CAIP2 = re.compile(r"^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$")
_CAIP10 = re.compile(r"^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}:[-.%a-zA-Z0-9]{1,128}$")

LEAF_HANDOFF = 5
LEAF_AUTHORIZATION = 6
LEAF_ANCHOR = 7

# The CLI's exit codes for `bind`, reproduced so a Python caller can map
# the report onto the same three outcomes.
EXIT_BOUND = 0
EXIT_NO_CROSS_LOG_LEAVES = 10
EXIT_MISMATCH = 30


# ------------------------------------------------------------------ mandate


def mandate_bytes(mandate: Union[Mapping[str, Any], bytes, str]) -> bytes:
    """The bytes that are hashed: RFC 8785 canonical JSON of a mapping; a
    ``bytes`` value is taken as-is (hash exactly what crossed the wire);
    a ``str`` is parsed as JSON and canonicalised."""
    if isinstance(mandate, bytes):
        return mandate
    if isinstance(mandate, str):
        mandate = json.loads(mandate)
    if not isinstance(mandate, Mapping):
        raise TypeError("mandate must be a JSON object (mapping), JSON text, or raw bytes")
    return _jcs.canonicalize(mandate)


def mandate_hash(mandate: Union[Mapping[str, Any], bytes, str]) -> str:
    """``SHA-256(JCS(mandate))`` as lowercase hex. This is what both
    sides' ``AuthorizationEvent`` leaves carry as ``authorization_scope_hash``."""
    return hashlib.sha256(mandate_bytes(mandate)).hexdigest()


# -------------------------------------------------------------------- grant


def grant_scope_bytes(
    mandate: Union[Mapping[str, Any], bytes, str], *, salted: bool = False, nonce: Optional[str] = None
) -> bytes:
    """The scope bytes an ``AuthorizationEvent`` commits to for ``mandate``:
    its JCS bytes, or with ``salted=True`` the reference
    ``JCS({"mandate_sha256": <hash>, "nonce": <nonce>})``."""
    if not salted:
        return mandate_bytes(mandate)
    if not nonce:
        raise ValueError("salted=True needs nonce (a random string both sides hold, exchanged with the mandate)")
    return _jcs.canonicalize({"mandate_sha256": mandate_hash(mandate), "nonce": str(nonce)})


def record_grant(
    log: Any,
    mandate: Union[Mapping[str, Any], bytes, str],
    *,
    counterparty: str,
    scope: str = "granted_by_me",
    salted: bool = False,
    nonce: Optional[str] = None,
) -> int:
    """Append an ``AuthorizationEvent`` committing to ``mandate`` between
    this log's identity and ``counterparty`` (its identity pubkey, hex).

    ``scope`` is this side's role: ``granted_by_me`` for the principal's
    agent, ``granted_to_me`` for the one receiving the mandate (and the
    revoked / scope_changed pairs). The two roles must mirror each other
    for ``bind`` to match them. Returns the leaf index.

    The scope hash is unsalted so the two logs can be compared, which
    makes it a content identifier: anyone holding a candidate mandate can
    confirm a leaf refers to it. For a low-entropy mandate pass
    ``salted=True, nonce=<random string>``; the leaf then commits to
    ``{"mandate_sha256", "nonce"}`` instead, and both sides must use the
    same nonce (exchange it with the mandate). ``bind_profile_ap2`` with
    ``mandate=`` then needs ``nonce=`` too."""
    if scope not in GRANT_KINDS:
        raise ValueError(f"scope must be one of {GRANT_KINDS}, got {scope!r}")
    return log.append_authorization_event(scope, grant_scope_bytes(mandate, salted=salted, nonce=nonce), counterparty.lower())


# ------------------------------------------------------------------ receipt


def _check_caip(chain_id: str, account: Optional[str]) -> None:
    if not _CAIP2.fullmatch(chain_id):
        raise ValueError(f"chain_id must be a CAIP-2 id like 'eip155:8453', got {chain_id!r}")
    if account is not None:
        if not _CAIP10.fullmatch(account):
            raise ValueError(f"account must be a CAIP-10 id like 'eip155:8453:0xabc', got {account!r}")
        if not account.startswith(chain_id + ":"):
            raise ValueError(f"account {account!r} is not on chain {chain_id!r}")


#: The proof field that commits to the payment since 0.7.3: hex SHA-256 of
#: the RFC 8785 bytes of the receipt's opening, ``{"nonce", "settlement",
#: "tx_ref", "account"?}`` (:func:`receipt_opening`). Through 0.7.2 the
#: proof carried the settlement, the transaction reference and the payer's
#: account in cleartext, in every exported dossier (every other customer's
#: payment in each dispute bundle), and an anchor leaf cannot be forgotten.
#: Such receipts still verify: the leaf commits to the proof text,
#: whatever it holds.
SETTLEMENT_COMMITMENT = "receipt_salted_sha256"


def receipt_opening(settlement: Mapping[str, Any], nonce: str, *, tx_ref: str, account: Optional[str] = None) -> Dict[str, Any]:
    """What a receipt's commitment opens to: the settlement, the
    transaction reference, the payer's account (when given) and the nonce."""
    out: Dict[str, Any] = {"nonce": str(nonce), "settlement": dict(settlement), "tx_ref": str(tx_ref)}
    if account is not None:
        out["account"] = account
    return out


def settlement_commitment(settlement: Mapping[str, Any], nonce: str, *, tx_ref: str, account: Optional[str] = None) -> str:
    """SHA-256 of the JCS bytes of :func:`receipt_opening`, as hex: what a
    receipt's proof carries instead of the payment. Whoever is shown the
    opening (a dispute bundle) recomputes it; without the nonce a
    low-entropy settlement cannot be guessed from it."""
    return hashlib.sha256(_jcs.canonicalize(receipt_opening(settlement, nonce, tx_ref=tx_ref, account=account))).hexdigest()


def receipt_proof(
    settlement: Mapping[str, Any],
    *,
    chain_id: str,
    account: Optional[str],
    tx_ref: str,
    settlement_nonce: str,
    mandate: Union[Mapping[str, Any], bytes, str, None] = None,
    nonce: Optional[str] = None,
    profile: str = "ap2",
) -> str:
    """The anchor proof JSON for a settlement, as text. ``SHA-256`` of
    exactly this text is what the ``ExternalAnchor`` leaf commits to
    (``anchor_proof_hash``); the verifier recomputes it from the carried
    JSON, so the text is canonical (JCS) and must not be reformatted.

    The proof travels in every dossier, so it carries no payment data:
    ``receipt_salted_sha256`` (:func:`settlement_commitment` with
    ``settlement_nonce``) commits to the settlement, ``tx_ref`` and
    ``account``; only ``profile``, ``chain_id`` and the mandate reference
    are in cleartext. (The leaf's ``anchor_url`` is cleartext too, in every
    dossier: use one that does not identify the payment.) ``mandate`` adds
    ``mandate_sha256``, or, when the grant was recorded ``salted=True``
    with ``nonce``, ``authorization_scope_hash``: the salted reference the
    grant leaf already carries, never the unsalted mandate hash a salted
    grant exists to keep out of the record."""
    _check_caip(chain_id, account)
    if not tx_ref:
        raise ValueError("tx_ref is required (the processor's or chain's reference for the settlement)")
    if not settlement_nonce:
        raise ValueError("settlement_nonce is required (a random string; record_receipt makes and keeps one)")
    body: Dict[str, Any] = {
        "profile": profile,
        "chain_id": chain_id,
        SETTLEMENT_COMMITMENT: settlement_commitment(settlement, settlement_nonce, tx_ref=tx_ref, account=account),
    }
    if mandate is not None:
        if nonce:
            body["authorization_scope_hash"] = hashlib.sha256(grant_scope_bytes(mandate, salted=True, nonce=nonce)).hexdigest()
        else:
            body["mandate_sha256"] = mandate_hash(mandate)
    return _jcs.dumps(body)


def record_receipt(
    log: Any,
    settlement: Mapping[str, Any],
    *,
    chain_id: str,
    account: Optional[str] = None,
    tx_ref: str,
    anchor_url: str,
    mandate: Union[Mapping[str, Any], bytes, str, None] = None,
    nonce: Optional[str] = None,
    profile: str = "ap2",
) -> int:
    """Append an ``ExternalAnchor`` leaf for a settlement. ``chain_id`` is
    CAIP-2 (``eip155:8453``), ``account`` CAIP-10 (``eip155:8453:0x...``;
    optional for card rails), ``tx_ref`` the transaction hash or processor
    reference, ``anchor_url`` where the settlement can be re-fetched (an
    explorer or processor URL; http(s) is required by the leaf rules).
    Returns the leaf index. The proof text hashes to the leaf's
    ``anchor_proof_hash``.

    The payment itself stays out of the leaf (see :func:`receipt_proof`):
    the proof commits to the settlement, ``tx_ref`` and ``account`` under a
    fresh random nonce, and that opening is kept in ``<journal>.receipts``
    (mode 0600; in memory for a log without a path) for
    :func:`dispute_export`, which puts it in the bundle of a dispute about
    this receipt only. :func:`forget_receipt` erases it. ``anchor_url`` is
    a leaf field, in cleartext in every dossier: do not put the
    transaction's identifier in it if other parties will see the dossier.

    Passing ``mandate`` ties the receipt to the grant it settles. If the
    grant was recorded with ``salted=True``, pass the same ``nonce`` here:
    the proof then names the salted reference, not the mandate's hash."""
    settlement = dict(settlement)
    settlement_nonce = secrets.token_hex(16)
    proof = receipt_proof(
        settlement,
        chain_id=chain_id,
        account=account,
        tx_ref=tx_ref,
        settlement_nonce=settlement_nonce,
        mandate=mandate,
        nonce=nonce,
        profile=profile,
    )
    index = log.append_external_anchor(anchor_url, proof)
    _keep_opening(log, index, receipt_opening(settlement, settlement_nonce, tx_ref=tx_ref, account=account))
    return index


# Openings ({"nonce", "settlement"}) of receipts appended to logs without a
# journal path, by id(log): WitnessLog cannot be weakly referenced.
# dispute_export checks an opening against the proof before using it.
_memory_openings: Dict[int, Dict[int, Dict[str, Any]]] = {}


def receipts_path(journal_path: str) -> str:
    """``<journal>.receipts``: one JSON line per receipt,
    ``{"i": <anchor leaf index>, "nonce", "settlement"}``, mode 0600."""
    return journal_path + ".receipts"


def _log_path(log: Any) -> Optional[str]:
    path = getattr(log, "path", None)
    return path() if callable(path) else None


def _keep_opening(log: Any, index: int, opening: Dict[str, Any]) -> None:
    path = _log_path(log)
    if path is None:
        _memory_openings.setdefault(id(log), {})[int(index)] = opening
        return
    line = (json.dumps({"i": int(index), **opening}, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(receipts_path(path), flags, 0o600)
    try:
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)


def read_openings(journal_path: Optional[str], log: Any = None) -> Dict[int, Dict[str, Any]]:
    """``{anchor_index: {"nonce", "settlement"}}`` from
    ``<journal_path>.receipts`` (and, for a log without a path, from this
    process's memory). Lines that do not parse are skipped."""
    out: Dict[int, Dict[str, Any]] = dict(_memory_openings.get(id(log), {})) if log is not None else {}
    if journal_path and os.path.exists(receipts_path(journal_path)):
        with open(receipts_path(journal_path), encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    i = int(rec.pop("i"))
                    out[i] = receipt_opening(rec["settlement"], rec["nonce"], tx_ref=rec["tx_ref"], account=rec.get("account"))
                except (ValueError, KeyError, TypeError):
                    continue
    return out


def forget_receipt(log: Any, index: int, *, journal_path: Optional[str] = None) -> bool:
    """Erase the kept settlement and nonce of the receipt at ``index``
    (an anchor leaf cannot be forgotten, but without its opening the
    commitment in it reveals nothing). The sidecar's old bytes are
    overwritten with zeros before it is replaced. True if something was
    erased."""
    erased = _memory_openings.get(id(log), {}).pop(int(index), None) is not None
    path = journal_path or _log_path(log)
    if not path or not os.path.exists(receipts_path(path)):
        return erased
    p = receipts_path(path)
    with open(p, "rb") as f:
        lines = f.read().splitlines(keepends=True)
    keep = []
    for line in lines:
        try:
            if int(json.loads(line)["i"]) == int(index):
                erased = True
                continue
        except (ValueError, KeyError, TypeError):
            pass
        keep.append(line)
    if len(keep) != len(lines):
        fd = os.open(p, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.write(fd, b"\0" * sum(len(line) for line in lines))
            os.fsync(fd)
        finally:
            os.close(fd)
        write_private(p, b"".join(keep))
    return erased


# --------------------------------------------------------------------- bind


def _load(d: Union[str, Mapping[str, Any], bytes]) -> Dict[str, Any]:
    if isinstance(d, (str, bytes)):
        try:
            return json.loads(d)
        except ValueError:
            if isinstance(d, str) and os.path.exists(d):
                with open(d, encoding="utf-8") as f:
                    return json.load(f)
            raise
    return dict(d)


def _names_other(leaves: Sequence[Mapping[str, Any]], other: str, tag: int) -> List[Mapping[str, Any]]:
    return [l for l in leaves if l.get("leaf_type") == tag and l.get("counterparty_pubkey") == other]


_MIRRORED_KIND = {
    "GrantedByMe": "GrantedToMe",
    "GrantedToMe": "GrantedByMe",
    "RevokedByMe": "RevokedToMe",
    "RevokedToMe": "RevokedByMe",
    "ScopeChangedByMe": "ScopeChangedToMe",
    "ScopeChangedToMe": "ScopeChangedByMe",
}


def _event_name(kind: Optional[str]) -> str:
    table = {
        "GrantedByMe": "granted_by_me",
        "GrantedToMe": "granted_to_me",
        "RevokedByMe": "revoked_by_me",
        "RevokedToMe": "revoked_to_me",
        "ScopeChangedByMe": "scope_changed_by_me",
        "ScopeChangedToMe": "scope_changed_to_me",
    }
    return table.get(kind or "", "unknown")


class _Matching:
    """One-to-one matching of two leaf lists (each in index order), as the
    CLI does it: each left leaf binds the first right leaf ``check``
    accepts (returns ``None``) that no earlier left leaf took. A leaf binds
    at most once, so an event one side recorded twice and the other once
    leaves one over, and what is bound or left over does not depend on
    which side is left."""

    def __init__(self, left: Sequence[Mapping[str, Any]], right: Sequence[Mapping[str, Any]], check: Any):
        self.left, self.right, self.check = left, right, check
        self.left_partner: List[Optional[int]] = [None] * len(left)
        self.right_partner: List[Optional[int]] = [None] * len(right)
        self.pairs: List[Tuple[int, int]] = []
        for i, l in enumerate(left):
            for j, r in enumerate(right):
                if self.right_partner[j] is None and check(l, r) is None:
                    self.left_partner[i], self.right_partner[j] = j, i
                    self.pairs.append((i, j))
                    break

    def left_over(self, side: str) -> List[int]:
        partners = self.left_partner if side == "left" else self.right_partner
        return [k for k, p in enumerate(partners) if p is None]

    def why(self, side: str, k: int, names: Tuple[str, str], none: str) -> str:
        """Why leaf ``k`` of ``side`` bound to nothing, one clause per leaf
        on the other side (the CLI's wording)."""
        if side == "left":
            others, other_partner, other_name, own_name, own = self.right, self.right_partner, names[1], names[0], self.left
        else:
            others, other_partner, other_name, own_name, own = self.left, self.left_partner, names[0], names[1], self.right
        if not others:
            return none
        out = []
        for o, other in enumerate(others):
            err = self.check(self.left[k], other) if side == "left" else self.check(other, self.right[k])
            if err is not None:
                out.append(f"{other_name} leaf {other['index']}: {err}")
            elif other_partner[o] is not None:
                out.append(f"{other_name} leaf {other['index']}: already bound to {own_name} leaf {own[other_partner[o]]['index']}")
            else:
                out.append(f"{other_name} leaf {other['index']}: unbound")
        return "; ".join(out)


def _reported_identity(claimed: str) -> str:
    """An identity a dossier claims, as ``bind`` reports it: whole when its
    UTF-8 encoding is at most 64 bytes (a key, in hex, is 64), otherwise its
    first 64 characters and "…". The CLI, Go and the browser engine report
    it the same way."""
    return claimed if len(claimed.encode("utf-8", "surrogatepass")) <= 64 else claimed[:64] + "\u2026"


def bind_dossiers(dossier_a: Any, dossier_b: Any) -> Dict[str, Any]:
    """``witness-log bind`` in Python: the HandoffAttestations and
    AuthorizationEvents in A naming B are matched one to one against B's
    leaves naming A with the core's ``verify_handoff_binding`` /
    ``verify_authorization_binding``. Every such leaf on either side that
    binds to nothing is a failure: a Sent leaf (``"sender_leaf"``), a
    Received leaf (``"receiver_leaf"``), an AuthorizationEvent of A
    (``"a_leaf"``) or of B (``"b_leaf"``), including a repeated event the
    other side recorded fewer times. Bound pairs and failures are the same
    in either argument order. Returns ``{"a", "b", "bound", "failed",
    "exit"}`` with the CLI's exit codes (0 bound, 30 mismatch, 10 nothing
    to bind). Raises ``ValueError`` when both dossiers claim one identity
    (that is ``diff``'s job)."""
    a, b = _load(dossier_a), _load(dossier_b)
    ia, ib = str(a["identity_pubkey"]), str(b["identity_pubkey"])
    # What the result names an identity by: each dossier's claim, cut when it
    # is longer than a key, as ``witness-log bind`` reports it.
    ra, rb = _reported_identity(ia), _reported_identity(ib)
    if ia == ib:
        raise ValueError(f"both dossiers claim the same identity {ra}; bind is for two different agents")
    bound: List[Dict[str, Any]] = []
    failed: List[Dict[str, Any]] = []

    for sender, sid, sname, receiver, rid, rname in ((a, ia, ra, b, ib, rb), (b, ib, rb, a, ia, ra)):
        sent = [l for l in _names_other(sender["leaves"], rid, LEAF_HANDOFF) if l.get("handoff_direction") == "Sent"]
        recv = [l for l in _names_other(receiver["leaves"], sid, LEAF_HANDOFF) if l.get("handoff_direction") == "Received"]

        def check_handoff(s: Mapping[str, Any], r: Mapping[str, Any], sid: str = sid, rid: str = rid) -> Optional[str]:
            return _core.handoff_binding_error(sid, json.dumps(s), rid, json.dumps(r))

        m = _Matching(sent, recv, check_handoff)
        for i, j in m.pairs:
            bound.append({"kind": "handoff", "sender": sname, "sender_leaf": sent[i]["index"], "receiver": rname,
                          "receiver_leaf": recv[j]["index"], "state_hash": sent[i].get("handoff_state_hash")})
        for i in m.left_over("left"):
            failed.append({"kind": "handoff", "sender": sname, "sender_leaf": sent[i]["index"], "receiver": rname,
                           "reason": m.why("left", i, ("sender", "receiver"),
                                           "receiver logged no HandoffAttestation naming this sender")})
        for j in m.left_over("right"):
            failed.append({"kind": "handoff", "sender": sname, "receiver": rname, "receiver_leaf": recv[j]["index"],
                           "reason": m.why("right", j, ("sender", "receiver"),
                                           "sender logged no HandoffAttestation (Sent) naming this receiver")})

    auth_a = _names_other(a["leaves"], ib, LEAF_AUTHORIZATION)
    auth_b = _names_other(b["leaves"], ia, LEAF_AUTHORIZATION)

    def check_auth(la: Mapping[str, Any], lb: Mapping[str, Any]) -> Optional[str]:
        return _core.authorization_binding_error(ia, json.dumps(la), ib, json.dumps(lb))

    m = _Matching(auth_a, auth_b, check_auth)
    for i, j in m.pairs:
        la, lb = auth_a[i], auth_b[j]
        bound.append({"kind": "authorization", "a": ra, "a_leaf": la["index"], "a_event": _event_name(la.get("authorization_event_kind")),
                      "b": rb, "b_leaf": lb["index"], "b_event": _event_name(lb.get("authorization_event_kind")),
                      "scope_hash": la.get("authorization_scope_hash")})
    no_auth = "the other log has no AuthorizationEvent naming this agent"
    for i in m.left_over("left"):
        failed.append({"kind": "authorization", "a": ra, "a_leaf": auth_a[i]["index"], "b": rb,
                       "reason": m.why("left", i, ("a", "b"), no_auth)})
    for j in m.left_over("right"):
        failed.append({"kind": "authorization", "a": ra, "b": rb, "b_leaf": auth_b[j]["index"],
                       "reason": m.why("right", j, ("a", "b"), no_auth)})

    code = EXIT_MISMATCH if failed else (EXIT_NO_CROSS_LOG_LEAVES if not bound else EXIT_BOUND)
    return {"a": {"identity": ra}, "b": {"identity": rb}, "bound": bound, "failed": failed, "exit": code}


def _anchor_checks(leaves: Sequence[Mapping[str, Any]], want_mandate_hash: Optional[str], want_scope: Optional[str] = None) -> Dict[str, Any]:
    anchors = [l for l in leaves if l.get("leaf_type") == LEAF_ANCHOR]
    out: Dict[str, Any] = {
        "count": len(anchors),
        "proof_carried": 0,
        "proof_hash_ok": 0,
        "mandate_match": 0,
        "indices": [l["index"] for l in anchors],
    }
    for l in anchors:
        pj = l.get("anchor_proof_json")
        if not isinstance(pj, str):
            continue
        out["proof_carried"] += 1
        if hashlib.sha256(pj.encode("utf-8")).hexdigest() == str(l.get("anchor_proof_hash", "")).lower():
            out["proof_hash_ok"] += 1
        if want_mandate_hash is not None:
            try:
                proof = json.loads(pj)
                # A receipt names the mandate by its hash, or (0.7.3+, for a
                # salted grant) by the grant's salted scope hash.
                if proof.get("mandate_sha256") == want_mandate_hash or (
                    want_scope is not None and proof.get("authorization_scope_hash") == want_scope
                ):
                    out["mandate_match"] += 1
            except (ValueError, AttributeError):
                pass
    return out


def bind_profile_ap2(
    dossier_a: Any,
    dossier_b: Any,
    *,
    mandate: Union[Mapping[str, Any], bytes, str, None] = None,
    nonce: Optional[str] = None,
    require_anchors: str = "either",
) -> Dict[str, Any]:
    """``bind_dossiers`` plus the AP2 checks, under ``report["ap2"]``:

    * ``mandate_hash_equal``: at least one authorization pair bound, and
      (when ``mandate`` is given) its scope hash is that mandate's hash
      (with ``nonce`` when the grants were recorded ``salted=True``).
    * ``scope_not_widened``: every grant, revocation or scope change A
      recorded towards B has exactly one counterpart in B's log (the
      mirrored kind, the same scope hash) and the other way round,
      counted per (kind, scope): equal multisets, not just equal sets. A
      side that holds an event the other never recorded, or holds it more
      times (a re-grant after a revocation, say), fails this; that is how
      a unilateral widening shows up.
    * ``settlement_anchors``: ExternalAnchor leaves on each side, how
      many carry their proof, how many proofs hash to the committed
      ``anchor_proof_hash``, and how many name this mandate (by
      ``mandate_sha256``, or by the salted grant's
      ``authorization_scope_hash`` when ``nonce`` is given).
      ``require_anchors`` is ``"either"`` (default: at least one side
      anchored its settlement), ``"both"``, or ``"none"``.
    * ``ok``: all of the above, and ``exit == 0``.

    Verify each dossier with ``verify_dossier_json`` first; binding two
    unverified logs proves nothing."""
    if require_anchors not in ("either", "both", "none"):
        raise ValueError("require_anchors must be 'either', 'both' or 'none'")
    a, b = _load(dossier_a), _load(dossier_b)
    rep = bind_dossiers(a, b)
    ia, ib = rep["a"]["identity"], rep["b"]["identity"]
    want = mandate_hash(mandate) if mandate is not None else None
    # The scope hash on the leaves: the mandate's hash, or the hash of the
    # salted reference when the grants were recorded with a nonce.
    want_scope = None
    if mandate is not None:
        want_scope = hashlib.sha256(grant_scope_bytes(mandate, salted=nonce is not None, nonce=nonce)).hexdigest()

    auth_pairs = [p for p in rep["bound"] if p["kind"] == "authorization"]
    if want_scope is None:
        mandate_equal = bool(auth_pairs)
    else:
        mandate_equal = any(p["scope_hash"] == want_scope for p in auth_pairs)

    auth_a = _names_other(a["leaves"], ib, LEAF_AUTHORIZATION)
    auth_b = _names_other(b["leaves"], ia, LEAF_AUTHORIZATION)
    scopes_a = {l.get("authorization_scope_hash") for l in auth_a}
    scopes_b = {l.get("authorization_scope_hash") for l in auth_b}
    # Count (kind, scope) per side, B's kinds mirrored into A's role.
    events_a = Counter((l.get("authorization_event_kind"), l.get("authorization_scope_hash")) for l in auth_a)
    events_b = Counter((_MIRRORED_KIND.get(str(l.get("authorization_event_kind"))), l.get("authorization_scope_hash")) for l in auth_b)
    not_widened = bool(events_a) and events_a == events_b

    anc_a = _anchor_checks(a["leaves"], want, want_scope)
    anc_b = _anchor_checks(b["leaves"], want, want_scope)

    def good(c: Dict[str, Any]) -> bool:
        # Every anchor's proof must hash to its commitment; with a mandate,
        # at least one anchor must name it. Anchors for other payments are
        # not this mandate's business: through 0.7.2 a journal with two
        # payments failed because not every anchor named this mandate.
        named = c["count"] if want is None else c["mandate_match"]
        return named > 0 and c["proof_hash_ok"] == c["proof_carried"] == c["count"]

    if require_anchors == "none":
        anchors_ok = anc_a["proof_hash_ok"] == anc_a["proof_carried"] and anc_b["proof_hash_ok"] == anc_b["proof_carried"]
    elif require_anchors == "both":
        anchors_ok = good(anc_a) and good(anc_b)
    else:
        anchors_ok = (good(anc_a) or good(anc_b)) and anc_a["proof_hash_ok"] == anc_a["proof_carried"] and anc_b["proof_hash_ok"] == anc_b["proof_carried"]

    rep["ap2"] = {
        "mandate_sha256": want,
        "expected_scope_hash": want_scope,
        "mandate_hash_equal": mandate_equal,
        "scope_not_widened": not_widened,
        "scopes": {"a": sorted(s for s in scopes_a if s), "b": sorted(s for s in scopes_b if s)},
        "settlement_anchors": {"a": anc_a, "b": anc_b, "ok": anchors_ok, "required": require_anchors},
        "ok": rep["exit"] == EXIT_BOUND and mandate_equal and not_widened and anchors_ok,
    }
    return rep


# ------------------------------------------------------------ dispute bundle


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _forgotten(leaves: Sequence[Mapping[str, Any]], log: Any = None) -> set:
    """Indices a redaction marker names: in the dossier's leaves and, when
    the dossier given may be older than the log, in the log's own."""
    out = {int(l["redacted_index"]) for l in leaves if l.get("redacted_index") is not None}
    if log is not None and callable(getattr(log, "leaves_json", None)):
        out |= {int(l["redacted_index"]) for l in json.loads(log.leaves_json()) if l.get("redacted_index") is not None}
    return out


def _disclose_settlement(rec: Dict[str, Any], leaf: Mapping[str, Any], opening: Optional[Mapping[str, Any]]) -> None:
    """Add a receipt's settlement to its disclosure record when the kept
    opening recomputes the commitment in the leaf's proof."""
    if leaf.get("leaf_type") != LEAF_ANCHOR or opening is None:
        return
    try:
        committed = json.loads(str(leaf.get("anchor_proof_json"))).get(SETTLEMENT_COMMITMENT)
    except (ValueError, AttributeError):
        return
    if committed is None:
        return  # a receipt from before 0.7.3: the settlement is in the proof itself
    ok = hashlib.sha256(_jcs.canonicalize(dict(opening))).hexdigest() == committed
    rec["settlement_verified"] = ok
    if ok:
        rec["receipt_opening"] = dict(opening)
        rec["settlement"] = dict(opening["settlement"])
        rec["settlement_nonce"] = opening["nonce"]


def _slice(log: Any, doc: Mapping[str, Any], indices: Sequence[int]) -> Optional[Dict[str, Any]]:
    """The disputed leaves with inclusion proofs against the bundle's
    checkpoint (and its cosignatures), verifiable with
    ``witness_log.verify_inclusion`` without the rest of the log. None when
    the log cannot prove inclusion at that checkpoint's size (a
    ``dossier_json`` older than the log: proofs at an older size need the
    CLI's slice export)."""
    cp = doc.get("checkpoint") or {}
    if not callable(getattr(log, "inclusion_proof", None)) or int(cp.get("tree_size", -1)) != log.tree_size():
        return None
    leaves = {int(l["index"]): l for l in doc["leaves"]}
    proofs = {}
    for i in indices:
        size, root, path = log.inclusion_proof(i)
        if size != cp["tree_size"] or root != str(cp.get("root_hash", "")).lower():
            return None
        proofs[str(i)] = {"leaf_hash": log.leaf_hash_hex(i), "path": path}
    out = {k: doc[k] for k in ("identity_pubkey", "checkpoint", "witness_receipts", "witness_directory", "key_bindings") if k in doc}
    out.update(leaves=[leaves[i] for i in indices], inclusion_proofs=proofs)
    return out


def dispute_export(
    log: Any,
    indices: Iterable[int],
    out_path: str,
    *,
    journal_path: Optional[str] = None,
    payloads: Optional[Mapping[int, bytes]] = None,
    bindings: Optional[Sequence[Mapping[str, Any]]] = None,
    dossier_json: Optional[str] = None,
    include_dossier: bool = True,
    mandate: Union[Mapping[str, Any], bytes, str, None] = None,
) -> Dict[str, Any]:
    """Write a dispute bundle directory at ``out_path``::

        dossier.json        the log's current dossier (or ``dossier_json``, e.g. a witnessed one);
                            left out with include_dossier=False
        slice.json          the checkpoint (with its cosignatures) and only the disputed leaves, each
                            with an inclusion proof (when the log can prove inclusion at that size)
        disclosures.json    one record per index: leaf, and payload + salt where available
        bindings.json       the ``bind_profile_ap2`` / ``bind_dossiers`` reports passed in
        mandate.json        the mandate as both sides hashed it (RFC 8785), when ``mandate`` is given
        MANIFEST.sha256     "<sha256>  <file>" per file, so the bundle can be handed over whole

    Only the leaves in ``indices`` are disclosed: pass the disputed
    payment's leaves, not the journal's. The full dossier still lists
    every other leaf (as salted commitments, and each anchor's
    ``anchor_url``); hand over ``include_dossier=False`` bundles (the
    slice proves the disputed leaves are in the witnessed tree) when the
    recipient should not see the rest of the log. Re-running the bind
    needs the counterparty's dossier as well; ``bindings.json`` carries
    the report the exporter got.

    Payloads are not stored in a journal (only their salted hashes are), so
    they come from the caller: ``payloads`` maps leaf index to the exact
    bytes appended (the adapters keep these; see ``Recorder.payloads``),
    or, for an index it lacks, the journal's payload store
    (``open(..., store_payloads=True)``). Salts are read from
    ``<journal_path>.salts``; a forgotten leaf has none and is disclosed as
    the bare leaf. A payload for a forgotten leaf is refused
    (``ValueError``): erasure must not be undone by a copy kept elsewhere.

    A receipt (0.7.3+) is disclosed with the opening :func:`record_receipt`
    kept (``<journal_path>.receipts``): ``"receipt_opening"`` (settlement,
    tx_ref, account, nonce), ``"settlement"``, ``"settlement_nonce"`` and
    ``"settlement_verified"`` (the opening recomputes the proof's
    ``receipt_salted_sha256``). The bundle holds payloads, salts and
    settlements: its files are written 0600. Returns the manifest as a
    dict."""
    doc_text = dossier_json if dossier_json is not None else log.to_dossier_json()
    doc = json.loads(doc_text)
    leaves = {int(l["index"]): l for l in doc["leaves"]}
    salts = _disclose.read_salts(journal_path) if journal_path else {}
    openings = read_openings(journal_path or _log_path(log), log)
    payloads = payloads or {}
    forgotten = _forgotten(doc["leaves"], log if dossier_json is not None else None)
    discl = []
    wanted = sorted(set(int(i) for i in indices))
    for i in wanted:
        if i not in leaves:
            raise IndexError(f"leaf {i} is not in the dossier (tree size {len(leaves)})")
        payload = payloads.get(i)
        if payload is None and callable(getattr(log, "payload", None)):
            payload = log.payload(i)  # the journal's own store (open(..., store_payloads=True))
        if payload is not None and i in forgotten:
            raise ValueError(
                f"leaf {i} was forgotten (its salt is erased); refusing to put its payload in a dispute bundle. "
                f"Leave index {i} out, or drop it from `payloads`"
            )
        rec = _disclose.disclosure(leaves[i], payload, salts.get(i))
        _disclose_settlement(rec, leaves[i], openings.get(i))
        discl.append(rec)

    # The bundle holds payloads and salts: the directory is created 0700
    # and every file is written 0600, through a fresh temporary name (a
    # symlink planted at a file's name is replaced, never written through).
    os.makedirs(out_path, mode=0o700, exist_ok=True)
    files = {
        "disclosures.json": json.dumps(discl, indent=2, sort_keys=True),
        "bindings.json": json.dumps(list(bindings or []), indent=2, sort_keys=True),
    }
    if include_dossier:
        files["dossier.json"] = doc_text
    sl = _slice(log, doc, wanted)
    if sl is not None:
        files["slice.json"] = json.dumps(sl, indent=2, sort_keys=True)
    elif not include_dossier:
        raise ValueError(
            "include_dossier=False needs a slice, and this log cannot prove inclusion at the dossier's size "
            "(pass the current dossier, or use the CLI's slice export)"
        )
    if mandate is not None:
        files["mandate.json"] = mandate_bytes(mandate)  # type: ignore[assignment] -- write_private takes bytes
    for name, text in files.items():
        write_private(os.path.join(out_path, name), text)
    manifest = {name: _sha256_file(os.path.join(out_path, name)) for name in sorted(files)}
    write_private(os.path.join(out_path, "MANIFEST.sha256"), "".join(f"{digest}  {name}\n" for name, digest in manifest.items()))
    return manifest
