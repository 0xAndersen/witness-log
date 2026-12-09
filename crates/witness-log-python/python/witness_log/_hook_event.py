"""How a hook event becomes a leaf: the one implementation.

``witness-log-hookd`` runs it for the ``event`` op, which carries the text a
hook read from stdin, so the Python ``witness-log-hook`` and the native
``witness-log hook`` record the same leaf for the same input. The Python
hook also runs it itself when it talks to a daemon older than the
``event`` op (then it sends the result with ``append``, as through 0.7.3).
See :mod:`witness_log.hook` for the event shapes.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional, Tuple

from . import canonical_json

PROFILE_CLAUDE = "hook.claude-code v1"
PROFILE_GENERIC = "hook.generic v1"

#: The leaf kinds a hook event can become.
LEAF_KINDS = ("intent", "result", "memory")

#: Deeper payloads are not sent to the daemon as structure (``json`` recurses
#: once per level on both ends); the raw event text is committed instead.
MAX_DEPTH = 400


def normalize(event: Any, kind: Optional[str] = None) -> Tuple[str, Dict[str, Any]]:
    """``(leaf_kind, payload)`` for a hook event. See
    :mod:`witness_log.hook` for the shapes."""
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
        if isinstance(event.get("kind"), str) and event["kind"] in LEAF_KINDS:
            leaf = event["kind"]
        return kind or leaf, payload
    return kind or "memory", {"profile": PROFILE_GENERIC, "event": event}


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


def classify_event(raw: str, kind: Optional[str] = None) -> Tuple[str, Dict[str, Any], bool]:
    """``(leaf_kind, payload, certain)`` for the text a hook read from
    stdin. Empty text is ``{}``. Raises ``ValueError`` (the parser's own
    message) for text that is not JSON: such an event is not recorded, and
    the hook says so.

    Text nested too deeply for ``json`` to parse is recorded as
    :func:`raw_payload`, and its content never lowers its kind: the kind
    is ``kind`` (the hook's ``--kind``, from its configuration) when given,
    else the one its top-level members give (read by :func:`top_level`,
    one pass that needs no recursion: ``hook_event_name``, or the generic
    ``tool``/``result`` fields), else ``"intent"``. (Recorded as a memory
    leaf, a ``PreToolUse`` whose ``tool_input`` nests 20,000 levels deep
    would pass ``--require-witnessed`` unwitnessed: the agent writes the
    tool input.) ``certain`` is False then (unless ``kind`` was given):
    ``require_witnessed`` witnesses every leaf that is not *certainly* a
    result or memory."""
    try:
        event = json.loads(raw) if raw.strip() else {}
    except RecursionError:
        recovered = _kind_from_top_level(top_level(raw))
        return kind or recovered or "intent", raw_payload(raw, "nested too deeply to parse"), kind is not None
    leaf, payload = normalize(event, kind)
    return leaf, exact_payload(payload, raw), True


def event_leaf(raw: str, kind: Optional[str] = None) -> Tuple[str, Dict[str, Any]]:
    """``(leaf_kind, payload)`` for the text a hook read from stdin; see
    :func:`classify_event`."""
    leaf, payload, _certain = classify_event(raw, kind)
    return leaf, payload


#: A top-level member whose value is not a string.
PRESENT = object()

_SPECIAL = re.compile(r'"|[{\[]+|[}\]]+|[:,]')
_STRING_REST = re.compile(r'(?:[^"\\]|\\.)*"', re.S)
_OBJECT_START = re.compile(r"[ \t\n\r]*\{")


def top_level(raw: str) -> Optional[Dict[str, Any]]:
    """The members of the top-level JSON object in ``raw``, without
    recursion: string values decoded, any other value as :data:`PRESENT`;
    a repeated key keeps its last value, as ``json.loads`` does. One pass
    that tracks nesting and skips over strings, so any depth is fine. None
    when ``raw`` is not an object or the pass cannot finish (an
    unterminated string, unbalanced brackets, a malformed key)."""
    m = _OBJECT_START.match(raw)
    if not m:
        return None
    out: Dict[str, Any] = {}
    i, depth, key, state = m.end(), 1, "", "key"  # state at depth 1: key, colon, value, next
    try:
        while True:
            m = _SPECIAL.search(raw, i)
            if m is None:
                return None
            c, i = m.group(), m.end()
            if c == '"':
                t = _STRING_REST.match(raw, i)
                if t is None:
                    return None
                token, i = raw[m.start() : t.end()], t.end()
                if depth == 1 and state == "key":
                    key, state = json.loads(token), "colon"
                elif depth == 1 and state == "value":
                    out[key], state = json.loads(token), "next"
            elif c[0] in "{[":  # a run of openers
                if depth == 1 and state == "value":
                    state = "next"
                depth += len(c)
            elif c[0] in "}]":  # a run of closers
                depth -= len(c)
                if depth <= 0:
                    return out
            elif depth == 1 and c == ":":
                if state != "colon":
                    return None
                out[key], state = PRESENT, "value"
            elif depth == 1 and c == ",":
                state = "key"
    except ValueError:
        return None


def _kind_from_top_level(top: Optional[Dict[str, Any]]) -> Optional[str]:
    """The kind :func:`normalize` gives an event with these top-level
    members (the host's framing, which the agent's tool input, nested
    inside it, does not set), or None when they do not say."""
    if top is None:
        return None
    name = top.get("hook_event_name")
    if isinstance(name, str):
        return {"PreToolUse": "intent", "PostToolUse": "result"}.get(name, "memory")
    if "tool" in top or "tool_name" in top:
        kind = top.get("kind")
        if isinstance(kind, str) and kind in LEAF_KINDS:
            return kind
        return "result" if any(k in top for k in ("result", "tool_response", "output")) else "intent"
    return None


def _depth(value: Any) -> int:
    """How deeply ``value``'s lists and objects nest (iteratively)."""
    deepest, todo = 0, [(value, 1)]
    while todo:
        v, d = todo.pop()
        if isinstance(v, (dict, list)):
            deepest = max(deepest, d)
            todo.extend((x, d + 1) for x in (v.values() if isinstance(v, dict) else v))
    return deepest
