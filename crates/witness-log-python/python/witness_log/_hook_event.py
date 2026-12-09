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


def event_leaf(raw: str, kind: Optional[str] = None) -> Tuple[str, Dict[str, Any]]:
    """``(leaf_kind, payload)`` for the text a hook read from stdin: empty
    text is ``{}``; text nested too deeply for ``json`` to parse is
    recorded as :func:`raw_payload`. Raises ``ValueError`` (the parser's
    own message) for text that is not JSON: such an event is not recorded,
    and the hook says so."""
    try:
        event = json.loads(raw) if raw.strip() else {}
    except RecursionError:
        return kind or "memory", raw_payload(raw, "nested too deeply to parse")
    leaf, payload = normalize(event, kind)
    return leaf, exact_payload(payload, raw)


def _depth(value: Any) -> int:
    """How deeply ``value``'s lists and objects nest (iteratively)."""
    deepest, todo = 0, [(value, 1)]
    while todo:
        v, d = todo.pop()
        if isinstance(v, (dict, list)):
            deepest = max(deepest, d)
            todo.extend((x, d + 1) for x in (v.values() if isinstance(v, dict) else v))
    return deepest
