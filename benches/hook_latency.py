"""Per-event latency of a coding-agent hook: the Python ``witness-log-hook``
against the native ``witness-log hook``, each run the way a host runs it (a
fresh process per event, the event on stdin, against one running
``witness-log-hookd``).

    python benches/hook_latency.py                      # 200 events per client
    python benches/hook_latency.py --witnesses 3        # also --require-witnessed,
                                                        # against 3 local witnesses
    python benches/hook_latency.py --cli target/release/witness-log --out hook.json

Events alternate Claude Code ``PreToolUse`` and ``PostToolUse`` (a tool
call is two events). With ``--witnesses N`` the script starts N witnesses
from the CLI on loopback (ports from ``--base-port``, default 26100) and a
daemon with ``--directory`` and ``--min-witnesses 2``, and also times both
clients with ``--require-witnessed``: each ``PreToolUse`` then waits for a
witnessing round that covers it. Prints median and p95 per configuration
(milliseconds, wall clock per event, process start included).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from typing import Any, Dict, List, Optional

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def find_cli(given: Optional[str]) -> str:
    for c in (given, os.environ.get("WITNESS_LOG_CLI"), os.path.join(REPO, "target", "release", "witness-log")):
        if c and os.path.exists(c):
            return os.path.abspath(c)
    found = shutil.which("witness-log")
    if not found:
        sys.exit("no witness-log binary: pass --cli, or cargo build --release -p witness-log-cli")
    return found


def python_hook() -> List[str]:
    """The console script, as a host runs it; else ``python -m``."""
    beside = os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "witness-log-hook")
    if os.path.exists(beside):
        return [beside]
    found = shutil.which("witness-log-hook")
    return [found] if found else [sys.executable, "-m", "witness_log.hook"]


def free_port(start: int) -> int:
    for port in range(start, start + 900):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError(f"no free port from {start}")


def start_witnesses(cli: str, root: str, n: int, base_port: int) -> List[Any]:
    out = []
    port = base_port
    for i in range(n):
        port = free_port(port)
        url = f"http://127.0.0.1:{port}"
        d = os.path.join(root, f"w{i}")
        r = subprocess.run(
            [cli, "witness", "init", d, "--name", f"w{i}.bench.test/w", "--org", f"Bench Org {i}", "--url", url, "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        proc = subprocess.Popen(
            [cli, "witness", "serve", d, "--listen", f"127.0.0.1:{port}", "--open-enrollment"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        out.append((proc, json.loads(r.stdout)["entry"]))
        deadline = time.time() + 10
        while True:
            try:
                urllib.request.urlopen(url + "/health", timeout=1).read()
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.05)
        port += 1
    return out


def start_daemon(root: str, name: str, directory: Optional[str]) -> Dict[str, Any]:
    sock = os.path.join(root, f"{name}.sock")
    cmd = [sys.executable, "-m", "witness_log.hookd", "--journal", os.path.join(root, f"{name}.jsonl"), "--socket", sock]
    if directory:
        cmd += ["--directory", directory, "--min-witnesses", "2"]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 10
    while not os.path.exists(sock):
        if time.time() > deadline or proc.poll() is not None:
            raise RuntimeError("hookd did not come up")
        time.sleep(0.02)
    return {"proc": proc, "socket": sock}


def stop_daemon(d: Dict[str, Any]) -> None:
    from witness_log import hook

    try:
        hook.request(d["socket"], {"op": "shutdown"})
    except OSError:
        pass
    try:
        d["proc"].wait(10)
    except subprocess.TimeoutExpired:
        d["proc"].kill()


def events(n: int) -> List[str]:
    out = []
    for i in range(n):
        name = "PreToolUse" if i % 2 == 0 else "PostToolUse"
        ev: Dict[str, Any] = {
            "session_id": "bench",
            "transcript_path": "/tmp/t.jsonl",
            "cwd": "/repo",
            "hook_event_name": name,
            "tool_name": "Bash",
            "tool_input": {"command": f"ls -la src/{i}"},
            "tool_use_id": f"toolu_{i // 2}",
        }
        if name == "PostToolUse":
            ev["tool_response"] = {"stdout": "a\nb\nc\n" * 20, "stderr": "", "interrupted": False}
        out.append(json.dumps(ev))
    return out


def summary(samples: List[float]) -> Dict[str, float]:
    samples = sorted(samples)
    return {
        "events": len(samples),
        "median_ms": round(statistics.median(samples), 2),
        "p95_ms": round(samples[max(0, int(len(samples) * 0.95) - 1)], 2),
        "max_ms": round(samples[-1], 2),
    }


def time_client(cmd: List[str], evs: List[str], warmup: int = 6) -> Dict[str, Any]:
    """All events, and PreToolUse (intents) and PostToolUse (results) apart."""
    every: List[float] = []
    pre: List[float] = []
    post: List[float] = []
    for i, ev in enumerate(evs[:warmup] + evs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, input=ev, capture_output=True, text=True)
        dt = (time.perf_counter() - t0) * 1000
        if r.returncode != 0:
            raise RuntimeError(f"{cmd[0]} exited {r.returncode}: {r.stderr.strip()}")
        if r.stderr:
            raise RuntimeError(f"{cmd[0]} warned: {r.stderr.strip()}")
        if i >= warmup:
            every.append(dt)
            (pre if '"PreToolUse"' in ev else post).append(dt)
    return {**summary(every), "pre": summary(pre), "post": summary(post)}


def show(label: str, r: Dict[str, Any]) -> None:
    print(
        f"{label:>26}: median {r['median_ms']:7.2f} ms  p95 {r['p95_ms']:7.2f} ms"
        f"   (PreToolUse {r['pre']['median_ms']:.2f}/{r['pre']['p95_ms']:.2f},"
        f" PostToolUse {r['post']['median_ms']:.2f}/{r['post']['p95_ms']:.2f})"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--events", type=int, default=200)
    ap.add_argument("--cli")
    ap.add_argument("--witnesses", type=int, default=0, help="also time --require-witnessed against N local witnesses")
    ap.add_argument("--base-port", type=int, default=26100)
    ap.add_argument("--out", help="write the results as JSON here")
    a = ap.parse_args()
    cli = find_cli(a.cli)
    py = python_hook()
    evs = events(a.events)
    results: Dict[str, Any] = {"events": a.events, "python_hook": py, "native": [cli, "hook"]}
    root = tempfile.mkdtemp(prefix="wl-hookbench-")
    witnesses: List[Any] = []
    try:
        d = start_daemon(root, "plain", None)
        try:
            for label, cmd in (("python", py), ("native", [cli, "hook"])):
                results[label] = time_client(cmd + ["--socket", d["socket"], "--strict"], evs)
                show(label, results[label])
        finally:
            stop_daemon(d)
        if a.witnesses:
            witnesses = start_witnesses(cli, root, a.witnesses, a.base_port)
            directory = os.path.join(root, "trusted.json")
            with open(directory, "w") as f:
                json.dump({"witnesses": [w[1] for w in witnesses]}, f)
            d = start_daemon(root, "witnessed", directory)
            try:
                for label, cmd in (("python", py), ("native", [cli, "hook"])):
                    key = f"{label}+require_witnessed"
                    results[key] = time_client(cmd + ["--socket", d["socket"], "--require-witnessed"], evs)
                    show(key, results[key])
            finally:
                stop_daemon(d)
            results["witnesses"] = a.witnesses
    finally:
        for proc, _ in witnesses:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(root, ignore_errors=True)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(results, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
