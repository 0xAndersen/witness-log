"""Browser test for web/: load the page from a local static server, drop a
golden dossier and its trusted directory, and check the verdict the page
prints. Runs against whichever engine is built (web/build.sh or
web/build-go.sh). Usage: python3 web/test/test_page.py
"""
import http.server
import json
import pathlib
import sys
import threading

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[2]
WEB = ROOT / "web"
GOLD = ROOT / "clients" / "go" / "testdata" / "c2sp"


def serve():
    handler = lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=str(WEB), **k)  # noqa: E731
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def main() -> int:
    if not (WEB / "pkg" / "witness_log_wasm.js").exists() and not (WEB / "pkg-go" / "witness_log_go.js").exists():
        print("no engine built: run web/build.sh or web/build-go.sh", file=sys.stderr)
        return 2
    httpd = serve()
    engines = [name for name, d in (("rust", WEB / "pkg"), ("go", WEB / "pkg-go")) if d.exists()]
    print("engines built:", ", ".join(engines))
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    failures = []
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for engine in engines:
            try:
                run_engine(browser, base, engine, failures)
            except Exception as e:  # noqa: BLE001
                failures.append(f"{engine}: {type(e).__name__}: {str(e).splitlines()[0]}")
        browser.close()
    httpd.shutdown()
    for f in failures:
        print("FAIL", f, file=sys.stderr)
        print(f"::error::browser verifier: {f}")
    return 1 if failures else 0


def wait_for(page, expr, timeout=30000):
    """Poll a JS expression with page.evaluate. Playwright's
    wait_for_function evaluates its predicate as a string inside the page,
    which the page's Content-Security-Policy (no 'unsafe-eval') refuses;
    page.evaluate goes through the debugging protocol and is not subject
    to it, so the page is tested under its real policy."""
    import time
    deadline = time.monotonic() + timeout / 1000
    while True:
        if page.evaluate(expr):
            return
        if time.monotonic() > deadline:
            raise TimeoutError(f"timed out waiting for {expr}")
        time.sleep(0.05)


def run_engine(browser, base, engine, failures):
        page = browser.new_page()
        console = []
        page.on("console", lambda m: console.append(f"{m.type}: {m.text}"))
        page.on("pageerror", lambda e: console.append(f"pageerror: {e}"))
        page.goto(f"{base}/index.html?engine={engine}")
        try:
            wait_for(page, "document.getElementById('engine').textContent.startsWith('engine:')", timeout=30000)
        except Exception:
            failures.append(f"{engine}: engine did not load; status={page.text_content('#status')!r}; console={console[-5:]}")
            return
        print(page.text_content("#engine"))
        csp = [c for c in console if "Content Security Policy" in c]
        if csp:
            failures.append(f"{engine}: the page breaks its own Content-Security-Policy: {csp[:3]}")

        # WITNESSED with the directory
        page.set_input_files("#input-dossier", str(GOLD / "a.json"))
        page.set_input_files("#input-directory", str(GOLD / "trusted.json"))
        # Loading a file hides any result, so wait for it before verifying.
        wait_for(page, "document.getElementById('file-directory').textContent.length > 0")
        page.click("#verify")
        wait_for(page, "document.getElementById('verdict-word').textContent.length > 0")
        got = page.text_content("#verdict-word")
        want = json.loads((GOLD.parent / "expect" / "c2sp-a.directory.json").read_text())["verdict"]
        print("with directory:", got)
        if got != want:
            failures.append(f"{engine} with directory: got {got}, want {want}")
        intro = page.text_content(".intro") or ""
        if "one of five verdicts" not in intro:
            failures.append(f"{engine}: the intro miscounts the verdicts: {intro[:300]!r}")
        if "--revocations" not in page.evaluate("document.getElementById('not-applied')?.textContent ?? ''"):
            failures.append(f"{engine}: the page does not say it applies no revocations or evidence")

        # The log's operator (issue #18): "Golden Org One" runs one of the
        # two witnesses, so with it as the subject only one independent
        # operator is left: CONSISTENT-UNWITNESSED, as
        # `witness-log verify --subject-org "golden org one"` (exit 10).
        page.fill("#subject-org", "  golden   org one ")
        page.click("#verify")
        try:
            wait_for(page, "document.getElementById('verdict-word').textContent === 'CONSISTENT-UNWITNESSED'", timeout=10000)
        except Exception:
            failures.append(f"{engine} subject org: got {page.text_content('#verdict-word')!r}, want CONSISTENT-UNWITNESSED")
        checks = page.text_content("#checks") or ""
        if "1 independent operator(s)" not in checks or "which operates this log, not counted as independent" not in checks:
            failures.append(f"{engine} subject org: the quorum line does not say what was excluded: {checks[:400]!r}")
        if "a fabricated dossier reaches this verdict too" not in (page.text_content("#verdict-meaning") or ""):
            failures.append(f"{engine}: CONSISTENT-UNWITNESSED does not say a fabricated dossier reaches it")
        # A label the verifier reads differently from JavaScript's trim():
        # U+FEFF is not whitespace to it (corpus 15, F12), so this names no
        # operator in the directory and excludes nothing; the page must
        # pass it as typed and say so.
        page.fill("#subject-org", "\ufeffgolden org one")
        page.click("#verify")
        try:
            wait_for(page, f"document.getElementById('verdict-word').textContent === {json.dumps(want)}", timeout=10000)
        except Exception:
            failures.append(f"{engine} U+FEFF subject: got {page.text_content('#verdict-word')!r}, want {want}")
        checks = page.text_content("#checks") or ""
        if "no receipt is from a witness your directory lists under" not in checks:
            failures.append(f"{engine} U+FEFF subject: the quorum line claims an exclusion: {checks[:400]!r}")
        page.fill("#subject-org", "")
        page.click("#verify")
        wait_for(page, f"document.getElementById('verdict-word').textContent === {json.dumps(want)}", timeout=10000)
        print("with directory and its operator as subject:", "CONSISTENT-UNWITNESSED", "-> cleared:", page.text_content("#verdict-word"))

        # Tampered dossier -> INVALID (DIVERGED before 0.5.0)
        tampered = json.loads((GOLD / "a.json").read_text())
        tampered["leaves"][0]["payload_hash"] = "00" * 32
        tmp = WEB / "test" / "_tampered.json"
        tmp.write_text(json.dumps(tampered))
        try:
            page.set_input_files("#input-dossier", str(tmp))
            page.click("#verify")
            try:
                wait_for(page, "document.getElementById('verdict-word').textContent === 'INVALID'", timeout=10000)
            except Exception:
                failures.append(f"{engine} tampered: got {page.text_content('#verdict-word')!r}, status={page.text_content('#status')!r}")
            print("tampered:", page.text_content("#verdict-word"))
            if "This dossier is INVALID" not in page.evaluate("document.getElementById('disclose-note')?.textContent ?? ''"):
                failures.append(f"{engine} tampered: the disclosure check has no INVALID caveat")
            # An INVALID dossier's known heads are never compared: no tick
            # for them (security review of 0.5.0, F9).
            page.fill("#known-heads", "1:" + "ab" * 32)
            page.click("#verify")
            wait_for(page, "document.getElementById('verdict-word').textContent === 'INVALID'", timeout=10000)
            if "known heads" in (page.text_content("#checks") or ""):
                failures.append(f"{engine} tampered + known head: the page reports on heads it never compared")
            page.fill("#known-heads", "")
        finally:
            tmp.unlink(missing_ok=True)

        # A head larger than the dossier is "not checked" (–), never ticked.
        page.set_input_files("#input-dossier", str(GOLD / "a.json"))
        page.fill("#known-heads", "999999:" + "ab" * 32)
        page.click("#verify")
        wait_for(page, "document.getElementById('checks').textContent.includes('known heads not checked')", timeout=10000)
        heads_rows = page.eval_on_selector_all(
            "#checks li", "els => els.filter(e => e.textContent.includes('known heads')).map(e => e.className)")
        if heads_rows != ["skip"]:
            failures.append(f"{engine} unchecked known head: rows {heads_rows}, want one not-checked row")
        page.fill("#known-heads", "")

        # A known head the dossier does not reproduce -> DIVERGED (0.5.0)
        page.set_input_files("#input-dossier", str(GOLD / "a.json"))
        page.fill("#known-heads", "1:" + "ab" * 32)
        page.click("#verify")
        try:
            wait_for(page, "document.getElementById('verdict-word').textContent === 'DIVERGED'", timeout=10000)
        except Exception:
            failures.append(f"{engine} known head: got {page.text_content('#verdict-word')!r}, status={page.text_content('#status')!r}")
        print("contradicted known head:", page.text_content("#verdict-word"), page.text_content("#verdict-exit")[:40])
        if "exit 30" not in (page.text_content("#verdict-exit") or ""):
            failures.append(f"{engine} known head: {page.text_content('#verdict-exit')!r}")
        page.fill("#known-heads", "")

        # bind a.json with b.json
        page.set_input_files("#input-dossier", str(GOLD / "a.json"))
        page.set_input_files("#input-other", str(GOLD / "b.json"))
        wait_for(page, "document.getElementById('bind-out').textContent.length > 0", timeout=10000)
        bind_out = page.text_content("#bind-out")
        print("bind:", bind_out[:80])
        want_exit = (GOLD / "bind.expected.exit").read_text().strip()
        if f"exit {want_exit}" not in bind_out:
            failures.append(f"{engine} bind: expected exit {want_exit} in: {bind_out[:200]}")

        hostile_inputs(page, engine, failures, want)

        errs = [c for c in console if c.startswith("error") or c.startswith("pageerror")]
        if errs:
            failures.append(f"{engine}: console errors: {errs[:5]}")
        # Trusted Types is enforced: HTML that did not come through the
        # page's policy is refused. (After the console check: the refusal
        # is itself logged as an error.)
        tt = page.evaluate("(() => { try { document.createElement('div').innerHTML = '<b>x</b>'; return 'allowed'; }"
                           " catch (e) { return 'refused'; } })()")
        if tt != "refused":
            failures.append(f"{engine}: Trusted Types is not enforced: a raw HTML string was {tt}")
        page.close()


# A right-to-left override. Written as chr() so this file holds none.
RLO = chr(0x202E)
# Elements in <main> whose own text holds a raw bidi control.
RAW_BIDI = """(() => {
  const re = new RegExp("[" + [0x61c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]
    .map((c) => String.fromCharCode(c)).join("") + "]");
  const w = document.createTreeWalker(document.querySelector("main"), NodeFilter.SHOW_TEXT);
  const hits = [];
  for (let n = w.nextNode(); n; n = w.nextNode()) if (re.test(n.data)) hits.push(n.parentElement.id || n.parentElement.tagName);
  return hits;
})()"""


def payload(name, data):
    return {"name": name, "mimeType": "application/json", "buffer": data}


def load(page, selector, file):
    """Choose a dossier or directory (a path or a payload) and wait until the
    page has read it, which it says on its status line. Loading a file
    hides the result, so a Verify clicked before then would be undone."""
    page.evaluate("document.getElementById('status').textContent = ''")
    page.set_input_files(selector, file if isinstance(file, dict) else str(file))
    wait_for(page, "document.getElementById('status').textContent.length > 0", timeout=10000)
    return page.text_content("#status") or ""


def verify_now(page):
    page.click("#verify")
    wait_for(page, "!document.getElementById('result').hidden || document.getElementById('status').classList.contains('error')",
             timeout=10000)
    return page.text_content("#verdict-word") or ""


def hostile_inputs(page, engine, failures, want):
    """Outside audit of the browser verifier: a failed load left the last
    file verified (W-F2); one junk receipt broke the display or, in the
    Rust build, the whole result (W-F3); a file name or a parse error drew
    with its bidi override working (W-F10)."""
    hidden = lambda: page.evaluate("document.getElementById('result').hidden")  # noqa: E731
    a_bytes = (GOLD / "a.json").read_bytes()
    a = json.loads(a_bytes)

    # W-F2: a file that fails to load replaces the one before it.
    load(page, "#input-directory", GOLD / "trusted.json")
    load(page, "#input-dossier", GOLD / "a.json")
    verify_now(page)
    status = load(page, "#input-dossier", payload("notjson.json", a_bytes + b"x"))
    if "is not JSON" not in status or not hidden() or not page.is_disabled("#verify"):
        failures.append(f"{engine} failed dossier load: status={status!r}, result hidden={hidden()}, "
                        f"verify disabled={page.is_disabled('#verify')}")
    load(page, "#input-dossier", GOLD / "a.json")
    verify_now(page)
    status = load(page, "#input-directory", payload("trusted.json", b'{"witnesses": ['))
    if "No directory is loaded" not in status or not hidden():
        failures.append(f"{engine} failed directory load: status={status!r}, result hidden={hidden()}")
    if verify_now(page) != "UNANCHORED":
        failures.append(f"{engine} failed directory load: verified with the directory before it: {page.text_content('#verdict-word')}")
    load(page, "#input-directory", GOLD / "trusted.json")
    verify_now(page)
    page.click("#clear-directory")
    if not hidden():
        failures.append(f"{engine}: Remove directory left the result on screen")
    if verify_now(page) != "UNANCHORED":
        failures.append(f"{engine}: Remove directory did not remove it: {page.text_content('#verdict-word')}")
    page.fill("#identity", "ab" * 32)
    if not hidden():
        failures.append(f"{engine}: changing an option left the result on screen")
    page.fill("#identity", "")
    print("failed loads and changed inputs hide the result")

    # W-F3: a receipt nobody signed, with times a Date (and, the second one,
    # a JavaScript number) cannot hold, after a dossier with fewer leaves.
    load(page, "#input-directory", GOLD / "trusted.json")
    load(page, "#input-dossier", GOLD / "b.json")
    verify_now(page)
    junk = json.loads(a_bytes)
    for at in (9_000_000_000_000_000, 2**64 - 1):
        r = dict(a["witness_receipts"][0], witnessed_at_ms=at, tree_size=at, signature="00" * 64)
        junk["witness_receipts"].append(r)
    load(page, "#input-dossier", payload("junk.json", json.dumps(junk).encode()))
    got = verify_now(page)
    receipts = page.text_content("#receipts") or ""
    if got != want or receipts.count("out of range") != 2 or page.text_content("#leaves-note") != f"{len(a['leaves'])} leaves":
        failures.append(f"{engine} junk receipt: verdict {got!r} (want {want}), receipts {receipts[-300:]!r}, "
                        f"leaves {page.text_content('#leaves-note')!r}, status {page.text_content('#status')!r}")
    huge = json.loads(a_bytes)
    huge["checkpoint"]["timestamp_ms"] = 2**64 - 1
    load(page, "#input-dossier", payload("huge.json", json.dumps(huge).encode()))
    got = verify_now(page)
    if got != "INVALID" or "18446744073709551615 = out of range" not in (page.text_content("#checkpoint") or ""):
        failures.append(f"{engine} u64::MAX timestamp: verdict {got!r}, checkpoint {page.text_content('#checkpoint')!r}, "
                        f"status {page.text_content('#status')!r}")
    print("junk receipt:", page.text_content("#status"))

    # W-F10: bidi overrides in a parse error, a file name and an operator name.
    status = load(page, "#input-dossier", payload("x.json", ('{"a": ' + RLO + 'DESSENTIW }').encode()))
    if "u{202e}DESSENTIW" not in status or page.evaluate(RAW_BIDI):
        failures.append(f"{engine} bidi parse error: {status!r}, raw bidi in {page.evaluate(RAW_BIDI)}")
    load(page, "#input-dossier", payload("dossier" + RLO + "nosj.WITNESSED.json", a_bytes))
    label = page.text_content("#file-dossier") or ""
    if "u{202e}nosj.WITNESSED.json" not in label or page.evaluate(RAW_BIDI):
        failures.append(f"{engine} bidi file name: {label!r}, raw bidi in {page.evaluate(RAW_BIDI)}")
    claimed = json.loads(a_bytes)
    claimed["witness_directory"]["witnesses"][0]["operator_org"] = RLO + "DESSENTIW"
    page.click("#clear-directory")
    load(page, "#input-dossier", payload("claimed.json", json.dumps(claimed).encode()))
    verify_now(page)
    receipts = page.text_content("#receipts") or ""
    if "claims \\u{202e}DESSENTIW" not in receipts or page.evaluate(RAW_BIDI):
        failures.append(f"{engine} bidi operator name: {receipts[-200:]!r}, raw bidi in {page.evaluate(RAW_BIDI)}")
    print("bidi:", status[:60], "|", label)


if __name__ == "__main__":
    sys.exit(main())
