// The page's rendering, without a browser or an engine, as
// known_heads.test.mjs runs it: web/verify.js in a vm with a stub DOM,
// handed results shaped like the engines'. Outside audit of the browser
// verifier: a junk receipt's timestamp threw in the middle of render() and
// left the previous dossier's tables under the new verdict (W-F3); text
// from a file reached the page with its bidi overrides working (W-F10).
// Run: node --test web/test/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
// Written with fromCharCode so this file holds no raw bidi control.
const RLO = String.fromCharCode(0x202e);
const BIDI = new RegExp(`[${[0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f, 0x61c].map((c) => String.fromCharCode(c)).join("")}]`);
const ESCAPED_RLO = "\\" + "u{202e}";

function page() {
  const els = {};
  const el = (id) =>
    (els[id] ??= {
      id, value: "", checked: false, textContent: "", innerHTML: "", className: "", hidden: id === "result", disabled: false, files: [],
      classList: { add() {}, remove() {}, toggle() {} }, addEventListener() {},
    });
  const ctx = vm.createContext({
    document: { getElementById: el }, location: { search: "?engine=none" }, URLSearchParams, console,
    FileReader: class {}, setTimeout, TextEncoder,
  });
  vm.runInContext(readFileSync(join(here, "..", "verify.js"), "utf8"), ctx);
  const run = (expr) => vm.runInContext(expr, ctx);
  return { els, el, run, render: run("render"), verify: run("verify"), when: run("when"), state: run("state") };
}

const key = "ab".repeat(32);
function result(over = () => {}) {
  const r = {
    verdict: "WITNESSED", exit_code: 0, identity_pinned: false, directory_pinned: true,
    report: {
      checkpoint_signature_valid: true, identity_bound: true, leaves_structurally_valid: true, bindings_valid: true,
      bindings_asserted: true, leaf_count: 1, claimed_tree_size: 1, merkle_continuity_valid: true, externally_anchored: true,
      quorum: {
        valid_receipts: 2, total_directory_witnesses: 2, count_gate: 2, meets_count_threshold: true, distinct_independent_operators: 2,
        independent_operators_represented: ["Org A", "Org B"], project_operated_receipts: 0, split_view_resistant: true,
      },
      failures: [], contradictions: [], known_heads_unchecked: [], verdict: "witnessed",
    },
    summary: {
      checkpoint: { tree_size: 1, root_hash: key, signer_pubkey: key, timestamp_ms: 1791783733965, sig_alg: "ed25519", signature: "cd".repeat(64) },
      canonical_origin: `witness-log/${key}`,
      receipts: [{
        witness_pubkey: key, kind: "native", witnessed_at_ms: 1791783733965, signature_valid: true, signature_error: null,
        in_trusted_directory: true, trusted_operator_org: "Org A", trusted_is_project_operated: false, claimed_operator_org: "Org A",
      }],
      leaves: [{
        index: 0, leaf_type_name: "ExternalAnchor", timestamp_ms: 1791783733965, session_pubkey: key, payload_hash: key,
        structurally_valid: true, anchor_url: "https://example.test/a", has_anchor_proof_json: true,
      }],
      key_bindings: [{
        session_pubkey: key, session_number: 0, timestamp_ms: 1791783733282, not_after_ms: null, custody: "undisclosed",
        signature_valid: true, names_this_identity: true,
      }],
      claimed_directory_size: 2,
    },
  };
  return over(r) ?? r;
}
const SECTIONS_HTML = ["checks", "checkpoint", "receipts", "leaves", "bindings", "disclose-leaf", "disclose-out", "bind-out"];
const SECTIONS_TEXT = ["verdict-word", "verdict-meaning", "verdict-exit", "receipts-note", "leaves-note", "bindings-note", "report-json", "disclose-note"];

test("a timestamp a Date cannot hold is shown as out of range, not thrown on", () => {
  const { when } = page();
  assert.equal(when(0), "1970-01-01 00:00:00Z");
  assert.equal(when(1791783733965), "2026-10-12 05:42:13Z");
  assert.equal(when(8.64e15), "+275760-09-13 00:00:00Z");
  assert.equal(when(9e15), "out of range");
  assert.equal(when("18446744073709551615"), "out of range"); // a u64 the Rust build passes as a string
  assert.equal(when(null), "");
});

test("a junk receipt renders: its time is out of range and the verdict stands", () => {
  const p = page();
  p.render(result((r) => {
    r.summary.receipts.push({ ...r.summary.receipts[0], witnessed_at_ms: 9e15, signature_valid: false, signature_error: "signature invalid" });
    r.summary.receipts.push({ ...r.summary.receipts[0], witnessed_at_ms: "18446744073709551615", signature_valid: false, signature_error: "signature invalid" });
  }));
  assert.equal(p.el("result").hidden, false);
  assert.equal(p.el("verdict-word").textContent, "WITNESSED");
  assert.equal(p.el("receipts").innerHTML.match(/out of range/g).length, 2);
});

test("render clears what the previous dossier left, including the bind output", () => {
  const p = page();
  p.render(result());
  p.el("bind-out").innerHTML = "stale bind";
  p.el("disclose-out").innerHTML = "stale disclosure";
  p.render(result((r) => { r.summary.receipts = []; r.summary.leaves = []; r.summary.key_bindings = []; r.verdict = "UNANCHORED"; }));
  assert.match(p.el("receipts").innerHTML, /No witness receipts/);
  assert.match(p.el("leaves").innerHTML, /No leaves/);
  assert.equal(p.el("bindings").innerHTML, "");
  assert.equal(p.el("bind-out").innerHTML, "");
  assert.equal(p.el("disclose-out").innerHTML, "");
  assert.equal(p.el("disclose-leaf").innerHTML, "");
});

test("a result the page cannot display leaves nothing on screen, not the last dossier's", () => {
  const p = page();
  let next = result();
  p.state.engine = { name: "stub", mod: { verify_dossier_with_options: () => next } };
  p.state.dossier = "{}";
  p.verify();
  assert.equal(p.el("result").hidden, false);
  assert.match(p.el("receipts").innerHTML, /Org A/);
  // Drawn as far as the checkpoint, then a missing table throws.
  next = result((r) => { r.verdict = "INVALID"; delete r.summary.receipts; });
  p.verify();
  assert.equal(p.el("result").hidden, true);
  for (const id of SECTIONS_HTML) assert.equal(p.el(id).innerHTML, "", id);
  for (const id of SECTIONS_TEXT) assert.equal(p.el(id).textContent, "", id);
  assert.equal(p.state.lastResult, null);
  assert.match(p.el("status").innerHTML, /could not display the result, so it shows none/);
});

test("text from a file is escaped, on one line and in its own bidi isolate", () => {
  const p = page();
  const evil = `${RLO}DESSENTIW`;
  const rep = result((r) => {
    r.summary.receipts[0].trusted_operator_org = evil;
    r.summary.receipts.push({ ...r.summary.receipts[0], in_trusted_directory: false, claimed_operator_org: `${evil}\n::error::x` });
    r.summary.leaves[0].anchor_url = `<img src=x>${evil}`;
    r.summary.checkpoint.sig_alg = evil;
    r.report.quorum.independent_operators_represented = [evil, "Org B"];
    r.report.failures = [`refused ${evil}`];
    r.verdict = "INVALID";
  });
  p.render(rep);
  for (const [id, e] of Object.entries(p.els)) {
    assert.doesNotMatch(String(e.innerHTML), BIDI, `${id} innerHTML`);
    assert.doesNotMatch(String(e.textContent), BIDI, `${id} textContent`);
  }
  assert.ok(p.el("receipts").innerHTML.includes(`<bdi>${ESCAPED_RLO}DESSENTIW</bdi> <span class="amber">`) || p.el("receipts").innerHTML.includes(`<bdi>${ESCAPED_RLO}DESSENTIW</bdi></td>`));
  assert.ok(p.el("receipts").innerHTML.includes(`claims <bdi>${ESCAPED_RLO}DESSENTIW\\u{a}::error::x</bdi>`));
  assert.ok(p.el("leaves").innerHTML.includes(`<bdi>&lt;img src=x&gt;${ESCAPED_RLO}DESSENTIW</bdi>`));
  assert.ok(p.el("checkpoint").innerHTML.includes(`<dd><bdi>${ESCAPED_RLO}DESSENTIW</bdi></dd>`));
  assert.ok(p.el("checks").innerHTML.includes(`<bdi>refused ${ESCAPED_RLO}DESSENTIW</bdi>`));
  // The report is shown with JSON's own escape, so it still parses to the report.
  assert.ok(p.el("report-json").textContent.includes("\\u202e"));
  assert.deepEqual(JSON.parse(p.el("report-json").textContent), JSON.parse(JSON.stringify(rep.report)));
});

test("CONSISTENT-UNWITNESSED says a fabricated dossier reaches it too", () => {
  const p = page();
  p.render(result((r) => { r.verdict = "CONSISTENT-UNWITNESSED"; r.exit_code = 10; }));
  assert.match(p.el("verdict-meaning").textContent, /a fabricated dossier reaches this verdict too/);
});

test("the disclosure check carries a caveat under INVALID, and only there", () => {
  const p = page();
  p.render(result((r) => { r.verdict = "INVALID"; r.exit_code = 40; r.report.failures = ["x"]; }));
  assert.match(p.el("disclose-note").textContent, /This dossier is INVALID/);
  p.render(result());
  assert.equal(p.el("disclose-note").textContent, "");
});

test("the Go wrapper reads an integer JavaScript cannot hold as its exact string, as the Rust build passes it", async () => {
  const { parseExact } = await import(pathToFileURL(join(here, "..", "witness_log_go.js")).href);
  const text = '{"a": 18446744073709551615, "b": "18446744073709551615 x", "c": [9007199254740991, 9007199254740992, -9007199254740993, 1.5e300, 12345678901234567.5, -0],'
    + ' "d": "\\"9007199254740993", "e": {"f": 0, "g": 12345678901234567890}}';
  assert.deepEqual(parseExact(text), {
    a: "18446744073709551615", b: "18446744073709551615 x",
    c: [9007199254740991, "9007199254740992", "-9007199254740993", 1.5e300, 12345678901234567.5, -0],
    d: '"9007199254740993', e: { f: 0, g: "12345678901234567890" },
  });
  assert.deepEqual(parseExact('{"x": [1, 2]}'), { x: [1, 2] });
  assert.throws(() => parseExact('{"x": 12345678901234567890'), SyntaxError);
});
