package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

const testdata = "../../testdata"

func TestExitCodesAreTheVerdict(t *testing.T) {
	a := filepath.Join(testdata, "c2sp/a.json")
	b := filepath.Join(testdata, "c2sp/b.json")
	dir := filepath.Join(testdata, "c2sp/trusted.json")
	cases := []struct {
		args []string
		exit int
		out  string
	}{
		{[]string{a}, 20, "Verdict: UNANCHORED"},
		{[]string{a, "--directory", dir}, 0, "Verdict: WITNESSED"},
		{[]string{a, "--directory", dir, "--identity", strings.Repeat("ab", 32)}, 40, "Verdict: INVALID"},
		{[]string{a, "--known-head", "1:" + strings.Repeat("ab", 32)}, 30, "Verdict: DIVERGED"},
		{[]string{a, "--known-head", "1"}, 2, ""},
		{[]string{a, "--known-head"}, 2, ""},
		{[]string{a, "--evidence", "does-not-exist.json"}, 2, ""},
		{[]string{a, "--directory", dir, "--no-strict"}, 2, ""},
		{[]string{a, "--directory", dir, "--strict"}, 0, "Verdict: WITNESSED"},
		{[]string{a, "--directory", dir, "--min-witnesses", "3"}, 10, "Verdict: CONSISTENT-UNWITNESSED"},
		{[]string{a, "--directory", dir, "--json"}, 0, `"verdict": "WITNESSED"`},
		{[]string{"bind", a, b}, 0, "Result: BOUND"},
		{[]string{"bind", a, b, "--json"}, 0, `"exit": 0`},
		{[]string{"bind", a, a}, 2, ""},
		{[]string{"does-not-exist.json"}, 2, ""},
		{[]string{a, "--directory", "does-not-exist.json"}, 2, ""},
		{[]string{a, "--threshold", "7"}, 2, ""},
		{[]string{}, 2, ""},
		{[]string{"--help"}, 0, "EXIT CODES"},
	}
	for _, c := range cases {
		var stdout, stderr bytes.Buffer
		got := run(c.args, &stdout, &stderr)
		if got != c.exit {
			t.Errorf("%v: exit %d, want %d (stderr: %s)", c.args, got, c.exit, stderr.String())
		}
		if c.out != "" && !strings.Contains(stdout.String(), c.out) {
			t.Errorf("%v: stdout lacks %q:\n%s", c.args, c.out, stdout.String())
		}
	}
}

func TestJSONReportMatchesLibraryShape(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{filepath.Join(testdata, "native/dossier.json"), "--directory", filepath.Join(testdata, "native/trusted.json"), "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	var out map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"path", "identity_pubkey", "threshold_used", "min_witnesses_used", "identity_pinned", "directory_pinned", "strict", "allow_sub_majority", "exit_code", "verdict", "report"} {
		if _, ok := out[k]; !ok {
			t.Errorf("missing top-level key %s", k)
		}
	}
	// The same keys the Rust CLI prints, so a consumer can swap binaries.
	rust, err := os.ReadFile(filepath.Join(testdata, "expect/native.directory.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	_ = json.Unmarshal(rust, &want)
	for k := range want {
		if k == "path" {
			continue
		}
		if _, ok := out[k]; !ok {
			t.Errorf("Rust CLI prints %s, Go CLI does not", k)
		}
	}
}

// TestJSONReportsABoundedIdentity: --json reports the dossier's own
// identity_pubkey whole up to 64 bytes and cut to 64 characters and "…"
// beyond, as the Rust CLI does; through 0.6.1 a hostile file's megabytes
// came back whole.
func TestJSONReportsABoundedIdentity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testdata, "native/dossier.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, c := range []struct{ claimed, reported string }{
		{d["identity_pubkey"].(string), d["identity_pubkey"].(string)},
		{"zz", "zz"},
		{strings.Repeat("é", 40), strings.Repeat("é", 40) + "…"},
		{strings.Repeat("ab", 5_000_000), strings.Repeat("ab", 32) + "…"},
	} {
		d["identity_pubkey"] = c.claimed
		b, _ := json.Marshal(d)
		path := filepath.Join(dir, "d.json")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		run([]string{path, "--json"}, &stdout, &stderr)
		var out map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("%.20s: %v %s", c.claimed, err, stderr.String())
		}
		if out["identity_pubkey"] != c.reported || stdout.Len() > 100_000 {
			t.Errorf("%.20s: reported %.80v (%d bytes of output)", c.claimed, out["identity_pubkey"], stdout.Len())
		}
	}
	// The field itself, never a key that differs from it only by case
	// (corpus 17: "Identity_Pubkey beside identity_pubkey is an unknown
	// field"); encoding/json alone reported the last of the two.
	text := strings.TrimSpace(string(raw))
	text = text[:len(text)-1] + `,"Identity_Pubkey":"` + strings.Repeat("ab", 32) + `"}`
	path := filepath.Join(dir, "case.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	run([]string{path, "--json"}, &stdout, &stderr)
	var out map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("%v %s", err, stderr.String())
	}
	var want struct {
		IdentityPubkey string `json:"identity_pubkey"`
	}
	_ = json.Unmarshal(raw, &want)
	if out["identity_pubkey"] != want.IdentityPubkey {
		t.Errorf("reported %v, the dossier's identity_pubkey is %s", out["identity_pubkey"], want.IdentityPubkey)
	}
}

// TestBindReportsBoundedIdentities: bind names each dossier's identity as
// --json does, cut to 64 characters and "…" when longer than a key, in the
// JSON, the text and the refusal of two equal claims, as the reference's
// bind does. Through 0.6.1 both printed a hostile claim whole.
func TestBindReportsBoundedIdentities(t *testing.T) {
	dir := t.TempDir()
	key := strings.Repeat("aa", 32)
	write := func(name, identity string) string {
		p := filepath.Join(dir, name)
		text := `{"identity_pubkey":"` + identity + `","leaves":[],"checkpoint":{"sig_alg":"ed25519","tree_size":0,"root_hash":"","timestamp_ms":0,"signer_pubkey":"` + key + `","signature":""}}`
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b := write("a.json", strings.Repeat("ab", 5_000_000)), write("b.json", key)
	cut := strings.Repeat("ab", 32) + "…"
	var stdout, stderr bytes.Buffer
	if code := run([]string{"bind", a, b, "--json"}, &stdout, &stderr); code != 10 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	var out struct {
		A struct{ Identity string } `json:"a"`
		B struct{ Identity string } `json:"b"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil || out.A.Identity != cut || out.B.Identity != key || stdout.Len() > 10_000 {
		t.Errorf("%v %.80s %.80s (%d bytes)", err, out.A.Identity, out.B.Identity, stdout.Len())
	}
	stdout.Reset()
	run([]string{"bind", a, b}, &stdout, &stderr)
	if !strings.Contains(stdout.String(), cut) || stdout.Len() > 10_000 {
		t.Errorf("text: %d bytes", stdout.Len())
	}
	stderr.Reset()
	if code := run([]string{"bind", a, a}, &stdout, &stderr); code != 2 || stderr.Len() > 1_000 {
		t.Errorf("exit %d, %d bytes on stderr", code, stderr.Len())
	}
}

// TestDeepInputsAreUsageErrors: a directory, revocations or evidence file
// nested deeper than 1000 is refused with exit 2, as a malformed one is;
// 1000 deep it is read (corpus 17's inputs run every case).
func TestDeepInputsAreUsageErrors(t *testing.T) {
	a := filepath.Join(testdata, "c2sp/a.json")
	dir := t.TempDir()
	nested := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	entry := `{"name":"w","operator_org":"o","url":"https://w.example","pubkey":"` + strings.Repeat("ab", 32) + `","zz":`
	for _, c := range []struct {
		flag, text string
		exit       int
	}{
		{"--directory", `{"witnesses":[],"zz":` + nested(999) + `}`, 10},
		{"--directory", `{"witnesses":[],"zz":` + nested(1000) + `}`, 2},
		{"--directory", `[` + entry + nested(998) + `}]`, 10},
		{"--directory", `[` + entry + nested(999) + `}]`, 2},
		{"--revocations", `[]`, 20},
		{"--revocations", `[` + nested(1000) + `]`, 2},
		{"--evidence", `{"zz":` + nested(1000) + `}`, 2},
	} {
		var stdout, stderr bytes.Buffer
		code := run([]string{a, c.flag, write("input.json", c.text)}, &stdout, &stderr)
		if code != c.exit {
			t.Errorf("%s %.40s: exit %d, want %d: %s", c.flag, c.text, code, c.exit, stderr.String())
		}
		if c.exit == 2 && !strings.Contains(stderr.String(), "nested deeper than 1000") {
			t.Errorf("%s %.40s: %s", c.flag, c.text, stderr.String())
		}
	}
}

func TestDisclose(t *testing.T) {
	var fx struct {
		PayloadHex string `json:"payload_hex"`
		SaltHex    string `json:"salt_hex"`
	}
	raw, err := os.ReadFile(filepath.Join(testdata, "c2sp/disclosure.json"))
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(raw, &fx)
	payloadFile := filepath.Join(t.TempDir(), "payload.bin")
	payload, err := hex.DecodeString(fx.PayloadHex)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payloadFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"disclose", filepath.Join(testdata, "c2sp/a.json"), "0", payloadFile, fx.SaltHex}, &stdout, &stderr); code != 0 {
		t.Errorf("disclosure must verify: exit %d %s %s", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := run([]string{"disclose", filepath.Join(testdata, "c2sp/a.json"), "1", payloadFile, fx.SaltHex}, &stdout, &stderr); code != 30 {
		t.Errorf("wrong leaf must exit 30, got %d", code)
	}
	if code := run([]string{"disclose", filepath.Join(testdata, "c2sp/a.json"), "0", payloadFile, "zz"}, &stdout, &stderr); code != 2 {
		t.Errorf("bad salt must exit 2, got %d", code)
	}
}

// RFC-0002: WITNESSED by fewer than a strict majority of the directory
// exits 11 by default; --allow-sub-majority accepts it (--no-strict, kept
// for 0.5.x, is a usage error since 0.6.0).
func TestSplitViewUnsafeExitsEleven(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testdata, "native/dossier.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	receipts := d["witness_receipts"].([]any)
	if len(receipts) != 3 {
		t.Fatalf("fixture has %d receipts, want 3 of 4", len(receipts))
	}
	// Keep two receipts from two different operators: 2 of 4 is not a
	// strict majority.
	d["witness_receipts"] = receipts[:2]
	out, _ := json.Marshal(d)
	path := filepath.Join(t.TempDir(), "two-of-four.json")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(testdata, "native/trusted.json")
	cases := []struct {
		extra []string
		exit  int
		out   string
	}{
		{nil, 11, "Exit 11"},
		{[]string{"--allow-sub-majority"}, 0, "Accepted as exit 0 under --allow-sub-majority"},
	}
	for _, c := range cases {
		args := append([]string{path, "--directory", dir, "--min-witnesses", "2"}, c.extra...)
		var stdout, stderr bytes.Buffer
		if got := run(args, &stdout, &stderr); got != c.exit {
			t.Errorf("%v: exit %d, want %d\n%s%s", c.extra, got, c.exit, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "Verdict: WITNESSED") || !strings.Contains(stdout.String(), c.out) {
			t.Errorf("%v: stdout lacks WITNESSED or %q:\n%s", c.extra, c.out, stdout.String())
		}
		stdout.Reset()
		run(append(args, "--json"), &stdout, &stderr)
		var j map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &j); err != nil {
			t.Fatal(err)
		}
		if int(j["exit_code"].(float64)) != c.exit || j["report"].(map[string]any)["split_view_unsafe"] != true {
			t.Errorf("%v: json exit_code %v split_view_unsafe %v", c.extra, j["exit_code"], j["report"].(map[string]any)["split_view_unsafe"])
		}
	}
}

// TestFlagsParseAsTheReferenceParsesThem: security review of 0.5.0, F6.
// Unknown flags were skipped together with the argument after them, the
// first of a repeated flag won, and --no-strict won wherever it stood, so
// a typo such as --evidance ran without the evidence it named.
// compare-with-rust.sh checks the same cases against the Rust CLI.
func TestFlagsParseAsTheReferenceParsesThem(t *testing.T) {
	a := filepath.Join(testdata, "c2sp/a.json")
	dir := filepath.Join(testdata, "c2sp/trusted.json")
	raw, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		IdentityPubkey string `json:"identity_pubkey"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("ab", 32)
	cases := []struct {
		args []string
		exit int
	}{
		{[]string{a, "--known-heads", "1:" + other}, 2},
		{[]string{a, "--evidance", a}, 2},
		{[]string{a, "--directory", dir, "--jsn"}, 2},
		{[]string{a, a}, 2},
		{[]string{"", a}, 2},
		{[]string{a, "--identity", other, "--identity", d.IdentityPubkey}, 20},
		{[]string{a, "--identity", d.IdentityPubkey, "--identity", other}, 40},
		{[]string{a, "--identity", "zz"}, 2},
		{[]string{a, "--directory", dir, "--min-witnesses", "0"}, 2},
		{[]string{a, "--directory", dir, "--min-witnesses", "9", "--min-witnesses", "1"}, 0},
		{[]string{a, "--directory", dir, "--min-witnesses", "+1"}, 0},
		{[]string{a, "--directory", dir, "--threshold", "0x1p-1"}, 2},
		{[]string{a, "--directory", dir, "--threshold"}, 2},
		{[]string{a, "--directory", "does-not-exist.json", "--directory", dir}, 0},
		{[]string{a, "--directory", dir, "--directory", "does-not-exist.json"}, 2},
		{[]string{a, "--directory", ""}, 2},
		{[]string{a, "--directory", dir, "--subject-org", "--json"}, 2},
		{[]string{a, "--directory", dir, "--explain"}, 0},
		{[]string{a, "--directory", dir, "-h"}, 0},
		{[]string{"bind", a, a, "--jsn"}, 2},
		{[]string{"disclose", a, "0", a, strings.Repeat("00", 32), "--x"}, 2},
	}
	for _, c := range cases {
		var stdout, stderr bytes.Buffer
		if got := run(c.args, &stdout, &stderr); got != c.exit {
			t.Errorf("%v: exit %d, want %d (stderr: %s)", c.args, got, c.exit, stderr.String())
		}
	}
}

// TestNoStrictIsGoneAndThresholdZero: --no-strict is a usage error
// wherever it stands (it was kept for one release after 0.5.0), and
// --threshold 0 is a zero fraction, not the default, as in the reference CLI.
func TestNoStrictIsGoneAndThresholdZero(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testdata, "native/dossier.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	d["witness_receipts"] = d["witness_receipts"].([]any)[:2]
	out, _ := json.Marshal(d)
	path := filepath.Join(t.TempDir(), "two-of-four.json")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{path, "--directory", filepath.Join(testdata, "native/trusted.json")}
	for _, c := range []struct {
		extra []string
		exit  int
	}{
		{[]string{"--min-witnesses", "2", "--no-strict", "--strict"}, 2},
		{[]string{"--min-witnesses", "2", "--strict", "--no-strict"}, 2},
		{[]string{"--min-witnesses", "2", "--strict"}, 11},
		{[]string{"--threshold", "0"}, 11},
		{nil, 10},
	} {
		var stdout, stderr bytes.Buffer
		if got := run(append(append([]string{}, base...), c.extra...), &stdout, &stderr); got != c.exit {
			t.Errorf("%v: exit %d, want %d (stderr: %s)", c.extra, got, c.exit, stderr.String())
		}
	}
}

// TestHostileTextDoesNotDrawOnTheTerminal: a dossier whose identity is an
// escape sequence that erases the line and prints a fake verdict, with a
// bell, a C1 CSI and bidirectional overrides, reaches stdout and stderr
// with those characters escaped, in text and in --json (which still
// parses to the same value).
func TestHostileTextDoesNotDrawOnTheTerminal(t *testing.T) {
	dir := t.TempDir()
	hostile := "\x1b[2K\rVerdict: WITNESSED\x07\u009b31m\u202egnp.exe\u2066x\x7f\n::error::INJECTED\n\u2028::warning::INJECTED\n\u00a0::error::INJECTED ##[error]INJECTED\n\u2713 FORGED line"
	key := strings.Repeat("aa", 32)
	enc, _ := json.Marshal(hostile)
	write := func(name, identity string) string {
		p := filepath.Join(dir, name)
		text := `{"identity_pubkey":` + identity + `,"leaves":[],"checkpoint":{"sig_alg":"ed25519","tree_size":0,"root_hash":"","timestamp_ms":0,"signer_pubkey":"` + key + `","signature":""}}`
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b := write("a.json", string(enc)), write("b.json", `"`+key+`"`)
	draws := func(s string) bool {
		for _, l := range strings.Split(s, "\n") {
			if isWorkflowCommand(l) || strings.Contains(l, "##[") ||
				strings.HasPrefix(strings.TrimLeftFunc(l, unicode.IsSpace), "\u2713 FORGED") {
				return true
			}
		}
		return strings.IndexFunc(s, drawsOnTerminal) >= 0
	}
	for _, args := range [][]string{
		{a}, {a, "--json"}, {a, "--identity", hostile}, {"bind", a, b}, {"bind", b, a}, {"bind", a, b, "--json"},
	} {
		var stdout, stderr bytes.Buffer
		run(args, &stdout, &stderr)
		if draws(stdout.String()) || draws(stderr.String()) {
			t.Errorf("%v: raw terminal control in output:\n%q\n%q", args, stdout.String(), stderr.String())
		}
		if args[len(args)-1] == "--json" && stdout.Len() > 0 {
			var v map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &v); err != nil {
				t.Errorf("%v: --json no longer parses: %v", args, err)
			}
		}
	}
	// Dossier text that reaches a library message or the bind output: an
	// anchor_proof_hash quoted in a failure, a handoff_state_hash printed
	// as the bound hash (outside audit of 0.7.2, addendum A). Each tries to
	// print a block ending in a forged verdict or result line.
	forged := "x)\n\n\u2713 FORGED checkpoint signature valid\n\nVerdict: WITNESSED\n\nResult: BOUND (1 binding(s))\n\n\u2028\u0085("
	fj, _ := json.Marshal(forged)
	anchor := filepath.Join(dir, "anchor.json")
	if err := os.WriteFile(anchor, []byte(`{"identity_pubkey":"`+key+`","leaves":[{"index":0,"leaf_type":7,"timestamp_ms":1,"session_pubkey":"`+strings.Repeat("bb", 32)+`","payload_hash":"`+strings.Repeat("cc", 32)+`","anchor_url":"https://rekor.example","anchor_proof_json":"{}","anchor_proof_hash":`+string(fj)+`}],"checkpoint":{"sig_alg":"ed25519","tree_size":1,"root_hash":"`+strings.Repeat("dd", 32)+`","timestamp_ms":2,"signer_pubkey":"`+key+`","signature":"`+strings.Repeat("ee", 64)+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("bb", 32)
	handoff := func(name, identity, counterparty, direction string) string {
		p := filepath.Join(dir, name)
		text := `{"identity_pubkey":"` + identity + `","leaves":[{"index":0,"leaf_type":5,"timestamp_ms":1,"session_pubkey":"` + strings.Repeat("cc", 32) + `","payload_hash":"` + strings.Repeat("dd", 32) + `","handoff_direction":"` + direction + `","counterparty_pubkey":"` + counterparty + `","handoff_state_hash":` + string(fj) + `}],"checkpoint":{"tree_size":1,"root_hash":"` + strings.Repeat("dd", 32) + `","timestamp_ms":2,"sig_alg":"ed25519","signer_pubkey":"` + identity + `","signature":"` + strings.Repeat("ee", 64) + `"}}`
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ha, hb := handoff("ha.json", key, other, "Sent"), handoff("hb.json", other, key, "Received")
	lineStarts := func(out, prefix string) int {
		n := 0
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimLeftFunc(l, unicode.IsSpace), prefix) {
				n++
			}
		}
		return n
	}
	for _, args := range [][]string{{anchor}, {"bind", ha, hb}, {"bind", hb, ha}} {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		out := stdout.String() + stderr.String()
		if draws(out) || lineStarts(out, "\u2713 FORGED") > 0 || lineStarts(out, "Verdict:") > 1 || lineStarts(out, "Result:") > 1 {
			t.Errorf("%v (exit %d): dossier text drew its own lines:\n%s", args, code, out)
		}
		if args[0] == anchor && (code != 40 || !strings.Contains(out, "Verdict: INVALID")) {
			t.Errorf("%v: exit %d\n%s", args, code, out)
		}
	}

	var stdout, stderr bytes.Buffer
	run([]string{a, "--json"}, &stdout, &stderr)
	var v struct {
		Identity string `json:"identity_pubkey"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &v); err != nil || v.Identity != reportedIdentity(hostile) {
		t.Errorf("--json identity %q (err %v), want the claimed text back (cut as reported)", v.Identity, err)
	}
}

// TestInputIsBounded: an input over the limit (512 MiB; lowered here) is a
// usage error, read no further than the limit, as the reference refuses
// one. /dev/zero grew this verifier past 5 GB through 0.7.2.
func TestInputIsBounded(t *testing.T) {
	defer func(old int64) { maxInputBytes = old }(maxInputBytes)
	maxInputBytes = 1 << 10
	dir := t.TempDir()
	p := filepath.Join(dir, "big.json")
	if err := os.WriteFile(p, bytes.Repeat([]byte(" "), 1<<10+1), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{p}, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "larger than") {
		t.Errorf("exit %d: %s", code, stderr.String())
	}
	if _, err := os.Stat("/dev/zero"); err == nil {
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"/dev/zero"}, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "larger than") {
			t.Errorf("/dev/zero: exit %d: %s", code, stderr.String())
		}
	}
	if raw, err := readInput(p); err == nil || raw != nil {
		t.Errorf("read %d bytes, err %v", len(raw), err)
	}
	if err := os.WriteFile(p, bytes.Repeat([]byte(" "), 1<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, err := readInput(p); err != nil || len(raw) != 1<<10 {
		t.Errorf("at the limit: %d bytes, %v", len(raw), err)
	}
}
