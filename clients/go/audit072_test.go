package witnesslog

// Regressions for the outside audit of 0.7.2 (verification logic), Go side.
// The cross-language vectors are in /corpus/15_evidence_and_args.json
// (corpus15_test.go): split-view resistance with the subject's witnesses
// (F1), notes at the size cap and without a final newline (F2), and
// "c2sp_origin": "" (F5).

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// parseNote072 is ParseC2SPNote as it was through 0.7.2 (quadratic in the
// number of blank lines), kept to pin the one-pass parser to its rule.
func parseNote072(raw string) (*SignedNote, error) {
	if err := checkNoteCharacters(raw); err != nil {
		return nil, err
	}
	lines := strings.Split(raw, "\n")
	sep := -1
	for i, line := range lines {
		if line != "" {
			continue
		}
		for _, l := range lines[i+1:] {
			if l != "" {
				sep = i
				break
			}
		}
	}
	if sep < 0 {
		return nil, ErrMissingSeparator
	}
	note := &SignedNote{Text: strings.Join(lines[:sep], "\n") + "\n"}
	for _, line := range lines[sep+1:] {
		if line == "" {
			continue
		}
		if len(note.Signatures) >= maxNoteSignatures {
			return nil, fmt.Errorf("%w: more than %d signature lines", ErrMalformedSignature, maxNoteSignatures)
		}
		sig, err := ParseNoteSignature(line)
		if err != nil {
			return nil, err
		}
		note.Signatures = append(note.Signatures, sig)
	}
	if len(note.Signatures) == 0 {
		return nil, ErrNoSignatures
	}
	return note, nil
}

// TestOnePassNoteParseMatches072 runs every string of up to 7 tokens from
// {newline, text, signature line, junk line, CR}: the one-pass parser
// gives what the 0.7.2 parser gave, except that a note without a final
// newline is now refused (as in the reference and TypeScript).
func TestOnePassNoteParseMatches072(t *testing.T) {
	sig := emDash + " k " + base64.StdEncoding.EncodeToString(make([]byte, 68))
	tokens := []string{"\n", "t", sig, "x", "\r"}
	type item struct {
		s string
		n int
	}
	stack := []item{{"", 0}}
	compared, accepted := 0, 0
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		oldN, oldErr := parseNote072(it.s)
		newN, newErr := ParseC2SPNote(it.s)
		if it.s == "" || strings.HasSuffix(it.s, "\n") {
			if (oldErr == nil) != (newErr == nil) || !reflect.DeepEqual(oldN, newN) {
				t.Fatalf("%q: 0.7.2 (%v, %v), now (%v, %v)", it.s, oldN, oldErr, newN, newErr)
			}
			if oldErr != nil && !errors.Is(newErr, oldErr) && newErr.Error() != oldErr.Error() {
				t.Fatalf("%q: error %v, was %v", it.s, newErr, oldErr)
			}
		} else if newErr == nil {
			t.Fatalf("%q: accepted without a final newline", it.s)
		} else if errors.Is(oldErr, ErrMissingSeparator) || errors.Is(oldErr, ErrInvalidCharacters) {
			if !errors.Is(newErr, oldErr) {
				t.Fatalf("%q: error %v, was %v", it.s, newErr, oldErr)
			}
		}
		compared++
		if newErr == nil {
			accepted++
		}
		if it.n < 7 {
			for _, tok := range tokens {
				stack = append(stack, item{it.s + tok, it.n + 1})
			}
		}
	}
	if compared != 97656 || accepted < 100 {
		t.Fatalf("compared %d, accepted %d", compared, accepted)
	}
}

func TestNoteSeparatorEdges(t *testing.T) {
	sig := emDash + " k " + base64.StdEncoding.EncodeToString(make([]byte, 68))
	cases := []struct {
		raw  string
		text string // "" means refused
		sigs int
	}{
		{"a\nb\n\n", "", 0},
		{"a\nb\n", "", 0},
		{"\n\n\n", "", 0},
		{"a\n\nb\n\n\n" + sig + "\n", "a\n\nb\n\n", 1},
		{"a\n\n" + sig + "\n\n" + sig + "\n", "a\n\n" + sig + "\n", 1},
		{"a\n\n" + sig + "\n\n" + sig + "\n" + sig + "\n", "a\n\n" + sig + "\n", 2},
		{"a\n\n" + sig + "\n\n\n", "a\n", 1},
		{"\n" + sig + "\n", "\n", 1},
		{"\n\n" + sig + "\n", "\n", 1},
		{"a\n\n" + sig + "\nrest\n", "", 0},
		{"a\n\n" + sig, "", 0},
	}
	for _, c := range cases {
		n, err := ParseC2SPNote(c.raw)
		if c.text == "" {
			if err == nil {
				t.Errorf("%q: accepted", c.raw)
			}
			continue
		}
		if err != nil || n.Text != c.text || len(n.Signatures) != c.sigs {
			t.Errorf("%q: %v %v", c.raw, n, err)
		}
	}
}

// TestHostileNotesParseFast: 600 KB of blank lines took 30 s through 0.7.2.
func TestHostileNotesParseFast(t *testing.T) {
	sig := emDash + " k " + base64.StdEncoding.EncodeToString(make([]byte, 68))
	for _, raw := range []string{
		strings.Repeat("\n", 600_000) + "x\n",
		strings.Repeat("\n", 600_000) + sig + "\n",
		"t\n" + strings.Repeat("\n\nt", 200_000) + "\n" + sig + "\n",
		strings.Repeat("\n", 600_000),
	} {
		start := time.Now()
		_, _ = ParseC2SPNote(raw)
		if took := time.Since(start); took > 200*time.Millisecond {
			t.Errorf("%d bytes took %v", len(raw), took)
		}
	}
	// Evidence notes over MaxNoteBytes are refused before they are parsed.
	pub := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	origin := CanonicalOrigin(pub)
	p := EquivocationProof{
		Origin:          origin,
		LogVkey:         NewEd25519VerifierKey(origin, pub).Encode(),
		EarlierNote:     strings.Repeat("\n", 4<<20) + "x\n",
		ConflictingNote: "x",
	}
	start := time.Now()
	if p.Verify() {
		t.Fatal("verified")
	}
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Errorf("4 MiB evidence note took %v", took)
	}
}

// TestVerifierKeyIDMustMatch: the key ID is the hash of name, type and
// key, and the name a valid key name, as x/mod's NewVerifier requires.
func TestVerifierKeyIDMustMatch(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	good := NewEd25519VerifierKey("example.com/log", pub)
	if k, err := ParseVerifierKey(good.Encode()); err != nil || !reflect.DeepEqual(k, good) {
		t.Fatalf("%v %v", k, err)
	}
	cosig := NewCosignatureVerifierKey("example.com/log", pub)
	if _, err := ParseVerifierKey(cosig.Encode()); err != nil {
		t.Fatal(err)
	}
	upper := strings.Replace(good.Encode(), hex.EncodeToString(good.ID[:]), strings.ToUpper(hex.EncodeToString(good.ID[:])), 1)
	if _, err := ParseVerifierKey(upper); err != nil {
		t.Fatal("uppercase key ID:", err)
	}
	for _, id := range [][4]byte{{}, {0xde, 0xad, 0xbe, 0xef}, cosig.ID} {
		bad := good
		bad.ID = id
		if _, err := ParseVerifierKey(bad.Encode()); !errors.Is(err, ErrMalformedVkey) {
			t.Errorf("key ID %x: %v", id, err)
		}
	}
	longer := good
	longer.PublicKey = append(append([]byte(nil), pub...), 0)
	if _, err := ParseVerifierKey(longer.Encode()); err == nil {
		t.Error("key with a trailing byte and the old ID accepted")
	}
	for _, name := range []string{"a b", "a b"} {
		if _, err := ParseVerifierKey(NewEd25519VerifierKey(name, pub).Encode()); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

// TestC2SPOriginPresence: "" is present (a C2SP receipt, which then fails
// its origin check), null and absent are the native receipt, and the field
// round-trips as written.
func TestC2SPOriginPresence(t *testing.T) {
	for _, c := range []struct {
		json    string
		present bool
		out     string
	}{
		{`{"witness_pubkey":"a","tree_size":1,"root_hash":"b","witnessed_at_ms":2,"signature":"c","c2sp_origin":""}`, true, `"c2sp_origin":""`},
		{`{"witness_pubkey":"a","tree_size":1,"root_hash":"b","witnessed_at_ms":2,"signature":"c","c2sp_origin":null}`, false, ""},
		{`{"witness_pubkey":"a","tree_size":1,"root_hash":"b","witnessed_at_ms":2,"signature":"c"}`, false, ""},
	} {
		var r WitnessReceipt
		if err := json.Unmarshal([]byte(c.json), &r); err != nil {
			t.Fatal(err)
		}
		if (r.C2SPOrigin != nil) != c.present {
			t.Errorf("%s: present %t", c.json, r.C2SPOrigin != nil)
		}
		b, _ := json.Marshal(&r)
		if c.out != "" && !strings.Contains(string(b), c.out) || c.out == "" && strings.Contains(string(b), "c2sp_origin") {
			t.Errorf("%s: marshals as %s", c.json, b)
		}
	}
}
