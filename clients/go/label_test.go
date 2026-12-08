package witnesslog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// TestLabelFoldingTablesAreTheSpecFile: the embedded tables are
// spec/label-folding/unicode-17.0.txt byte for byte, as the reference's and
// TypeScript's copies are.
func TestLabelFoldingTablesAreTheSpecFile(t *testing.T) {
	spec, err := os.ReadFile(filepath.Join("..", "..", "spec", "label-folding", "unicode-17.0.txt"))
	if err != nil {
		t.Fatalf("%v (run from clients/go inside the repository)", err)
	}
	if string(spec) != labelFoldingTables {
		t.Fatal("label_folding.go differs from spec/label-folding/unicode-17.0.txt: run node spec/label-folding/generate.mjs")
	}
	tb := labelTables()
	if len(tb.whiteSpace) != 10 || len(tb.special) != 1 || len(tb.lower) < 150 || len(tb.cased) < 100 || len(tb.caseIgnorable) < 400 {
		t.Fatalf("tables did not parse: %d %d %d %d %d", len(tb.whiteSpace), len(tb.special), len(tb.lower), len(tb.cased), len(tb.caseIgnorable))
	}
}

// TestLabelsFoldAsUnicode17WhateverGoShips: characters newer than Go's own
// Unicode tables fold as the pinned version says (outside audit of 0.7.2,
// addendum B: Go counted `AcmeꟋ` and `acmeɤ` as two operators).
func TestLabelsFoldAsUnicode17WhateverGoShips(t *testing.T) {
	if got, want := normalizeLabel("AcmeꟋ"), normalizeLabel("acmeɤ"); got != want {
		t.Errorf("U+A7CB: %+q vs %+q", got, want)
	}
	// For the characters Go's tables know and the pinned ones agree on,
	// nothing changes: every ASCII and Latin-1 letter, and White_Space.
	for r := rune(0); r < 0x250; r++ {
		if r == 0x130 {
			continue
		}
		var b strings.Builder
		labelTables().writeLower(&b, r)
		if b.String() != string(unicode.ToLower(r)) {
			t.Errorf("%U lowercases to %+q, Go says %+q", r, b.String(), unicode.ToLower(r))
		}
	}
	for r := rune(0); r <= 0x3000; r++ {
		if inRanges(labelTables().whiteSpace, r) != unicode.Is(unicode.White_Space, r) {
			t.Errorf("%U White_Space differs", r)
		}
	}
}
