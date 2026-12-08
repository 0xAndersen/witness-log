package witnesslog

import (
	"sort"
	"strconv"
	"strings"
	"sync"
)

// normalizeLabel is the reference's normalize_label, exactly: split on
// White_Space runs (dropping leading and trailing ones), join with one
// space, then Unicode full default lowercasing (SpecialCasing's U+0130 and
// Final_Sigma included). Operator, compute-provider and subject_org labels
// all go through it, so an operator cannot inflate diversity with case or
// spacing variants, and the three verifiers bucket the same labels the
// same way (spec/SPEC.md §7, security review of 0.5.0, F12).
//
// Every property it uses comes from the pinned Unicode 17.0 tables of
// spec/label-folding (labelFoldingTables), not from Go's unicode package:
// Go 1.22-1.24 ship Unicode 15.0, so `AcmeꟋ` (U+A7CB, Unicode 16) and
// `acmeɤ` were two operators here and one in the reference and TypeScript
// (outside audit of 0.7.2, addendum B). The answer no longer depends on the
// Go that built the verifier.
func normalizeLabel(s string) string {
	t := labelTables()
	words := strings.FieldsFunc(s, func(r rune) bool { return inRanges(t.whiteSpace, r) })
	runes := []rune(strings.Join(words, " "))
	var b strings.Builder
	for i, r := range runes {
		if r == capitalSigma {
			if t.finalSigma(runes, i) {
				b.WriteRune(finalSmallSigma)
			} else {
				b.WriteRune(smallSigma)
			}
			continue
		}
		t.writeLower(&b, r)
	}
	return b.String()
}

const (
	capitalSigma    = 0x03a3
	finalSmallSigma = 0x03c2
	smallSigma      = 0x03c3
)

type runeRange struct{ lo, hi rune }

type lowerRun struct {
	lo, hi rune
	delta  int32
	stride int32
}

type foldTables struct {
	whiteSpace    []runeRange
	lower         []lowerRun
	special       map[rune][]rune
	cased         []runeRange // Cased and not Case_Ignorable
	caseIgnorable []runeRange
	unassigned    []runeRange
}

var (
	foldOnce sync.Once
	fold     *foldTables
)

func labelTables() *foldTables {
	foldOnce.Do(func() { fold = parseFoldTables(labelFoldingTables) })
	return fold
}

func parseFoldTables(text string) *foldTables {
	t := &foldTables{special: map[rune][]rune{}}
	cp := func(s string) (rune, bool) {
		v, err := strconv.ParseUint(s, 16, 32)
		return rune(v), err == nil
	}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(line, " ")
		switch {
		case len(f) == 3 && (f[0] == "W" || f[0] == "C" || f[0] == "I" || f[0] == "N"):
			lo, ok1 := cp(f[1])
			hi, ok2 := cp(f[2])
			if !ok1 || !ok2 {
				continue
			}
			r := runeRange{lo, hi}
			switch f[0] {
			case "W":
				t.whiteSpace = append(t.whiteSpace, r)
			case "C":
				t.cased = append(t.cased, r)
			case "I":
				t.caseIgnorable = append(t.caseIgnorable, r)
			default:
				t.unassigned = append(t.unassigned, r)
			}
		case len(f) == 5 && f[0] == "L":
			lo, ok1 := cp(f[1])
			hi, ok2 := cp(f[2])
			d, err1 := strconv.ParseInt(f[3], 10, 32)
			s, err2 := strconv.ParseInt(f[4], 10, 32)
			if ok1 && ok2 && err1 == nil && err2 == nil && s > 0 {
				t.lower = append(t.lower, lowerRun{lo, hi, int32(d), int32(s)})
			}
		case len(f) >= 3 && f[0] == "S":
			from, ok := cp(f[1])
			if !ok {
				continue
			}
			var to []rune
			for _, x := range f[2:] {
				if r, ok := cp(x); ok {
					to = append(to, r)
				}
			}
			t.special[from] = to
		}
	}
	return t
}

func inRanges(rs []runeRange, r rune) bool {
	i := sort.Search(len(rs), func(i int) bool { return rs[i].lo > r })
	return i > 0 && r <= rs[i-1].hi
}

func (t *foldTables) writeLower(b *strings.Builder, r rune) {
	if to, ok := t.special[r]; ok {
		for _, x := range to {
			b.WriteRune(x)
		}
		return
	}
	i := sort.Search(len(t.lower), func(i int) bool { return t.lower[i].lo > r })
	if i > 0 {
		run := t.lower[i-1]
		if r <= run.hi && (r-run.lo)%run.stride == 0 {
			b.WriteRune(r + run.delta)
			return
		}
	}
	b.WriteRune(r)
}

// finalSigma is the Final_Sigma condition (Unicode §3.13): skipping
// Case_Ignorable characters, the nearest character before position i is
// cased, and the nearest one after it is not (or there is none).
func (t *foldTables) finalSigma(runes []rune, i int) bool {
	casedNext := func(j, step int) bool {
		for ; j >= 0 && j < len(runes); j += step {
			if !inRanges(t.caseIgnorable, runes[j]) {
				return inRanges(t.cased, runes[j])
			}
		}
		return false
	}
	return casedNext(i-1, -1) && !casedNext(i+1, 1)
}
