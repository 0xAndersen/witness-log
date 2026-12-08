/**
 * Label folding with the pinned Unicode 17.0 tables (spec/SPEC.md §7), as
 * the reference's normalize_label and Go's normalizeLabel fold: split on
 * White_Space runs, join with one space, full default lowercasing
 * (SpecialCasing's U+0130 and Final_Sigma included). Every property comes
 * from LABEL_FOLDING_TABLES (spec/label-folding), not from the JavaScript
 * engine's own Unicode, which differs between Node versions; Go 1.22-1.24
 * (Unicode 15.0) once bucketed `AcmeꟋ` and `acmeɤ` as two operators where
 * this verifier saw one (outside audit of 0.7.2, addendum B).
 */
import { LABEL_FOLDING_TABLES } from "./label-folding.js";

type Range = [number, number];

interface Tables {
  whiteSpace: Range[];
  lower: [number, number, number, number][]; // first, last, delta, stride
  special: Map<number, number[]>;
  cased: Range[]; // Cased and not Case_Ignorable
  caseIgnorable: Range[];
}

let tables: Tables | null = null;

function load(): Tables {
  if (tables !== null) return tables;
  const t: Tables = { whiteSpace: [], lower: [], special: new Map(), cased: [], caseIgnorable: [] };
  const cp = (s: string) => parseInt(s, 16);
  for (const line of LABEL_FOLDING_TABLES.split("\n")) {
    const f = line.split(" ");
    switch (f[0]) {
      case "W":
        t.whiteSpace.push([cp(f[1]), cp(f[2])]);
        break;
      case "C":
        t.cased.push([cp(f[1]), cp(f[2])]);
        break;
      case "I":
        t.caseIgnorable.push([cp(f[1]), cp(f[2])]);
        break;
      case "L":
        t.lower.push([cp(f[1]), cp(f[2]), Number(f[3]), Number(f[4])]);
        break;
      case "S":
        t.special.set(cp(f[1]), f.slice(2).map(cp));
        break;
    }
  }
  tables = t;
  return t;
}

/** Index of the last entry whose first element is <= c, or -1. */
function lastAtOrBelow(starts: readonly (readonly number[])[], c: number): number {
  let lo = 0;
  let hi = starts.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (starts[mid][0] <= c) lo = mid + 1;
    else hi = mid;
  }
  return lo - 1;
}

function inRanges(r: Range[], c: number): boolean {
  const i = lastAtOrBelow(r, c);
  return i >= 0 && c <= r[i][1];
}

function lower(t: Tables, c: number): number[] {
  const s = t.special.get(c);
  if (s !== undefined) return s;
  const i = lastAtOrBelow(t.lower, c);
  if (i >= 0) {
    const [a, b, d, stride] = t.lower[i];
    if (c <= b && (c - a) % stride === 0) return [c + d];
  }
  return [c];
}

const CAPITAL_SIGMA = 0x3a3;

function casedNext(t: Tables, cps: number[], from: number, step: number): boolean {
  for (let j = from; j >= 0 && j < cps.length; j += step) {
    if (!inRanges(t.caseIgnorable, cps[j])) return inRanges(t.cased, cps[j]);
  }
  return false;
}

/** The reference's normalize_label. */
export function normalizeLabel(s: string): string {
  const t = load();
  const words: string[] = [];
  let word = "";
  for (const ch of s) {
    if (inRanges(t.whiteSpace, ch.codePointAt(0)!)) {
      if (word !== "") words.push(word);
      word = "";
    } else {
      word += ch;
    }
  }
  if (word !== "") words.push(word);
  const cps = [...words.join(" ")].map((ch) => ch.codePointAt(0)!);
  const out: string[] = [];
  cps.forEach((c, i) => {
    if (c === CAPITAL_SIGMA) {
      out.push(casedNext(t, cps, i - 1, -1) && !casedNext(t, cps, i + 1, 1) ? "\u03c2" : "\u03c3");
    } else {
      for (const l of lower(t, c)) out.push(String.fromCodePoint(l));
    }
  });
  return out.join("");
}
