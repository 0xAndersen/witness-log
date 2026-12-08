// Verify a dossier offline, with the flags and exit codes of `witness-log verify`:
//
//   node src/verify.mjs <dossier.json> [--identity <hex>] [--directory <trusted.json>]
//     [--threshold 0.0-1.0 | --min-witnesses N] [--allow-sub-majority] [--revocations <path>]
//     [--known-head <size>:<root hex>]... [--evidence <file>]... [--subject-org <org>] [--accept-fleet-anchor]
//
// Exit code is the verdict: 0 WITNESSED, 11 WITNESSED by fewer than a strict majority of the
// directory (pass --allow-sub-majority to accept it), 10 CONSISTENT-UNWITNESSED, 20 UNANCHORED,
// 30 DIVERGED (contradicts a --known-head or an --evidence proof), 40 INVALID (a check failed,
// or the two verifiers disagree), 2 usage error (an unknown flag, a missing value, an unreadable
// or unparseable input): a typo never runs with settings you did not ask for.
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { verifyDossier, verifyDossierNative } from "@witness-log/node";

const USAGE = `usage: node src/verify.mjs <dossier.json> [--identity <hex>] [--directory <trusted.json>]
  [--threshold 0.0-1.0 | --min-witnesses N] [--allow-sub-majority] [--revocations <path>]
  [--known-head <size>:<root hex>]... [--evidence <file>]... [--subject-org <org>] [--accept-fleet-anchor]`;

function usageError(message) {
  console.error(`verify: ${message}\n${USAGE}`);
  process.exit(2);
}

function readText(path, what) {
  try {
    return readFileSync(path, "utf8");
  } catch (e) {
    return usageError(`cannot read ${what} ${JSON.stringify(path)}: ${e instanceof Error ? e.message : String(e)}`);
  }
}

const args = process.argv.slice(2);
for (const a of args) {
  if (a === "--json" || a === "--explain") usageError(`${a} is not supported here; \`witness-log verify\` has it`);
}

let parsed;
try {
  parsed = parseArgs({
    args,
    allowPositionals: true,
    strict: true,
    options: {
      identity: { type: "string" },
      directory: { type: "string" },
      threshold: { type: "string" },
      "min-witnesses": { type: "string" },
      "allow-sub-majority": { type: "boolean" },
      revocations: { type: "string" },
      "known-head": { type: "string", multiple: true },
      evidence: { type: "string", multiple: true },
      "subject-org": { type: "string" },
      "accept-fleet-anchor": { type: "boolean" },
      strict: { type: "boolean" }, // the default since witness-log 0.5.0: accepted, changes nothing
      help: { type: "boolean", short: "h" },
    },
  });
} catch (e) {
  usageError(e instanceof Error ? e.message : String(e));
}
const { values: v, positionals } = parsed;
if (v.help) {
  console.log(USAGE);
  process.exit(0);
}
if (positionals.length === 0) usageError("missing <dossier.json>");
if (positionals.length > 1) usageError(`unexpected extra argument ${JSON.stringify(positionals[1])}`);
const file = positionals[0];

const opts = {};
if (v.identity !== undefined) {
  if (!/^[0-9a-fA-F]{64}$/.test(v.identity)) usageError("--identity must be a 32-byte Ed25519 public key as 64 hex characters");
  opts.identity = v.identity;
}
// Files go to the verifiers as text, never JSON.parse output: integers are then read exactly.
if (v.directory !== undefined) opts.directory = readText(v.directory, "--directory");
if (v.threshold !== undefined) {
  const t = Number(v.threshold);
  if (!/^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(v.threshold) || !(t >= 0 && t <= 1)) {
    usageError(`--threshold must be a number between 0.0 and 1.0, got ${JSON.stringify(v.threshold)}`);
  }
  opts.threshold = t;
}
if (v["min-witnesses"] !== undefined) {
  const n = Number(v["min-witnesses"]);
  if (!/^\+?\d+$/.test(v["min-witnesses"]) || !Number.isSafeInteger(n) || n < 1) {
    usageError(`--min-witnesses must be a positive integer, got ${JSON.stringify(v["min-witnesses"])}`);
  }
  opts.minWitnesses = n;
}
if (v["allow-sub-majority"]) opts.allowSubMajority = true;
if (v.revocations !== undefined) opts.revocations = readText(v.revocations, "--revocations");
if (v["known-head"] !== undefined) opts.knownHeads = v["known-head"];
if (v.evidence !== undefined) {
  // Each file is one item, as `witness serve` writes it or a bare proof; together, one JSON array.
  opts.evidence = `[${v.evidence
    .map((path) => {
      const text = readText(path, "--evidence");
      let item;
      try {
        item = JSON.parse(text);
      } catch (e) {
        usageError(`--evidence ${JSON.stringify(path)} is not JSON: ${e instanceof Error ? e.message : String(e)}`);
      }
      if (item === null || typeof item !== "object" || Array.isArray(item)) {
        usageError(`--evidence ${JSON.stringify(path)} is not an evidence file (one JSON object)`);
      }
      return text;
    })
    .join(",")}]`;
}
if (v["subject-org"] !== undefined) {
  if (v["subject-org"].trim() === "" || v["subject-org"].startsWith("--")) usageError("--subject-org requires the organisation that operates this log");
  opts.subjectOrg = v["subject-org"];
}
if (v["accept-fleet-anchor"]) {
  if (opts.subjectOrg === undefined) {
    usageError("--accept-fleet-anchor requires --subject-org <org>: the organisation that runs the fleet log, whose own witnesses never count");
  }
  opts.acceptFleetAnchor = true;
}

const dossier = readText(file, "dossier");
let ts;
let rs;
try {
  ts = verifyDossier(dossier, opts);
  rs = verifyDossierNative(dossier, opts);
} catch (e) {
  // A bad option value, or a file that is not a dossier, a directory, revocations or evidence.
  usageError(e instanceof Error ? e.message : String(e));
}
console.log(`${ts.verdict} (TypeScript verifier), ${rs.verdict} (Rust verifier)`);
if (ts.failures.length) console.log("failures:", ts.failures.join("; "));
if (ts.contradictions.length) console.log("contradictions:", ts.contradictions.join("; "));
if (ts.splitViewUnsafe) console.log("cosigned by fewer than a strict majority of your directory: a conflicting history could have been cosigned by the rest.");
if (ts.report.quorum) {
  const q = ts.report.quorum;
  console.log(`receipts: ${q.valid_receipts} valid, ${q.distinct_independent_operators} independent operators (${q.independent_operators_represented.join(", ")})`);
}
if (!opts.directory) console.log("no --directory given: the verdict is capped at UNANCHORED (nothing you trust was consulted).");
// The two verifiers must agree; if they do not, trust neither.
const agree = ts.verdict === rs.verdict && ts.exitCode === rs.exitCode;
if (!agree) console.log("the two verifiers disagree: trust neither (exit 40).");
process.exit(agree ? ts.exitCode : 40);
