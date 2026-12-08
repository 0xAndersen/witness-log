/**
 * Generates each template into a temp dir with `--local` (file: links to
 * this checkout's packages, which must be built: `npm run build` in
 * clients/node and clients/ai-sdk) and `--install`, runs its tests and
 * `npm start`, and checks the dossier it wrote verifies. Runs the
 * templates' `src/verify.mjs` against a dossier two operators cosigned,
 * with every flag `witness-log verify` takes and typos of them.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { npmInstallCommand } from "../bin/create-witness-log.js";

const here = dirname(fileURLToPath(import.meta.url));
const bin = join(here, "..", "bin", "create-witness-log.js");
const templatesDir = join(here, "..", "templates");
const clients = resolve(here, "..", "..");
const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const nativeBuilt = existsSync(join(clients, "node", "native", "index.js")) && existsSync(join(clients, "node", "dist", "src", "index.js"));

function run(cmd, args, cwd) {
  // Drop the test-runner context, or the generated project's `node --test` thinks it is nested and runs nothing.
  const env = { ...process.env, npm_config_fund: "false", npm_config_audit: "false" };
  delete env.NODE_TEST_CONTEXT;
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", env });
  return { code: r.status, out: `${r.stdout}\n${r.stderr}` };
}

describe("create-witness-log", () => {
  it("runs npm install without spawning npm.cmd unshelled (EINVAL on Windows since Node 20.12.2)", () => {
    const execPath = "/opt/node/bin/node";
    const onDisk = (...paths) => (p) => paths.includes(p);
    const npmCli = "/opt/node/lib/node_modules/npm/bin/npm-cli.js";
    const winNpmCli = "/opt/node/bin/node_modules/npm/bin/npm-cli.js";
    // The npm that launched us (npm create / npm exec set npm_execpath).
    assert.deepEqual(npmInstallCommand({ platform: "win32", env: { npm_execpath: "/npm/bin/npm-cli.js" }, execPath, exists: onDisk("/npm/bin/npm-cli.js") }), {
      command: execPath,
      args: ["/npm/bin/npm-cli.js", "install"],
      shell: false,
    });
    // npm next to node.exe (the Windows installer's layout), or under the prefix (Unix).
    assert.deepEqual(npmInstallCommand({ platform: "win32", env: {}, execPath, exists: onDisk(winNpmCli) }).args, [winNpmCli, "install"]);
    assert.deepEqual(npmInstallCommand({ platform: "linux", env: {}, execPath, exists: onDisk(npmCli) }).args, [npmCli, "install"]);
    // yarn's or pnpm's npm_execpath is not npm's CLI and is not run with npm's arguments.
    const yarn = { npm_execpath: "/yarn/bin/yarn.js" };
    assert.deepEqual(npmInstallCommand({ platform: "win32", env: yarn, execPath, exists: () => true }).args, [winNpmCli, "install"]);
    // Nothing found: a fixed command line through the shell on Windows, nothing user-supplied in it.
    assert.deepEqual(npmInstallCommand({ platform: "win32", env: yarn, execPath, exists: onDisk("/yarn/bin/yarn.js") }), { command: "npm.cmd install", args: [], shell: true });
    assert.deepEqual(npmInstallCommand({ platform: "linux", env: yarn, execPath, exists: onDisk("/yarn/bin/yarn.js") }), { command: "npm", args: ["install"], shell: false });
    // The command that failed: a batch file without a shell.
    for (const env of [{}, yarn, { npm_execpath: "/npm/bin/npm-cli.js" }]) {
      for (const exists of [() => false, () => true]) {
        const c = npmInstallCommand({ platform: "win32", env, execPath, exists });
        assert.equal(/\.(cmd|bat)$/i.test(c.command) && !c.shell, false, JSON.stringify(c));
      }
    }
    // On this machine it finds a real npm-cli.js.
    const local = npmInstallCommand();
    assert.equal(local.command, process.execPath);
    assert.match(local.args[0], /npm-cli\.js$/);
  });

  it("prints usage and refuses unknown templates", () => {
    const help = run(process.execPath, [bin, "--help"]);
    assert.equal(help.code, 0);
    assert.match(help.out, /--template <name>/);
    const bad = run(process.execPath, [bin, join(mkdtempSync(join(tmpdir(), "cwl-")), "x"), "--template", "nope"]);
    assert.equal(bad.code, 1);
    assert.match(bad.out, /unknown template/);
  });

  for (const template of ["plain", "ai-sdk"]) {
    it(`generates a working ${template} project`, { skip: nativeBuilt ? false : "build clients/node first (npm run build)", timeout: 600_000 }, () => {
      const parent = mkdtempSync(join(tmpdir(), "cwl-"));
      const dir = join(parent, `my-${template}-agent`);
      try {
        // --install runs npm through npmInstallCommand(): npm's CLI script under this Node.
        const gen = run(process.execPath, [bin, dir, "--template", template, "--local", clients, "--install"]);
        assert.equal(gen.code, 0, gen.out);
        assert.match(gen.out, /Created .* from the/);
        const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
        assert.equal(pkg.name, `my-${template}-agent`);
        assert.match(pkg.dependencies["@witness-log/node"], /^file:/);
        assert.equal(existsSync(join(dir, "node_modules", "@witness-log", "node", "package.json")), true, "installed");
        const ignored = readFileSync(join(dir, ".gitignore"), "utf8").split("\n");
        for (const p of [".env", ".env.*", "*.jsonl", "*.salts", "*.payloads", "*.witnesses.json", "*.witnessed.json", "*.lock", "*.seed", "*seed.hex", "*.key"]) {
          assert.ok(ignored.includes(p), `.gitignore lacks ${p}`);
        }

        const test = run(npm, ["test"], dir);
        assert.equal(test.code, 0, test.out);
        assert.match(test.out, /# pass 1/);

        const start = run(npm, ["start"], dir);
        assert.equal(start.code, 0, start.out);
        assert.match(start.out, /verdict: UNANCHORED \(TypeScript\) \/ UNANCHORED \(Rust\)/);
        assert.equal(existsSync(join(dir, "dossier.json")), true);

        const verify = run(npm, ["run", "verify"], dir);
        assert.equal(verify.code, 20, verify.out); // UNANCHORED is exit 20
        assert.match(verify.out, /UNANCHORED \(TypeScript verifier\), UNANCHORED \(Rust verifier\)/);

        // Running again resumes the same journal and identity.
        const again = run(npm, ["start"], dir);
        assert.equal(again.code, 0, again.out);
        assert.match(again.out, /leaves so far/);
        assert.doesNotMatch(again.out, /, 0 leaves so far/);
      } finally {
        rmSync(parent, { recursive: true, force: true });
      }
    });
  }
});

/**
 * A `c2sp.org/tlog-witness` witness as a function from an add-checkpoint
 * body to the 200 body: a `cosignature/v1` line under a fresh Ed25519 key.
 */
function fakeWitness(name, org) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pub = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
  const keyName = `${name}.test/w`;
  const entry = { name, operator_org: org, url: `http://${name}.test`, pubkey: pub.toString("hex"), runtime: "agent", compute_provider: null, is_project_operated: false };
  const cosign = (body) => {
    const note = body.slice(body.indexOf("\n\n") + 2);
    const noteText = note.slice(0, note.indexOf("\n\n") + 1);
    const timestamp = Math.floor(Date.now() / 1000);
    const sig = sign(null, Buffer.from(`cosignature/v1\ntime ${timestamp}\n${noteText}`), privateKey);
    const keyId = createHash("sha256").update(Buffer.concat([Buffer.from(keyName), Buffer.from([0x0a, 0x04]), pub])).digest().subarray(0, 4);
    const ts = Buffer.alloc(8);
    ts.writeBigUInt64BE(BigInt(timestamp));
    return `— ${keyName} ${Buffer.concat([keyId, ts, sig]).toString("base64")}\n`;
  };
  return { entry, cosign };
}

/** A dossier cosigned by two witnesses of two operators, written with its directory into `dir`. */
async function witnessedDossier(dir) {
  const { openLog } = await import("@witness-log/node");
  const w1 = fakeWitness("w1", "Org One");
  const w2 = fakeWitness("w2", "Org Two");
  const byHost = { "w1.test": w1, "w2.test": w2 };
  const fetch = async (url, init) => new Response(byHost[new URL(url).host].cosign(String(init.body)), { status: 200 });
  const log = openLog(join(dir, "agent.jsonl"));
  log.appendIntent("a");
  log.appendResult("b");
  const r = await log.submit([w1.entry, w2.entry], { min: 2, fetch });
  assert.equal(r.ok, true, JSON.stringify(r.outcomes));
  const identity = log.identityPubkey;
  const rootHash = log.rootHash;
  log.close();
  writeFileSync(join(dir, "dossier.json"), JSON.stringify(r.dossier));
  writeFileSync(join(dir, "trusted.json"), JSON.stringify({ witnesses: [w1.entry, w2.entry] }));
  // Two more witnesses that did not cosign: two of four is not a strict majority.
  const wide = [w1.entry, w2.entry, fakeWitness("w3", "Org Three").entry, fakeWitness("w4", "Org Four").entry];
  writeFileSync(join(dir, "wide.json"), JSON.stringify({ witnesses: wide }));
  return { identity, rootHash };
}

describe("the generated src/verify.mjs: witness-log verify's flags and exit codes", () => {
  it("is the same file in every template", () => {
    assert.equal(readFileSync(join(templatesDir, "ai-sdk", "src", "verify.mjs"), "utf8"), readFileSync(join(templatesDir, "plain", "src", "verify.mjs"), "utf8"));
  });

  it("refuses unknown flags and missing values (exit 2) and maps every verdict to the CLI's code", { skip: nativeBuilt ? false : "build clients/node first (npm run build)", timeout: 120_000 }, async () => {
    const dir = mkdtempSync(join(tmpdir(), "cwl-verify-"));
    try {
      const { identity } = await witnessedDossier(dir);
      const other = "ab".repeat(32);
      writeFileSync(join(dir, "not-a-dossier.json"), "this is not JSON");
      writeFileSync(join(dir, "array-evidence.json"), "[]");
      writeFileSync(join(dir, "not-evidence.json"), JSON.stringify({ hello: 1 }));
      const tampered = JSON.parse(readFileSync(join(dir, "dossier.json"), "utf8"));
      tampered.leaves[1].payload_hash = "00".repeat(32);
      writeFileSync(join(dir, "tampered.json"), JSON.stringify(tampered));

      const d = "dossier.json";
      const trusted = ["--directory", "trusted.json"];
      const cases = [
        // [args, exit code, output]
        [[d, ...trusted, "--identity", identity], 0, /WITNESSED \(TypeScript verifier\), WITNESSED \(Rust verifier\)/],
        [[d, ...trusted, "--strict"], 0],
        // The audit's cases: each used to exit 0 (WITNESSED).
        [[d, ...trusted, "--idenity", other], 2, /Unknown option '--idenity'/],
        [[d, ...trusted, "--identity"], 2, /argument missing/],
        [[d, ...trusted, "--subject-org", "org one"], 10, /CONSISTENT-UNWITNESSED/],
        [[d, ...trusted, "--evidence", "x"], 2, /cannot read --evidence "x"/],
        // A wrong identity is a verdict, not a usage error.
        [[d, ...trusted, "--identity", other], 40, /INVALID/],
        [[d, ...trusted, "--identity", "xyz"], 2, /64 hex/],
        [[d, ...trusted, "--identity", "--directory", "trusted.json"], 2],
        [[d, ...trusted, "--min", "2"], 2, /Unknown option '--min'/],
        [[d, ...trusted, "--json"], 2, /witness-log verify/],
        [[d, ...trusted, "--explain"], 2],
        [[d, ...trusted, "--no-strict"], 2],
        [[d, "extra.json", ...trusted], 2, /unexpected extra argument/],
        [[...trusted], 2, /missing <dossier.json>/],
        [["not-a-dossier.json", ...trusted], 2],
        [["missing.json"], 2, /cannot read dossier/],
        [[d, "--directory", "missing.json"], 2],
        [[d, "--directory", "not-a-dossier.json"], 2],
        [[d, ...trusted, "--revocations", "missing.json"], 2],
        [[d, ...trusted, "--evidence", "array-evidence.json"], 2, /not an evidence file/],
        [[d, ...trusted, "--evidence", "not-evidence.json"], 2],
        [[d, ...trusted, "--threshold", "1.5"], 2],
        [[d, ...trusted, "--threshold", "0x1"], 2],
        [[d, ...trusted, "--threshold", "1"], 0],
        [[d, ...trusted, "--min-witnesses", "0"], 2],
        [[d, ...trusted, "--min-witnesses", "2.5"], 2],
        [[d, ...trusted, "--min-witnesses", "3"], 10],
        [[d, ...trusted, "--subject-org", "  "], 2],
        [[d, ...trusted, "--accept-fleet-anchor"], 2, /requires --subject-org/],
        [[d, ...trusted, "--known-head", `1:${"00".repeat(32)}`], 30, /DIVERGED/],
        [[d, ...trusted, "--known-head", "nonsense"], 2],
        [[d, "--directory", "wide.json", "--min-witnesses", "2"], 11, /strict majority/],
        [[d, "--directory", "wide.json", "--min-witnesses", "2", "--allow-sub-majority"], 0],
        [[d], 20, /UNANCHORED/],
        [["tampered.json", ...trusted], 40, /INVALID/],
        [["--help"], 0, /usage:/],
      ];
      for (const template of ["plain", "ai-sdk"]) {
        const script = join(templatesDir, template, "src", "verify.mjs");
        for (const [args, code, out] of cases) {
          const r = run(process.execPath, [script, ...args], dir);
          assert.equal(r.code, code, `${template}: verify.mjs ${args.join(" ")}\n${r.out}`);
          if (out) assert.match(r.out, out, `${template}: verify.mjs ${args.join(" ")}`);
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

it("without --local it refuses, because the npm names are not published yet", () => {
  const dir = mkdtempSync(join(tmpdir(), "cwl-nolocal-"));
  const target = join(dir, "proj");
  const r = spawnSync(process.execPath, [bin, target], { encoding: "utf8" });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /not published yet/);
  assert.equal(existsSync(target), false);
  rmSync(dir, { recursive: true, force: true });
});
