# Other languages: TypeScript, Go, Java, anything

Native bindings exist for Rust, Python and Node.js (Node's is in this
repository but not on npm yet; see below). Everyone else has two routes
today, both complete.

## TypeScript / Node.js

Three packages; the [TypeScript quickstart](Quickstart-TypeScript) walks
through them. They are not on npm yet: build them from this repository at a
release tag ([how](Quickstart-TypeScript#0-install)). Until this note is
removed, a package on npm with one of these names is not from this project.

- `@witness-log/node` (`clients/node`): the Rust core as a napi-rs addon.
  `openLog`, `appendIntent`/`appendResult`/`appendMemory`,
  `step`, `forget`, `disclose`, `exportDossier`, `submit` to witnesses over
  `fetch`, `verifyDossier` (pure TypeScript) and `verifyDossierNative` (the
  Rust verifier). No Python, no CLI.
- `@witness-log/ai-sdk` (`clients/ai-sdk`): Vercel AI SDK v5, v6 and v7.
  `witnessTools(tools, log)`, `witnessMiddleware(log)`, `witnessTelemetry(log)`.
- `@witness-log/client` (`clients/typescript`): the pure-TypeScript
  verifier on its own, plus typed wrappers for the `witness-log` CLI
  (`WitnessLogCLI`) and the MCP server (`WitnessLogMCP`).

```ts
import { openLog, verifyDossier } from "@witness-log/node";

const log = openLog("agent.jsonl");
const refund = await log.step("stripe.refund", () => stripe.refund(1042), { args: { order: 1042 } });
const dossier = log.exportDossier();
const v = verifyDossier(dossier, { identity: log.identityPubkey, directory: trusted, minWitnesses: 2 });
if (!v.ok) throw new Error(v.verdict);   // ok: WITNESSED with exit 0; v.exitCode is 0/11/10/20/30/40
```

`clients/create-witness-log` generates a working project (plain or
`--template ai-sdk`) linked to your build:
`node create-witness-log/bin/create-witness-log.js ../../my-agent --local .`
from `witness-log/clients`.

## Route 1: MCP (any language with an MCP client)

Any MCP client library can drive the server (`witness-log-mcp`, from
`pip install "witness-log[mcp]"`) over stdio. Start it as
`witness-log-mcp`, not `python -m witness_log.mcp_server`: `python -m`
puts the working directory (usually the project) first on `sys.path`, so
a `json.py` there would run inside the server. Its eleven tools cover logging, proofs, redaction, export,
witnessing and verification; your code never touches the format.

**TypeScript with the SDK directly (Vercel AI SDK / LangChain.js / Mastra / custom):**

```ts
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const transport = new StdioClientTransport({
  command: "uvx",
  args: ["--from", "witness-log[mcp]", "witness-log-mcp"],
  env: { ...process.env, WITNESS_LOG_HOME: "/var/lib/witness-log" },
});
const wl = new Client({ name: "my-agent", version: "1.0.0" });
await wl.connect(transport);
await wl.callTool({ name: "initialize_witness_chain", arguments: { session_id: "orders-bot" } });

// before the tool call: the intent
const i = await wl.callTool({ name: "append_audit_step", arguments: {
  session_id: "orders-bot", intent: "refund order 1042", tool_name: "stripe.refund",
  payload: { order: 1042, amount: 250 } } });
// after it: the result, bound to the intent's index
await wl.callTool({ name: "record_result", arguments: {
  session_id: "orders-bot", intent_index: i.structuredContent.result.intent_index,
  tool_name: "stripe.refund", value: { refunded: true } } });
```

Vercel AI SDK users can also expose the server's tools directly to the
model with `experimental_createMCPClient` and instruct it to record steps.

To get witnessed, call `submit_to_witnesses`. Its `directory` argument is
a directory object (`{"witnesses": [...]}`), not a path; better, pin the
directory in the server's configuration and pass none
([MCP integration](MCP-Integration#pin-the-trust-anchor)). Witnesses on
loopback or private addresses are refused in a directory passed in the
call, so a local testnet needs a pinned directory (or
`$WITNESS_LOG_HOME/witnesses.json`).

## Route 2: the CLI (any language, no Python)

Write the dossier yourself and verify with the binary. The dossier is
plain JSON (`spec/dossier.schema.json`); the leaf encoding and hashes are
specified in `spec/SPEC.md` with test vectors in `corpus/`. For
*verification only* you need nothing but the binary:

```go
cmd := exec.Command("witness-log", "verify", "dossier.json",
    "--identity", key, "--directory", "trusted.json", "--min-witnesses", "2", "--json")
out, _ := cmd.Output()   // err is non-nil for any non-zero exit; the exit code is the verdict
switch cmd.ProcessState.ExitCode() {
case 0: /* WITNESSED by a majority of your directory */
case 11, 10, 20: /* not enough: sub-majority, unwitnessed, unanchored */
case 30, 40: /* refuse: contradicts a head or proof you supplied (30), a check failed (40) */
default: /* 2: usage */ }
```

Producing dossiers from another language means implementing §2–§6 of the
spec (SHA-256, Ed25519, length-prefixed fields). `witness-log conform
<your-corpus-dir> --reference <checkout>/corpus` tells you the moment you
match byte for byte (`--reference` defaults to `./corpus`, so it can be
omitted when run from a checkout). The reference generator is
`crates/witness-log-core/examples/generate_corpus.rs`.

## Native packages beyond these

Go has an independent verifier, [`clients/go`](Quickstart-Go), but no
writer. Other languages have no native package yet; if you need one, say
so in Discussions: demand decides order.
