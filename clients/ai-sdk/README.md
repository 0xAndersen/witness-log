# @witness-log/ai-sdk

[witness-log](https://github.com/0xAndersen/witness-log) for the
[Vercel AI SDK](https://ai-sdk.dev) v5, v6 and v7: record what an agent intended and
what happened, in an append-only Merkle log that independent witnesses can
cosign and anyone can verify offline.

**Not on npm yet.** This package and the other `@witness-log` packages are
not published. Build them from this repository at a release tag. Until this
note is removed, a package on npm with one of these names is not from this
project: do not install it.

```sh
git clone --depth 1 --branch v0.7.4 https://github.com/0xAndersen/witness-log
cd witness-log/clients
npm ci                        # the lockfile links the @witness-log packages to these folders
npm run build -w typescript   # @witness-log/client
npm run build -w node         # @witness-log/node: compiles the Rust core (needs a Rust toolchain)
npm run build -w ai-sdk       # @witness-log/ai-sdk
```

Then, in your project:

```sh
npm install /path/to/witness-log/clients/node /path/to/witness-log/clients/ai-sdk ai
```

npm links folders outside your project and installs nothing for them, so no
`@witness-log` name is looked up on npm. Depends on `@witness-log/node` (the
Rust core as a native addon). Peer dependencies: `ai ^5`, `@ai-sdk/provider
^2`; `@opentelemetry/api` only if you use the telemetry exporter. Node 20+,
ESM with types.

## Three places to hook in

Pick the one that matches where you want the record made. All three write
JSON payloads with a `profile` field (`ai-sdk.tool-call/1`,
`ai-sdk.tool-result/1`, ...), so a reader knows what each leaf is.

### `witnessTools(tools, log)`: around each tool's `execute`

An intent leaf before the tool runs (name, tool call id, input), a result
leaf after (output, or the error). Fail-closed: if the intent cannot be
committed the tool does not run. Streaming tools (`AsyncIterable` outputs)
get their result leaf on completion. Tools without `execute` pass through.

```ts
import { generateText, tool } from "ai";
import { openLog, witnessTools } from "@witness-log/ai-sdk";

const log = openLog("agent.jsonl", { storePayloads: true });

const tools = witnessTools(
  {
    weather: tool({
      inputSchema: z.object({ city: z.string() }),
      execute: async ({ city }) => fetchWeather(city),
    }),
  },
  log,
  { redactInput: (name, input) => input, recordOutputs: true },
);

const result = await generateText({ model, tools, prompt: "Weather in Oslo?" });
const dossier = log.exportDossier();
```

### `witnessMiddleware(log)`: at the model boundary

A middleware for `wrapLanguageModel` in AI SDK 5, 6 and 7 (one value fits
all three). Every tool call the
model emits becomes an intent leaf (including provider-executed tools and
tools you did not write), the result a later prompt carries for such a
call becomes a result leaf, and each generation adds a memory leaf (model,
finish reason as a string on every version, usage; `recordText: true`
adds the text). A tool call the user denied (AI SDK 6+ tool approval) is
recorded with outcome `denied`, never `ok`. Covers
`generateText` and `streamText`.

```ts
import { wrapLanguageModel } from "ai";
import { witnessMiddleware } from "@witness-log/ai-sdk";

const model = wrapLanguageModel({ model: openai("gpt-4o"), middleware: witnessMiddleware(log) });
```

Where a result leaf comes from: the middleware sits between the SDK and the
model, so all it sees of a tool's result is what the next prompt says the
tool returned. In a chat app that prompt is built from message history the
browser sends, which anyone can edit. So a result is recorded only for a
call whose intent this middleware instance recorded (same call id and tool
name), once, with that intent's `intent_index`. A tool call and result in
the history that this instance never saw the model make are not recorded
at all, whether forged, made before a restart or a cold start, or handled
by another server instance, and a changed output sent again under an id
already recorded is not recorded twice. For a client-side tool (no
`execute`) the recorded output is still what the browser reported. For the
output of a tool your server runs, use `witnessTools`, which records what
`execute` returned. An instance remembers at most `maxPendingCalls`
(default 10000) calls awaiting a result and forgets the oldest first, so
one created at module scope does not grow without bound.

### `witnessTelemetry(log)`: an OpenTelemetry span exporter

The AI SDK's `experimental_telemetry` emits spans; this exporter turns
`ai.toolCall` spans into an intent and a result leaf and
`ai.generateText` / `ai.streamText` / `ai.generateObject` /
`ai.streamObject` spans into a memory leaf (operation, function id, model,
finish reason, token usage, trace and span ids). Use it when telemetry is
already wired and you want the log to follow it. An exporter sees a span
only after it ends, so a tool's intent leaf is written after the tool ran
and says so (`late: true`).

```ts
import { BasicTracerProvider, SimpleSpanProcessor } from "@opentelemetry/sdk-trace-base";
import { witnessTelemetry } from "@witness-log/ai-sdk";

const provider = new BasicTracerProvider({ spanProcessors: [new SimpleSpanProcessor(witnessTelemetry(log))] });
await generateText({
  model,
  tools,
  prompt,
  experimental_telemetry: { isEnabled: true, tracer: provider.getTracer("my-agent"), functionId: "orders" },
});
await provider.forceFlush();
```

With `witnessTelemetry(log, { otherInstrumentations: true })`, other
instrumentations sharing the provider are recorded too, when they follow
the OpenTelemetry GenAI semantic conventions (`gen_ai.*`) or OpenInference
(Mastra, LangChain.js and the OpenInference instrumentors): an
`execute_tool` / `TOOL` span becomes an intent and a result leaf, a
`chat`, `generate_content`, `text_completion`, `invoke_agent` or
`invoke_workflow` / `LLM`, `AGENT` span one memory leaf (model, provider,
agent, token usage, outcome; prompts and completions only with
`recordPrompt` / `recordText`; tool arguments unless `recordInputs:
false`). It is off by default: a provider instrumentation under
`ai.generateText` would add a second leaf for the same generation. An
exporter sees a span only after it ends, so these intents are written after
the tool ran and say so (`late: true`); `witnessTools` is the way to an
intent written before the call. The payloads have the shape the Python
`witness_log.integrations.otel.WitnessLogSpanProcessor` writes, and the AI
SDK's own `ai.*` spans are never recorded twice. Spans the sampler drops
never reach an exporter.

## Then

`log.exportDossier()` is the verifiable record; `verifyDossier(dossier)`
(pure TypeScript) and `verifyDossierNative(dossier)` (the Rust reference
verifier) are re-exported from `@witness-log/node`. `await
log.submit("trusted.json", { min: 2 })` gets the head cosigned by witnesses
you trust, which is what turns `UNANCHORED` into `WITNESSED`. See the
[`@witness-log/node` README](../node/README.md) and the
[TypeScript quickstart](../../docs/wiki/Quickstart-TypeScript.md).

## Tests

`npm test` runs against the real `ai` package with `MockLanguageModelV2`
from `ai/test` (two-step tool call, errors, redaction, streaming tools,
middleware over `generateText` and `streamText`, forged and replayed tool
results in message history, the telemetry exporter
through a `BasicTracerProvider`), and checks every resulting dossier with
both verifiers. `test/spec-versions.test.mjs` runs `witnessTools` and the
middleware against whichever AI SDK is installed; CI runs it on 5, 6 and 7.
`witnessTelemetry` is tested on AI SDK 5 only so far.

## License

Apache-2.0.
