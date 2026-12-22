/**
 * witnessMiddleware against whichever AI SDK is installed: 5 (mock V2), 6
 * (V3) or 7 (V4). Plain JavaScript, so one file runs under every version;
 * CI installs each one in turn (npm.yml, "AI SDK versions").
 *
 * The leaves must not depend on the version: finish_reason is a string,
 * a denied tool call (AI SDK 6+) is recorded as "denied", never "ok".
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as ai from "ai";
import * as aiTest from "ai/test";

import { openLog, tempJournalPath, verifyDossier } from "@witness-log/node";
import { witnessMiddleware, witnessTools } from "../dist/src/index.js";

const aiVersion = createRequire(import.meta.url)("ai/package.json").version;
const Mock = aiTest.MockLanguageModelV4 ?? aiTest.MockLanguageModelV3 ?? aiTest.MockLanguageModelV2;
const spec = aiTest.MockLanguageModelV4 ? "v4" : aiTest.MockLanguageModelV3 ? "v3" : "v2";

const finish = (unified) => (spec === "v2" ? unified : { unified, raw: `provider-${unified}` });
const usage =
  spec === "v2"
    ? { inputTokens: 10, outputTokens: 5, totalTokens: 15 }
    : {
        inputTokens: { total: 10, noCache: 10, cacheRead: undefined, cacheWrite: undefined },
        outputTokens: { total: 5, text: 5, reasoning: undefined },
      };

const weather = ai.tool({ inputSchema: ai.jsonSchema({ type: "object", properties: { city: { type: "string" } }, required: ["city"] }) });

function generateModel(content, reason) {
  return new Mock({ modelId: "mock-model", doGenerate: { content, finishReason: finish(reason), usage, warnings: [] } });
}

function bodies(log) {
  return log.leaves().map((l, i) => {
    const d = log.disclose(i);
    return d?.payload ? JSON.parse(new TextDecoder().decode(d.payload)) : null;
  });
}

function history(output) {
  return [
    { role: "user", content: "Weather in Oslo?" },
    { role: "assistant", content: [{ type: "tool-call", toolCallId: "call-1", toolName: "weather", input: { city: "Oslo" } }] },
    { role: "tool", content: [{ type: "tool-result", toolCallId: "call-1", toolName: "weather", output }] },
  ];
}

describe(`witnessMiddleware on ai ${aiVersion} (mock ${spec})`, () => {
  it("records the tool call, its result and a string finish reason", async () => {
    const log = openLog(tempJournalPath(), { storePayloads: true });
    const mw = witnessMiddleware(log);
    const call = [{ type: "tool-call", toolCallId: "call-1", toolName: "weather", input: JSON.stringify({ city: "Oslo" }) }];
    await ai.generateText({ model: ai.wrapLanguageModel({ model: generateModel(call, "tool-calls"), middleware: mw }), tools: { weather }, prompt: "Weather?" });
    await ai.generateText({
      model: ai.wrapLanguageModel({ model: generateModel([{ type: "text", text: "21C" }], "stop"), middleware: mw }),
      tools: { weather },
      messages: history({ type: "json", value: { tempC: 21 } }),
    });
    const b = bodies(log).filter(Boolean);
    const intent = b.find((x) => x.profile === "ai-sdk.model-tool-call/1");
    assert.deepEqual(intent.input, { city: "Oslo" });
    const result = b.find((x) => x.profile === "ai-sdk.model-tool-result/1");
    assert.equal(result.outcome, "ok");
    assert.deepEqual(result.output, { tempC: 21 });
    const gens = b.filter((x) => x.profile === "ai-sdk.generation/1");
    assert.deepEqual(gens.map((g) => g.finish_reason), ["tool-calls", "stop"]);
    for (const g of gens) {
      if (spec === "v2") assert.equal(g.finish_reason_raw, undefined);
      else assert.equal(g.finish_reason_raw, `provider-${g.finish_reason}`);
    }
    assert.equal(verifyDossier(log.exportDossier(), { identity: log.identityPubkey }).verdict, "UNANCHORED");
    log.close();
  });

  it("records a streamed tool call and the finish", async () => {
    const log = openLog(tempJournalPath(), { storePayloads: true });
    const chunks = [
      { type: "stream-start", warnings: [] },
      { type: "tool-call", toolCallId: "s-1", toolName: "weather", input: JSON.stringify({ city: "Bergen" }) },
      { type: "finish", finishReason: finish("tool-calls"), usage },
    ];
    const model = new Mock({ modelId: "mock-model", doStream: { stream: ai.simulateReadableStream({ chunks }) } });
    const r = ai.streamText({ model: ai.wrapLanguageModel({ model, middleware: witnessMiddleware(log) }), tools: { weather }, prompt: "Weather?" });
    await r.consumeStream();
    const b = bodies(log).filter(Boolean);
    assert.deepEqual(b.find((x) => x.profile === "ai-sdk.model-tool-call/1").input, { city: "Bergen" });
    const gen = b.find((x) => x.profile === "ai-sdk.generation/1");
    assert.equal(gen.mode, "stream");
    assert.equal(gen.finish_reason, "tool-calls");
    log.close();
  });

  it("witnessTools records intent before and result after execute", async () => {
    const log = openLog(tempJournalPath(), { storePayloads: true });
    const order = [];
    const tools = witnessTools(
      {
        weather: ai.tool({
          inputSchema: weather.inputSchema,
          execute: async ({ city }) => {
            order.push(`run:${log.leaves().length}`);
            return { city, tempC: 21 };
          },
        }),
      },
      log,
    );
    const call = [{ type: "tool-call", toolCallId: "call-1", toolName: "weather", input: JSON.stringify({ city: "Oslo" }) }];
    const model = new Mock({
      modelId: "mock-model",
      doGenerate: [
        { content: call, finishReason: finish("tool-calls"), usage, warnings: [] },
        { content: [{ type: "text", text: "21C" }], finishReason: finish("stop"), usage, warnings: [] },
      ],
    });
    await ai.generateText({ model, tools, prompt: "Weather?", stopWhen: ai.stepCountIs(3) });
    const b = bodies(log).filter(Boolean);
    assert.equal(b.length, 2, JSON.stringify(b));
    assert.deepEqual(order, ["run:1"], "the intent is committed before execute runs");
    assert.equal(log.leaves()[0].leaf_type, 0x01);
    assert.equal(log.leaves()[1].leaf_type, 0x02);
    assert.ok(JSON.stringify(b[1]).includes("21"));
    log.close();
  });

  it("records a denied tool call as denied, never ok (AI SDK 6+)", { skip: spec === "v2" ? "no execution-denied before AI SDK 6" : false }, async () => {
    const log = openLog(tempJournalPath(), { storePayloads: true });
    const mw = witnessMiddleware(log);
    const call = [{ type: "tool-call", toolCallId: "call-1", toolName: "weather", input: JSON.stringify({ city: "Oslo" }) }];
    await ai.generateText({ model: ai.wrapLanguageModel({ model: generateModel(call, "tool-calls"), middleware: mw }), tools: { weather }, prompt: "Weather?" });
    await ai.generateText({
      model: ai.wrapLanguageModel({ model: generateModel([{ type: "text", text: "ok, not checking" }], "stop"), middleware: mw }),
      tools: { weather },
      messages: history({ type: "execution-denied", reason: "user said no" }),
    });
    const result = bodies(log).filter(Boolean).find((x) => x.profile === "ai-sdk.model-tool-result/1");
    assert.equal(result.outcome, "denied");
    assert.equal(result.reason, "user said no");
    assert.equal(result.output, undefined);
    log.close();
  });
});
