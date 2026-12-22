/**
 * `@witness-log/ai-sdk`: witness-log for the Vercel AI SDK (v5, v6 and v7).
 *
 * Three ways in, pick the one that matches where you want the record made:
 *
 * - `witnessTools(tools, log)` wraps each tool's `execute`: an intent leaf
 *   before the tool runs, a result leaf after. Fail-closed: if the intent
 *   cannot be committed, the tool does not run.
 * - `witnessMiddleware(log)` is a language model middleware (AI SDK 5, 6
 *   and 7): records every
 *   tool call the model emits (intent) and, for those calls, the result a
 *   later prompt carries (result), plus one memory leaf per generation.
 *   Works with provider-executed tools and with tools you did not write.
 * - `witnessTelemetry(log)` is an OpenTelemetry `SpanExporter` for the AI
 *   SDK's `experimental_telemetry`: `ai.toolCall` spans become intent
 *   (`late: true`) and result leaves, `ai.generateText`/`ai.streamText`
 *   spans a memory leaf.
 *
 * Payloads are JSON objects with a `profile` field so a reader knows what
 * it is looking at. witness-log never stores them; the log holds salted
 * commitments. Keep the payloads yourself if you need to prove them later
 * (`openLog(path, { storePayloads: true })`).
 */
import type { Log } from "@witness-log/node";

export { openLog, verifyDossier, verifyDossierNative, type Log } from "@witness-log/node";

// ------------------------------------------------------------------ tools

/** The parts of an AI SDK tool this package touches; the real `Tool` type is far wider. */
interface ToolLike {
  execute?: (input: unknown, options: ToolCallOptionsLike) => unknown;
  [k: string]: unknown;
}

interface ToolCallOptionsLike {
  toolCallId?: string;
  abortSignal?: AbortSignal;
  [k: string]: unknown;
}

export interface WitnessToolsOptions {
  /** Record tool outputs in the result leaf. Default true. Set false for large or sensitive outputs (the leaf then carries only the outcome). */
  recordOutputs?: boolean;
  /** Transform a tool's input before it is recorded (drop secrets, truncate). Default: record as is. */
  redactInput?: (toolName: string, input: unknown) => unknown;
  /** Transform a tool's output before it is recorded. */
  redactOutput?: (toolName: string, output: unknown) => unknown;
  /** Called after each leaf is appended. */
  onLeaf?: (index: number, kind: "intent" | "result") => void;
}

/**
 * Wrap every tool's `execute` so that each call appends an intent leaf
 * before it runs and a result leaf after (outcome "ok" or "error"). Tools
 * without `execute` (client-side or provider-executed) are passed through.
 * Tools that stream (`AsyncIterable` outputs) get their result leaf when
 * the iteration completes, with the last value.
 */
export function witnessTools<T extends Record<string, unknown>>(tools: T, log: Log, opts: WitnessToolsOptions = {}): T {
  const out: Record<string, unknown> = {};
  for (const [name, t] of Object.entries(tools)) {
    const tool = t as ToolLike;
    if (typeof tool.execute !== "function") {
      out[name] = tool;
      continue;
    }
    const original = tool.execute;
    out[name] = {
      ...tool,
      execute: (input: unknown, options: ToolCallOptionsLike) => executeWitnessed(log, name, original, input, options, opts),
    };
  }
  return out as T;
}

function executeWitnessed(
  log: Log,
  name: string,
  original: NonNullable<ToolLike["execute"]>,
  input: unknown,
  options: ToolCallOptionsLike,
  opts: WitnessToolsOptions,
): unknown {
  const toolCallId = options?.toolCallId ?? null;
  // Fail closed: an intent that cannot be committed means the tool does not run.
  const intentIndex = log.appendIntent({
    profile: "ai-sdk.tool-call/1",
    tool: name,
    tool_call_id: toolCallId,
    input: opts.redactInput ? opts.redactInput(name, input) : jsonSafe(input),
  });
  opts.onLeaf?.(intentIndex, "intent");

  const record = (outcome: "ok" | "error", value: unknown) => {
    const payload: Record<string, unknown> = {
      profile: "ai-sdk.tool-result/1",
      tool: name,
      tool_call_id: toolCallId,
      intent_index: intentIndex,
      outcome,
    };
    if (outcome === "error") payload.error = value;
    else if (opts.recordOutputs !== false) payload.output = opts.redactOutput ? opts.redactOutput(name, value) : jsonSafe(value);
    const i = log.appendResult(payload);
    opts.onLeaf?.(i, "result");
  };

  let result: unknown;
  try {
    result = original(input, options);
  } catch (e) {
    record("error", errorString(e));
    throw e;
  }
  if (isAsyncIterable(result)) {
    const source = result;
    return (async function* () {
      let last: unknown;
      try {
        for await (const v of source) {
          last = v;
          yield v;
        }
      } catch (e) {
        record("error", errorString(e));
        throw e;
      }
      record("ok", last);
    })();
  }
  if (isPromiseLike(result)) {
    return Promise.resolve(result).then(
      (v) => {
        record("ok", v);
        return v;
      },
      (e: unknown) => {
        record("error", errorString(e));
        throw e;
      },
    );
  }
  record("ok", result);
  return result;
}

// ------------------------------------------------------------- middleware

export interface WitnessMiddlewareOptions {
  /** Record the model's text output in the per-generation memory leaf. Default false. */
  recordText?: boolean;
  /** Record tool outputs seen in prompts. Default true. */
  recordOutputs?: boolean;
  /** Also record one memory leaf per generation (model, finish reason, usage). Default true. */
  recordGenerations?: boolean;
  /**
   * How many tool calls still waiting for their result one middleware
   * remembers. Default 10000. Past it the oldest is forgotten, and a result
   * for it is no longer recorded.
   */
  maxPendingCalls?: number;
}

const DEFAULT_MAX_PENDING_CALLS = 10_000;

/**
 * What `witnessMiddleware` returns: one value that `wrapLanguageModel`
 * accepts in AI SDK 5 (`LanguageModelV2Middleware`), 6 (`V3`) and 7 (`V4`).
 * The three differ in the version tag they declare (`middlewareVersion:
 * "v2"`, `specificationVersion: "v3"` or `"v4"`), which no AI SDK reads at
 * run time, so `specificationVersion` is typed loosely here; the stream
 * parts and results it touches have the same fields in all three.
 */
export interface WitnessMiddleware {
  readonly middlewareVersion: "v2";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly specificationVersion: any;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  wrapGenerate: (options: any) => Promise<any>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  wrapStream: (options: any) => Promise<any>;
}

/** The fields of a model call's options, result and stream parts this middleware reads (the same in AI SDK 5, 6 and 7). */
interface ModelLike {
  modelId: string;
}
interface CallOptionsLike {
  prompt?: unknown;
}
type ContentPartLike =
  | { type: "tool-call"; toolCallId: string; toolName: string; input: string; providerExecuted?: boolean }
  | { type: "text"; text: string }
  | { type: string };
interface GenerateResultLike {
  content: ContentPartLike[];
  finishReason?: unknown;
  usage?: unknown;
}
type StreamPartLike =
  | { type: "tool-call"; toolCallId: string; toolName: string; input: string; providerExecuted?: boolean }
  | { type: "text-delta"; delta: string }
  | { type: "finish"; finishReason?: unknown; usage?: unknown }
  | { type: string };

/** A tool call this middleware recorded and has not yet seen the result of. */
interface PendingCall {
  intentIndex: number;
  tool: string;
}

/**
 * A middleware for `wrapLanguageModel({ model, middleware })` in AI SDK 5,
 * 6 or 7 (see {@link WitnessMiddleware}).
 * Every tool call the model emits becomes an intent leaf (including
 * provider-executed ones); each generation adds a memory leaf.
 * `wrapGenerate` and `wrapStream` are both covered.
 *
 * A result leaf records what a later prompt says a call returned, once,
 * and only for a call this middleware instance recorded the intent of (same
 * call id and tool name). The rest of a prompt is the caller's to write: in
 * a chat app the message history comes from the browser, so a tool call
 * and result in it that this instance never saw the model make are not
 * recorded, and neither is a call made before a restart or seen by another
 * instance. For the result of a tool your server runs, `witnessTools`
 * records what `execute` returned instead.
 */
export function witnessMiddleware(log: Log, opts: WitnessMiddlewareOptions = {}): WitnessMiddleware {
  const maxPending = opts.maxPendingCalls ?? DEFAULT_MAX_PENDING_CALLS;
  if (!Number.isSafeInteger(maxPending) || maxPending < 1) throw new RangeError("maxPendingCalls must be a positive integer");
  // Call id -> the intent awaiting its result. A Map iterates in insertion
  // order, so the first key is the oldest; the size never passes maxPending.
  const pending = new Map<string, PendingCall>();

  const recordPromptResults = (prompt: unknown) => {
    if (!Array.isArray(prompt)) return;
    // The last result the prompt holds for each pending call: a provider
    // that reuses call ids puts the old call's result earlier in the history.
    const latest = new Map<string, Record<string, unknown>>();
    for (const msg of prompt as Array<{ role?: string; content?: unknown }>) {
      if (msg?.role !== "tool" || !Array.isArray(msg.content)) continue;
      for (const part of msg.content as Array<Record<string, unknown>>) {
        if (part?.type !== "tool-result" || typeof part.toolCallId !== "string") continue;
        const call = pending.get(part.toolCallId);
        if (call === undefined || part.toolName !== call.tool) continue;
        latest.delete(part.toolCallId);
        latest.set(part.toolCallId, part);
      }
    }
    for (const [toolCallId, part] of latest) {
      const call = pending.get(toolCallId)!;
      const output = part.output as { type?: string; value?: unknown; reason?: unknown } | undefined;
      const isError = output?.type === "error-text" || output?.type === "error-json";
      // AI SDK 6+: the user (or an approval policy) refused the call, so it
      // never ran. Recorded as its own outcome, never as "ok".
      const isDenied = output?.type === "execution-denied";
      const payload: Record<string, unknown> = {
        profile: "ai-sdk.model-tool-result/1",
        tool: call.tool,
        tool_call_id: toolCallId,
        intent_index: call.intentIndex,
        outcome: isDenied ? "denied" : isError ? "error" : "ok",
      };
      if (isDenied) {
        if (typeof output?.reason === "string") payload.reason = output.reason;
      } else if (isError) payload.error = jsonSafe(output?.value);
      else if (opts.recordOutputs !== false) payload.output = jsonSafe(output?.value ?? null);
      log.appendResult(payload);
      pending.delete(toolCallId);
    }
  };

  const recordToolCall = (modelId: string, part: { toolCallId: string; toolName: string; input: string; providerExecuted?: boolean }) => {
    const i = log.appendIntent({
      profile: "ai-sdk.model-tool-call/1",
      model: modelId,
      tool: part.toolName,
      tool_call_id: part.toolCallId,
      input: parseJson(part.input),
      provider_executed: part.providerExecuted === true,
    });
    pending.delete(part.toolCallId); // a reused id counts as the newest
    pending.set(part.toolCallId, { intentIndex: i, tool: part.toolName });
    if (pending.size > maxPending) {
      const oldest = pending.keys().next();
      if (!oldest.done) pending.delete(oldest.value);
    }
  };

  const recordGeneration = (modelId: string, finishReason: unknown, usage: unknown, text: string | undefined, mode: "generate" | "stream") => {
    if (opts.recordGenerations === false) return;
    const payload: Record<string, unknown> = {
      profile: "ai-sdk.generation/1",
      model: modelId,
      mode,
      finish_reason: finishReasonOf(finishReason),
      usage: jsonSafe(usage ?? null),
    };
    // AI SDK 6+ gives { unified, raw }; the leaf keeps the unified string
    // (as AI SDK 5 gives it) and the provider's own value beside it.
    const raw = (finishReason as { raw?: unknown } | null | undefined)?.raw;
    if (typeof finishReason === "object" && finishReason !== null && typeof raw === "string") payload.finish_reason_raw = raw;
    if (opts.recordText && text !== undefined) payload.text = text;
    log.appendMemory(payload);
  };

  return {
    middlewareVersion: "v2",
    specificationVersion: "v4",
    wrapGenerate: async ({ doGenerate, params, model }: { doGenerate: () => PromiseLike<GenerateResultLike>; params: CallOptionsLike; model: ModelLike }) => {
      recordPromptResults(params.prompt);
      const result = await doGenerate();
      let text = "";
      for (const part of result.content) {
        if (isToolCall(part)) recordToolCall(model.modelId, part);
        else if (part.type === "text") text += (part as { text: string }).text;
      }
      recordGeneration(model.modelId, result.finishReason, result.usage, text, "generate");
      return result;
    },
    wrapStream: async ({ doStream, params, model }: { doStream: () => PromiseLike<{ stream: ReadableStream<StreamPartLike> }>; params: CallOptionsLike; model: ModelLike }) => {
      recordPromptResults(params.prompt);
      const { stream, ...rest } = await doStream();
      let text = "";
      const tap = new TransformStream<StreamPartLike, StreamPartLike>({
        transform(part, controller) {
          if (isToolCall(part)) recordToolCall(model.modelId, part);
          else if (part.type === "text-delta") text += (part as { delta: string }).delta;
          else if (part.type === "finish") {
            const f = part as { finishReason?: unknown; usage?: unknown };
            recordGeneration(model.modelId, f.finishReason, f.usage, text, "stream");
          }
          controller.enqueue(part);
        },
      });
      return { stream: stream.pipeThrough(tap), ...rest };
    },
  };
}

function isToolCall(part: { type: string }): part is { type: "tool-call"; toolCallId: string; toolName: string; input: string; providerExecuted?: boolean } {
  return part.type === "tool-call";
}

/** AI SDK 5 gives a finish reason as a string, 6 and 7 as `{ unified, raw }`: the leaf always holds the string. */
function finishReasonOf(finishReason: unknown): unknown {
  if (typeof finishReason === "object" && finishReason !== null && "unified" in finishReason) {
    return (finishReason as { unified?: unknown }).unified ?? null;
  }
  return finishReason ?? null;
}

// -------------------------------------------------------------- telemetry

/** The slice of an OpenTelemetry `ReadableSpan` this exporter reads (structural, so `@opentelemetry/sdk-trace-base` is not a dependency). */
export interface SpanLike {
  name: string;
  attributes: Record<string, unknown>;
  status?: { code: number; message?: string };
  spanContext(): { traceId: string; spanId: string };
  parentSpanContext?: { spanId: string } | undefined;
  parentSpanId?: string;
}

export interface ExportResultLike {
  code: number;
  error?: Error;
}

export interface WitnessTelemetryOptions {
  /** Record `ai.response.text` in generation leaves. Default false. */
  recordText?: boolean;
  /** Record `ai.toolCall.result` in tool result leaves. Default true. */
  recordOutputs?: boolean;
  /** Record `ai.prompt` in generation leaves. Default false. */
  recordPrompt?: boolean;
  /**
   * Also record spans from other instrumentations in the provider that
   * follow the OpenTelemetry GenAI conventions or OpenInference. Default
   * false: a provider instrumentation under `ai.generateText` would
   * otherwise add a second leaf for the same generation.
   */
  otherInstrumentations?: boolean;
  /** With `otherInstrumentations`: record tool arguments. Default true. */
  recordInputs?: boolean;
}

const GENERATION_SPANS = new Set(["ai.generateText", "ai.streamText", "ai.generateObject", "ai.streamObject"]);
/** `gen_ai.operation.name` values recorded as one call leaf each. */
const GEN_AI_CALLS = new Set(["chat", "generate_content", "text_completion", "invoke_agent", "invoke_workflow"]);

/**
 * An OpenTelemetry `SpanExporter` that turns the AI SDK's telemetry into
 * leaves: each `ai.toolCall` span is an intent leaf and a result leaf,
 * each top-level `ai.generateText`/`ai.streamText`/`ai.generateObject`/
 * `ai.streamObject` span a memory leaf. Wire it with a `SimpleSpanProcessor`
 * and pass the provider's tracer as `experimental_telemetry.tracer`.
 *
 * With `otherInstrumentations: true`, spans from other instrumentations in
 * the same provider are recorded too when they follow the OpenTelemetry
 * GenAI conventions or OpenInference: `execute_tool` / `TOOL` spans as an
 * intent and a result leaf, `chat`, `generate_content`, `text_completion`,
 * `invoke_agent`, `invoke_workflow` / `LLM`, `AGENT` spans as one memory
 * leaf (prompts and completions only with `recordPrompt` / `recordText`).
 *
 * An exporter sees a span only once it has ended, so every tool intent it
 * writes (`ai.toolCall` and the others) comes after the tool ran and
 * carries `late: true`.
 */
export class WitnessLogSpanExporter {
  constructor(
    readonly log: Log,
    readonly options: WitnessTelemetryOptions = {},
  ) {}

  export(spans: SpanLike[], resultCallback: (result: ExportResultLike) => void): void {
    try {
      for (const span of spans) this.record(span);
      resultCallback({ code: 0 });
    } catch (e) {
      resultCallback({ code: 1, error: e instanceof Error ? e : new Error(String(e)) });
    }
  }

  record(span: SpanLike): void {
    const a = span.attributes ?? {};
    const ctx = span.spanContext();
    if (span.name === "ai.toolCall") {
      const tool = str(a["ai.toolCall.name"]);
      const toolCallId = str(a["ai.toolCall.id"]);
      // An exporter sees the span once it has ended: this intent is written after the tool ran.
      const intentIndex = this.log.appendIntent({
        profile: "ai-sdk.telemetry.tool-call/1",
        tool,
        tool_call_id: toolCallId,
        input: parseJson(a["ai.toolCall.args"]),
        late: true,
        trace_id: ctx.traceId,
        span_id: ctx.spanId,
      });
      const failed = span.status?.code === 2; // SpanStatusCode.ERROR
      const payload: Record<string, unknown> = {
        profile: "ai-sdk.telemetry.tool-result/1",
        tool,
        tool_call_id: toolCallId,
        intent_index: intentIndex,
        outcome: failed ? "error" : "ok",
        trace_id: ctx.traceId,
        span_id: ctx.spanId,
      };
      if (failed) payload.error = span.status?.message ?? "error";
      else if (this.options.recordOutputs !== false) payload.output = parseJson(a["ai.toolCall.result"]);
      this.log.appendResult(payload);
      return;
    }
    if (GENERATION_SPANS.has(span.name)) {
      const payload: Record<string, unknown> = {
        profile: "ai-sdk.telemetry.generation/1",
        operation: str(a["operation.name"]) ?? span.name,
        function_id: str(a["ai.telemetry.functionId"]),
        model: str(a["ai.model.id"]),
        provider: str(a["ai.model.provider"]),
        finish_reason: str(a["ai.response.finishReason"]),
        usage: {
          input_tokens: num(a["ai.usage.inputTokens"]),
          output_tokens: num(a["ai.usage.outputTokens"]),
        },
        trace_id: ctx.traceId,
        span_id: ctx.spanId,
      };
      if (this.options.recordText) payload.text = str(a["ai.response.text"]);
      if (this.options.recordPrompt) payload.prompt = parseJson(a["ai.prompt"]);
      this.log.appendMemory(payload);
      return;
    }
    // Spans from any other instrumentation that follows the OpenTelemetry
    // GenAI conventions (gen_ai.*) or OpenInference (Mastra, LangChain.js,
    // OpenInference instrumentors), in the shape the Python
    // `witness_log.integrations.otel` processor writes. The AI SDK's own
    // `ai.*` spans are handled above and never twice.
    if (span.name.startsWith("ai.") || !this.options.otherInstrumentations) return;
    const op = str(a["gen_ai.operation.name"]);
    const oi = str(a["openinference.span.kind"]);
    const ids = { trace_id: ctx.traceId, span_id: ctx.spanId, parent_span_id: parentSpanId(span) };
    const failed = span.status?.code === 2; // SpanStatusCode.ERROR
    if (op === "execute_tool" || oi === "TOOL") {
      const tool = str(a["gen_ai.tool.name"]) ?? str(a["tool.name"]) ?? span.name.replace(/^execute_tool /, "");
      // Google ADK's wrapper around parallel calls: the calls have their own spans.
      if (span.name === "execute_tool (merged)" || tool === "(merged tools)") return;
      const callId = str(a["gen_ai.tool.call.id"]);
      // Not `tool.parameters`: in OpenInference that is the tool's schema.
      const rawArgs = this.options.recordInputs === false ? undefined : (a["gen_ai.tool.call.arguments"] ?? a["input.value"]);
      const intentIndex = this.log.appendIntent({
        tool,
        args: rawArgs === undefined ? null : jsonOrText(rawArgs),
        t_ms: Date.now(),
        late: true,
        source: "otel",
        call_id: callId,
        ...ids,
      });
      const payload: Record<string, unknown> = { tool, intent_index: intentIndex, outcome: failed ? "error" : "ok", source: "otel", call_id: callId, ...ids };
      if (failed) payload.value = span.status?.message ?? str(a["error.type"]) ?? "error";
      else if (this.options.recordOutputs !== false) {
        const out = a["gen_ai.tool.call.result"] ?? a["output.value"];
        payload.value = out === undefined ? null : jsonOrText(out);
      }
      this.log.appendResult(payload);
      return;
    }
    if ((op !== null && GEN_AI_CALLS.has(op)) || oi === "LLM" || oi === "AGENT") {
      const payload: Record<string, unknown> = {
        profile: "otel.gen_ai.call/1",
        source: "otel",
        span_name: span.name,
        operation: op ?? oi,
        model: str(a["gen_ai.response.model"]) ?? str(a["gen_ai.request.model"]) ?? str(a["llm.model_name"]),
        provider: str(a["gen_ai.provider.name"]) ?? str(a["gen_ai.system"]) ?? str(a["llm.provider"]) ?? str(a["llm.system"]),
        agent: str(a["gen_ai.agent.name"]) ?? str(a["agent.name"]),
        agent_id: str(a["gen_ai.agent.id"]),
        response_id: str(a["gen_ai.response.id"]),
        finish_reasons: Array.isArray(a["gen_ai.response.finish_reasons"]) ? a["gen_ai.response.finish_reasons"] : null,
        conversation_id: str(a["gen_ai.conversation.id"]) ?? str(a["session.id"]),
        usage: {
          input_tokens: num(a["gen_ai.usage.input_tokens"]) ?? num(a["llm.token_count.prompt"]),
          output_tokens: num(a["gen_ai.usage.output_tokens"]) ?? num(a["llm.token_count.completion"]),
        },
        outcome: failed ? "error" : "ok",
        ...ids,
      };
      if (failed) payload.error = span.status?.message ?? str(a["error.type"]) ?? "error";
      if (this.options.recordPrompt) payload.input_messages = jsonOrText(a["gen_ai.input.messages"] ?? a["input.value"]);
      if (this.options.recordText) payload.output_messages = jsonOrText(a["gen_ai.output.messages"] ?? a["output.value"]);
      this.log.appendMemory(dropNulls(payload));
    }
  }

  shutdown(): Promise<void> {
    return Promise.resolve();
  }

  forceFlush(): Promise<void> {
    return Promise.resolve();
  }
}

/** `new WitnessLogSpanExporter(log, opts)`. */
export function witnessTelemetry(log: Log, opts: WitnessTelemetryOptions = {}): WitnessLogSpanExporter {
  return new WitnessLogSpanExporter(log, opts);
}

// ---------------------------------------------------------------- helpers

function isAsyncIterable(v: unknown): v is AsyncIterable<unknown> {
  return typeof v === "object" && v !== null && Symbol.asyncIterator in v;
}

function isPromiseLike(v: unknown): v is PromiseLike<unknown> {
  return typeof v === "object" && v !== null && typeof (v as PromiseLike<unknown>).then === "function";
}

function errorString(e: unknown): string {
  return e instanceof Error ? `${e.name}: ${e.message}` : String(e);
}

/** A JSON-encodable copy of `v` (bigint as string, undefined as null, non-JSON via String()). */
function jsonSafe(v: unknown): unknown {
  if (v === undefined) return null;
  try {
    return JSON.parse(JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x === undefined ? null : x))) as unknown;
  } catch {
    return String(v);
  }
}

function parseJson(v: unknown): unknown {
  if (typeof v !== "string") return v === undefined ? null : jsonSafe(v);
  try {
    return JSON.parse(v) as unknown;
  } catch {
    return v;
  }
}

/**
 * A JSON object or array held as text as the value it encodes; any other
 * text as given (a bare number, `true` or `null` is what the tool said).
 * The rule the Python processor applies.
 */
function jsonOrText(v: unknown): unknown {
  if (typeof v !== "string") return v === undefined ? null : jsonSafe(v);
  const s = v.trimStart();
  if (!s.startsWith("{") && !s.startsWith("[")) return v;
  try {
    return JSON.parse(v) as unknown;
  } catch {
    return v;
  }
}

function str(v: unknown): string | null {
  return typeof v === "string" ? v : v === undefined || v === null ? null : String(v);
}

function num(v: unknown): number | null {
  return typeof v === "number" ? v : null;
}

function parentSpanId(span: SpanLike): string | null {
  return span.parentSpanContext?.spanId ?? span.parentSpanId ?? null;
}

/** `o` without its null members (absent attributes are not recorded as null). */
function dropNulls(o: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== null));
}
