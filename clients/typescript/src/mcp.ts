/**
 * The witness-log MCP server as a TypeScript object. The server (Python,
 * Rust core) does all hashing, signing and verification; this module
 * starts it over stdio with the official MCP SDK and maps its tools onto
 * `step`, `forget`, `exportDossier`, `verify` and `submit`.
 */
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

export interface WitnessLogMCPOptions {
  /** Chain name: 1-128 of letters, digits, '.', '_' or '-'. Reuse it to resume. */
  sessionId: string;
  /** JSON object recorded as the chain's first leaf when it is created. */
  metadata?: Record<string, unknown>;
  /**
   * Path to `integrations/mcp/witness_mcp_server.py`. When omitted the
   * server is the `witness-log-mcp` console script on `PATH` (from
   * `pip install "witness-log[mcp]"`). `python -m witness_log.mcp_server`
   * is used only when `python` / `$WITNESS_LOG_PYTHON` is set or no
   * console script is found, and then runs from a directory nobody else
   * can write (`/`; the home directory on Windows) with
   * `PYTHONSAFEPATH=1`: `python -m` puts its working directory first on
   * `sys.path`, so a `json.py` in the project directory would run inside
   * the server.
   */
  serverPath?: string;
  /** Python interpreter for `python -m witness_log.mcp_server`. Default: `$WITNESS_LOG_PYTHON`, else `python3` (`python` on Windows). */
  python?: string;
  /** Full command override, e.g. `{command: "uvx", args: ["--from", "witness-log[mcp]", "witness-log-mcp"]}`. */
  command?: { command: string; args: string[] };
  /** `WITNESS_LOG_HOME` for the server (where journals live). */
  home?: string;
  /** Extra environment for the server process. */
  env?: Record<string, string>;
}

export interface StepOptions {
  /** Arguments to commit to in the intent leaf (any JSON value). */
  args?: unknown;
  /** The agent's own words for what it is about to do. Default: the step name. */
  intent?: string;
  /** Commit the return value in the result leaf. Default true. */
  recordResult?: boolean;
}

export interface ChainHead {
  identityPubkey: string;
  origin: string;
  treeSize: number;
  rootHash: string;
}

export interface IntegrityReport {
  /** Lowercase, as the Python verifier reports it: witnessed, consistent_unwitnessed, unanchored, diverged, invalid. */
  verdict: string;
  tamperAlerts: string[];
  report: Record<string, unknown>;
  witnessedSize?: number;
  witnessedVerdict?: string;
}

/** A tool call the server rejected; `message` is the server's reason. */
export class WitnessLogMCPError extends Error {
  constructor(
    readonly tool: string,
    message: string,
  ) {
    super(message);
    this.name = "WitnessLogMCPError";
  }
}

export class WitnessLogMCP {
  private constructor(
    private readonly client: Client,
    readonly sessionId: string,
    readonly head: ChainHead,
    readonly resumed: boolean,
  ) {}

  /** Start the server, connect, and initialise (or resume) the chain. */
  static async start(opts: WitnessLogMCPOptions): Promise<WitnessLogMCP> {
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) if (v !== undefined) env[k] = v;
    Object.assign(env, opts.env ?? {});
    if (opts.home !== undefined) env.WITNESS_LOG_HOME = resolve(opts.home);
    const cmd: ServerCommand = opts.command ?? serverCommand(opts, env);
    const transport = new StdioClientTransport({ command: cmd.command, args: cmd.args, env, stderr: "pipe", cwd: cmd.cwd });
    const client = new Client({ name: "@witness-log/client", version: "0.4.0" });
    await client.connect(transport);
    try {
      const args: Record<string, unknown> = { session_id: opts.sessionId };
      if (opts.metadata !== undefined) args.metadata = opts.metadata;
      const init = await call(client, "initialize_witness_chain", args);
      return new WitnessLogMCP(client, opts.sessionId, headOf(init), Boolean(init.resumed));
    } catch (e) {
      await client.close();
      throw e;
    }
  }

  /** Call any server tool by name; `session_id` is filled in. */
  tool(name: string, args: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    return call(this.client, name, { session_id: this.sessionId, ...args });
  }

  /**
   * Run `fn` as one audited step: an intent leaf before it runs, a result
   * leaf after (outcome "ok" with its return value, or "error" with the
   * message, in which case the error is rethrown unchanged). Resolves with
   * `fn`'s return value.
   */
  async step<T>(name: string, fn: () => T | Promise<T>, opts: StepOptions = {}): Promise<T> {
    const intent = await this.tool("append_audit_step", {
      intent: opts.intent ?? name,
      tool_name: name,
      payload: { args: opts.args ?? null },
    });
    const intentIndex = Number(intent.intent_index);
    let out: T;
    try {
      out = await fn();
    } catch (e) {
      const msg = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      await this.tool("record_result", { intent_index: intentIndex, tool_name: name, outcome: "error", value: msg });
      throw e;
    }
    await this.tool("record_result", {
      intent_index: intentIndex,
      tool_name: name,
      outcome: "ok",
      value: opts.recordResult === false ? null : toJson(out),
    });
    return out;
  }

  /** Erase entry `index`'s payload (its salt); every proof stays valid. True if something was erased. */
  async forget(index: number): Promise<boolean> {
    const r = await this.tool("redact_audit_entry", { entry_index: index });
    return Boolean(r.erased);
  }

  /** The dossier for the current head (with cosignatures if it is the witnessed head). */
  async exportDossier(): Promise<Record<string, unknown>> {
    const r = await this.tool("export_dossier");
    return r.dossier as Record<string, unknown>;
  }

  /** The server's verifier over the whole chain. Pass a directory YOU trust to score witnesses. */
  async verify(opts: { trustedDirectory?: Record<string, unknown>; minWitnesses?: number } = {}): Promise<IntegrityReport> {
    const args: Record<string, unknown> = {};
    if (opts.trustedDirectory !== undefined) args.trusted_directory = opts.trustedDirectory;
    if (opts.minWitnesses !== undefined) args.min_witnesses = opts.minWitnesses;
    const r = await this.tool("verify_chain_integrity", args);
    const out: IntegrityReport = {
      verdict: String(r.verdict),
      tamperAlerts: (r.tamper_alerts ?? []) as string[],
      report: (r.report ?? {}) as Record<string, unknown>,
    };
    if (r.witnessed_size !== undefined) out.witnessedSize = Number(r.witnessed_size);
    if (r.witnessed_verdict !== undefined) out.witnessedVerdict = String(r.witnessed_verdict);
    return out;
  }

  /**
   * Get the current head cosigned by witnesses. Without `directory` the
   * server uses the operator's (`WITNESS_LOG_TRUSTED_DIRECTORY`, else
   * `$WITNESS_LOG_HOME/witnesses.json`). Passing `directory` needs the
   * server started with `env: { WITNESS_LOG_ALLOW_CALLER_DIRECTORIES: "1" }`
   * (since 0.7.3): a directory in a tool call chooses which hosts the
   * server contacts.
   */
  async submit(directory?: Record<string, unknown>, opts: { maxWitnesses?: number; minWitnesses?: number } = {}) {
    const args: Record<string, unknown> = {};
    if (directory !== undefined) args.directory = directory;
    if (opts.maxWitnesses !== undefined) args.max_witnesses = opts.maxWitnesses;
    if (opts.minWitnesses !== undefined) args.min_witnesses = opts.minWitnesses;
    const r = await this.tool("submit_to_witnesses", args);
    return {
      verdict: String(r.verdict),
      cosignatures: Number(r.cosignatures_accepted),
      treeSize: Number(r.tree_size),
      outcomes: (r.outcomes ?? []) as Array<Record<string, unknown>>,
      dossier: r.dossier as Record<string, unknown>,
    };
  }

  async close(): Promise<void> {
    await this.client.close();
  }
}

async function call(client: Client, name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  const res = (await client.callTool({ name, arguments: args })) as {
    isError?: boolean;
    structuredContent?: Record<string, unknown>;
    content?: Array<{ type: string; text?: string }>;
  };
  const text = (res.content ?? []).map((c) => c.text ?? "").join("");
  if (res.isError) throw new WitnessLogMCPError(name, text || `${name} failed`);
  const sc = res.structuredContent;
  if (sc !== undefined && sc !== null) {
    return ("result" in sc ? sc.result : sc) as Record<string, unknown>;
  }
  return JSON.parse(text) as Record<string, unknown>;
}

interface ServerCommand {
  command: string;
  args: string[];
  cwd?: string;
}

/**
 * How the server is started when no `command` is given: `serverPath`
 * with the interpreter; the `witness-log-mcp` console script (its
 * `sys.path` starts at its own directory, never the working directory);
 * or, for an explicit interpreter or when there is no console script,
 * `python -m witness_log.mcp_server` from a safe directory with
 * `PYTHONSAFEPATH=1` (set in `env`).
 */
function serverCommand(opts: WitnessLogMCPOptions, env: Record<string, string>): ServerCommand {
  const explicit = opts.python ?? process.env.WITNESS_LOG_PYTHON;
  const python = explicit ?? (process.platform === "win32" ? "python" : "python3");
  if (opts.serverPath !== undefined) return { command: python, args: [opts.serverPath] };
  if (explicit === undefined) {
    const script = onPath("witness-log-mcp", env.PATH ?? process.env.PATH ?? "");
    if (script !== undefined) return { command: script, args: [] };
  }
  env.PYTHONSAFEPATH = "1";
  return { command: python, args: ["-m", "witness_log.mcp_server"], cwd: process.platform === "win32" ? homedir() : "/" };
}

/** `name` in an absolute `PATH` entry (with `PATHEXT` on Windows); relative entries, which resolve against the working directory, are skipped. */
function onPath(name: string, path: string): string | undefined {
  const exts = process.platform === "win32" ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT").split(";") : [""];
  for (const dir of path.split(delimiter)) {
    if (!dir || !isAbsolute(dir)) continue;
    for (const ext of exts) {
      const p = join(dir, name + ext);
      if (existsSync(p)) return p;
    }
  }
  return undefined;
}

function headOf(r: Record<string, unknown>): ChainHead {
  return {
    identityPubkey: String(r.identity_pubkey),
    origin: String(r.origin),
    treeSize: Number(r.tree_size),
    rootHash: String(r.root_hash),
  };
}

/** Values the server can commit to: JSON-encodable, falling back to String(). */
function toJson(v: unknown): unknown {
  if (v === undefined) return null;
  try {
    return JSON.parse(JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x)));
  } catch {
    return String(v);
  }
}
