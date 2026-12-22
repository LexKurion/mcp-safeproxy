import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import { AuditLogger } from "./audit.ts";
import { validateConfig } from "./config.ts";
import { PolicyEngine } from "./policy.ts";
import { redactString, redactValue } from "./redact.ts";
import type { JsonRpcMessage, SafeProxyConfig } from "./types.ts";

interface PendingRequest {
  method: string;
  tool?: string;
  startedAt: number;
  decision: "allow" | "would_deny";
  code?: string;
  reason?: string;
  matchedRule?: string;
  estimatedCostUsd?: number;
}

export interface ProxyStartOptions {
  command: string;
  args: string[];
  config: SafeProxyConfig;
  auditLogPath?: string;
  clientIn?: Readable;
  clientOut?: Writable;
  stderrOut?: Writable;
  env?: NodeJS.ProcessEnv;
}

/**
 * Splits a stream on "\n" only. node:readline also splits on U+2028/U+2029, which
 * are legal inside JSON strings.
 */
function onLines(input: Readable, onLine: (line: string) => void, onEnd?: () => void): void {
  const decoder = new StringDecoder("utf8");
  let parts: string[] = [];
  input.on("data", (chunk: Buffer | string) => {
    const lines = (typeof chunk === "string" ? chunk : decoder.write(chunk)).split("\n");
    for (let i = 0; i < lines.length - 1; i += 1) {
      parts.push(lines[i]);
      const line = parts.join("");
      parts = [];
      onLine(line);
    }
    parts.push(lines[lines.length - 1]);
  });
  input.once("end", () => {
    const rest = parts.join("") + decoder.end();
    parts = [];
    if (rest) onLine(rest);
    onEnd?.();
  });
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY/;
const PEM_END_RE = /-----END [A-Z0-9 ]{0,40}PRIVATE KEY/;
const MAX_HELD_STDERR = 16_384;

export class McpSafeProxy {
  private readonly config: SafeProxyConfig;
  private readonly policy: PolicyEngine;
  private readonly audit: AuditLogger;
  private readonly pending = new Map<string, PendingRequest>();
  private child: ChildProcessWithoutNullStreams | null = null;
  private clientOut: Writable = process.stdout;
  private stderrOut: Writable = process.stderr;
  private heldStderr = "";

  constructor(config: SafeProxyConfig, auditLogPath?: string) {
    this.config = validateConfig(config);
    this.policy = new PolicyEngine(this.config);
    this.audit = new AuditLogger(auditLogPath ?? this.config.auditLogPath);
  }

  private idKey(id: string | number | null | undefined): string | null {
    if (id === undefined || id === null) return null;
    return `${typeof id}:${String(id)}`;
  }

  private writeClient(msg: JsonRpcMessage): void {
    this.clientOut.write(`${JSON.stringify(msg)}\n`);
  }

  private writeChild(msg: JsonRpcMessage): void {
    if (!this.child || this.child.stdin.destroyed) return;
    this.child.stdin.write(`${JSON.stringify(msg)}\n`);
  }

  /** Writes one line to stderr, redacted. Private keys span lines, so they are held until complete. */
  private writeStderr(line: string): void {
    this.heldStderr += `${line}\n`;
    if (
      PEM_BEGIN_RE.test(this.heldStderr) &&
      !PEM_END_RE.test(this.heldStderr) &&
      this.heldStderr.length < MAX_HELD_STDERR
    ) {
      return;
    }
    this.flushStderr();
  }

  private flushStderr(): void {
    if (!this.heldStderr) return;
    this.stderrOut.write(redactString(this.heldStderr, this.config.redaction).value);
    this.heldStderr = "";
  }

  private rejectClientMessage(id: unknown, code: number, message: string, tool?: string): void {
    const requestId = typeof id === "string" || typeof id === "number" ? id : null;
    this.audit.log({
      timestamp: new Date().toISOString(),
      requestId,
      method: "invalid",
      tool,
      mode: this.config.mode,
      decision: "deny",
      code: "INVALID_REQUEST",
      reason: message,
    });
    this.writeClient({
      jsonrpc: "2.0",
      id: requestId,
      error: { code, message: `[mcp-safeproxy] ${message}` },
    });
  }

  private handleClientMessage(rawLine: string): void {
    const trimmed = rawLine.trim();
    if (!trimmed) return;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      this.writeClient({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      return;
    }

    if (Array.isArray(parsed)) {
      this.rejectClientMessage(null, -32600, "Batch requests are not supported");
      return;
    }
    if (!isObject(parsed)) {
      this.rejectClientMessage(null, -32600, "Message must be a JSON object");
      return;
    }
    const msg = parsed as unknown as JsonRpcMessage;
    const key = this.idKey(msg.id);

    if (msg.method === "tools/list" || msg.method === "tools/call") {
      const tool = typeof msg.params?.name === "string" ? msg.params.name : undefined;
      if (typeof msg.id !== "string" && typeof msg.id !== "number") {
        this.rejectClientMessage(null, -32600, `${msg.method} needs a string or number id`, tool);
        return;
      }
      if (key && this.pending.has(key)) {
        this.rejectClientMessage(msg.id, -32600, "Request id is already in use", tool);
        return;
      }
      if (msg.method === "tools/call" && !tool) {
        this.rejectClientMessage(msg.id, -32602, "tools/call needs a tool name");
        return;
      }
    }

    if (msg.method === "tools/list" && key) {
      this.pending.set(key, {
        method: "tools/list",
        startedAt: Date.now(),
        decision: "allow",
      });
      this.writeChild(msg);
      return;
    }

    if (msg.method === "tools/call") {
      const toolName =
        typeof msg.params?.name === "string" ? msg.params.name : "";
      const args = msg.params?.arguments;
      const decision = this.policy.evaluateToolCall(toolName, args);

      if (!decision.allowed && this.config.mode === "enforce") {
        this.audit.log({
          timestamp: new Date().toISOString(),
          requestId: msg.id ?? null,
          method: "tools/call",
          tool: toolName,
          mode: this.config.mode,
          decision: "deny",
          code: decision.code,
          reason: decision.reason,
          matchedRule: decision.matchedRule,
          estimatedCostUsd: decision.estimatedCostUsd,
        });
        if (msg.id !== undefined) {
          this.writeClient({
            jsonrpc: "2.0",
            id: msg.id,
            error: {
              code: -32001,
              message: `[mcp-safeproxy] ${decision.reason ?? "Tool call blocked"}`,
              data: {
                code: decision.code,
                tool: toolName,
                matchedRule: decision.matchedRule,
              },
            },
          });
        }
        return;
      }

      if (key) {
        this.pending.set(key, {
          method: "tools/call",
          tool: toolName,
          startedAt: Date.now(),
          decision: decision.allowed ? "allow" : "would_deny",
          code: decision.code,
          reason: decision.reason,
          matchedRule: decision.matchedRule,
          estimatedCostUsd: decision.estimatedCostUsd,
        });
      }
      this.writeChild(msg);
      return;
    }

    this.writeChild(msg);
  }

  private handleChildMessage(rawLine: string): void {
    const trimmed = rawLine.trim();
    if (!trimmed) return;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      this.writeStderr(`[mcp-safeproxy] Non-JSON stdout from downstream: ${trimmed}`);
      return;
    }
    for (const item of Array.isArray(parsed) ? parsed : [parsed]) {
      if (isObject(item)) {
        this.forwardToClient(item as unknown as JsonRpcMessage);
      } else {
        this.writeStderr("[mcp-safeproxy] Dropped a non-object message from downstream");
      }
    }
  }

  private forwardToClient(msg: JsonRpcMessage): void {
    // Server requests use their own ids, which may equal a pending client id.
    const isResponse =
      msg.method === undefined && (msg.result !== undefined || msg.error !== undefined);
    const key = isResponse ? this.idKey(msg.id) : null;
    const req = key ? this.pending.get(key) : undefined;
    if (key && req) {
      this.pending.delete(key);
    }

    if (req?.method === "tools/list" && this.config.hideDeniedTools) {
      const resultObj = msg.result as { tools?: Array<{ name?: string }> } | null | undefined;
      if (resultObj && Array.isArray(resultObj.tools)) {
        resultObj.tools = resultObj.tools.filter((tool) =>
          typeof tool?.name === "string" ? this.policy.isToolVisible(tool.name) : true,
        );
      }
    }

    // Everything the server sends is redacted except the JSON-RPC envelope.
    const { jsonrpc, id, method, ...body } = msg;
    const redacted = redactValue(body, this.config.redaction);
    const out = { jsonrpc, id, method, ...redacted.value } as JsonRpcMessage;

    if (req?.method === "tools/call") {
      this.logCall(msg.id ?? null, req, {
        redactionCount: redacted.redactionCount,
        matchedRedactions: redacted.matchedTypes,
        error: out.error?.message,
      });
    }
    this.writeClient(out);
  }

  private logCall(
    requestId: string | number | null,
    req: PendingRequest,
    outcome: { redactionCount?: number; matchedRedactions?: string[]; error?: string },
  ): void {
    this.audit.log({
      timestamp: new Date().toISOString(),
      requestId,
      method: "tools/call",
      tool: req.tool,
      mode: this.config.mode,
      decision: req.decision,
      code: req.code,
      reason: req.reason,
      matchedRule: req.matchedRule,
      estimatedCostUsd: req.estimatedCostUsd,
      ...outcome,
      durationMs: Date.now() - req.startedAt,
    });
  }

  private logUnanswered(): void {
    for (const [key, req] of this.pending) {
      if (req.method !== "tools/call") continue;
      const [type, ...rest] = key.split(":");
      const id = rest.join(":");
      this.logCall(type === "number" ? Number(id) : id, req, {
        error: "No response before the server closed",
      });
    }
    this.pending.clear();
  }

  start(options: ProxyStartOptions): Promise<number> {
    this.clientOut = options.clientOut ?? process.stdout;
    this.stderrOut = options.stderrOut ?? process.stderr;
    const clientIn = options.clientIn ?? process.stdin;

    const child = spawn(options.command, options.args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: options.env ?? process.env,
    });
    this.child = child;

    // The server may exit while a message is being written; "close" handles it.
    child.stdin.on("error", () => {});
    onLines(clientIn, (line) => this.handleClientMessage(line), () => child.stdin.end());
    onLines(child.stdout, (line) => this.handleChildMessage(line));
    onLines(child.stderr, (line) => this.writeStderr(line));

    return new Promise<number>((resolve, reject) => {
      child.once("error", (err) => {
        clientIn.pause();
        reject(err);
      });
      child.once("close", (code) => {
        clientIn.pause();
        this.flushStderr();
        this.logUnanswered();
        this.child = null;
        resolve(code ?? 0);
      });
    });
  }

  stop(): void {
    if (this.child && !this.child.killed) {
      this.child.kill("SIGTERM");
    }
  }
}
