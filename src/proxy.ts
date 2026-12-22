import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { AuditLogger } from "./audit.ts";
import { PolicyEngine } from "./policy.ts";
import { redactValue } from "./redact.ts";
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

export class McpSafeProxy {
  private readonly config: SafeProxyConfig;
  private readonly policy: PolicyEngine;
  private readonly audit: AuditLogger;
  private readonly pending = new Map<string, PendingRequest>();
  private child: ChildProcessWithoutNullStreams | null = null;
  private clientOut: Writable = process.stdout;
  private stderrOut: Writable = process.stderr;

  constructor(config: SafeProxyConfig, auditLogPath?: string) {
    this.config = config;
    this.policy = new PolicyEngine(config);
    this.audit = new AuditLogger(auditLogPath ?? config.auditLogPath);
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

  private handleClientMessage(rawLine: string): void {
    const trimmed = rawLine.trim();
    if (!trimmed) return;

    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(trimmed) as JsonRpcMessage;
    } catch {
      this.writeClient({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      return;
    }

    const key = this.idKey(msg.id);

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

    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(trimmed) as JsonRpcMessage;
    } catch {
      this.stderrOut.write(`[mcp-safeproxy] Non-JSON stdout from downstream: ${trimmed}\n`);
      return;
    }

    const key = this.idKey(msg.id);
    const req = key ? this.pending.get(key) : undefined;
    if (key && req) {
      this.pending.delete(key);
    }

    if (req?.method === "tools/list" && this.config.hideDeniedTools) {
      const resultObj = msg.result as { tools?: Array<{ name?: string }> } | undefined;
      if (resultObj && Array.isArray(resultObj.tools)) {
        resultObj.tools = resultObj.tools.filter((tool) =>
          typeof tool?.name === "string" ? this.policy.isToolVisible(tool.name) : true,
        );
      }
      this.writeClient(msg);
      return;
    }

    if (req?.method === "tools/call") {
      let redactionCount = 0;
      let matchedRedactions: string[] = [];

      if (msg.result !== undefined && this.config.redaction?.enabled !== false) {
        const redacted = redactValue(msg.result, this.config.redaction);
        msg.result = redacted.value;
        redactionCount = redacted.redactionCount;
        matchedRedactions = redacted.matchedTypes;
      }

      this.audit.log({
        timestamp: new Date().toISOString(),
        requestId: msg.id ?? null,
        method: "tools/call",
        tool: req.tool,
        mode: this.config.mode,
        decision: req.decision,
        code: req.code,
        reason: req.reason,
        matchedRule: req.matchedRule,
        estimatedCostUsd: req.estimatedCostUsd,
        redactionCount,
        matchedRedactions,
        durationMs: Date.now() - req.startedAt,
        error: msg.error?.message,
      });

      this.writeClient(msg);
      return;
    }

    this.writeClient(msg);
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

    const clientRl = createInterface({ input: clientIn, crlfDelay: Infinity });
    const childRl = createInterface({ input: child.stdout, crlfDelay: Infinity });

    clientRl.on("line", (line) => this.handleClientMessage(line));
    childRl.on("line", (line) => this.handleChildMessage(line));
    child.stderr.on("data", (chunk) => this.stderrOut.write(chunk));

    clientRl.on("close", () => {
      if (!child.stdin.destroyed) {
        child.stdin.end();
      }
    });

    return new Promise<number>((resolve, reject) => {
      child.once("error", (err) => {
        clientRl.close();
        childRl.close();
        reject(err);
      });
      child.once("close", (code) => {
        clientRl.close();
        childRl.close();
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
