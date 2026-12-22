import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";
import { describe, it } from "node:test";
import { summarizeAuditLog } from "../src/audit.ts";
import { McpSafeProxy } from "../src/proxy.ts";
import type { JsonRpcMessage } from "../src/types.ts";

describe("McpSafeProxy end-to-end", () => {
  it("filters tools/list, blocks destructive calls, redacts secrets, and writes JSONL audit log", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-safeproxy-test-"));
    const auditLogPath = join(dir, "audit.jsonl");
    const mockServer = resolve("fixtures/mock-mcp-server.ts");

    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    const stderrOut = new PassThrough();

    const responses: JsonRpcMessage[] = [];
    const rl = createInterface({ input: clientOut });
    let resolveAll: (() => void) | undefined;
    const done = new Promise<void>((r) => {
      resolveAll = r;
    });

    rl.on("line", (line) => {
      responses.push(JSON.parse(line) as JsonRpcMessage);
      if (responses.length >= 4) {
        resolveAll?.();
      }
    });

    const proxy = new McpSafeProxy(
      {
        mode: "enforce",
        readOnly: true,
        hideDeniedTools: true,
        redaction: { enabled: true },
        budget: { defaultToolCostUsd: 0.01 },
      },
      auditLogPath,
    );

    const runPromise = proxy.start({
      command: process.execPath,
      args: [mockServer],
      config: {
        mode: "enforce",
        readOnly: true,
        hideDeniedTools: true,
        redaction: { enabled: true },
      },
      clientIn,
      clientOut,
      stderrOut,
    });

    try {
      clientIn.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })}\n`);
      clientIn.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "delete_database", arguments: {} },
        })}\n`,
      );
      clientIn.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "query_sql", arguments: { sql: "DROP TABLE users" } },
        })}\n`,
      );
      clientIn.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "read_secret", arguments: {} },
        })}\n`,
      );

      await done;
      clientIn.end();
      const exitCode = await runPromise;
      assert.equal(exitCode, 0);

      const byId = new Map(responses.map((r) => [r.id, r]));

      // 1. tools/list hides delete_database
      const listResult = byId.get(1)?.result as { tools: Array<{ name: string }> };
      assert.deepEqual(
        listResult.tools.map((t) => t.name),
        ["read_secret", "query_sql"],
      );

      // 2. delete_database blocked
      assert.equal(byId.get(2)?.error?.code, -32001);

      // 3. DROP TABLE blocked
      assert.equal(byId.get(3)?.error?.code, -32001);

      // 4. Secret redacted
      const secretText = JSON.stringify(byId.get(4)?.result);
      assert.ok(!secretText.includes("AKIAIOSFODNN7EXAMPLE"));
      assert.ok(!secretText.includes("sk-proj-1234567890abcdefghijklmnop"));
      assert.ok(secretText.includes("[REDACTED:aws_access_key]"));
      assert.ok(secretText.includes("[REDACTED:openai_anthropic_key]"));

      // 5. Audit summary matches
      const summary = summarizeAuditLog(auditLogPath);
      assert.equal(summary.totalEntries, 3);
      assert.equal(summary.allowed, 1);
      assert.equal(summary.denied, 2);
      assert.equal(summary.totalRedactions, 2);
    } finally {
      rl.close();
      proxy.stop();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
