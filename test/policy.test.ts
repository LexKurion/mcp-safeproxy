import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { PolicyEngine } from "../src/policy.ts";

describe("PolicyEngine", () => {
  it("blocks destructive tools and SQL/shell arguments in readOnly mode", () => {
    const engine = new PolicyEngine({ mode: "enforce", readOnly: true });

    assert.equal(engine.evaluateToolCall("query_db", { sql: "SELECT * FROM users" }).allowed, true);
    assert.equal(engine.evaluateToolCall("delete_user", { id: 1 }).allowed, false);
    assert.equal(engine.evaluateToolCall("query_db", { sql: "DROP TABLE users" }).code, "DESTRUCTIVE_SQL");
    assert.equal(engine.evaluateToolCall("query_db", { sql: "DELETE FROM sessions" }).code, "DESTRUCTIVE_SQL");
    assert.equal(engine.evaluateToolCall("run_read", { cmd: "rm -rf /tmp/foo" }).code, "DESTRUCTIVE_SHELL");
    assert.equal(engine.evaluateToolCall("read_file", { path: "../../etc/passwd" }).code, "PATH_TRAVERSAL");

    assert.equal(engine.isToolVisible("query_db"), true);
    assert.equal(engine.isToolVisible("delete_user"), false);
  });

  it("enforces allowTools, denyTools, and rule arg patterns", () => {
    const engine = new PolicyEngine({
      mode: "enforce",
      allowTools: ["fs_*", "db_query"],
      denyTools: ["fs_delete"],
      rules: [
        {
          name: "no-secrets-path",
          tool: "fs_read",
          action: "allow",
          denyArgPatterns: ["\\.env"],
          reason: "Reading .env is forbidden",
        },
      ],
    });

    assert.equal(engine.evaluateToolCall("other_tool", {}).code, "TOOL_NOT_ALLOWED");
    assert.equal(engine.evaluateToolCall("fs_delete", {}).code, "TOOL_DENIED");
    assert.equal(engine.evaluateToolCall("fs_read", { path: "app/.env" }).code, "RULE_ARG_DENIED");
    assert.equal(engine.evaluateToolCall("fs_read", { path: "src/index.ts" }).allowed, true);
  });

  it("enforces sliding-window rate limits and session budgets", () => {
    const engine = new PolicyEngine({
      mode: "enforce",
      globalRateLimit: { maxCalls: 2, windowMs: 1000 },
      budget: { maxSessionCalls: 3, maxEstimatedCostUsd: 0.05, defaultToolCostUsd: 0.02 },
    });

    assert.equal(engine.evaluateToolCall("read", {}, 1000).allowed, true);
    assert.equal(engine.evaluateToolCall("read", {}, 1100).allowed, true);
    assert.equal(engine.evaluateToolCall("read", {}, 1200).code, "RATE_LIMIT_GLOBAL");

    // Window expires at 2101
    assert.equal(engine.evaluateToolCall("read", {}, 2101).code, "BUDGET_COST_EXCEEDED");
  });
});
