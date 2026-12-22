import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { after, describe, it } from "node:test";
import { summarizeAuditLog } from "../src/audit.ts";
import { validateConfig } from "../src/config.ts";
import { PolicyEngine } from "../src/policy.ts";
import { McpSafeProxy } from "../src/proxy.ts";
import { redactString, redactValue } from "../src/redact.ts";
import type { AuditEntry, JsonRpcMessage, SafeProxyConfig } from "../src/types.ts";

const dir = mkdtempSync(join(tmpdir(), "mcp-safeproxy-hardening-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const HOSTILE = resolve("fixtures/hostile-mcp-server.ts");
const BIN = resolve("bin/mcp-safeproxy.ts");
// Built at runtime so that secret scanners do not flag this file.
const AWS = `AKIA${"IOSFODNN7EXAMPLE"}`;

const readOnly = (): PolicyEngine => new PolicyEngine({ mode: "enforce", readOnly: true });
const codeFor = (args: unknown, tool = "query"): string | undefined =>
  readOnly().evaluateToolCall(tool, args).code;

async function runProxy(lines: string[], config: Partial<SafeProxyConfig> = {}) {
  const auditLogPath = join(mkdtempSync(join(dir, "run-")), "audit.jsonl");
  const clientIn = new PassThrough();
  const clientOut = new PassThrough();
  const stderrOut = new PassThrough();
  let out = "";
  let err = "";
  clientOut.on("data", (c) => (out += c));
  stderrOut.on("data", (c) => (err += c));
  const proxy = new McpSafeProxy({ readOnly: true, ...config } as SafeProxyConfig, auditLogPath);
  const exit = proxy.start({
    command: process.execPath,
    args: [HOSTILE],
    config: { mode: "enforce" },
    clientIn,
    clientOut,
    stderrOut,
  });
  clientIn.end(lines.map((l) => `${l}\n`).join(""));
  await exit;
  const messages = out.split("\n").filter(Boolean).map((l) => JSON.parse(l) as JsonRpcMessage);
  let audit: AuditEntry[] = [];
  try {
    audit = readFileSync(auditLogPath, "utf8")
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l) as AuditEntry);
  } catch {
    // nothing was logged
  }
  return { out, err, messages, audit, auditLogPath };
}

const call = (id: unknown, name: unknown, args: unknown = {}): string =>
  JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });

describe("config validation", () => {
  it("enforces when mode is missing", async () => {
    const { messages } = await runProxy([call(1, "delete_all")]);
    assert.equal(messages[0].error?.code, -32001);
  });

  it("rejects bad values and unknown keys, and accepts the starter config", () => {
    const bad: [unknown, RegExp][] = [
      [{ mode: "Enforce" }, /config\.mode/],
      [{ readonly: true }, /config\.readonly" is not a known setting/],
      [{ readOnly: "true" }, /config\.readOnly/],
      [{ allowTools: [] }, /allowTools" is empty/],
      [{ denyTools: "x" }, /must be a list/],
      [{ rules: [{ tool: "x", action: "block" }] }, /rules\[0\]\.action/],
      [{ rules: [{ tool: "x", action: "deny", denyArgPatterns: ["("] }] }, /regular expression/],
      [{ globalRateLimit: { maxCalls: 1 } }, /windowMs" is required/],
      [{ redaction: { customPatterns: [{ name: "x", pattern: "(" }] } }, /regular expression/],
      [null, /must be an object/],
    ];
    for (const [config, message] of bad) assert.throws(() => validateConfig(config), message);
    assert.throws(() => new PolicyEngine({ mode: "nope" } as unknown as SafeProxyConfig));
    assert.equal(validateConfig({}).mode, "enforce");
    assert.equal(validateConfig({ mode: "audit" }).mode, "audit");
  });
});

describe("read-only argument checks", () => {
  const cases: Record<string, string[]> = {
    DESTRUCTIVE_SQL: [
      "DELETE\nFROM users",
      "DELETE\tFROM users",
      "SELECT 1;\nDROP TABLE users",
      'UPDATE "users" SET a=1',
      "UPDATE `users` SET a=1",
      "UPDATE users u SET a=1",
      'UPDATE public."users" AS u SET a=1',
      "DROP/**/TABLE users",
      "DELETE /*x*/ FROM users",
      "DROP -- x\n TABLE users",
      "TRUNCATE users",
      "DROP USER bob",
      "DROP FUNCTION f",
      "ALTER USER bob WITH SUPERUSER",
      "GRANT ALL ON users TO bob",
      "REPLACE INTO users VALUES (1)",
      "MERGE INTO users USING x",
      "INSERT IGNORE INTO users VALUES (1)",
      "CREATE TABLE x (id int)",
    ],
    DESTRUCTIVE_SHELL: [
      "ls\nrm -rf x",
      "rm -f -r x",
      "rm x -rf",
      "rm --recursive --force x",
      "/bin/rm -rf x",
      "find . -delete",
      "find . -exec rm {} +",
    ],
    PATH_TRAVERSAL: ["a/..", "..", "%2e%2e/x", "..%2fx", "%252e%252e%252fx", "a\\..\\b"],
    SENSITIVE_PATH: ["/etc/passwd", "~/.ssh/id_ed25519", "/home/x/.aws/credentials"],
  };
  for (const [code, inputs] of Object.entries(cases)) {
    it(`blocks ${code}`, () => {
      for (const text of inputs) {
        assert.equal(codeFor({ text }), code, text);
        assert.equal(codeFor({ a: [{ b: text }] }), code, `nested: ${text}`);
      }
    });
  }

  it("sees commands split over a list", () => {
    assert.equal(codeFor({ argv: ["rm", "-rf", "x"] }), "DESTRUCTIVE_SHELL");
  });

  it("allows ordinary reads", () => {
    const fine = [
      "SELECT * FROM users WHERE deleted = false",
      "SELECT updated_at, created_at FROM drops",
      "please update the settings page",
      "drop me a line about the table",
      "notes...and more",
      "src/index.ts",
      "v1..v2",
      "form -r value",
      "I will grant you access",
      "SELECT 1 -- comment",
      "https://example.com/a%20b",
    ];
    for (const text of fine) assert.equal(codeFor({ text }), undefined, text);
  });

  it("matches custom patterns against raw values", () => {
    const engine = new PolicyEngine({
      mode: "enforce",
      rules: [{ tool: "*", action: "allow", denyArgPatterns: ["a\\sb", '^say "hi"$'] }],
    });
    assert.equal(engine.evaluateToolCall("x", { q: "a\nb" }).code, "RULE_ARG_DENIED");
    assert.equal(engine.evaluateToolCall("x", { q: 'say "hi"' }).code, "RULE_ARG_DENIED");
    assert.equal(engine.evaluateToolCall("x", { q: "ok" }).allowed, true);
  });
});

describe("read-only tool names", () => {
  it("blocks mutating names in any case style", () => {
    for (const name of [
      "deleteFile", "writeFile", "createIssue", "DropTable", "HTTPDelete", "files/delete",
      "send_email", "merge_pr", "upload", "saveNote", "set_config", "stopServer", "terminal",
      "python", "add_user", "file_delete",
    ]) {
      assert.equal(codeFor({}, name), "READ_ONLY_VIOLATION", name);
      assert.equal(readOnly().isToolVisible(name), false, name);
    }
  });

  it("allows read names", () => {
    for (const name of [
      "read_file", "getUser", "list_commits", "query_db", "searchIssues", "get_post",
      "get_settings", "list_updates", "describeTable", "get_dataset",
    ]) {
      assert.equal(codeFor({}, name), undefined, name);
    }
  });
});

describe("redaction formats", () => {
  const b64 = "Abcdefghij0123456789Abcdefghij0123456789Abcdefghij0123456789ABCD";
  const cases: [string, string, string][] = [
    ["aws_access_key", `ASIA${"IOSFODNN7EXAMPLE"}`, "IOSFODNN7"],
    ["aws_secret_key", `aws_secret_access_key = ${"wJalrXUtnFEMI/K7MDENG/bPxRfi"}CYEXAMPLEKEY`, "wJalr"],
    ["github_token", `github_pat_${"11ABCDEFG0abcdefghijkl_mnopqrstuv"}`, "11ABC"],
    ["slack_token", `xapp-${"1-A0123456789-abcdefabcdef"}`, "A0123"],
    ["google_api_key", `AIza${"SyA1234567890abcdefghijklmnopqrstuv"}`, "SyA12"],
    ["stripe_key", `sk_live_${"abcdefghijklmnop1234"}`, "abcdef"],
    ["npm_token", `npm_${"abcdefghijklmnopqrstuvwxyz0123456789"}`, "abcdef"],
    ["jwt", `eyJ${"hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dBjftJeZ4CVPmB92K27u"}`, "dBjft"],
    ["url_password", "postgres://bob:hunter2@db/x", "hunter2"],
    ["password", "DB_PASSWORD=hunter2", "hunter2"],
    ["password", "password: 'hunter2'", "hunter2"],
    ["pem_private_key", `-----BEGIN PRIVATE KEY-----\n${b64}\n${b64}\ntail12`, "Abcdef"],
    ["pem_private_key", `-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n${b64}\n`, "Abcdef"],
  ];
  for (const [type, text, secret] of cases) {
    it(`redacts ${type}: ${text.slice(0, 12)}…`, () => {
      const res = redactString(`x ${text} y`);
      assert.deepEqual(res.matchedTypes, [type]);
      assert.ok(!res.value.includes(secret), res.value);
    });
  }

  it("keeps JSON text valid when redacting a password", () => {
    const res = redactString(JSON.stringify({ password: 'hun"ter\\2', user: "bob" }).replace('\\"', ""));
    assert.deepEqual(JSON.parse(res.value), { password: "[REDACTED:password]", user: "bob" });
  });

  it("redacts object keys and password fields", () => {
    const res = redactValue({ [AWS]: 1, password: "hunter2", schema: { password: { type: "string" } } });
    assert.deepEqual(res.value, {
      "[REDACTED:aws_access_key]": 1,
      password: "[REDACTED:secret_field]",
      schema: { password: { type: "string" } },
    });
  });

  it("leaves ordinary text alone", () => {
    for (const text of ["Enter your password: it must be long", "http://localhost:3000/a", "see -----BEGIN PRIVATE KEY----- header"]) {
      assert.equal(redactString(text).value, text);
    }
  });

  it("stays fast on repeated key headers", () => {
    const started = Date.now();
    redactString("-----BEGIN PRIVATE KEY-----\nabc ".repeat(30_000));
    redactString(`-----BEGIN PRIVATE KEY-----\n${"A".repeat(1_000_000)}!`);
    assert.ok(Date.now() - started < 2_000);
  });
});

describe("proxy message handling", () => {
  it("redacts every kind of server message, stderr and the audit log", async () => {
    const { out, err, audit, messages } = await runProxy([
      call(1, "get_error"),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "resources/read", params: { uri: "x" } }),
      JSON.stringify({ jsonrpc: "2.0", id: 3, method: "prompts/get", params: { name: "x" } }),
      JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list" }),
      call(5, "get_notified"),
      call(6, "get_stderr"),
    ]);
    assert.equal(messages.length, 8);
    assert.ok(!out.includes(AWS), out);
    assert.ok(!err.includes(AWS) && !err.includes("Abcdefghij"), err);
    assert.match(err, /pem_private_key/);
    assert.match(audit[0].error ?? "", /REDACTED/);
    assert.ok(!JSON.stringify(audit).includes(AWS));
  });

  it("does not let a server request reuse a pending id to skip checks", async () => {
    const { out, audit, messages } = await runProxy([
      call(1, "get_collision"),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: { collide: true } }),
    ], { hideDeniedTools: true });
    assert.ok(!out.includes(AWS));
    assert.ok(!out.includes("delete_all"));
    assert.equal(messages.filter((m) => m.method === "ping").length, 2);
    assert.equal(audit.length, 1);
    assert.equal(audit[0].redactionCount, 1);
  });

  it("rejects batches, null, missing ids and reused ids, and logs them", async () => {
    const { messages, audit } = await runProxy([
      `[${call(1, "delete_all")}]`,
      "null",
      JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "get_x" } }),
      call(7, ["delete_all"]),
      call(8, "get_silence"),
      call(8, "get_x"),
    ]);
    assert.deepEqual(
      messages.map((m) => m.error?.code),
      [-32600, -32600, -32600, -32602, -32600],
    );
    assert.equal(audit.filter((e) => e.code === "INVALID_REQUEST").length, 5);
  });

  it("logs calls that never get a reply", async () => {
    const { audit } = await runProxy([call("a:1", "get_silence")]);
    assert.equal(audit.length, 1);
    assert.equal(audit[0].requestId, "a:1");
    assert.match(audit[0].error ?? "", /No response/);
  });

  it("survives null lines, server batches and U+2028", async () => {
    const { messages } = await runProxy([call(1, "get_odd", { text: "a\u2028b\u2029c" })]);
    assert.deepEqual(messages.map((m) => m.id), [1]);
    assert.deepEqual(messages[0].result, { text: "a\u2028b\u2029c" });
  });

  it("keeps the audit log private and skips malformed lines in the summary", async () => {
    const { auditLogPath } = await runProxy([call(1, "delete_all")]);
    if (process.platform !== "win32") assert.equal(statSync(auditLogPath).mode & 0o777, 0o600);
    writeFileSync(auditLogPath, `${readFileSync(auditLogPath, "utf8")}{broken\nnull\n`);
    const summary = summarizeAuditLog(auditLogPath);
    assert.equal(summary.denied, 1);
    assert.equal(summary.malformedLines, 2);
  });
});

describe("command line", () => {
  const cli = (args: string[], input = "") =>
    spawnSync(process.execPath, [BIN, ...args], { input, encoding: "utf8" });
  const config = join(dir, "config.json");
  writeFileSync(config, JSON.stringify({ denyTools: ["get_x"] }));

  it("accepts --config=file as well as --config file", () => {
    for (const flags of [[`--config=${config}`], ["--config", config]]) {
      const res = cli(["run", ...flags, "--", process.execPath, HOSTILE], `${call(1, "get_x")}\n`);
      assert.match(res.stdout, /TOOL_DENIED/);
    }
  });

  it("stops with an error instead of using defaults", () => {
    const badJson = join(dir, "bad.json");
    writeFileSync(badJson, "{");
    const typo = join(dir, "typo.json");
    writeFileSync(typo, JSON.stringify({ denyTool: [] }));
    for (const [flags, message] of [
      [["--config"], /config/],
      [["--config="], /needs a file path/],
      [["--config", join(dir, "missing.json")], /Cannot read config/],
      [["--config", badJson], /not valid JSON/],
      [["--config", typo], /not a known setting/],
      [["--confg", config], /confg/],
    ] as [string[], RegExp][]) {
      const res = cli(["run", ...flags, "--", process.execPath, HOSTILE]);
      assert.equal(res.status, 1);
      assert.match(res.stderr, message);
    }
  });

  it("passes --help after -- to the wrapped command", () => {
    const res = cli(["run", "--", process.execPath, "--help"]);
    assert.doesNotMatch(res.stdout, /mcp-safeproxy run/);
    assert.match(cli(["run", "--help"]).stdout, /mcp-safeproxy run/);
  });
});
