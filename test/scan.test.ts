import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, describe, it } from "node:test";
import { isMcpConfigPath, scanMcpConfig } from "../src/scan.ts";

const GH = `ghp_${"a1B2".repeat(9)}`;
const wrapped = { command: "npx", args: ["-y", "@lexkurion/mcp-safeproxy", "run", "--", "node", "s.js"] };
const scan = (server: object) => scanMcpConfig(JSON.stringify({ mcpServers: { s: server } }, null, 2), ".mcp.json");
const secrets = (server: object) => scan({ ...wrapped, ...server }).findings.map((f) => f.rule);

describe("scanMcpConfig", () => {
  it("finds secrets in env, headers, urls and args without printing them", () => {
    const cases: object[] = [
      { env: { GITHUB_TOKEN: GH } },
      { env: { ANYTHING: GH } },
      { env: { API_KEY: "3f9c2a77b1" } },
      { env: { DB_PASSWORD: "hunter22" } },
      { env: { openaiApiKey: "abcd1234efgh" } },
      { headers: { Authorization: "Bearer abcdefgh1234" } },
      { url: "postgres://admin:hunter22@db.internal/app" },
      { args: ["mcp-safeproxy", "--api-key", "3f9c2a77b1"] },
      { args: ["mcp-safeproxy", "--api-key=3f9c2a77b1"] },
      { args: ["mcp-safeproxy", "--dsn=postgres://admin:hunter22@db/app"] },
    ];
    for (const c of cases) {
      const report = scan({ ...wrapped, ...c });
      assert.deepEqual(report.findings.map((f) => f.rule), ["hardcoded-secret"], JSON.stringify(c));
      assert.doesNotMatch(JSON.stringify(report), /hunter22|3f9c2a77b1|ghp_|abcdefgh1234|abcd1234/);
    }
  });

  it("accepts references, placeholders and ordinary settings", () => {
    const cases: object[] = [
      { env: { GITHUB_TOKEN: "${GITHUB_TOKEN}", A_TOKEN: "${env:A}", B_TOKEN: "$B", C_TOKEN: "{env:C}", D_TOKEN: "%D%" } },
      { env: { API_KEY: "<your-key>", X_API_KEY: "your-api-key", Y_TOKEN: "", MAX_TOKENS: "4096", TOKEN: "changeme" } },
      { headers: { Authorization: "Bearer ${input:token}" } },
      { url: "postgres://admin:${DB_PASS}@db.internal/app" },
      { args: ["mcp-safeproxy", "--token", "$TOKEN", "--verbose", "--root", "/srv/data"] },
    ];
    for (const c of cases) assert.deepEqual(secrets(c), [], JSON.stringify(c));
  });

  it("warns about stdio servers outside the proxy, not about remote ones", () => {
    assert.deepEqual(scan({ command: "node", args: ["s.js"] }).findings.map((f) => [f.rule, f.severity]), [["unprotected-server", "warning"]]);
    assert.deepEqual(scan({ command: "node", args: ["my-mcp-safeproxy-notes.js"] }).findings.length, 1);
    assert.deepEqual(scan({ url: "https://mcp.example.com" }).findings, []);
    assert.deepEqual(scan({ command: "/usr/local/bin/mcp-safeproxy", args: ["run"] }).findings, []);
  });

  it("reads comments, trailing commas and the VS Code shape, with the right line", () => {
    const text = `\uFEFF{\n  // servers "here"\n  "servers": {\n    "gh": {\n      "url": "https://x.dev/mcp", /* a\n      b */\n      "headers": { "X-Api-Key": "3f9c2a77b1", },\n    },\n  },\n}`;
    const report = scanMcpConfig(text, ".vscode/mcp.json");
    assert.equal(report.servers, 1);
    assert.deepEqual(report.findings.map((f) => [f.rule, f.line]), [["hardcoded-secret", 7]]);
  });

  it("reports a broken file without quoting it", () => {
    const report = scanMcpConfig(`{"mcpServers": ${GH}`, ".mcp.json");
    assert.equal(report.findings[0].rule, "invalid-config");
    assert.doesNotMatch(JSON.stringify(report), /ghp_/);
  });

  it("knows the config file names", () => {
    for (const p of [".mcp.json", ".cursor/mcp.json", "apps/a/.vscode/mcp.json", ".gemini/settings.json", "claude_desktop_config.json"]) assert.ok(isMcpConfigPath(p), p);
    for (const p of ["settings.json", "xmcp.json", "node_modules/a/.mcp.json", ".vscode/settings.json"]) assert.ok(!isMcpConfigPath(p), p);
  });
});

describe("mcp-safeproxy scan", () => {
  const dir = mkdtempSync(join(tmpdir(), "safeproxy-scan-"));
  after(() => rmSync(dir, { recursive: true, force: true }));
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [resolve("bin/mcp-safeproxy.ts"), "scan", ...args], { cwd: dir, encoding: "utf8" });

  it("says when there was nothing to check", () => {
    const r = run();
    assert.equal(r.status, 0);
    assert.match(r.stdout, /nothing was checked/);
  });

  it("finds files itself, fails on secrets, and fails on unprotected servers only when asked", () => {
    mkdirSync(join(dir, "app/.cursor"), { recursive: true });
    const file = join(dir, "app/.cursor/mcp.json");
    writeFileSync(file, JSON.stringify({ mcpServers: { a: { command: "node" } } }));
    assert.equal(run().status, 0);
    assert.equal(run("--require-proxy").status, 1);
    writeFileSync(file, JSON.stringify({ mcpServers: { "a\n::error::x": { ...wrapped, env: { T: GH } } } }));
    const r = run("--format", "github");
    assert.equal(r.status, 1);
    assert.match(r.stdout, /^::error file=app\/\.cursor\/mcp\.json,line=1,title=hardcoded-secret::/);
    assert.equal(r.stdout.split("\n").filter((l) => l.startsWith("::")).length, 1);
    assert.doesNotMatch(r.stdout, /ghp_/);
  });

  it("fails clearly on a missing file, a file without servers and a bad format", () => {
    writeFileSync(join(dir, "other.json"), "{}");
    assert.equal(run("nope.json").status, 1);
    assert.match(run("other.json").stderr, /no MCP servers/);
    assert.equal(run("--format", "xml").status, 1);
  });
});
