#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { summarizeAuditLog } from "../src/audit.ts";
import { validateConfig } from "../src/config.ts";
import { McpSafeProxy } from "../src/proxy.ts";
import type { SafeProxyConfig } from "../src/types.ts";

const STARTER_CONFIG: SafeProxyConfig = {
  mode: "enforce",
  readOnly: true,
  hideDeniedTools: true,
  denyTools: ["*_delete", "*_exec"],
  globalRateLimit: { maxCalls: 60, windowMs: 60_000 },
  budget: { maxSessionCalls: 500, maxEstimatedCostUsd: 5, defaultToolCostUsd: 0.01 },
  redaction: { enabled: true, redactPii: false },
  auditLogPath: "./mcp-safeproxy-audit.jsonl",
};

function printHelp(): void {
  console.log(`mcp-safeproxy — MCP Firewall, Secret Redactor & Audit Proxy (LexKurion)

Usage:
  mcp-safeproxy init [--out mcp-safeproxy.json]
  mcp-safeproxy run [--config mcp-safeproxy.json] [--audit-log path.jsonl] -- <command> [args...]
  mcp-safeproxy audit-summary <logfile.jsonl> [--json]
  mcp-safeproxy --help
`);
}

const DEFAULT_CONFIG: SafeProxyConfig = {
  mode: "enforce",
  readOnly: true,
  hideDeniedTools: true,
  redaction: { enabled: true },
};

function loadConfig(path: string): SafeProxyConfig {
  if (!path) throw new Error("--config needs a file path");
  let raw: string;
  try {
    raw = readFileSync(resolve(path), "utf8");
  } catch (err) {
    throw new Error(`Cannot read config file ${path}: ${(err as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Config file ${path} is not valid JSON: ${(err as Error).message}`);
  }
  return validateConfig(parsed);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const sepIdx = argv.indexOf("--");
  // Anything after "--" belongs to the wrapped command.
  const ownArgs = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  if (argv.length === 0 || ownArgs.includes("--help") || ownArgs.includes("-h")) {
    printHelp();
    return;
  }

  const command = argv[0];

  if (command === "init") {
    const { values } = parseArgs({
      args: argv.slice(1),
      options: { out: { type: "string" }, force: { type: "boolean" } },
    });
    const outPath = resolve(values.out ?? "mcp-safeproxy.json");
    if (existsSync(outPath) && !values.force) {
      console.error(`File already exists: ${outPath} (use --force to overwrite)`);
      process.exitCode = 1;
      return;
    }
    writeFileSync(outPath, `${JSON.stringify(STARTER_CONFIG, null, 2)}\n`, "utf8");
    console.log(`Created starter config at ${outPath}`);
    return;
  }

  if (command === "audit-summary") {
    const { values, positionals } = parseArgs({
      args: argv.slice(1),
      options: { json: { type: "boolean" } },
      allowPositionals: true,
    });
    const logPath = positionals[0];
    if (!logPath) {
      console.error("Usage: mcp-safeproxy audit-summary <logfile.jsonl> [--json]");
      process.exitCode = 1;
      return;
    }
    const summary = summarizeAuditLog(resolve(logPath));
    if (values.json) {
      console.log(JSON.stringify(summary, null, 2));
      return;
    }
    console.log(`MCP SafeProxy Audit Summary (${logPath})`);
    console.log(`  Total entries : ${summary.totalEntries}`);
    console.log(`  Allowed       : ${summary.allowed}`);
    console.log(`  Denied        : ${summary.denied}`);
    console.log(`  Would deny    : ${summary.wouldDeny}`);
    console.log(`  Redactions    : ${summary.totalRedactions}`);
    console.log(`  Est. cost USD : $${summary.totalEstimatedCostUsd.toFixed(4)}`);
    if (summary.malformedLines > 0) {
      console.log(`  Unreadable    : ${summary.malformedLines} lines skipped`);
    }
    if (summary.topTools.length > 0) {
      console.log("  Top tools:");
      for (const t of summary.topTools.slice(0, 10)) {
        console.log(`    - ${t.tool}: ${t.calls} calls (${t.denied} blocked)`);
      }
    }
    return;
  }

  if (command === "run") {
    if (sepIdx === -1 || sepIdx + 1 >= argv.length) {
      console.error("Usage: mcp-safeproxy run [--config mcp-safeproxy.json] [--audit-log path] -- <cmd> [args...]");
      process.exitCode = 1;
      return;
    }
    const { values } = parseArgs({
      args: ownArgs.slice(1),
      options: { config: { type: "string" }, "audit-log": { type: "string" } },
    });
    if (values["audit-log"] === "") throw new Error("--audit-log needs a file path");
    const childCmd = argv[sepIdx + 1];
    const childArgs = argv.slice(sepIdx + 2);

    const auditLogPath = values["audit-log"];
    const config = values.config === undefined ? DEFAULT_CONFIG : loadConfig(values.config);

    const proxy = new McpSafeProxy(config, auditLogPath);
    const onSignal = (): void => proxy.stop();
    process.on("SIGINT", onSignal);
    process.on("SIGTERM", onSignal);

    const exitCode = await proxy.start({
      command: childCmd,
      args: childArgs,
      config,
      auditLogPath,
    });
    process.exitCode = exitCode;
    return;
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exitCode = 1;
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
