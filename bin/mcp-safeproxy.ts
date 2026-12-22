#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { summarizeAuditLog } from "../src/audit.ts";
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

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    printHelp();
    return;
  }

  const command = argv[0];

  if (command === "init") {
    const outPath = resolve(getFlag(argv, "--out") ?? "mcp-safeproxy.json");
    if (existsSync(outPath) && !argv.includes("--force")) {
      console.error(`File already exists: ${outPath} (use --force to overwrite)`);
      process.exitCode = 1;
      return;
    }
    writeFileSync(outPath, `${JSON.stringify(STARTER_CONFIG, null, 2)}\n`, "utf8");
    console.log(`Created starter config at ${outPath}`);
    return;
  }

  if (command === "audit-summary") {
    const logPath = argv[1];
    if (!logPath) {
      console.error("Usage: mcp-safeproxy audit-summary <logfile.jsonl> [--json]");
      process.exitCode = 1;
      return;
    }
    const summary = summarizeAuditLog(resolve(logPath));
    if (argv.includes("--json")) {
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
    if (summary.topTools.length > 0) {
      console.log("  Top tools:");
      for (const t of summary.topTools.slice(0, 10)) {
        console.log(`    - ${t.tool}: ${t.calls} calls (${t.denied} blocked)`);
      }
    }
    return;
  }

  if (command === "run") {
    const sepIdx = argv.indexOf("--");
    if (sepIdx === -1 || sepIdx + 1 >= argv.length) {
      console.error("Usage: mcp-safeproxy run [--config mcp-safeproxy.json] [--audit-log path] -- <cmd> [args...]");
      process.exitCode = 1;
      return;
    }
    const optionArgs = argv.slice(1, sepIdx);
    const childCmd = argv[sepIdx + 1];
    const childArgs = argv.slice(sepIdx + 2);

    const configPath = getFlag(optionArgs, "--config");
    const auditLogPath = getFlag(optionArgs, "--audit-log");
    const config: SafeProxyConfig = configPath
      ? (JSON.parse(readFileSync(resolve(configPath), "utf8")) as SafeProxyConfig)
      : { mode: "enforce", readOnly: true, hideDeniedTools: true, redaction: { enabled: true } };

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
