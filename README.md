<p align="center">
  <img src="https://raw.githubusercontent.com/LexKurion/.github/main/assets/icons/mcp-safeproxy.svg" width="76" height="76" alt="mcp-safeproxy icon" />
</p>

<h1 align="center">mcp-safeproxy</h1>

<p align="center">Zero-dependency MCP firewall, read-only policy engine, secret redactor & JSONL audit proxy.</p>

<p align="center">
  <a href="https://github.com/LexKurion/mcp-safeproxy/actions/workflows/ci.yml"><img src="https://github.com/LexKurion/mcp-safeproxy/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://www.npmjs.com/package/@lexkurion/mcp-safeproxy"><img src="https://img.shields.io/npm/v/@lexkurion/mcp-safeproxy?style=flat-square&color=0ea5e9" alt="npm" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Node-%3E%3D22.18-1d4ed8?style=flat-square&logo=node.js&logoColor=white" alt="Node >=22.18" />
  <img src="https://img.shields.io/badge/Dependencies-0%20runtime-0f172a?style=flat-square" alt="Zero Dependencies" />
  <a href="https://github.com/sponsors/lexkurion"><img src="https://img.shields.io/badge/Sponsor-LexKurion-ea4aaa?style=flat-square&logo=githubsponsors&logoColor=white" alt="Sponsor LexKurion" /></a>
</p>

---

<p align="center">
  <img src="./assets/demo.svg" width="820" alt="mcp-safeproxy firewall and secret redactor demo" />
</p>

Zero-dependency **MCP Firewall, Secret Redactor & JSONL Audit Proxy** that sits between any stdio MCP client (Claude Code, Cursor, custom agents) and any downstream MCP server.

## Why It Exists

Connecting AI agents directly to production MCP servers exposes teams to:
- Accidental destructive actions (`DROP TABLE`, `DELETE FROM`, `rm -rf`, `../` traversal)
- Leaked credentials (cloud keys, API tokens, passwords, private keys) entering model context
- Runaway tool-call loops and unmonitored API costs
- Zero audit trail for security/compliance reviews

`mcp-safeproxy` wraps any existing MCP server with **one command**.

> **A safety net, not a guarantee.** The checks look for known patterns in tool names and arguments, so an unusual command can get through and harmless text can be blocked. Do not rely on `readOnly` alone. For real protection, list the tools you trust in `allowTools` and give the MCP server credentials that can only read.

## Features

- **Read-Only Protection:** Blocks tool names that look mutating (`delete_file`, `writeFile`, `sendEmail`) and arguments that match known destructive SQL, shell, path-traversal and sensitive-file patterns.
- **Tool Visibility Filtering:** With `hideDeniedTools`, removes denied tools from `tools/list` so agents do not see them. This also applies in `audit` mode.
- **Automatic Secret & PII Redaction:** Replaces [known secret formats](#what-gets-redacted) in every server message (results, errors, notifications), in server stderr and in the audit log.
- **Allow/Deny Glob Policies & Arg Rules:** Fine-grained control per tool name and argument regex.
- **Rate Limits & Session Budgets:** Sliding-window global/per-tool rate caps and max call/cost budgets.
- **Enforce or Audit Mode:** Dry-run policies in `audit` mode (`would_deny`) before flipping to `enforce`.
- **JSONL Audit Logs & Summaries:** Structured logs ready for SIEM ingestion or quick CLI summaries.
- **Zero Dependencies:** Pure native TypeScript on Node.js `>=22.18.0`.

## Quickstart

Requires **Node.js >=22.18.0**.

### Via npm / npx

```bash
# Install globally or run directly with npx
npm install -D @lexkurion/mcp-safeproxy

# 1. Create a starter policy file
npx @lexkurion/mcp-safeproxy init --out mcp-safeproxy.json

# 2. Wrap any MCP server transparently
npx @lexkurion/mcp-safeproxy run --config mcp-safeproxy.json --audit-log audit.jsonl -- node your-mcp-server.js

# 3. Inspect the audit summary
npx @lexkurion/mcp-safeproxy audit-summary audit.jsonl
```

### From source

```bash
node ./bin/mcp-safeproxy.ts init --out mcp-safeproxy.json
node ./bin/mcp-safeproxy.ts run --config mcp-safeproxy.json --audit-log audit.jsonl -- node your-mcp-server.js
node ./bin/mcp-safeproxy.ts audit-summary audit.jsonl
```

## Scan MCP Configs

`scan` reads the MCP config files in a project (`.mcp.json`, `mcp.json` in `.cursor/` or `.vscode/`, `.gemini/settings.json`, `claude_desktop_config.json`) and reports:

- **Errors:** passwords, tokens and keys written in the file instead of read from an environment variable. The secret itself is never printed.
- **Warnings:** servers started without `mcp-safeproxy`. Add `--require-proxy` to make these errors.

```bash
npx @lexkurion/mcp-safeproxy scan
npx @lexkurion/mcp-safeproxy scan .cursor/mcp.json --require-proxy
```

It exits with code 1 when there is an error. It finds known key formats and values in fields with telling names (`API_KEY`, `Authorization`, `--token`), so a secret in an unusual format under an ordinary name can be missed.

### GitHub Action

```yaml
name: MCP config
on: [pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 24
      - uses: LexKurion/mcp-safeproxy@v0.1.2
```

Inputs: `files` (one per line; empty finds them), `require-proxy` (`"true"` or `"false"`) and `format` (`github`, `text` or `json`).

## Policy Config Example (`mcp-safeproxy.json`)

```json
{
  "mode": "enforce",
  "readOnly": true,
  "hideDeniedTools": true,
  "denyTools": ["*_delete", "*_exec"],
  "globalRateLimit": { "maxCalls": 60, "windowMs": 60000 },
  "budget": { "maxSessionCalls": 500, "maxEstimatedCostUsd": 5, "defaultToolCostUsd": 0.01 },
  "redaction": { "enabled": true, "redactPii": false },
  "auditLogPath": "./mcp-safeproxy-audit.jsonl"
}
```

The config is checked at startup: an unknown setting, a wrong value or an unreadable file stops the proxy with an error. If `mode` is missing, it is `enforce`.

To allow only tools you name, use `allowTools`:

```json
{
  "mode": "enforce",
  "readOnly": true,
  "allowTools": ["get_*", "list_*", "query_sql"]
}
```

## What Gets Redacted

- AWS access keys, and AWS secret keys next to their name
- OpenAI and Anthropic keys, Google API keys, Stripe secret and restricted keys
- GitHub, Slack and npm tokens, JWTs and `Bearer` tokens
- PEM private keys, including cut-off ones
- Passwords in URLs, in `password=...` text, and in fields named `password`, `passwd`, `passphrase` or `secret_access_key`
- With `redactPii`: email addresses and US social security numbers

Secrets in other formats pass through. Add your own with `redaction.customPatterns`.

## Protocol Limits

JSON-RPC batches from the client are rejected, as are tool calls without an ID or with an ID that is still in use. The audit log is created readable only by its owner; an existing file keeps its permissions.

## Programmatic Usage

```ts
import { PolicyEngine, redactValue } from "@lexkurion/mcp-safeproxy";

const engine = new PolicyEngine({ mode: "enforce", readOnly: true });
const decision = engine.evaluateToolCall("query_sql", { sql: "DROP TABLE users" });
// { allowed: false, code: "DESTRUCTIVE_SQL", ... }

const clean = redactValue({ text: "key=AKIAIOSFODNN7EXAMPLE" });
// { value: { text: "key=[REDACTED:aws_access_key]" }, redactionCount: 1, ... }
```

## Testing

```bash
node --test
```

## Architecture

- `src/policy.ts` — Allow/deny globs, read-only guards, arg regex rules, rate limiter & session budget engine.
- `src/redact.ts` — Recursive secret/PII redaction engine with custom regex support.
- `src/config.ts` — Config validation.
- `src/audit.ts` — Structured JSONL audit logger and log aggregator.
- `src/proxy.ts` — Bidirectional stdio JSON-RPC 2.0 proxy that checks tool calls and redacts server messages.

## Sponsor LexKurion

If `mcp-safeproxy` helps secure your AI agent workflows, please consider sponsoring development at [github.com/sponsors/lexkurion](https://github.com/sponsors/lexkurion). For corporate tiers and priority support, reach out to `sponsors@lexkurion.com`.

## Repository & License

- GitHub: [github.com/LexKurion/mcp-safeproxy](https://github.com/LexKurion/mcp-safeproxy)
- MIT © 2026 [LexKurion](https://lexkurion.com)

---

## Glama MCP Server Listing

Try and inspect **mcp-safeproxy** on **[Glama](https://glama.ai/mcp/servers/LexKurion/mcp-safeproxy)** — browse its policy engine and quality score, or inspect it online using [MCP Inspector](https://glama.ai/mcp/inspector).

[![LexKurion/mcp-safeproxy MCP server](https://glama.ai/mcp/servers/LexKurion/mcp-safeproxy/badges/score.svg)](https://glama.ai/mcp/servers/LexKurion/mcp-safeproxy)

---

## Part of the LexKurion Open-Source Suite

Built by **[LexKurion Technology](https://lexkurion.com)** — zero-dependency, MIT-licensed production infrastructure.

- Browse all 18 tools: **[github.com/LexKurion](https://github.com/LexKurion)** · **[lexkurion.com/open-source.html](https://lexkurion.com/open-source.html)**
- Live zero-server workbench: **[lexkurion.com/lab.html](https://lexkurion.com/lab.html)**
- Back ongoing maintenance: **[GitHub Sponsors](https://github.com/sponsors/lexkurion)**
