# @lexkurion/mcp-safeproxy

Zero-dependency **MCP Firewall, Secret Redactor & JSONL Audit Proxy** that sits transparently between any stdio MCP client (Claude Code, Cursor, custom agents) and any downstream MCP server.

## Why It Exists

Connecting AI agents directly to production MCP servers exposes teams to:
- Accidental destructive actions (`DROP TABLE`, `DELETE FROM`, `rm -rf`, `../` traversal)
- Leaked credentials (AWS keys, OpenAI/Anthropic keys, GitHub/Slack tokens, Bearer tokens, PEM keys) entering model context
- Runaway tool-call loops and unmonitored API costs
- Zero audit trail for security/compliance reviews

`mcp-safeproxy` wraps any existing MCP server with **one command**.

## Features

- **Read-Only Protection:** Automatically blocks mutating tool names and destructive SQL/shell/path-traversal arguments.
- **Tool Visibility Filtering:** Strips denied tools from `tools/list` so agents never even see forbidden capabilities.
- **Automatic Secret & PII Redaction:** Recursively scrubs secrets from downstream tool responses before they reach the model.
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
- `src/audit.ts` — Structured JSONL audit logger and log aggregator.
- `src/proxy.ts` — Bidirectional stdio JSON-RPC 2.0 proxy intercepting `tools/list` and `tools/call`.

## Sponsor LexKurion

If `mcp-safeproxy` helps secure your AI agent workflows, please consider sponsoring development at [github.com/sponsors/lexkurion](https://github.com/sponsors/lexkurion). For corporate tiers and priority support, reach out to `sponsors@lexkurion.com`.

## Repository & License

- GitHub: [github.com/LexKurion/mcp-safeproxy](https://github.com/LexKurion/mcp-safeproxy)
- MIT © 2026 [LexKurion](https://lexkurion.com)
