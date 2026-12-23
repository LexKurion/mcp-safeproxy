import { redactString } from "./redact.ts";
import type { ScanFinding, ScanReport } from "./types.ts";

/** Names of settings whose literal value is almost certainly a credential. */
const SECRET_NAME_RE =
  /(?:^|[_-])(?:api[_-]?key|access[_-]?key|private[_-]?key|token|secret|passw(?:or)?d|passphrase|pat|authorization)$|^(?:apikey|.*(?:ApiKey|Token|Secret|Password))$/i;

/** ${VAR}, ${env:VAR}, ${input:id}, {env:VAR}, $VAR and %VAR% are references, not values. */
const REFERENCE_RE = /\$?\{[^{}]*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%/g;

const PLACEHOLDER_RE =
  /^(?:<.*>|\[.*\]|x{3,}|\*{3,}|\.{3}|(?:your|my|example|sample|dummy|fake|test|insert|replace|change)(?:[-_ ].*|me)|todo|none|null|true|false|\d{1,6})$/i;

/** Config file names coding agents read. Paths use "/" and may sit in any folder. */
const CONFIG_FILE_RE =
  /(?:^|\/)(?:\.?mcp\.json|claude_desktop_config\.json|\.gemini\/settings\.json)$/;

export function isMcpConfigPath(path: string): boolean {
  return CONFIG_FILE_RE.test(path) && !/(?:^|\/)node_modules\//.test(path);
}

type JsonObject = Record<string, unknown>;

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Editors accept comments and trailing commas in these files. Newlines are kept. */
function stripJsonc(text: string): string {
  return text
    .replace(/^\uFEFF/, "")
    .replace(/"(?:[^"\\\n]|\\.)*"|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m) =>
      m[0] === '"' ? m : m.replace(/[^\n]/g, " "))
    .replace(/"(?:[^"\\\n]|\\.)*"|,(?=\s*[}\]])/g, (m) => (m === "," ? " " : m));
}

function findServers(root: unknown): JsonObject | undefined {
  if (!isObject(root)) return undefined;
  const nested = isObject(root.mcp) ? root.mcp.servers : undefined;
  return [root.mcpServers, root.servers, nested].find(isObject);
}

function lineOf(lines: string[], needle: string, from = 0): number {
  const index = lines.findIndex((line, i) => i >= from && line.includes(needle));
  return index === -1 ? from + 1 : index + 1;
}

/** Why this string is a hardcoded secret, or undefined when it is not. */
function secretKind(value: string, name?: string): string | undefined {
  const literal = value.replace(REFERENCE_RE, "").trim();
  const { matchedTypes } = redactString(literal);
  // "scheme://user:${PASS}@host" leaves nothing to match once the reference is gone.
  if (matchedTypes.length > 0) return matchedTypes.join(", ");
  if (name === undefined || !SECRET_NAME_RE.test(name)) return undefined;
  const bare = literal.replace(/^(?:Bearer|Basic|Token)\b\s*/i, "");
  if (bare.length < 4 || PLACEHOLDER_RE.test(bare)) return undefined;
  // A value that mixes a reference with text, such as "${USER}-suffix", is not a credential.
  return literal === value.trim() ? "literal credential" : undefined;
}

/** "--api-key", "abc" and "--api-key=abc" both name the value that follows. */
function* namedStrings(server: JsonObject): Generator<{ where: string; value: string; name?: string }> {
  for (const field of ["env", "headers"]) {
    const group = server[field];
    if (!isObject(group)) continue;
    for (const [name, value] of Object.entries(group)) {
      if (typeof value === "string") yield { where: `${field}.${name}`, value, name };
    }
  }
  for (const field of ["url", "serverUrl", "httpUrl", "command"]) {
    const value = server[field];
    if (typeof value === "string") yield { where: field, value };
  }
  if (!Array.isArray(server.args)) return;
  let flag: string | undefined;
  for (const [i, value] of server.args.entries()) {
    if (typeof value !== "string") continue;
    const inline = /^--?([\w-]+)=([\s\S]+)$/.exec(value);
    if (inline) {
      // Checked as a whole too: "--dsn=postgres://user:pass@host" has no telling name.
      const named = secretKind(inline[2], inline[1]) !== undefined;
      yield named
        ? { where: `args[${i}]`, value: inline[2], name: inline[1] }
        : { where: `args[${i}]`, value };
      flag = undefined;
      continue;
    }
    const isFlag = /^--?[A-Za-z][\w-]*$/.test(value);
    yield { where: `args[${i}]`, value, name: isFlag ? undefined : flag };
    flag = isFlag ? value.replace(/^-+/, "") : undefined;
  }
}

function runsThroughProxy(server: JsonObject): boolean {
  const args = Array.isArray(server.args) ? server.args : [];
  return [server.command, ...args].some(
    (part) => typeof part === "string" && /(?:^|[\s/\\])mcp-safeproxy(?:$|[\s@.])/.test(part),
  );
}

/**
 * Check one MCP client config (the text, no file access). Findings never contain the secret.
 */
export function scanMcpConfig(text: string, file: string): ScanReport {
  const report: ScanReport = { file, servers: 0, findings: [] };
  const add = (finding: Omit<ScanFinding, "file">): void => {
    report.findings.push({ file, ...finding });
  };

  let root: unknown;
  try {
    root = JSON.parse(stripJsonc(text));
  } catch {
    // The parser's own message can quote the file, and so a secret.
    add({ rule: "invalid-config", severity: "error", line: 1, message: "The file is not valid JSON, so it was not checked." });
    return report;
  }

  const servers = findServers(root);
  if (!servers) return report;

  const lines = text.split("\n");
  for (const [name, server] of Object.entries(servers)) {
    if (!isObject(server)) continue;
    report.servers += 1;
    const start = lineOf(lines, JSON.stringify(name));

    for (const entry of namedStrings(server)) {
      const kind = secretKind(entry.value, entry.name);
      if (kind === undefined) continue;
      add({
        rule: "hardcoded-secret",
        severity: "error",
        line: lineOf(lines, JSON.stringify(entry.value).slice(1, -1), start - 1),
        server: name,
        message: `Server "${name}" has a secret written in ${entry.where} (${kind}). Read it from an environment variable and replace the exposed one.`,
      });
    }

    // The proxy speaks stdio, so servers reached by URL cannot run through it.
    if (typeof server.command === "string" && !runsThroughProxy(server)) {
      add({
        rule: "unprotected-server",
        severity: "warning",
        line: start,
        server: name,
        message: `Server "${name}" does not run through mcp-safeproxy, so its tool calls are not limited or logged.`,
      });
    }
  }
  return report;
}
