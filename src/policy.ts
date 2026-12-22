import { validateConfig } from "./config.ts";
import type {
  PolicyDecision,
  RateLimitConfig,
  SafeProxyConfig,
} from "./types.ts";

/** Verbs that mark a tool as mutating wherever they appear in its name. */
const MUTATING_VERB_RE =
  /(?:^|_)(write|edit|update|delete|remove|drop|truncate|create|insert|put|patch|exec|execute|run_command|shell|bash|commit|push|deploy|destroy|kill|modify|append|move|rename|send|merge|upload|save|stop|terminate|replace|overwrite|upsert|publish|purge|erase|wipe|revoke|grant|alter|restart|reset)(?:$|_)/;

/** Words that are often nouns ("get_post"): ignored when a read verb comes first. */
const AMBIGUOUS_VERB_RE = /(?:^|_)(set|post|add|start|terminal|python)(?:$|_)/;
const READ_VERB_RE = /(?:^|_)(get|list|read|search|find|fetch|query|show|describe|view|count)_/;

function isMutatingToolName(toolName: string): boolean {
  // deleteFile, DropTable, HTTPDelete, query2delete, "delete file" -> snake_case
  const name = toolName
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1_$2")
    .replace(/([0-9])([A-Za-z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .toLowerCase();
  if (MUTATING_VERB_RE.test(name)) return true;
  const ambiguous = AMBIGUOUS_VERB_RE.exec(name);
  return ambiguous !== null && !READ_VERB_RE.test(name.slice(0, ambiguous.index + 1));
}

const SQL_NAME = String.raw`(?:"[^"]{1,128}"|\x60[^\x60]{1,128}\x60|\[[^\]]{1,128}\]|[\w$]+)`;

const DESTRUCTIVE_ARG_PATTERNS: readonly { code: string; reason: string; regex: RegExp }[] = [
  {
    code: "DESTRUCTIVE_SQL",
    reason: "Blocked destructive SQL statement (DROP/TRUNCATE)",
    regex:
      /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|MATERIALIZED|USER|ROLE|FUNCTION|PROCEDURE|TRIGGER|SEQUENCE|TYPE|EXTENSION|POLICY|COLUMN|CONSTRAINT)|TRUNCATE\s+TABLE)\b|(?:^|;)\s*TRUNCATE\s+["\x60[\w]/i,
  },
  {
    code: "DESTRUCTIVE_SQL",
    reason: "Blocked DELETE FROM statement in read-only mode",
    regex: /\bDELETE\s+FROM\b|(?:^|;)\s*DELETE\s+[\w."\x60]+\s+FROM\b/i,
  },
  {
    code: "DESTRUCTIVE_SQL",
    reason: "Blocked ALTER/INSERT/UPDATE statement in read-only mode",
    regex: new RegExp(
      [
        String.raw`\bALTER\s+(?:TABLE|USER|ROLE|DATABASE|SCHEMA|INDEX|VIEW|FUNCTION|SEQUENCE|TYPE|POLICY|SYSTEM)\b`,
        String.raw`\b(?:INSERT|REPLACE|MERGE)\s+(?:\w+\s+){0,2}INTO\b`,
        String.raw`\bUPDATE\s+(?:ONLY\s+)?${SQL_NAME}(?:\s*\.\s*${SQL_NAME}){0,3}(?:\s+(?:AS\s+)?${SQL_NAME})?\s+SET\b`,
        String.raw`(?:^|;)\s*UPDATE\s[^;]{1,300}?\sSET\s`,
        String.raw`(?:^|;)\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:\w+\s+)?(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|USER|ROLE|FUNCTION|PROCEDURE|TRIGGER)\b`,
      ].join("|"),
      "i",
    ),
  },
  {
    code: "DESTRUCTIVE_SQL",
    reason: "Blocked GRANT/REVOKE statement in read-only mode",
    regex:
      /\b(?:GRANT|REVOKE)\s+(?:ALL|SELECT|INSERT|UPDATE|DELETE|USAGE|EXECUTE|CREATE|CONNECT)\b|(?:^|;)\s*(?:GRANT|REVOKE)\s+["\x60\w]+\s+(?:TO|FROM)\s/i,
  },
  {
    code: "DESTRUCTIVE_SHELL",
    reason: "Blocked destructive shell command (rm -rf)",
    regex:
      /(?<![\w-])rm(?:\s+[^\s;|&]+){0,20}?\s+(?:-[a-z]*[rf][a-z]*|--recursive|--force)(?![\w-])/i,
  },
  {
    code: "DESTRUCTIVE_SHELL",
    reason: "Blocked destructive shell command (find -delete)",
    regex: /\bfind\s[^;|]{0,500}?-(?:delete\b|exec(?:dir)?\s+rm\b)/i,
  },
  {
    code: "PATH_TRAVERSAL",
    reason: "Blocked directory traversal sequence (../)",
    regex:
      /(?:^|[\s"'\\/:=])\.\.(?:[/\\]|%(?:25)*(?:2f|5c))|[/\\]\.\.(?=$|[\s"'])|^\.\.$|(?:%(?:25)*2e\.|\.%(?:25)*2e|%(?:25)*2e%(?:25)*2e)(?:$|[/\\]|%(?:25)*(?:2f|5c))/i,
  },
  {
    code: "SENSITIVE_PATH",
    reason: "Blocked access to a credentials path",
    regex: /\/etc\/(?:passwd|shadow|sudoers)\b|(?:^|[\s"'~/\\])\.(?:ssh(?:[/\\]|$)|aws[/\\]credentials)/i,
  },
];

export function matchGlob(pattern: string, value: string): boolean {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "is").test(value);
}

/**
 * Texts to match argument patterns against: every raw string (JSON escaping would
 * hide newlines, tabs and quotes from the patterns), all values joined so that split
 * commands like ["rm", "-rf"] are seen, and the JSON form for structural patterns.
 */
function argTexts(args: unknown): string[] {
  if (args === undefined || args === null) return [""];
  if (typeof args === "string") return [args];
  const values: string[] = [];
  const keys: string[] = [];
  const visit = (node: unknown): void => {
    if (Array.isArray(node)) {
      node.forEach(visit);
    } else if (node !== null && typeof node === "object") {
      for (const [key, value] of Object.entries(node)) {
        keys.push(key);
        visit(value);
      }
    } else if (node !== null && node !== undefined) {
      values.push(String(node));
    }
  };
  visit(args);
  return [...values, ...keys, values.join(" "), JSON.stringify(args) ?? ""];
}

function stripBlockComments(sql: string): string {
  let out = "";
  let pos = 0;
  for (;;) {
    const start = sql.indexOf("/*", pos);
    const end = start === -1 ? -1 : sql.indexOf("*/", start + 2);
    if (end === -1) return out + sql.slice(pos);
    out += `${sql.slice(pos, start)} `;
    pos = end + 2;
  }
}

/** Adds copies without SQL comments, so DROP/**\/TABLE reads as DROP TABLE. */
function withoutSqlComments(texts: string[]): string[] {
  const out = new Set(texts);
  for (const text of texts) {
    const stripped = stripBlockComments(text);
    out.add(stripped);
    out.add(stripped.replace(/--[^\n]*/g, " "));
  }
  return [...out];
}

export class PolicyEngine {
  private readonly config: SafeProxyConfig;
  private readonly globalCallTimestamps: number[] = [];
  private readonly toolCallTimestamps = new Map<string, number[]>();
  private sessionCalls = 0;
  private sessionCostUsd = 0;

  constructor(config: SafeProxyConfig) {
    this.config = validateConfig(config);
  }

  reset(): void {
    this.globalCallTimestamps.length = 0;
    this.toolCallTimestamps.clear();
    this.sessionCalls = 0;
    this.sessionCostUsd = 0;
  }

  getEstimatedCost(toolName: string): number {
    const budget = this.config.budget;
    if (!budget) return 0;
    if (budget.toolCostsUsd) {
      if (Object.hasOwn(budget.toolCostsUsd, toolName)) {
        return budget.toolCostsUsd[toolName];
      }
      for (const [pattern, cost] of Object.entries(budget.toolCostsUsd)) {
        if (matchGlob(pattern, toolName)) return cost;
      }
    }
    return budget.defaultToolCostUsd ?? 0;
  }

  isToolVisible(toolName: string): boolean {
    const denyTools = this.config.denyTools ?? [];
    if (denyTools.some((pattern) => matchGlob(pattern, toolName))) {
      return false;
    }

    const allowTools = this.config.allowTools;
    if (allowTools && allowTools.length > 0) {
      if (!allowTools.some((pattern) => matchGlob(pattern, toolName))) {
        return false;
      }
    }

    if (this.config.readOnly && isMutatingToolName(toolName)) {
      return false;
    }

    for (const rule of this.config.rules ?? []) {
      if (matchGlob(rule.tool, toolName)) {
        if (rule.action === "deny" && !rule.denyArgPatterns?.length) {
          return false;
        }
        return true;
      }
    }

    return true;
  }

  private checkRateLimit(
    bucket: number[],
    limit: RateLimitConfig,
    now: number,
  ): boolean {
    const cutoff = now - limit.windowMs;
    while (bucket.length > 0 && bucket[0] <= cutoff) {
      bucket.shift();
    }
    return bucket.length < limit.maxCalls;
  }

  private resolveToolRateLimit(toolName: string): RateLimitConfig | undefined {
    const map = this.config.toolRateLimits;
    if (!map) return undefined;
    if (Object.hasOwn(map, toolName)) return map[toolName];
    for (const [pattern, limit] of Object.entries(map)) {
      if (matchGlob(pattern, toolName)) return limit;
    }
    return undefined;
  }

  evaluateToolCall(
    toolName: string,
    args: unknown,
    now: number = Date.now(),
  ): PolicyDecision {
    const estimatedCostUsd = this.getEstimatedCost(toolName);
    const texts = argTexts(args);

    // 1. Explicit denyTools list
    for (const pattern of this.config.denyTools ?? []) {
      if (matchGlob(pattern, toolName)) {
        return {
          allowed: false,
          code: "TOOL_DENIED",
          reason: `Tool "${toolName}" matched denyTools pattern "${pattern}"`,
          matchedRule: `denyTools:${pattern}`,
          estimatedCostUsd,
        };
      }
    }

    // 2. Explicit allowTools allowlist
    if (this.config.allowTools && this.config.allowTools.length > 0) {
      const allowed = this.config.allowTools.some((pattern) =>
        matchGlob(pattern, toolName),
      );
      if (!allowed) {
        return {
          allowed: false,
          code: "TOOL_NOT_ALLOWED",
          reason: `Tool "${toolName}" is not in allowTools list`,
          matchedRule: "allowTools",
          estimatedCostUsd,
        };
      }
    }

    // 3. Read-only protection (tool name + destructive args)
    if (this.config.readOnly) {
      if (isMutatingToolName(toolName)) {
        return {
          allowed: false,
          code: "READ_ONLY_VIOLATION",
          reason: `Tool "${toolName}" blocked by readOnly mode`,
          matchedRule: "readOnly:toolName",
          estimatedCostUsd,
        };
      }
      const readOnlyTexts = withoutSqlComments(texts);
      for (const check of DESTRUCTIVE_ARG_PATTERNS) {
        if (readOnlyTexts.some((text) => check.regex.test(text))) {
          return {
            allowed: false,
            code: check.code,
            reason: check.reason,
            matchedRule: `readOnly:${check.code}`,
            estimatedCostUsd,
          };
        }
      }
    }

    // 4. Custom policy rules (first match wins)
    for (const rule of this.config.rules ?? []) {
      if (!matchGlob(rule.tool, toolName)) continue;

      if (rule.denyArgPatterns && rule.denyArgPatterns.length > 0) {
        for (const pat of rule.denyArgPatterns) {
          const regex = new RegExp(pat, "i");
          if (texts.some((text) => regex.test(text))) {
            return {
              allowed: false,
              code: "RULE_ARG_DENIED",
              reason:
                rule.reason ??
                `Arguments for "${toolName}" matched blocked pattern "${pat}"`,
              matchedRule: rule.name ?? rule.tool,
              estimatedCostUsd,
            };
          }
        }
      }

      if (rule.action === "deny" && !rule.denyArgPatterns?.length) {
        return {
          allowed: false,
          code: "RULE_DENIED",
          reason: rule.reason ?? `Tool "${toolName}" denied by policy rule`,
          matchedRule: rule.name ?? rule.tool,
          estimatedCostUsd,
        };
      }

      if (rule.action === "allow") {
        break;
      }
    }

    // 5. Rate limiting (global & per-tool sliding window)
    if (this.config.globalRateLimit) {
      if (
        !this.checkRateLimit(
          this.globalCallTimestamps,
          this.config.globalRateLimit,
          now,
        )
      ) {
        return {
          allowed: false,
          code: "RATE_LIMIT_GLOBAL",
          reason: `Global rate limit exceeded (${this.config.globalRateLimit.maxCalls}/${this.config.globalRateLimit.windowMs}ms)`,
          matchedRule: "globalRateLimit",
          estimatedCostUsd,
        };
      }
    }

    const toolLimit = this.resolveToolRateLimit(toolName);
    let toolBucket: number[] | undefined;
    if (toolLimit) {
      toolBucket = this.toolCallTimestamps.get(toolName);
      if (!toolBucket) {
        toolBucket = [];
        this.toolCallTimestamps.set(toolName, toolBucket);
      }
      if (!this.checkRateLimit(toolBucket, toolLimit, now)) {
        return {
          allowed: false,
          code: "RATE_LIMIT_TOOL",
          reason: `Rate limit exceeded for "${toolName}" (${toolLimit.maxCalls}/${toolLimit.windowMs}ms)`,
          matchedRule: `toolRateLimit:${toolName}`,
          estimatedCostUsd,
        };
      }
    }

    // 6. Session budget checks
    const budget = this.config.budget;
    if (budget?.maxSessionCalls !== undefined) {
      if (this.sessionCalls >= budget.maxSessionCalls) {
        return {
          allowed: false,
          code: "BUDGET_CALLS_EXCEEDED",
          reason: `Session call budget exceeded (${budget.maxSessionCalls} max)`,
          matchedRule: "budget:maxSessionCalls",
          estimatedCostUsd,
        };
      }
    }
    if (budget?.maxEstimatedCostUsd !== undefined) {
      if (this.sessionCostUsd + estimatedCostUsd > budget.maxEstimatedCostUsd + 1e-9) {
        return {
          allowed: false,
          code: "BUDGET_COST_EXCEEDED",
          reason: `Session cost budget exceeded ($${budget.maxEstimatedCostUsd.toFixed(4)} max)`,
          matchedRule: "budget:maxEstimatedCostUsd",
          estimatedCostUsd,
        };
      }
    }

    // Record allowed call usage
    this.sessionCalls += 1;
    this.sessionCostUsd += estimatedCostUsd;
    if (this.config.globalRateLimit) {
      this.globalCallTimestamps.push(now);
    }
    if (toolBucket) {
      toolBucket.push(now);
    }

    return { allowed: true, estimatedCostUsd };
  }
}
