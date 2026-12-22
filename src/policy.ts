import type {
  PolicyDecision,
  RateLimitConfig,
  SafeProxyConfig,
} from "./types.ts";

const READONLY_DENY_TOOL_RE =
  /(^|[_.-])(write|edit|update|delete|remove|drop|truncate|create|insert|put|patch|exec|execute|run_command|shell|bash|commit|push|deploy|destroy|kill|modify|append|move|rename)($|[_.-])/i;

const DESTRUCTIVE_ARG_PATTERNS: readonly Array<{ code: string; reason: string; regex: RegExp }> = [
  {
    code: "DESTRUCTIVE_SQL",
    reason: "Blocked destructive SQL statement (DROP/TRUNCATE)",
    regex: /\b(DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW)|TRUNCATE\s+TABLE?)\b/i,
  },
  {
    code: "DESTRUCTIVE_SQL",
    reason: "Blocked DELETE FROM statement in read-only mode",
    regex: /\bDELETE\s+FROM\b/i,
  },
  {
    code: "DESTRUCTIVE_SQL",
    reason: "Blocked ALTER/INSERT/UPDATE statement in read-only mode",
    regex: /\b(ALTER\s+TABLE|INSERT\s+INTO|UPDATE\s+[A-Za-z0-9_."]+\s+SET)\b/i,
  },
  {
    code: "DESTRUCTIVE_SHELL",
    reason: "Blocked destructive shell command (rm -rf)",
    regex: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\b|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r\b/i,
  },
  {
    code: "PATH_TRAVERSAL",
    reason: "Blocked directory traversal sequence (../)",
    regex: /(?:^|[\s"'\\/:])(?:\.\.[/\\]){1,}/,
  },
];

export function matchGlob(pattern: string, value: string): boolean {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "i").test(value);
}

function stringifyArgs(args: unknown): string {
  if (args === undefined || args === null) return "";
  if (typeof args === "string") return args;
  try {
    return JSON.stringify(args);
  } catch {
    return String(args);
  }
}

export class PolicyEngine {
  private readonly config: SafeProxyConfig;
  private readonly globalCallTimestamps: number[] = [];
  private readonly toolCallTimestamps = new Map<string, number[]>();
  private sessionCalls = 0;
  private sessionCostUsd = 0;

  constructor(config: SafeProxyConfig) {
    this.config = config;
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
      if (toolName in budget.toolCostsUsd) {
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

    if (this.config.readOnly && READONLY_DENY_TOOL_RE.test(toolName)) {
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
    if (toolName in map) return map[toolName];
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
    const serializedArgs = stringifyArgs(args);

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
      if (READONLY_DENY_TOOL_RE.test(toolName)) {
        return {
          allowed: false,
          code: "READ_ONLY_VIOLATION",
          reason: `Tool "${toolName}" blocked by readOnly mode`,
          matchedRule: "readOnly:toolName",
          estimatedCostUsd,
        };
      }
      for (const check of DESTRUCTIVE_ARG_PATTERNS) {
        if (check.regex.test(serializedArgs)) {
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
          if (new RegExp(pat, "i").test(serializedArgs)) {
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
