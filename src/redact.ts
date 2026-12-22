import type { RedactionConfig, RedactionResult } from "./types.ts";

interface BuiltinPattern {
  name: string;
  regex: RegExp;
}

const SECRET_PATTERNS: readonly BuiltinPattern[] = [
  {
    name: "pem_private_key",
    regex: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g,
  },
  {
    name: "aws_access_key",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    name: "openai_anthropic_key",
    regex: /\bsk-[a-zA-Z0-9_-]{20,}\b/g,
  },
  {
    name: "github_token",
    regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  },
  {
    name: "slack_token",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    name: "bearer_token",
    regex: /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}\b/gi,
  },
];

const PII_PATTERNS: readonly BuiltinPattern[] = [
  {
    name: "ssn",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    name: "email",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
];

function compilePatterns(config?: RedactionConfig): BuiltinPattern[] {
  if (config?.enabled === false) {
    return [];
  }
  const compiled: BuiltinPattern[] = [...SECRET_PATTERNS];
  if (config?.redactPii) {
    compiled.push(...PII_PATTERNS);
  }
  if (config?.customPatterns) {
    for (const custom of config.customPatterns) {
      const flags = custom.flags?.includes("g")
        ? custom.flags
        : `${custom.flags ?? ""}g`;
      compiled.push({
        name: custom.name,
        regex: new RegExp(custom.pattern, flags),
      });
    }
  }
  return compiled;
}

export function redactString(
  input: string,
  config?: RedactionConfig,
): RedactionResult<string> {
  const patterns = compilePatterns(config);
  if (patterns.length === 0 || input.length === 0) {
    return { value: input, redactionCount: 0, matchedTypes: [] };
  }

  let output = input;
  let redactionCount = 0;
  const matchedSet = new Set<string>();

  for (const { name, regex } of patterns) {
    regex.lastIndex = 0;
    output = output.replace(regex, (...args) => {
      redactionCount += 1;
      matchedSet.add(name);
      if (name === "bearer_token" && typeof args[1] === "string") {
        return `${args[1]}[REDACTED:${name}]`;
      }
      return `[REDACTED:${name}]`;
    });
  }

  return {
    value: output,
    redactionCount,
    matchedTypes: [...matchedSet],
  };
}

export function redactValue<T = unknown>(
  value: T,
  config?: RedactionConfig,
): RedactionResult<T> {
  if (config?.enabled === false) {
    return { value, redactionCount: 0, matchedTypes: [] };
  }

  const matchedSet = new Set<string>();
  let totalCount = 0;

  const visit = (node: unknown): unknown => {
    if (typeof node === "string") {
      const res = redactString(node, config);
      totalCount += res.redactionCount;
      for (const t of res.matchedTypes) matchedSet.add(t);
      return res.value;
    }
    if (Array.isArray(node)) {
      return node.map((item) => visit(item));
    }
    if (node !== null && typeof node === "object") {
      const out: Record<string, unknown> = {};
      for (const [key, val] of Object.entries(node)) {
        out[key] = visit(val);
      }
      return out;
    }
    return node;
  };

  return {
    value: visit(value) as T,
    redactionCount: totalCount,
    matchedTypes: [...matchedSet],
  };
}
