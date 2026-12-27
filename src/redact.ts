import type { RedactionConfig, RedactionResult } from "./types.ts";

interface BuiltinPattern {
  name: string;
  regex: RegExp;
  /** Keep the text in the named groups `pre` and `post` around the redaction. */
  keepContext?: boolean;
}

// A key starts a word, or follows a written-out \n, \r or \t (JSON inside a string), which \b misses.
const SECRET_PATTERNS: readonly BuiltinPattern[] = [
  {
    // A complete block, or a truncated one with at least one line of key data.
    name: "pem_private_key",
    regex:
      /-----BEGIN (?:[A-Z0-9 ]{1,40} )?PRIVATE KEY(?: BLOCK)?-----(?:(?:(?!-----)[\s\S])*-----END (?:[A-Z0-9 ]{1,40} )?PRIVATE KEY(?: BLOCK)?-----|(?:(?:\s|\\[nr])*[\w-]+: [^\n\\]*)*(?:(?:\s|\\[nr])*[A-Za-z0-9+/=]{16,})+(?:(?:\s|\\[nr])*[A-Za-z0-9+/=]+)?)/g,
  },
  {
    name: "aws_access_key",
    regex: /(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    name: "aws_secret_key",
    regex:
      /(?<pre>secret[_-]?(?:access[_-]?)?key["']?\s*[:=]\s*["']?)[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/gi,
    keepContext: true,
  },
  {
    name: "openai_anthropic_key",
    regex: /(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))sk-[a-zA-Z0-9_-]{20,}\b/g,
  },
  {
    name: "github_token",
    regex: /(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}\b/g,
  },
  {
    name: "slack_token",
    regex: /(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))(?:xox[abeprs]|xapp)-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    name: "google_api_key",
    regex: /(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g,
  },
  {
    name: "stripe_key",
    regex: /(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))[sr]k_(?:live|test)_[A-Za-z0-9]{10,}\b/g,
  },
  {
    name: "npm_token",
    regex: /(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))npm_[A-Za-z0-9]{36}\b/g,
  },
  {
    name: "jwt",
    regex: /(?:(?<![\w-])|(?<=\\[nrt]))eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]{5,}/g,
  },
  {
    name: "url_password",
    regex: /(?<pre>\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{0,200}:)[^\s/"'<>]{1,200}(?<post>@)/gi,
    keepContext: true,
  },
  {
    // password=value, or password: "value" (unquoted "password: text" is usually prose).
    // Quotes are kept, escaped or not, so JSON inside a string stays valid.
    name: "password",
    regex:
      /(?<pre>(?:password|passwd|passphrase)(?:\\*["']?\s*[:=]\s*\\*(?:"(?=[^"\\\n]|\\[^"\n])|'(?=[^'\\\n]|\\[^'\n]))|=(?!["'\\])))(?:(?<=")(?:[^"\\\n]|\\[^"\n])+|(?<=')(?:[^'\\\n]|\\[^'\n])+|(?<==)[^\s"'&;,[]{4,})/gi,
    keepContext: true,
  },
  {
    name: "bearer_token",
    regex: /(?<pre>(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))Bearer\s+)[A-Za-z0-9._~+/=-]{16,}\b/gi,
    keepContext: true,
  },
];

/** Object fields whose string value is a secret whatever it looks like. */
const SECRET_FIELD_RE = /(?:password|passwd|passphrase|secret[_-]?access[_-]?key)$/i;

const PII_PATTERNS: readonly BuiltinPattern[] = [
  {
    name: "ssn",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    name: "email",
    regex: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,}\b/g,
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

  for (const { name, regex, keepContext } of patterns) {
    regex.lastIndex = 0;
    output = output.replace(regex, (...args) => {
      redactionCount += 1;
      matchedSet.add(name);
      if (keepContext) {
        const { pre = "", post = "" } = args.at(-1) as { pre?: string; post?: string };
        return `${pre}[REDACTED:${name}]${post}`;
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
      const out = new Map<string, unknown>();
      for (const [key, val] of Object.entries(node)) {
        const baseKey = visit(key) as string;
        let outKey = baseKey;
        for (let n = 2; out.has(outKey); n += 1) outKey = `${baseKey}#${n}`;
        if (typeof val === "string" && val !== "" && SECRET_FIELD_RE.test(key)) {
          totalCount += 1;
          matchedSet.add("secret_field");
          out.set(outKey, "[REDACTED:secret_field]");
        } else {
          out.set(outKey, visit(val));
        }
      }
      return Object.fromEntries(out);
    }
    return node;
  };

  return {
    value: visit(value) as T,
    redactionCount: totalCount,
    matchedTypes: [...matchedSet],
  };
}
