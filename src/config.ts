import type { SafeProxyConfig } from "./types.ts";

type Check = (value: unknown, path: string) => void;

function fail(path: string, expected: string): never {
  throw new Error(`Invalid config: "${path}" ${expected}`);
}

const bool: Check = (v, path) => {
  if (typeof v !== "boolean") fail(path, "must be true or false");
};
const str: Check = (v, path) => {
  if (typeof v !== "string" || v === "") fail(path, "must be a non-empty string");
};
const num: Check = (v, path) => {
  if (typeof v !== "number" || !Number.isFinite(v) || v < 0) {
    fail(path, "must be a number of 0 or more");
  }
};
const oneOf = (...values: string[]): Check => (v, path) => {
  if (typeof v !== "string" || !values.includes(v)) {
    fail(path, `must be ${values.map((x) => `"${x}"`).join(" or ")} (got ${JSON.stringify(v)})`);
  }
};
const list = (item: Check): Check => (v, path) => {
  if (!Array.isArray(v)) fail(path, "must be a list");
  v.forEach((x, i) => item(x, `${path}[${i}]`));
};
const map = (item: Check): Check => (v, path) => {
  if (v === null || typeof v !== "object" || Array.isArray(v)) fail(path, "must be an object");
  for (const [key, x] of Object.entries(v)) item(x, `${path}.${key}`);
};
const shape = (fields: Record<string, Check>, required: string[] = []): Check => (v, path) => {
  if (v === null || typeof v !== "object" || Array.isArray(v)) fail(path, "must be an object");
  const obj = v as Record<string, unknown>;
  for (const [key, x] of Object.entries(obj)) {
    if (!Object.hasOwn(fields, key)) fail(`${path}.${key}`, "is not a known setting");
    if (x !== undefined) fields[key](x, `${path}.${key}`);
  }
  for (const key of required) {
    if (obj[key] === undefined) fail(`${path}.${key}`, "is required");
  }
};
const regex: Check = (v, path) => {
  str(v, path);
  try {
    new RegExp(v as string);
  } catch {
    fail(path, "is not a valid regular expression");
  }
};

const positive: Check = (v, path) => {
  num(v, path);
  if (v === 0) fail(path, "must be more than 0");
};

const rateLimit = shape({ maxCalls: num, windowMs: positive }, ["maxCalls", "windowMs"]);

const customPattern: Check = (v, path) => {
  shape({ name: str, pattern: str, flags: (f, p) => void (typeof f === "string" || fail(p, "must be a string")) }, [
    "name",
    "pattern",
  ])(v, path);
  const { pattern, flags } = v as { pattern: string; flags?: string };
  try {
    new RegExp(pattern, flags);
  } catch {
    fail(path, "is not a valid regular expression");
  }
};

const configShape = shape({
  mode: oneOf("enforce", "audit"),
  readOnly: bool,
  hideDeniedTools: bool,
  allowTools: (v, path) => {
    list(str)(v, path);
    // An empty list reads as "allow nothing" but would restrict nothing.
    if ((v as unknown[]).length === 0) fail(path, "is empty; list the allowed tools or remove it");
  },
  denyTools: list(str),
  rules: list(
    shape(
      { name: str, tool: str, action: oneOf("allow", "deny"), reason: str, denyArgPatterns: list(regex) },
      ["tool", "action"],
    ),
  ),
  globalRateLimit: rateLimit,
  toolRateLimits: map(rateLimit),
  budget: shape({
    maxSessionCalls: num,
    maxEstimatedCostUsd: num,
    defaultToolCostUsd: num,
    toolCostsUsd: map(num),
  }),
  redaction: shape({ enabled: bool, redactPii: bool, customPatterns: list(customPattern) }),
  auditLogPath: str,
});

/** Throws on unknown keys or invalid values. A missing `mode` means "enforce". */
export function validateConfig(input: unknown): SafeProxyConfig {
  configShape(input, "config");
  const config = input as Partial<SafeProxyConfig>;
  return { ...config, mode: config.mode ?? "enforce" };
}
