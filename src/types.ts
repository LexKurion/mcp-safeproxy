export type EnforcementMode = "enforce" | "audit";

export interface RateLimitConfig {
  maxCalls: number;
  windowMs: number;
}

export interface BudgetConfig {
  maxSessionCalls?: number;
  maxEstimatedCostUsd?: number;
  defaultToolCostUsd?: number;
  toolCostsUsd?: Record<string, number>;
}

export interface RedactionConfig {
  enabled?: boolean;
  redactPii?: boolean;
  customPatterns?: Array<{ name: string; pattern: string; flags?: string }>;
}

export interface PolicyRule {
  name?: string;
  tool: string;
  action: "allow" | "deny";
  reason?: string;
  denyArgPatterns?: string[];
}

export interface SafeProxyConfig {
  mode: EnforcementMode;
  readOnly?: boolean;
  hideDeniedTools?: boolean;
  allowTools?: string[];
  denyTools?: string[];
  rules?: PolicyRule[];
  globalRateLimit?: RateLimitConfig;
  toolRateLimits?: Record<string, RateLimitConfig>;
  budget?: BudgetConfig;
  redaction?: RedactionConfig;
  auditLogPath?: string;
}

export interface PolicyDecision {
  allowed: boolean;
  code?: string;
  reason?: string;
  matchedRule?: string;
  estimatedCostUsd: number;
}

export interface RedactionResult<T = unknown> {
  value: T;
  redactionCount: number;
  matchedTypes: string[];
}

export interface AuditEntry {
  timestamp: string;
  requestId: string | number | null;
  method: string;
  tool?: string;
  mode: EnforcementMode;
  decision: "allow" | "deny" | "would_deny";
  code?: string;
  reason?: string;
  matchedRule?: string;
  estimatedCostUsd?: number;
  redactionCount?: number;
  matchedRedactions?: string[];
  durationMs?: number;
  error?: string;
}

export interface AuditSummary {
  totalEntries: number;
  allowed: number;
  denied: number;
  wouldDeny: number;
  totalRedactions: number;
  totalEstimatedCostUsd: number;
  redactionTypes: Record<string, number>;
  denyCodes: Record<string, number>;
  topTools: Array<{ tool: string; calls: number; denied: number }>;
  malformedLines: number;
}

export interface JsonRpcMessage {
  jsonrpc: "2.0";
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface ScanFinding {
  file: string;
  line: number;
  rule: "hardcoded-secret" | "unprotected-server" | "invalid-config";
  severity: "error" | "warning";
  server?: string;
  message: string;
}

export interface ScanReport {
  file: string;
  /** MCP servers found in the file. */
  servers: number;
  findings: ScanFinding[];
}
