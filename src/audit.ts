import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import type { AuditEntry, AuditSummary } from "./types.ts";

export class AuditLogger {
  private readonly filePath?: string;

  constructor(filePath?: string) {
    this.filePath = filePath;
    if (this.filePath) {
      mkdirSync(dirname(this.filePath), { recursive: true });
    }
  }

  log(entry: AuditEntry): void {
    if (!this.filePath) return;
    // Applies when the file is created: readable by its owner only.
    appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, { encoding: "utf8", mode: 0o600 });
  }
}

export function summarizeAuditLog(filePath: string): AuditSummary {
  const raw = readFileSync(filePath, "utf8");
  const summary: AuditSummary = {
    totalEntries: 0,
    allowed: 0,
    denied: 0,
    wouldDeny: 0,
    totalRedactions: 0,
    totalEstimatedCostUsd: 0,
    redactionTypes: {},
    denyCodes: {},
    topTools: [],
    malformedLines: 0,
  };

  const toolCounts = new Map<string, { calls: number; denied: number }>();

  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let entry: AuditEntry | null = null;
    try {
      entry = JSON.parse(trimmed) as AuditEntry | null;
    } catch {
      // counted below
    }
    if (entry === null || typeof entry !== "object") {
      summary.malformedLines += 1;
      continue;
    }
    summary.totalEntries += 1;

    if (entry.decision === "allow") summary.allowed += 1;
    else if (entry.decision === "deny") summary.denied += 1;
    else if (entry.decision === "would_deny") summary.wouldDeny += 1;

    if (entry.code) {
      summary.denyCodes[entry.code] = (summary.denyCodes[entry.code] ?? 0) + 1;
    }
    if (entry.estimatedCostUsd) {
      summary.totalEstimatedCostUsd += entry.estimatedCostUsd;
    }
    if (entry.redactionCount) {
      summary.totalRedactions += entry.redactionCount;
    }
    for (const type of entry.matchedRedactions ?? []) {
      summary.redactionTypes[type] = (summary.redactionTypes[type] ?? 0) + 1;
    }
    if (entry.tool) {
      const current = toolCounts.get(entry.tool) ?? { calls: 0, denied: 0 };
      current.calls += 1;
      if (entry.decision === "deny" || entry.decision === "would_deny") {
        current.denied += 1;
      }
      toolCounts.set(entry.tool, current);
    }
  }

  summary.topTools = [...toolCounts.entries()]
    .map(([tool, stats]) => ({ tool, calls: stats.calls, denied: stats.denied }))
    .sort((a, b) => b.calls - a.calls);

  return summary;
}
