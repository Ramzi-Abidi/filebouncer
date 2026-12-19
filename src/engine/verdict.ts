import type { Severity } from "../types";

export const SEVERITY_ORDER: readonly Severity[] = ["info", "low", "medium", "high", "critical"];

const severityRank = (severity: Severity): number => SEVERITY_ORDER.indexOf(severity);

export const meetsThreshold = (severity: Severity, threshold: Severity): boolean =>
  severityRank(severity) >= severityRank(threshold);
