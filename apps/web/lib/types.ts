export type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info", "unknown"];

export type ScanStatus =
  | "queued"
  | "running"
  | "completed"
  | "completed_with_errors"
  | "failed"
  | "cancelled";

export type EngineStatus = "completed" | "failed" | "skipped" | "unavailable";

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface Project {
  id: string;
  name: string;
  relative_path: string;
  created_at: string;
  updated_at: string;
}

export interface EngineRun {
  engine: string;
  status: EngineStatus;
  tool_version: string | null;
  duration_ms: number | null;
  finding_count: number;
  message: string;
}

export interface EngineeringMetrics {
  file_count?: number;
  extension_counts?: Record<string, number>;
  todo_count?: number;
  fixme_count?: number;
  large_file_count?: number;
  skipped?: Record<string, number>;
  truncated?: boolean;
}

export interface ScanSummary {
  total_findings?: number;
  severity_counts?: Partial<Record<Severity, number>>;
  engine_statuses?: Record<string, EngineStatus>;
  incomplete_engines?: string[];
  analysis_complete?: boolean;
  engineering?: EngineeringMetrics;
}

export interface Scan {
  id: string;
  project_id: string;
  project_name: string | null;
  status: ScanStatus;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  summary: ScanSummary;
  error_message: string | null;
}

export interface ScanDetail extends Scan {
  engine_runs: EngineRun[];
}

export interface Finding {
  id: string;
  scan_id: string;
  engine: string;
  tool: string;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  file_path: string;
  line_start: number | null;
  line_end: number | null;
  evidence: string;
  remediation: string;
  fingerprint: string;
  metadata: Record<string, string | number | boolean | null>;
  created_at: string;
}

export interface FindingFilters {
  severity?: Severity | "";
  engine?: string;
  tool?: string;
  limit?: number;
  offset?: number;
}

export type FindingChange = "new" | "fixed" | "unchanged";

export interface ComparisonSummary {
  new: number;
  fixed: number;
  unchanged: number;
  /** Subset of unchanged whose line shifted between the two scans. */
  moved: number;
  engines_compared: string[];
  baseline_incomplete_engines: string[];
  current_incomplete_engines: string[];
  excluded_baseline_findings: number;
  excluded_current_findings: number;
  comparison_complete: boolean;
}

export interface ComparisonItem {
  change: FindingChange;
  moved: boolean;
  line_shift: number | null;
  baseline_line_start: number | null;
  /** Current scan's finding, except for "fixed" where it is the baseline's. */
  finding: Finding;
}

export interface ScanComparison {
  baseline_scan_id: string;
  current_scan_id: string;
  project_id: string;
  summary: ComparisonSummary;
  items: ComparisonItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface ComparisonFilters {
  baselineId?: string;
  change?: FindingChange | "";
  severity?: Severity | "";
  engine?: string;
  tool?: string;
  limit?: number;
  offset?: number;
}

export const isActive = (s: ScanStatus) => s === "queued" || s === "running";
