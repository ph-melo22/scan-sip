export type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info", "unknown"];

export type ScanStatus =
  | "queued"
  | "running"
  | "completed"
  | "completed_with_errors"
  | "failed"
  | "cancelled";

export type EngineStatus = "completed" | "failed" | "skipped" | "unavailable" | "cancelled";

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

export type TriageStatus = "false_positive" | "accepted_risk";
export const TRIAGE_LABEL: Record<TriageStatus, string> = {
  false_positive: "False positive",
  accepted_risk: "Risk accepted",
};

export interface Triage {
  status: TriageStatus;
  note: string;
  updated_at: string;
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
  /** Reviewer decision; shared by every scan of the project. */
  triage?: Triage | null;
}

export interface FindingFilters {
  severity?: Severity | "";
  engine?: string;
  tool?: string;
  triage?: "open" | "triaged" | "";
  limit?: number;
  offset?: number;
}

export const isActive = (s: ScanStatus) => s === "queued" || s === "running";

export interface ScanDiff {
  scan_id: string;
  base_scan_id: string;
  /** False when either scan was incomplete: "fixed" may only mean "not analysed". */
  comparable: boolean;
  counts: { new: number; fixed: number; unchanged: number };
  new: Finding[];
  fixed: Finding[];
  truncated: boolean;
}

export type ExportFormat = "json" | "sarif";
