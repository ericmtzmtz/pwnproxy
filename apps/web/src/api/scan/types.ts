import { API_BASE } from "@/core";

export interface FindingItem {
  scanner: string;
  url: string;
  method: string;
  param_name: string;
  severity: string;
  confidence: string;
  payload: string;
  evidence: string;
}

export interface ScanTask {
  scan_id: string;
  status: "running" | "completed" | "failed";
  url: string;
  findings_count: number;
  findings: FindingItem[];
  error: string | null;
}

export interface LaunchResponse {
  scan_id: string;
  task_id: string;
  status: string;
}

export type DetectionDepth = "fast" | "standard" | "deep" | "hunt";

export interface ScanLaunchOptions {
  method?: string;
  body?: string;
  content_type?: string;
  cookies?: string;
  /** Application/auth headers forwarded with the scan (sent as the `headers` query param, JSON object of strings). */
  headers?: Record<string, string>;
  detection_depth?: DetectionDepth;
}

export interface BurpImportResponse {
  status: string;
  imported: number;
  include_count: number;
  exclude_count: number;
  /** Include rules that could not be converted exactly; absent when none were. */
  skipped?: string[];
}
