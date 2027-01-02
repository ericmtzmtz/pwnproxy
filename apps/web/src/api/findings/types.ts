export interface RequestData {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string | null;
}

/** HTTP response that triggered the finding (not the original flow's response). */
export interface ResponseData {
  status: number;
  headers: Record<string, string>;
  body: string | null;
  // Optional: authorization-matrix may send only `status` by design (privacy: no raw response content in the finding).
  body_truncated?: boolean;
  length?: number;
}

export type TriageVerdict = "true_positive" | "false_positive" | "uncertain";
export type TriageMethod = "heuristic" | "llm" | "human";

export interface Finding {
  id: number;
  scanner: string;
  url: string;
  method: string;
  param_name: string;
  param_location: string;
  severity: string;
  confidence: string;
  payload: string;
  evidence: string | null;
  technique: string;
  timestamp: string;
  /** How many times this logical finding has been seen (1 when unseen repeats). */
  occurrences?: number;
  /** When the most recent occurrence arrived ("-" when the row predates dedup). */
  last_seen?: string | null;
  request_data?: RequestData | null;
  response_data?: ResponseData | null;
  /** Free-form extras; PwnAgent findings keep `reported_by` / `reported_scanner` here. */
  extra?: Record<string, unknown> | null;
  triage_score?: number | null;
  triage_verdict?: TriageVerdict | null;
  triage_method?: TriageMethod | null;
  triage_reason?: string | null;
}

export interface PaginatedFindings {
  items: Finding[];
  total: number;
  page: number;
  per_page: number;
}
