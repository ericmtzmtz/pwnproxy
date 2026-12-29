export type WireMode = "standard" | "raw_http1";

export interface RepeaterRequest {
  raw_request: string;
  tab_id?: number;
  /** Additive raw-wire fields (change ``raw-wire-transport``); all optional. */
  url?: string;
  wire_mode?: WireMode;
  keep_content_length?: boolean;
  pause_offset?: number | null;
  pause_ms?: number;
  detect_early_response?: boolean;
  abort_on_early_response?: boolean;
  follow_up_raw_request?: string | null;
  dry_run?: boolean;
}

export interface RepeaterResponse {
  task_id: string | null;
  status_code: number | null;
  headers: Record<string, string>;
  body_preview: string;
  timing_ms: number | null;
  wire_mode: string;
  dry_run: boolean;
  /** Raw evidence (``wire_mode="raw_http1"``), redacted at the wire boundary. */
  ttfb_ms?: number | null;
  total_ms?: number | null;
  early_response_detected?: boolean | null;
  timed_out_stage?: string | null;
  protocol?: string | null;
  bytes_written?: number | null;
  follow_up?: Record<string, unknown> | null;
  connection_reused?: boolean | null;
  /** Dry-run plan (only with ``dry_run=true``). */
  target_url?: string | null;
  byte_length?: number | null;
  pause_offset?: number | null;
  pause_ms?: number;
  detect_early_response?: boolean;
  abort_on_early_response?: boolean;
  has_follow_up?: boolean;
  redacted_preview?: string | null;
}

export interface RepeaterTab {
  id: number;
  name: string;
  raw_request: string;
  last_task_id?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateRepeaterTab {
  name?: string;
  raw_request?: string;
}

export interface UpdateRepeaterTab {
  name?: string;
  raw_request?: string;
  last_task_id?: string;
}
