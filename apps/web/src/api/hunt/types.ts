/** Shapes of `GET /api/v1/hunt/*` (see `docs/api.md`, "Hunt run tracking"). */

export type HuntRunStatus =
  | "running"
  | "awaiting_approval"
  | "paused"
  | "completed"
  | "failed"
  | "stopped_on_proof"
  | "abandoned";

/** Who controls a run: pwnagent (this UI) or an external agent client. */
export type HuntRunOrigin = "pwnagent" | "external";

export type HuntRunCloseStatus = "completed" | "failed" | "stopped_on_proof";

export interface HuntRunItem {
  id: string;
  /** Absent on older servers: treat as unknown, never guess. */
  origin?: HuntRunOrigin | string | null;
  status: HuntRunStatus | string;
  started_at: string;
  ended_at: string | null;
  model_policy: Record<string, unknown> | null;
  host_request_budget: number | null;
  summary: string | null;
  last_event_id: number | null;
  /** Absent on older servers: the run compared hosts exactly. */
  same_app?: boolean;
  /** Absent on older servers: the run honoured earlier runs. */
  ignore_history?: boolean;
}

export interface HuntRunsResponse {
  runs: HuntRunItem[];
  total: number;
}

/**
 * One row of the session-wide event cursor (`GET /hunt/events`).
 * `role: "system"` is reserved for the server's own announcements
 * (`awaiting_approval`, `approval_decided`, `approval_handed_over`, `chain_proposed`,
 * `chain_updated`, `run_closed`, `run_abandoned`).
 */
export interface HuntEvent {
  id: number;
  run_id: string;
  ts: string;
  role: string;
  event_type: string;
  target_host: string | null;
  payload: Record<string, unknown> | null;
  model_used: string | null;
  request_count: number;
}

/**
 * Envelope of the session-wide event list: ascending events plus the
 * cursor to continue from (`next_after_id` is the last event id, or
 * the `after_id` that was asked for when the page is empty). There is
 * no `total` on this route — confirmed in `hunt/service.py`, where
 * the item is built as `{"events": events, "next_after_id": ...}`.
 */
export interface HuntEventsResponse {
  events: HuntEvent[];
  next_after_id: number;
}

export interface HuntEndpoint {
  method: string;
  host: string;
  route_template: string;
}

export interface HuntCandidateItem {
  id: number;
  run_id: string;
  created_at: string;
  updated_at: string;
  status: string;
  shared_key: string;
  write_endpoint: HuntEndpoint;
  read_endpoint: HuntEndpoint;
  hypothesis: string;
  evidence_flow_ids: number[];
  outcome_finding_id: string | null;
}

export interface HuntCandidatesResponse {
  candidates: HuntCandidateItem[];
}

export interface HuntApprovalAction extends HuntEndpoint {
  reason: string;
}

export interface HuntApprovalItem {
  id: number;
  run_id: string;
  action: HuntApprovalAction;
  status: string;
  requested_at: string;
  decided_at: string | null;
  /**
   * Who MUST decide it: `person` (the default) or `orchestrator`
   * (`docs/api.md` «Approvals»). `decider_label` is its display text and
   * `decider_reason` says why it was handed over, or null.
   */
  decider?: string | null;
  decider_label?: string | null;
  decider_reason?: string | null;
  /**
   * Whether THIS caller can decide it now (pending, waiting for a person and
   * a `full` token). The server owns the rule: the UI shows Approve/Reject
   * from this field alone and never derives it from `decider`, `status` or
   * the token. Missing means no (no buttons).
   */
  can_decide?: boolean;
  /** Who did decide it: `person`, `orchestrator` or `self_cleanup`; null while pending. */
  decided_by: string | null;
  decided_by_label?: string | null;
  decision_reason: string | null;
}

export interface HuntApprovalsResponse {
  approvals: HuntApprovalItem[];
}

export interface HuntHostBudget {
  host: string;
  spent: number;
  over_budget: boolean;
}

export interface HuntBudgetResponse {
  run_id: string;
  budget: number | null;
  hosts: HuntHostBudget[];
  total_spent: number;
}
