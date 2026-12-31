/**
 * Shapes of `GET /api/v1/pwnagent/*` (verified against
 * `pwnproxy/transport/rest/pwnagent.py` and the item builders in
 * `pwnproxy/services/pwnagent/service.py`).
 */
import type { HuntApprovalItem } from "@/api/hunt/types";

export type PwnAgentTaskStatus =
  | "proposed"
  | "in_progress"
  | "awaiting_human"
  | "blocked"
  | "done"
  | "discarded";

export interface PwnAgentRunItem {
  id: string;
  /** Absent on older servers: treat as unknown, never guess. */
  origin?: "pwnagent" | "external" | string | null;
  status: string;
  started_at: string;
  ended_at: string | null;
  model_policy: Record<string, unknown> | null;
  host_request_budget: number | null;
  summary: string | null;
  last_event_id: number | null;
}

/** Card payload of a `kind: "card"` message (plus the brake marker). */
export interface PwnAgentMessagePayload {
  type?: string;
  title?: string;
  body?: string;
  candidate_id?: number | null;
  finding_id?: number | string | null;
  evidence_flow_ids?: number[];
  next?: string;
  /** Brake notice (`"cost" | "turns"`) carried on a plain text message. */
  brake?: string;
  [key: string]: unknown;
}

export interface PwnAgentMessage {
  id: number;
  run_id: string | null;
  ts: string;
  author_kind: string;
  author: string;
  kind: string;
  body: string;
  payload: PwnAgentMessagePayload | null;
  in_reply_to: number | null;
  task_id: string | null;
}

export interface PwnAgentTurn {
  id: number;
  run_id: string;
  state: string;
  trigger: string;
  trigger_ref: string | null;
  created_at: string;
  started_at: string | null;
  ended_at: string | null;
  cost: number | null;
  cost_unknown_calls: number;
  model: string | null;
  error: string | null;
  cancel_requested: boolean;
}

/** One board task — the full `_task_item` shape from the service. */
export interface PwnAgentTask {
  id: string;
  run_id: string;
  title: string;
  role: string;
  role_version: number | null;
  host: string | null;
  question: string | null;
  hypothesis: string | null;
  request: string | null;
  expected: string | null;
  budget: number | null;
  status: PwnAgentTaskStatus | string;
  priority: number;
  parent_id: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  summary: string | null;
  /**
   * True only when the `summary` above is a preview cut at 300 characters
   * (`GET /board?summary=preview`). Absent means complete: a `pwnagent.board`
   * WebSocket row never carries this field and is always the whole task.
   */
  summary_truncated?: boolean;
  agent_state: unknown;
  /**
   * Latest saved report of this task (D13), or null. Absent on older servers:
   * treat a missing value as "no report", never invent an id.
   */
  report_id?: number | null;
}

export interface PwnAgentParticipant {
  id: string;
  name: string;
  cap: string;
  joined_at: string;
  last_seen_at: string;
}

export interface PwnAgentState {
  run: PwnAgentRunItem;
  counts: Record<string, number>;
  pending_approvals: HuntApprovalItem[];
  last_message_id: number | null;
  participants: PwnAgentParticipant[];
}

export interface PwnAgentKickResponse {
  run: PwnAgentRunItem;
  turn: PwnAgentTurn;
}

export interface PwnAgentChatResponse {
  data: PwnAgentMessage[];
}

export interface PwnAgentPostChatResponse {
  message: PwnAgentMessage;
  turn: PwnAgentTurn;
}

export interface PwnAgentBoardResponse {
  data: PwnAgentTask[];
}

/** Answer of `GET /pwnagent/board/{task_id}`: the same task, complete. */
export interface PwnAgentTaskResponse {
  data: PwnAgentTask;
}

export interface PwnAgentTurnsResponse {
  data: PwnAgentTurn[];
}

export interface PwnAgentCreateParticipantResponse {
  id: string;
  name: string;
  cap: string;
}

/** Answer of `POST /pwnagent/runs/{run_id}/stop`: which primitive found a turn. */
export interface PwnAgentStopResponse {
  cancelled_queued: boolean;
  flagged_running: boolean;
}
