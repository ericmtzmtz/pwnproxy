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

/**
 * The server's autonomy object of a run (`pwnagent/services/pwnagent/autonomy.py`,
 * `build_autonomy`; `docs/api.md` "Pause and resume"). `null` for an external
 * run. The server decides every flag here: the page never derives a state, a
 * limit or a percentage.
 */
export interface RunAutonomyPause {
  by: string;
  reason: string;
  /** Sentence the server wrote for the pause (never HTML). */
  text: string;
  since: string | null;
}

/**
 * Why a closed run ended (`docs/api.md` "Pause and resume"): the server's
 * `{code, text}`. `code` is the server's vocabulary (`closed_by_person`,
 * `inactive`, …) and is kept as text: the page neither translates it nor
 * invents a reason, and an unknown code with a `text` is shown as it comes.
 */
export interface RunAutonomyEndReason {
  code: string;
  /** Sentence the server wrote for the end of the run (never HTML). */
  text: string;
}

/**
 * The run's own limits (`docs/api.md` "Pause and resume"): the five keys,
 * each a number or `null` when that limit is not set. Read off `run.autonomy`
 * as the server publishes it: a missing key reads as `null`.
 */
export interface RunAutonomyLimits {
  cost_usd?: number | null;
  duration_s?: number | null;
  llm_calls?: number | null;
  requests_per_host?: number | null;
  idle_turns?: number | null;
}

/**
 * One host's sent requests (`usage.requests[]`). `exhausted` is the server's
 * verdict for that host, never derived here.
 */
export interface RunAutonomyUsageHost {
  host: string;
  sent: number | null;
  exhausted: boolean;
}

/**
 * What the run has consumed so far (`docs/api.md` "Pause and resume"). Every
 * figure is `null` until measured (never zero); `duration_s` is working time.
 */
export interface RunAutonomyUsage {
  cost_usd?: number | null;
  cost_unknown_calls?: number | null;
  duration_s?: number | null;
  llm_calls?: number | null;
  idle_turns?: number | null;
  requests?: RunAutonomyUsageHost[] | null;
}

/**
 * The scheduled next attempt of a run (a resume or a retry). `at` is an
 * ISO 8601 instant with a zone; `kind` is the server's vocabulary
 * (`continue` | `retry`) and an unknown value is kept as text.
 */
export interface RunAutonomyNextAttempt {
  at?: string | null;
  attempt?: number | null;
  max_attempts?: number | null;
  kind?: string | null;
  reason?: string | null;
}

export interface RunAutonomy {
  /** `running | waiting | pausing | paused | closed` (unknown values read as-is). */
  state: string;
  /** The server's own label, e.g. "Paused: Paused by a person". */
  state_label: string;
  can_pause: boolean;
  can_resume: boolean;
  /** Set when another run is active and holds the slot: `can_resume` is false then. */
  resume_blocked_reason: string | null;
  pause: RunAutonomyPause | null;
  /**
   * `{code, text}` once the run has ended and the server knows why; `null`
   * while it is open, when it ended before this field existed and when an
   * external agent closed its own run. Absent on older servers reads as null.
   */
  end_reason?: RunAutonomyEndReason | null;
  /** `ask_me` | `yolo` | `supervised`; `null` on older runs, unknown values read as-is. */
  mode?: string | null;
  next_attempt?: RunAutonomyNextAttempt | null;
  limits?: RunAutonomyLimits | null;
  usage?: RunAutonomyUsage | null;
}

export interface PwnAgentRunItem {
  id: string;
  /** Absent on older servers: treat as unknown, never guess. */
  origin?: "pwnagent" | "external" | string | null;
  /** Status in words; `paused` is one of its values on the pause/resume server. */
  status: string;
  started_at: string;
  ended_at: string | null;
  model_policy: Record<string, unknown> | null;
  host_request_budget: number | null;
  summary: string | null;
  last_event_id: number | null;
  /** Autonomy object of the run; `null` for an external run; absent on older servers. */
  autonomy?: RunAutonomy | null;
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
  /**
   * Which turn event a plain `kind: "system"` notice from the server is
   * (`"turn_failed"` with `turn_id`, `"person_not_answered"` with `turn_id`
   * and `message_id`). Absent on every other message, and unknown values read
   * as a plain system notice.
   */
  notice?: string;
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
  /*
   * Board contract v1 additions (openspec/changes/pwnagent-framework-gaps/
   * contracts/board-api.md, sections 1 and 2). All optional: an older server
   * does not publish them and "absent" reads exactly like `null` — no data,
   * never a default. Text is the server's own (it may repeat the target) and
   * is painted as plain text.
   */
  kind?: "work" | "review" | string | null;
  /** 0 with no origin; a lead is its origin's + 1 (max 2). */
  depth?: number | null;
  /** Only when a specialist proposed the task; otherwise null. */
  proposal?: PwnAgentTaskProposal | null;
  /** Criteria as `{id, text}`; null when the task has none (people's tasks, old rows). */
  acceptance?: PwnAgentAcceptanceCriterion[] | null;
  /** Answers to `acceptance`, joined by `id`; null until the task closes. */
  criteria_result?: PwnAgentCriteriaResult[] | null;
  /** How the specialist closed it; null when open, a review, or not recorded. */
  result?: string | null;
  candidate_id?: string | null;
  /** The review of a reviewed task; one review per task at most. */
  review?: PwnAgentTaskReview | null;
  /** Only on `kind: "review"` tasks (contract: `upheld`, `refuted`, `inconclusive`). */
  verdict?: string | null;
  verdict_reasons?: string | null;
  /** Why the task waits for a person; null when it is not waiting. */
  waiting?: PwnAgentTaskWaiting | null;
  /** The reason given when the task was discarded; null otherwise. */
  discard_reason?: string | null;
  /**
   * Relaunch of a `blocked` task (`docs/api.md` "Relaunch a blocked task",
   * `pwnagent/services/pwnagent/redispatch.py`): the server's one decision,
   * the same one the route uses. `can_redispatch === true` is the ONLY thing
   * that offers «Try again»; `redispatch_blocked_reason` is the server's
   * sentence for a `blocked` task that cannot be relaunched (`null` when it
   * can). Absent on older servers: no button and no note, never a guess.
   */
  can_redispatch?: boolean;
  redispatch_blocked_reason?: string | null;
}

export interface PwnAgentTaskProposalEvidence {
  type: string;
  id: string;
}

export interface PwnAgentTaskProposal {
  by_role: string | null;
  reason: string | null;
  evidence: PwnAgentTaskProposalEvidence[] | null;
}

export interface PwnAgentAcceptanceCriterion {
  id: string;
  text: string;
}

export interface PwnAgentCriteriaResult {
  id: string;
  /** `yes`, `no` or `unknown`; an unknown value is kept as text. */
  met: string | null;
  evidence: string | null;
}

export interface PwnAgentTaskReview {
  task_id: string | null;
  status: string | null;
  verdict: string | null;
  reasons: string | null;
}

export interface PwnAgentTaskWaiting {
  /** `account`, `question` or `approval`; an unknown value is kept as text. */
  kind: string | null;
  text: string | null;
  message_id: number | null;
  since: string | null;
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

/**
 * Answer of `POST /pwnagent/board/{task_id}/redispatch` (`docs/api.md`
 * "Relaunch a blocked task"): `200 {task}`, the same task now `proposed` with
 * its saved progress kept. Refusals: `404` plain-text `detail`; `409`
 * `{detail: {code, text}}` with `not_blocked` (also the loser of two
 * simultaneous calls) or `run_closed`, or a plain-text `detail` when there is
 * no active session.
 */
export interface PwnAgentRedispatchResponse {
  task: PwnAgentTask;
}

/** One tool call a specialist made during a step, as the server publishes it. */
export interface PwnAgentStepCall {
  /** Tool name (`replay_flow`, `trigger_scan`...). */
  tool: string;
  /** Compact JSON text of the call's arguments, exactly as sent. */
  arguments: string;
  /** `ok`, `error` or `pending`; any other text is kept as the server sent it. */
  status: string;
  /** Result text, or `null` when the call produced none. */
  result: string | null;
  /** True when the server cut `result` short. */
  result_truncated: boolean;
}

/**
 * One step of a task (`GET /pwnagent/board/{task_id}/steps`):
 * - `seq` orders the list and is the cursor (`after`);
 * - `attempt` goes up when the task is relaunched;
 * - `step` is the step number inside the attempt;
 * - `text` is what the specialist wrote, or `null` when it only used tools.
 * `arguments`, `result` and `text` are target data: plain text, never HTML.
 */
export interface PwnAgentStep {
  seq: number;
  attempt: number;
  step: number;
  /** ISO timestamp with a zone. */
  at: string;
  text: string | null;
  calls: PwnAgentStepCall[];
}

/** Answer of `GET /pwnagent/board/{task_id}/steps`: one page, ascending `seq`. */
export interface PwnAgentStepsResponse {
  data: PwnAgentStep[];
  has_more: boolean;
}

export interface PwnAgentTurnsResponse {
  data: PwnAgentTurn[];
}

export interface PwnAgentCreateParticipantResponse {
  id: string;
  name: string;
  cap: string;
}

/**
 * Answer of `POST /pwnagent/runs/{run_id}/pause` and `/resume`: `200 {run}`,
 * the run carrying its `autonomy` object.
 */
export interface PwnAgentRunResponse {
  run: PwnAgentRunItem;
}
