import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type {
  PwnAgentBoardResponse,
  PwnAgentChatResponse,
  PwnAgentCreateParticipantResponse,
  PwnAgentKickResponse,
  PwnAgentPostChatResponse,
  PwnAgentRedispatchResponse,
  PwnAgentRunResponse,
  PwnAgentState,
  PwnAgentStepsResponse,
  PwnAgentTask,
  PwnAgentTaskResponse,
  PwnAgentTaskStatus,
  PwnAgentTurn,
  PwnAgentTurnsResponse,
} from "./types";

/** Cooperative attribution header (D10): optional on every write. */
const PARTICIPANT_HEADER = "X-PwnAgent-Participant";

/**
 * One failed pwnagent call: the message is for people, `status` is for rules.
 * `field` is the dotted field a `422 {detail: {field, message}}` names
 * (`mode`, `limits.cost_usd`), or `null` when the answer named none.
 */
export class PwnAgentRequestError extends Error {
  readonly status: number;
  readonly field: string | null;
  constructor(message: string, status: number, field: string | null = null) {
    super(message);
    this.name = "PwnAgentRequestError";
    this.status = status;
    this.field = field;
  }
}

/**
 * Answer of the pause/resume routes (docs/api.md "Pause and resume"): `409`
 * `{detail: {code, text, run_id?}}` with `code` one of `run_closed`,
 * `external_run`, `other_run_active` (carries the active run's `run_id`),
 * `scope_disabled`; `404`/`403` carry a plain-text `detail`. `code` and
 * `run_id` stay `null` for those text answers so the caller reads them as text.
 */
export class PwnAgentRunControlError extends Error {
  readonly status: number;
  readonly code: string | null;
  readonly text: string;
  readonly runId: string | null;
  constructor(args: {
    status: number;
    code: string | null;
    text: string;
    runId: string | null;
  }) {
    super(args.text);
    this.name = "PwnAgentRunControlError";
    this.status = args.status;
    this.code = args.code;
    this.text = args.text;
    this.runId = args.runId;
  }
}

/**
 * Already-split `detail` of a failed answer: a sentence, a `{code, text}`
 * object or the `422` limit shape `{field, message}` that `PUT /limits` and
 * `POST /kick` answer.
 */
function errorParts(detail: unknown): {
  text: string | null;
  code: string | null;
  runId: string | null;
  field: string | null;
} {
  const text = (value: unknown): string | null =>
    typeof value === "string" && value.trim() !== "" ? value : null;
  if (typeof detail === "string") return { text: text(detail), code: null, runId: null, field: null };
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    const obj = detail as {
      code?: unknown;
      text?: unknown;
      run_id?: unknown;
      field?: unknown;
      message?: unknown;
    };
    return {
      text: text(obj.text) ?? text(obj.message),
      code: text(obj.code),
      runId: text(obj.run_id),
      field: text(obj.field),
    };
  }
  if (Array.isArray(detail)) {
    const msgs = detail
      .map((item) =>
        item && typeof item === "object" && "msg" in item ? String(item.msg) : "",
      )
      .filter(Boolean);
    return { text: msgs.length > 0 ? msgs.join("; ") : null, code: null, runId: null, field: null };
  }
  return { text: null, code: null, runId: null, field: null };
}

async function errorPartsOf(res: Response): Promise<{
  text: string | null;
  field: string | null;
}> {
  const err = (await res.json().catch(() => null)) as { detail?: unknown } | null;
  const parts = errorParts(err?.detail);
  return { text: parts.text, field: parts.field };
}

async function errorDetail(res: Response): Promise<string> {
  const parts = await errorPartsOf(res);
  if (parts.text) return parts.text;
  return `Request failed (${res.status})`;
}

async function getJson<T>(path: string): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`);
  if (!res.ok) {
    const parts = await errorPartsOf(res);
    throw new PwnAgentRequestError(parts.text ?? `Request failed (${res.status})`, res.status, parts.field);
  }
  return res.json() as Promise<T>;
}

async function sendJson<T>(path: string, init: RequestInit): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`, init);
  if (!res.ok) {
    const parts = await errorPartsOf(res);
    throw new PwnAgentRequestError(parts.text ?? `Request failed (${res.status})`, res.status, parts.field);
  }
  return res.json() as Promise<T>;
}

/** POST a pause/resume route and keep its structured error (status, code, text, run_id). */
async function sendRunControl(
  runId: string,
  action: "pause" | "resume",
): Promise<PwnAgentRunResponse> {
  const res = await apiFetch(
    `${API_BASE}/pwnagent/runs/${encodeURIComponent(runId)}/${action}`,
    { method: "POST" },
  );
  if (!res.ok) throw await runControlError(res);
  return res.json() as Promise<PwnAgentRunResponse>;
}

/**
 * One failed pause/resume/redispatch/limits answer as
 * `PwnAgentRunControlError` (`409 {code, text}`, plain-text `404`/`403`).
 */
export async function runControlError(res: Response): Promise<PwnAgentRunControlError> {
  const err = (await res.json().catch(() => null)) as { detail?: unknown } | null;
  const parts = errorParts(err?.detail);
  return new PwnAgentRunControlError({
    status: res.status,
    code: parts.code,
    text: parts.text ?? `Request failed (${res.status})`,
    runId: parts.runId,
  });
}

function withParams(
  path: string,
  params: Record<string, string | number | undefined>,
): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) query.set(key, String(value));
  }
  const qs = query.toString();
  return qs ? `${path}?${qs}` : path;
}

function writeHeaders(participantId?: string): Record<string, string> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (participantId) headers[PARTICIPANT_HEADER] = participantId;
  return headers;
}

/**
 * `POST /pwnagent/kick`: `mode` and `limits` are the run's own copy for this
 * run only. Omitted takes the saved default; a sent value overrides it for
 * this run. An explicit `null`, an unknown mode/key or an out-of-range number
 * answers `422 {detail: {field, message}}` and creates no run.
 */
export async function kickPwnAgent(body: {
  goal?: string;
  title?: string;
  mode?: string;
  limits?: Record<string, number>;
  /** Widen the earlier-run refusal to the same app at another address. */
  same_app?: boolean;
  /** Start from scratch: earlier runs refuse nothing. */
  ignore_history?: boolean;
}): Promise<PwnAgentKickResponse> {
  return sendJson<PwnAgentKickResponse>("/pwnagent/kick", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function getPwnAgentState(runId?: string): Promise<PwnAgentState> {
  return getJson<PwnAgentState>(withParams("/pwnagent/state", { run_id: runId }));
}

/** Chat cursor page: ascending messages after `afterId`. */
export async function listPwnAgentChat(
  params: { afterId?: number; limit?: number; runId?: string } = {},
): Promise<PwnAgentChatResponse> {
  return getJson<PwnAgentChatResponse>(
    withParams("/pwnagent/chat", {
      after_id: params.afterId,
      limit: params.limit,
      run_id: params.runId,
    }),
  );
}

export async function postPwnAgentChat(
  body: { text: string; in_reply_to?: number; run_id?: string },
  participantId?: string,
): Promise<PwnAgentPostChatResponse> {
  return sendJson<PwnAgentPostChatResponse>("/pwnagent/chat", {
    method: "POST",
    headers: writeHeaders(participantId),
    body: JSON.stringify(body),
  });
}

/**
 * `GET /pwnagent/board`: with `summary=preview` each task's `summary` is cut
 * to its first 300 characters and `summary_truncated` says so (contract v1,
 * `docs/api.md`). The board page asks for the preview; the whole task comes
 * from `getPwnAgentTask` when one is opened.
 */
export async function listPwnAgentBoard(
  params: { runId?: string; status?: string; summary?: "preview" } = {},
): Promise<PwnAgentBoardResponse> {
  return getJson<PwnAgentBoardResponse>(
    withParams("/pwnagent/board", {
      run_id: params.runId,
      status: params.status,
      summary: params.summary,
    }),
  );
}

/**
 * `GET /pwnagent/board/{task_id}`: one task with its whole summary. `404`
 * (a `PwnAgentRequestError` with `status: 404`) when the task does not exist
 * in the active session.
 */
export async function getPwnAgentTask(taskId: string): Promise<PwnAgentTask> {
  const res = await getJson<PwnAgentTaskResponse>(
    `/pwnagent/board/${encodeURIComponent(taskId)}`,
  );
  return res.data;
}

/**
 * `GET /pwnagent/board/{task_id}/steps?after=&limit=`: one page of the steps
 * the specialist took on the task, ascending by `seq` (`after` = the last
 * `seq` already read; `limit` 1..200). `has_more` says another page follows.
 * `404` (`PwnAgentRequestError` with `status: 404`) also comes from an older
 * server without the route; `409` when there is no active session.
 */
export async function listPwnAgentTaskSteps(
  taskId: string,
  params: { after?: number; limit?: number } = {},
): Promise<PwnAgentStepsResponse> {
  return getJson<PwnAgentStepsResponse>(
    withParams(`/pwnagent/board/${encodeURIComponent(taskId)}/steps`, {
      after: params.after,
      limit: params.limit,
    }),
  );
}

export async function createPwnAgentTask(
  body: {
    title: string;
    role: string;
    run_id?: string;
    host?: string;
    question?: string;
    budget?: number;
    priority?: number;
  },
  participantId?: string,
): Promise<PwnAgentTask> {
  return sendJson<PwnAgentTask>("/pwnagent/board", {
    method: "POST",
    headers: writeHeaders(participantId),
    body: JSON.stringify(body),
  });
}

/**
 * `PATCH /pwnagent/board/{task_id}`. `reason` (1..500 chars) only travels with
 * `status: "discarded"` (contract section 3): with any other status the
 * server answers `422`.
 */
export async function patchPwnAgentTask(
  taskId: string,
  body: { status?: PwnAgentTaskStatus; priority?: number; reason?: string },
  participantId?: string,
): Promise<PwnAgentTask> {
  return sendJson<PwnAgentTask>(`/pwnagent/board/${encodeURIComponent(taskId)}`, {
    method: "PATCH",
    headers: writeHeaders(participantId),
    body: JSON.stringify(body),
  });
}

/**
 * Relaunch a `blocked` task (`POST /pwnagent/board/{task_id}/redispatch`, no
 * body): `200 {task}`, the same task now `proposed` with `agent_state` kept.
 * Throws `PwnAgentRunControlError` on `404`/`403`/`409`: the `409 {code, text}`
 * carries `not_blocked` (the task is not blocked, also the loser of two
 * simultaneous calls) or `run_closed` (the run ended); a plain-text `detail`
 * (no active session, unknown task) keeps `code: null` and `text` so the
 * caller shows it as it comes.
 */
export async function redispatchPwnAgentTask(taskId: string): Promise<PwnAgentTask> {
  const res = await apiFetch(
    `${API_BASE}/pwnagent/board/${encodeURIComponent(taskId)}/redispatch`,
    { method: "POST" },
  );
  if (!res.ok) throw await runControlError(res);
  const answer = (await res.json()) as PwnAgentRedispatchResponse;
  return answer.task;
}

export async function enqueuePwnAgentTurn(
  body: { run_id: string; reason?: string },
  participantId?: string,
): Promise<{ turn: PwnAgentTurn }> {
  return sendJson<{ turn: PwnAgentTurn }>("/pwnagent/turns", {
    method: "POST",
    headers: writeHeaders(participantId),
    body: JSON.stringify(body),
  });
}

export async function listPwnAgentTurns(runId?: string): Promise<PwnAgentTurnsResponse> {
  return getJson<PwnAgentTurnsResponse>(withParams("/pwnagent/turns", { run_id: runId }));
}

/**
 * Pause a run (`POST /pwnagent/runs/{run_id}/pause`, no body): `200 {run}`.
 * Throws `PwnAgentRunControlError` on `404`/`403`/`409` (`run_closed`,
 * `external_run`). The pause takes effect at the current step: the answered
 * `autonomy.state` is `pausing` until the in-flight turn is cut.
 */
export async function pausePwnAgentRun(runId: string): Promise<PwnAgentRunResponse> {
  return sendRunControl(runId, "pause");
}

/**
 * Resume a paused run (`POST /pwnagent/runs/{run_id}/resume`, no body):
 * `200 {run}`. Idempotent when the run is already active. Throws
 * `PwnAgentRunControlError` on `409` (`run_closed`, `external_run`,
 * `other_run_active` with `runId`, `scope_disabled`).
 */
export async function resumePwnAgentRun(runId: string): Promise<PwnAgentRunResponse> {
  return sendRunControl(runId, "resume");
}

export async function createPwnAgentParticipant(
  name: string,
): Promise<PwnAgentCreateParticipantResponse> {
  return sendJson<PwnAgentCreateParticipantResponse>("/pwnagent/participants", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name }),
  });
}
