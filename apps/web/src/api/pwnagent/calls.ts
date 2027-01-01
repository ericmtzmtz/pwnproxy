import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type {
  PwnAgentBoardResponse,
  PwnAgentChatResponse,
  PwnAgentCreateParticipantResponse,
  PwnAgentKickResponse,
  PwnAgentPostChatResponse,
  PwnAgentState,
  PwnAgentStopResponse,
  PwnAgentTask,
  PwnAgentTaskResponse,
  PwnAgentTaskStatus,
  PwnAgentTurn,
  PwnAgentTurnsResponse,
} from "./types";

/** Cooperative attribution header (D10): optional on every write. */
const PARTICIPANT_HEADER = "X-PwnAgent-Participant";

/** One failed pwnagent call: the message is for people, `status` is for rules. */
export class PwnAgentRequestError extends Error {
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "PwnAgentRequestError";
    this.status = status;
  }
}

async function errorDetail(res: Response): Promise<string> {
  const err = (await res.json().catch(() => null)) as { detail?: unknown } | null;
  const detail = err?.detail;
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail)) {
    const msgs = detail
      .map((item) =>
        item && typeof item === "object" && "msg" in item ? String(item.msg) : "",
      )
      .filter(Boolean);
    if (msgs.length > 0) return msgs.join("; ");
  }
  return `Request failed (${res.status})`;
}

async function getJson<T>(path: string): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`);
  if (!res.ok) throw new PwnAgentRequestError(await errorDetail(res), res.status);
  return res.json() as Promise<T>;
}

async function sendJson<T>(path: string, init: RequestInit): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`, init);
  if (!res.ok) throw new PwnAgentRequestError(await errorDetail(res), res.status);
  return res.json() as Promise<T>;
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

export async function kickPwnAgent(body: {
  goal?: string;
  title?: string;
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
 * Stop a run's pending work (`POST /pwnagent/runs/{run_id}/stop`): cancels
 * its queued turn and flags its running one. The run itself stays open.
 */
export async function stopPwnAgentRun(runId: string): Promise<PwnAgentStopResponse> {
  return sendJson<PwnAgentStopResponse>(
    `/pwnagent/runs/${encodeURIComponent(runId)}/stop`,
    { method: "POST" },
  );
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
