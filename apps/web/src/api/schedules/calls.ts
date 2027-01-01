/**
 * Calls of the session's schedules (`/api/v1/pwnagent/schedules`, docs/api.md
 * «Schedules and external messages»). Every write needs the `full` token; a
 * read accepts any token. The server decides: `422` carries its own detail
 * text (bad kind/spec/tz/action, an interval under 15 minutes), `409` no
 * active session, `503` the storage engine is missing, `403` the token scope.
 * All of them arrive as {@link SchedulesRequestError} with `status` so the
 * page can tell them apart without reading the message text.
 */

import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type {
  Schedule,
  ScheduleCreateBody,
  SchedulePatchBody,
} from "./types";

/** One failed schedules call: `status` for rules, `detail` is the server's text. */
export class SchedulesRequestError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "SchedulesRequestError";
    this.status = status;
  }
}

/**
 * The server's `detail` as one line of text: a plain string (the 404/409/503
 * and `ScheduleSpecError` `422` shape) or FastAPI's validation list of
 * `{loc, msg}` entries (a body-shape `422`).
 */
export function detailText(detail: unknown): string | null {
  if (typeof detail === "string") {
    const trimmed = detail.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (Array.isArray(detail)) {
    const parts = detail
      .map((item) => {
        if (item && typeof item === "object" && "msg" in item) {
          const msg = (item as { msg?: unknown }).msg;
          if (typeof msg === "string" && msg.trim().length > 0) {
            const loc = (item as { loc?: unknown }).loc;
            const field =
              Array.isArray(loc) && loc.length > 0 ? String(loc[loc.length - 1]) : "";
            return field ? `${field}: ${msg}` : msg;
          }
        }
        return "";
      })
      .filter(Boolean);
    return parts.length > 0 ? parts.join("; ") : null;
  }
  return null;
}

async function failure(res: Response): Promise<SchedulesRequestError> {
  const body = (await res.json().catch(() => null)) as { detail?: unknown } | null;
  const text = detailText(body?.detail ?? null) ?? `Request failed (${res.status})`;
  return new SchedulesRequestError(res.status, text);
}

/** `GET /pwnagent/schedules`: every schedule of the active session, oldest first. */
export async function listSchedules(): Promise<Schedule[]> {
  const res = await apiFetch(`${API_BASE}/pwnagent/schedules`);
  if (!res.ok) throw await failure(res);
  const body = (await res.json()) as { data: Schedule[] };
  return body.data;
}

/** `POST /pwnagent/schedules`: `201` with the created row. */
export async function createSchedule(body: ScheduleCreateBody): Promise<Schedule> {
  const res = await apiFetch(`${API_BASE}/pwnagent/schedules`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw await failure(res);
  return (await res.json()) as Schedule;
}

/** `PATCH /pwnagent/schedules/{id}`: `200` with the updated row. */
export async function patchSchedule(
  scheduleId: string,
  body: SchedulePatchBody,
): Promise<Schedule> {
  const res = await apiFetch(
    `${API_BASE}/pwnagent/schedules/${encodeURIComponent(scheduleId)}`,
    {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
  );
  if (!res.ok) throw await failure(res);
  return (await res.json()) as Schedule;
}

/** `DELETE /pwnagent/schedules/{id}`: `204` with no body. */
export async function deleteSchedule(scheduleId: string): Promise<void> {
  const res = await apiFetch(
    `${API_BASE}/pwnagent/schedules/${encodeURIComponent(scheduleId)}`,
    { method: "DELETE" },
  );
  if (!res.ok) throw await failure(res);
}
