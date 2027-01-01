/**
 * Run-insights reads of pwnagent (`/api/v1/pwnagent/coverage` and
 * `/api/v1/pwnagent/metrics`, contract v1). Both are read-only and accept any
 * token.
 *
 * `run_id` follows the same rules as every other run-scoped read: omitted
 * means the active run (`409` when there is none), an unknown one is `404`.
 * The failure carries the HTTP status in an {@link ApiRequestError}, so the
 * page decides by status and never by the message text. The two reads are
 * independent: the caller fires them apart and one refusal never hides the
 * other answer.
 */
import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { ApiRequestError } from "@/api/requestError";
import type { RunCoverage, RunMetrics } from "./types";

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
  if (!res.ok) throw new ApiRequestError(res.status, await errorDetail(res));
  return res.json() as Promise<T>;
}

function runQuery(runId?: string | null): string {
  return runId ? `?run_id=${encodeURIComponent(runId)}` : "";
}

/** `GET /pwnagent/coverage?run_id=`: the run's host coverage (board contract section 4). */
export async function getRunCoverage(runId?: string | null): Promise<RunCoverage> {
  return getJson<RunCoverage>(`/pwnagent/coverage${runQuery(runId)}`);
}

/** `GET /pwnagent/metrics?run_id=`: per-role tasks, cost, reviews and proposals (section 5). */
export async function getRunMetrics(runId?: string | null): Promise<RunMetrics> {
  return getJson<RunMetrics>(`/pwnagent/metrics${runQuery(runId)}`);
}
