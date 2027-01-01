/**
 * Roles readiness of the pwnagent catalog (`GET /api/v1/pwnagent/readiness`,
 * contract v1).
 *
 * Only informs: nothing here changes or blocks anything. Any valid token may
 * read it (no session gate), so a `401` is the only auth answer; any non-ok
 * answer throws an {@link ApiRequestError} carrying the status, and the
 * dialog shows a discreet line instead of blocking the kick.
 */
import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { ApiRequestError } from "@/api/requestError";
import type { RolesReadinessResponse } from "./types";

async function errorDetail(res: Response): Promise<string> {
  const err = (await res.json().catch(() => null)) as { detail?: unknown } | null;
  const detail = err?.detail;
  if (typeof detail === "string" && detail) return detail;
  return `Request failed (${res.status})`;
}

/** `GET /pwnagent/readiness`: the orchestrator and reviewer roles, in that order. */
export async function getRolesReadiness(): Promise<RolesReadinessResponse> {
  const res = await apiFetch(`${API_BASE}/pwnagent/readiness`);
  if (!res.ok) throw new ApiRequestError(res.status, await errorDetail(res));
  return res.json() as Promise<RolesReadinessResponse>;
}
