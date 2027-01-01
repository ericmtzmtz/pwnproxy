/**
 * Default mode and limits of PwnAgent runs (`GET`/`PUT /api/v1/pwnagent/limits`,
 * `docs/api.md` "Run limits and mode").
 *
 * Both routes work without an active session. `PUT` needs the `full` token
 * (`403` for `agent`), and an invalid field answers `422`
 * `{detail: {field, message}}` naming the dotted field (`mode`,
 * `limits.cost_usd`). Every failure throws {@link PwnAgentRequestError}, which
 * keeps `status` and `field` so the caller never reads the message text.
 */
import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { PwnAgentRequestError, runControlError } from "../calls";
import type { PwnAgentRunResponse } from "../types";
import type { RunLimitsChangeBody, RunLimitsPatch, RunLimitsResponse } from "./types";

/** `GET /pwnagent/limits`: the current mode, the modes offered and the limits. */
export async function getRunLimits(): Promise<RunLimitsResponse> {
  const res = await apiFetch(`${API_BASE}/pwnagent/limits`);
  if (!res.ok) throw await limitsError(res);
  return (await res.json()) as RunLimitsResponse;
}

/**
 * `PUT /pwnagent/limits`: only what the patch sends changes; `null` restores
 * the factory value of that limit. Answers the same body as `GET`.
 */
export async function putRunLimits(patch: RunLimitsPatch): Promise<RunLimitsResponse> {
  const res = await apiFetch(`${API_BASE}/pwnagent/limits`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
  if (!res.ok) throw await limitsError(res);
  return (await res.json()) as RunLimitsResponse;
}

/**
 * `PATCH /pwnagent/runs/{run_id}/limits`: the run's OWN limits, all or
 * nothing (`docs/api.md` "Run limits and mode"). *limits* holds only the keys
 * that changed — `mode` never travels here — and `resume: true` also continues
 * a paused run. Answers `200 {run}`, the same body as pause/resume.
 *
 * A `422 {detail: {field, message}}` throws {@link PwnAgentRequestError} (with
 * `field`, e.g. `limits.cost_usd`); `409 {detail: {code, text}}` (`external_run`,
 * `run_closed`, `no_limits`, and with `resume`: `other_run_active` carrying
 * `run_id`, `scope_disabled`, `limit_reached`) and `403`/`404` throw the same
 * {@link PwnAgentRunControlError} pause/resume throw.
 */
export async function patchRunLimits(
  runId: string,
  limits: Record<string, number>,
  resume: boolean,
): Promise<PwnAgentRunResponse> {
  const body: RunLimitsChangeBody = { limits, resume };
  const res = await apiFetch(
    `${API_BASE}/pwnagent/runs/${encodeURIComponent(runId)}/limits`,
    {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
  );
  if (!res.ok) {
    if (res.status === 422) throw await runLimitsUnprocessable(res);
    throw await runControlError(res);
  }
  return (await res.json()) as PwnAgentRunResponse;
}

/** One refused `422` of the run's limits: the same shape `PUT /limits` answers. */
async function runLimitsUnprocessable(res: Response): Promise<PwnAgentRequestError> {
  return limitsError(res);
}

/**
 * One failed limits answer as {@link PwnAgentRequestError}: `detail` is a
 * sentence, an array of validation items or `{field, message}`. The `422`
 * object is the only one that names a field.
 */
export async function limitsError(res: Response): Promise<PwnAgentRequestError> {
  const err = (await res.json().catch(() => null)) as { detail?: unknown } | null;
  const detail = err?.detail;
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    const obj = detail as { field?: unknown; message?: unknown; text?: unknown };
    const field = typeof obj.field === "string" && obj.field ? obj.field : null;
    const message =
      typeof obj.message === "string" && obj.message
        ? obj.message
        : typeof obj.text === "string" && obj.text
          ? obj.text
          : null;
    if (field !== null || message !== null) {
      return new PwnAgentRequestError(message ?? `Request failed (${res.status})`, res.status, field);
    }
  }
  if (typeof detail === "string" && detail) {
    return new PwnAgentRequestError(detail, res.status, null);
  }
  if (Array.isArray(detail)) {
    const msgs = detail
      .map((item) => (item && typeof item === "object" && "msg" in item ? String(item.msg) : ""))
      .filter(Boolean);
    if (msgs.length > 0) {
      return new PwnAgentRequestError(msgs.join("; "), res.status, null);
    }
  }
  return new PwnAgentRequestError(`Request failed (${res.status})`, res.status, null);
}
