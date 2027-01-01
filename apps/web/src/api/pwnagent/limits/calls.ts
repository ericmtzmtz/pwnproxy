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
import { PwnAgentRequestError } from "../calls";
import type { RunLimitsPatch, RunLimitsResponse } from "./types";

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
 * One failed limits answer as {@link PwnAgentRequestError}: `detail` is a
 * sentence, an array of validation items or `{field, message}`. The `422`
 * object is the only one that names a field.
 */
async function limitsError(res: Response): Promise<PwnAgentRequestError> {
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
