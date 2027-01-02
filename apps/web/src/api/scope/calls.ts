import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { ApiRequestError } from "@/api/requestError";

export interface ScopeConfig {
  in_scope: string[];
  out_of_scope: string[];
  enabled: boolean;
  /** Headers sent with every request pwnproxy makes to an in-scope host. */
  request_headers?: Record<string, string>;
  /**
   * Server verdict: may automatically captured traffic reach the active
   * scanners? Computed by the backend (`ScopeConfig.active_scan_allowed`);
   * the UI never recomputes it — it renders the verdict and the reason below.
   */
  active_scan_allowed: boolean;
  /** Why active scanning is paused, in words; `null` when it is allowed. */
  active_scan_blocked_reason: string | null;
}

/**
 * The API's `detail`: a sentence, or FastAPI's list of validation errors.
 * A list collapses to the union of its `msg` texts without the "Value error, "
 * prefix, so the page shows what the server refused, in words.
 */
function detailMessage(detail: unknown, fallback: string): string {
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => (item && typeof item.msg === "string" ? item.msg : ""))
      .map((msg) => msg.replace(/^Value error,\s*/, ""))
      .filter((msg) => msg.length > 0);
    if (messages.length > 0) return messages.join("; ");
  }
  return fallback;
}

export async function getScope(): Promise<ScopeConfig> {
  const res = await apiFetch(`${API_BASE}/sessions/scope`);
  if (!res.ok) throw new ApiRequestError(res.status, `Failed to get scope: HTTP ${res.status}`);
  return res.json();
}

/**
 * Save the scope rules. `requestHeaders` is sent ONLY when passed as the
 * second argument: the API keeps the stored headers when the key is absent
 * (a rule or toggle save must not touch them) and clears them when `{}`.
 */
export async function updateScope(
  scope: ScopeConfig,
  requestHeaders?: Record<string, string>,
): Promise<void> {
  const body: Record<string, unknown> = {
    in_scope: scope.in_scope,
    out_of_scope: scope.out_of_scope,
    enabled: scope.enabled,
  };
  if (requestHeaders !== undefined) body.request_headers = requestHeaders;
  const res = await apiFetch(`${API_BASE}/sessions/scope`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(detailMessage(err.detail, "Failed to update scope"));
  }
}
