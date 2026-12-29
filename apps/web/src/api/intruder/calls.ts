import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type { IntruderRunRequest, IntruderRunResponse, WordlistEntry } from "./types";

/**
 * Scope-gate wording: the server owns it. The target policy answers with a
 * structured `detail` (`{reason, message, urls}` — see TargetBlockedDetail);
 * show `message` verbatim instead of rendering "[object Object]". Plain-text
 * details (validation) still work.
 */
function errorMessage(detail: unknown, fallback: string): string {
  if (typeof detail === "string") return detail || fallback;
  if (detail && typeof detail === "object" && typeof (detail as { message?: unknown }).message === "string") {
    return (detail as { message: string }).message;
  }
  return fallback;
}

export async function runIntruder(body: IntruderRunRequest): Promise<IntruderRunResponse> {
  const res = await apiFetch(`${API_BASE}/intruder/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(errorMessage(err.detail, "Failed to run intruder"));
  }
  return res.json();
}

export async function listWordlists(dir = ""): Promise<WordlistEntry[]> {
  const params = dir ? `?dir=${encodeURIComponent(dir)}` : "";
  const res = await apiFetch(`${API_BASE}/intruder/wordlists${params}`);
  if (!res.ok) throw new Error("Failed to list wordlists");
  return res.json();
}
