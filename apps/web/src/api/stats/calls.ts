import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { ApiRequestError } from "@/api/requestError";
import type { StatsSummary } from "./types";

/**
 * Whole-session counts for the Dashboard. A `503` means the server could not
 * read its databases: the caller shows the card as unavailable, never as 0.
 */
export async function getStatsSummary(): Promise<StatsSummary> {
  const res = await apiFetch(`${API_BASE}/stats/summary`);
  if (!res.ok) {
    throw new ApiRequestError(res.status, `Failed to read stats: HTTP ${res.status}`);
  }
  return res.json();
}
