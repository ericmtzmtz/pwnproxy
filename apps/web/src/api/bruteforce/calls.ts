import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type { BruteforceStartRequest, CrawlStatus, WordlistInfo } from "./types";

/**
 * Start-refusal wording: the server owns it. The target policy answers with a
 * structured `detail` (`{reason, message, urls}`); show `message` verbatim.
 */
function startErrorMessage(detail: unknown, fallback: string): string {
  if (typeof detail === "string") return detail || fallback;
  if (detail && typeof detail === "object" && typeof (detail as { message?: unknown }).message === "string") {
    return (detail as { message: string }).message;
  }
  return fallback;
}

export async function startBruteforce(req: BruteforceStartRequest): Promise<{ job_id: number; status: string; total_estimated: number }> {
  const res = await apiFetch(`${API_BASE}/bruteforce/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(startErrorMessage(err.detail, "Failed to start bruteforce"));
  }
  return res.json();
}

export async function stopBruteforce(): Promise<{ stopped: boolean; job_id?: number }> {
  const res = await apiFetch(`${API_BASE}/bruteforce/stop`, { method: "POST" });
  if (!res.ok) throw new Error("Failed to stop bruteforce");
  return res.json();
}

export async function getBruteforceStatus(): Promise<CrawlStatus> {
  const res = await apiFetch(`${API_BASE}/crawler/status`);
  if (!res.ok) throw new Error("Failed to get status");
  return res.json();
}

export async function listWordlists(): Promise<{ wordlists: WordlistInfo[] }> {
  const res = await apiFetch(`${API_BASE}/bruteforce/wordlists`);
  if (!res.ok) throw new Error("Failed to list wordlists");
  return res.json();
}
