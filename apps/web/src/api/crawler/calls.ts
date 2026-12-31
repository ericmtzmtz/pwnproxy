import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { ApiRequestError } from "@/api/requestError";
import type { PaginatedDiscoveredUrls, CrawlStartRequest, CrawlStatus } from "./types";

/**
 * Start-refusal wording: the server owns it. The target policy answers with a
 * structured `detail` (`{reason, message, urls}` — see TargetBlockedDetail);
 * show `message` verbatim instead of mapping `reason` codes here or rendering
 * "[object Object]". Plain-text details (busy slot, validation) still work.
 */
function startErrorMessage(detail: unknown, fallback: string): string {
  if (typeof detail === "string") return detail || fallback;
  if (detail && typeof detail === "object" && typeof (detail as { message?: unknown }).message === "string") {
    return (detail as { message: string }).message;
  }
  return fallback;
}

export async function listDiscoveredUrls(
  page = 1,
  perPage = 50,
  source?: string,
): Promise<PaginatedDiscoveredUrls> {
  const params = new URLSearchParams({ page: String(page), per_page: String(perPage) });
  if (source) params.set("source", source);
  const res = await apiFetch(`${API_BASE}/crawler/urls?${params}`);
  if (!res.ok) throw new ApiRequestError(res.status, `Failed to list crawler URLs: HTTP ${res.status}`);
  return res.json();
}

export async function startCrawl(req: CrawlStartRequest): Promise<{ job_id: number; status: string }> {
  const res = await apiFetch(`${API_BASE}/crawler/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(startErrorMessage(err.detail, "Failed to start crawl"));
  }
  return res.json();
}

export async function stopCrawl(): Promise<{ stopped: boolean; job_id?: number }> {
  const res = await apiFetch(`${API_BASE}/crawler/stop`, { method: "POST" });
  if (!res.ok) throw new Error("Failed to stop crawl");
  return res.json();
}

export async function getCrawlStatus(): Promise<CrawlStatus> {
  const res = await apiFetch(`${API_BASE}/crawler/status`);
  if (!res.ok) throw new Error("Failed to get crawl status");
  return res.json();
}
