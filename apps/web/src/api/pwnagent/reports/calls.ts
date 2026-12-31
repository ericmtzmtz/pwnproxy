/**
 * Saved reports of the active session (`/api/v1/pwnagent/reports`, contract v1).
 *
 * Every failure carries the HTTP status in an {@link ApiRequestError}, because
 * the page decides by status and never by the message text: `409` means "no
 * active session", `404` means "this report is not in this session". A non-ok
 * answer throws before any body is read, so `errorDetail` below only runs on a
 * server refusal that already said why.
 */
import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { ApiRequestError } from "@/api/requestError";
import type {
  SavedReportDetail,
  SavedReportListResponse,
  SavedReportSummary,
} from "./types";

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

export interface SavedReportListQuery {
  /** Only the reports of one run (`?run_id=`); omit for the whole session. */
  runId?: string | null;
  limit?: number;
  offset?: number;
}

/** `GET /pwnagent/reports`: newest first, only the latest version of each series. */
export async function listSavedReports(
  query: SavedReportListQuery = {},
): Promise<SavedReportListResponse> {
  const params = new URLSearchParams();
  if (query.runId) params.set("run_id", query.runId);
  if (query.limit !== undefined) params.set("limit", String(query.limit));
  if (query.offset !== undefined) params.set("offset", String(query.offset));
  const qs = params.toString();
  return getJson<SavedReportListResponse>(
    `/pwnagent/reports${qs === "" ? "" : `?${qs}`}`,
  );
}

/** `GET /pwnagent/reports/{id}`: summary, Markdown and the versions of the series. */
export async function getSavedReport(id: number): Promise<SavedReportDetail> {
  return getJson<SavedReportDetail>(`/pwnagent/reports/${id}`);
}

/**
 * `GET /pwnagent/reports/{id}/download` as a Blob.
 *
 * Goes through `apiFetch` so the `Authorization` header travels; a plain `<a href>`
 * would send no token and the server would answer `401`. The caller owns the
 * returned Blob (and any object URL it builds from it).
 */
export async function fetchSavedReportMarkdown(id: number): Promise<Blob> {
  const res = await apiFetch(`${API_BASE}/pwnagent/reports/${id}/download`);
  if (!res.ok) throw new ApiRequestError(res.status, await errorDetail(res));
  return res.blob();
}

/** The attachment name the server sends (`Content-Disposition`), for the Blob save. */
export function savedReportFilename(item: Pick<SavedReportSummary, "id">): string {
  return `pwnagent-report-${item.id}.md`;
}
