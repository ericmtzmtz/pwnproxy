import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { ApiRequestError } from "@/api/requestError";
import type { FlowRecord, FlowSummary } from "./types";

/** The optional filters `GET /flows` accepts (names match the server). */
export interface FlowListParams {
  limit?: number;
  offset?: number;
  /** Case-insensitive substring of the whole URL. */
  q?: string;
  /** Exact method, case-insensitive. */
  method?: string;
  /** Exact status code. */
  status_code?: number;
  /** Status band (2, 3, 4, 5). */
  status_class?: 2 | 3 | 4 | 5;
  /** Hostname only (confirmed in Python). */
  host?: string;
  /** Only flows with id below this (older page). */
  before_id?: number;
}

function flowQuery(params: FlowListParams): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null) continue;
    search.set(key, String(value));
  }
  return search.toString();
}

/** List pages ask the server for the summary columns only: a 100-flow page
 *  of real bodies is megabytes and the table never shows a header or a body.
 *  A server that predates the parameter ignores it and answers full rows,
 *  which are a valid `FlowSummary` (same fields, payload ignored). */
const LIST_PARAMS = { include_bodies: false } as const;

export async function listFlows(limit = 50, offset = 0): Promise<FlowSummary[]> {
  return listFlowPage({ limit, offset });
}

/** One page of flow summaries, newest first, under the given filters. */
export async function listFlowPage(params: FlowListParams = {}): Promise<FlowSummary[]> {
  const query = flowQuery({ limit: 50, ...LIST_PARAMS, ...params });
  const res = await apiFetch(`${API_BASE}/flows?${query}`);
  if (!res.ok) throw new ApiRequestError(res.status, `Failed to list flows: HTTP ${res.status}`);
  return res.json();
}

export async function getFlow(id: number): Promise<FlowRecord> {
  const res = await apiFetch(`${API_BASE}/flows/${id}`);
  if (!res.ok) throw new ApiRequestError(res.status, `Flow ${id} not found`);
  return res.json();
}

export async function deleteFlow(id: number): Promise<void> {
  const res = await apiFetch(`${API_BASE}/flows/${id}`, { method: "DELETE" });
  if (!res.ok && res.status !== 204) throw new Error(`Failed to delete flow ${id}`);
}

export async function outscopeFlow(id: number): Promise<void> {
  const res = await apiFetch(`${API_BASE}/flows/${id}/outscope`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  if (!res.ok) throw new Error(`Failed to outscope flow ${id}`);
}
