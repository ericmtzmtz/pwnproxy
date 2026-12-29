import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type {
  HuntApprovalsResponse,
  HuntBudgetResponse,
  HuntCandidatesResponse,
  HuntEventsResponse,
  HuntRunItem,
  HuntRunsResponse,
} from "./types";

async function getJson<T>(path: string): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`);
  if (!res.ok) {
    const err = (await res.json().catch(() => null)) as { detail?: string } | null;
    throw new Error(err?.detail ?? `Failed to load hunt data (${res.status})`);
  }
  return res.json() as Promise<T>;
}

function withParams(path: string, params: Record<string, string | number | undefined>): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) query.set(key, String(value));
  }
  const qs = query.toString();
  return qs ? `${path}?${qs}` : path;
}

export async function listHuntRuns(
  params: { status?: string; limit?: number; offset?: number } = {},
): Promise<HuntRunsResponse> {
  return getJson<HuntRunsResponse>(withParams("/hunt/runs", { ...params }));
}

export async function getHuntRun(runId: string): Promise<HuntRunItem> {
  return getJson<HuntRunItem>(`/hunt/runs/${encodeURIComponent(runId)}`);
}

/** Session-wide event cursor page: ascending ids after `afterId`. */
export async function listHuntEvents(
  params: { afterId?: number; runId?: string; limit?: number } = {},
): Promise<HuntEventsResponse> {
  return getJson<HuntEventsResponse>(
    withParams("/hunt/events", {
      after_id: params.afterId,
      run_id: params.runId,
      limit: params.limit,
    }),
  );
}

export async function listHuntCandidates(
  runId: string,
  status?: string,
): Promise<HuntCandidatesResponse> {
  return getJson<HuntCandidatesResponse>(
    withParams(`/hunt/runs/${encodeURIComponent(runId)}/candidates`, { status }),
  );
}

export async function listHuntApprovals(runId: string): Promise<HuntApprovalsResponse> {
  return getJson<HuntApprovalsResponse>(`/hunt/runs/${encodeURIComponent(runId)}/approvals`);
}

export async function getHuntBudget(runId: string): Promise<HuntBudgetResponse> {
  return getJson<HuntBudgetResponse>(`/hunt/runs/${encodeURIComponent(runId)}/budget`);
}
