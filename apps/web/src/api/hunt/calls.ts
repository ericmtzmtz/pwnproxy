import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type {
  HuntApprovalItem,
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

/**
 * Decide one pending approval (`POST /hunt/approvals/{id}/decision`).
 * Needs the `full` token scope server-side; a lesser token gets `403`.
 * Answers the decided approval item.
 */
export async function decideHuntApproval(
  approvalId: number,
  decision: "approved" | "rejected",
  reason?: string,
): Promise<HuntApprovalItem> {
  const res = await apiFetch(`${API_BASE}/hunt/approvals/${approvalId}/decision`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      decision,
      ...(reason !== undefined ? { decision_reason: reason } : {}),
    }),
  });
  if (!res.ok) {
    const err = (await res.json().catch(() => null)) as { detail?: unknown } | null;
    const detail = err?.detail;
    if (typeof detail === "string" && detail) throw new Error(detail);
    if (Array.isArray(detail)) {
      const msgs = detail
        .map((item) =>
          item && typeof item === "object" && "msg" in item ? String(item.msg) : "",
        )
        .filter(Boolean);
      if (msgs.length > 0) throw new Error(msgs.join("; "));
    }
    throw new Error(`Failed to decide approval (${res.status})`);
  }
  return res.json() as Promise<HuntApprovalItem>;
}
