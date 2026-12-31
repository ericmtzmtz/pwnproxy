import type {
  InterceptStatus,
  PendingFlow,
  PendingFlowDetail,
  ForwardEditedBody,
} from "./types";
import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";

/**
 * The server answers a refused edit with a string `detail`, or with the
 * structured target-policy object (`{reason, message, urls}`): show the
 * server's own message instead of "[object Object]".
 */
export function editErrorMessage(detail: unknown, fallback: string): string {
  if (typeof detail === "string") return detail || fallback;
  if (detail && typeof detail === "object" && typeof (detail as { message?: unknown }).message === "string") {
    return (detail as { message: string }).message;
  }
  return fallback;
}

async function failure(res: Response, fallback: string): Promise<Error> {
  const body = await res.json().catch(() => null);
  const detail = body && typeof body === "object" ? (body as { detail?: unknown }).detail : null;
  return new Error(editErrorMessage(detail, fallback));
}

export async function getStatus(): Promise<InterceptStatus> {
  const res = await apiFetch(`${API_BASE}/interceptor/status`);
  if (!res.ok) throw new Error("Failed to get interceptor status");
  return res.json();
}

export async function toggleIntercept(): Promise<InterceptStatus> {
  const res = await apiFetch(`${API_BASE}/interceptor/toggle`, { method: "PUT" });
  if (!res.ok) throw await failure(res, "Failed to toggle interceptor");
  return res.json();
}

export async function getPending(): Promise<PendingFlow[]> {
  const res = await apiFetch(`${API_BASE}/interceptor/pending`);
  if (!res.ok) throw new Error("Failed to get pending flows");
  return res.json();
}

export async function getPendingDetail(flowId: string): Promise<PendingFlowDetail> {
  const res = await apiFetch(`${API_BASE}/interceptor/pending/${flowId}`);
  if (!res.ok) throw await failure(res, "Failed to load the held flow");
  return res.json();
}

export async function forwardFlow(flowId: string): Promise<void> {
  const res = await apiFetch(`${API_BASE}/interceptor/forward/${flowId}`, { method: "POST" });
  if (!res.ok) throw await failure(res, "Failed to forward flow");
}

/** Validate, edit and forward in one request; the server resumes only on success. */
export async function forwardEdited(flowId: string, body: ForwardEditedBody): Promise<void> {
  const res = await apiFetch(`${API_BASE}/interceptor/forward/${flowId}/edited`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw await failure(res, "Failed to forward the edited flow");
}

export async function dropFlow(flowId: string): Promise<void> {
  const res = await apiFetch(`${API_BASE}/interceptor/drop/${flowId}`, { method: "POST" });
  if (!res.ok) throw await failure(res, "Failed to drop flow");
}

export async function forwardAll(): Promise<{ count: number }> {
  const res = await apiFetch(`${API_BASE}/interceptor/forward-all`, { method: "POST" });
  if (!res.ok) throw await failure(res, "Failed to forward all");
  return res.json();
}

export async function dropAll(): Promise<{ count: number }> {
  const res = await apiFetch(`${API_BASE}/interceptor/drop-all`, { method: "POST" });
  if (!res.ok) throw await failure(res, "Failed to drop all");
  return res.json();
}
