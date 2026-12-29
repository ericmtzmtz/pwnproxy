import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type { TriggerRequest, TriggerResponse, FlowTriggerRequest, FlowTriggerResponse } from "./types";

function errorMessage(err: { detail?: unknown }, fallback: string): string {
  const detail = err.detail;
  if (typeof detail === "string") return detail;
  // Target-gate refusals use the structured `{reason, message, urls}` detail.
  if (detail && typeof detail === "object" && "message" in detail) {
    return String((detail as { message: unknown }).message);
  }
  return fallback;
}

export async function triggerScanner(body: TriggerRequest): Promise<TriggerResponse> {
  const res = await apiFetch(`${API_BASE}/scanners/trigger`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(errorMessage(err, "Failed to trigger scanner"));
  }
  return res.json();
}

export async function triggerFlowScan(body: FlowTriggerRequest): Promise<FlowTriggerResponse> {
  const res = await apiFetch(`${API_BASE}/scanners/trigger-flow`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(errorMessage(err, "Failed to trigger flow scan"));
  }
  return res.json();
}
