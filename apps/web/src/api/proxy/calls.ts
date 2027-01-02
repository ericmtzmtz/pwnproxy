import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type { AutoScanResult, ProxyStatus } from "./types";

/**
 * Failure of a proxy action, carrying the server's reply code so the
 * page can tell a deliberate outcome apart from a failure without
 * guessing from the text: a start stopped on purpose comes back as a
 * conflict, which the page does not show as an error. The message is
 * the server's own sentence when it sent one.
 */
export class ProxyActionError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ProxyActionError";
    this.status = status;
  }
}

/** The server's sentence in an error body, when the body carries one. */
function serverDetail(body: unknown): string | null {
  if (typeof body !== "object" || body === null) return null;
  const detail = (body as Record<string, unknown>)["detail"];
  return typeof detail === "string" && detail.length > 0 ? detail : null;
}

/**
 * Build the error for a failed call: the server's own sentence when the
 * body carries one as a string, otherwise the fixed fallback sentence.
 * A non-string detail is never stringified into the page.
 */
async function failedCall(res: Response, fallback: string): Promise<ProxyActionError> {
  const body: unknown = await res.json().catch(() => null);
  return new ProxyActionError(res.status, serverDetail(body) ?? fallback);
}

export async function getProxyStatus(): Promise<ProxyStatus> {
  const res = await apiFetch(`${API_BASE}/proxy/status`);
  if (!res.ok) throw await failedCall(res, "Failed to get proxy status");
  return res.json();
}

export async function startProxy(): Promise<ProxyStatus> {
  const res = await apiFetch(`${API_BASE}/proxy/start`, { method: "POST" });
  if (!res.ok) throw await failedCall(res, "Failed to start proxy");
  return res.json();
}

export async function stopProxy(): Promise<void> {
  const res = await apiFetch(`${API_BASE}/proxy/stop`, { method: "POST" });
  if (!res.ok) throw await failedCall(res, "Failed to stop proxy");
}

/**
 * Ask the server to turn the auto-scan on or off. The answer carries the
 * state it kept plus the server's own sentence for why it is allowed or
 * paused: the switch paints what comes back, never what was asked for.
 */
export async function setAutoScan(enabled: boolean): Promise<AutoScanResult> {
  const res = await apiFetch(`${API_BASE}/proxy/auto-scan`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
  if (!res.ok) throw await failedCall(res, "Failed to change auto-scan");
  return res.json();
}
