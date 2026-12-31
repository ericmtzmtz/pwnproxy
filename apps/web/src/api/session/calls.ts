import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { sessionErrorText } from "./errorText";
import type { SessionSummary } from "./types";

export async function listSessions(): Promise<SessionSummary[]> {
  const res = await apiFetch(`${API_BASE}/sessions`);
  if (!res.ok) throw new Error("Failed to list sessions");
  return res.json();
}

export async function loadSession(name: string): Promise<void> {
  const res = await apiFetch(`${API_BASE}/sessions/manage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "load", name }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(sessionErrorText(err.detail, "Failed to load session"));
  }
}

export async function createSession(name: string): Promise<void> {
  const res = await apiFetch(`${API_BASE}/sessions/manage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "create", name }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(sessionErrorText(err.detail, "Failed to create session"));
  }
}
