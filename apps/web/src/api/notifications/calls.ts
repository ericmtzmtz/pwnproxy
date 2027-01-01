import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { notificationErrorFromResponse } from "./errorDetail";
import type {
  ChannelName,
  NotificationSettings,
  NotificationSettingsPatch,
  NotificationTestResponse,
} from "./types";

/**
 * Routes of the outbound notification settings (`docs/api.md`, section
 * "Notifications (outbound alerts)").
 *
 * `GET` takes any token; `PATCH` and `POST /test` need `full` and answer `403`
 * for an `agent` token. Every failure throws
 * {@link NotificationRequestError} carrying the status, the `422` field it
 * names and, on a `429`, the `Retry-After` seconds.
 *
 * The configuration is global (`<config_dir>/notifications.db`): no session
 * gate. Nothing here ever holds a secret value — the server only reports
 * `{set: bool}` — and a value typed into the form lives only in the draft.
 */

const BASE = "/pwnagent/notifications";

async function getJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`, init);
  if (!res.ok) throw await notificationErrorFromResponse(res);
  return res.json() as Promise<T>;
}

/** The stored settings, every secret folded to `{set: bool}`. Any token. */
export function getNotificationSettings(): Promise<NotificationSettings> {
  return getJson<NotificationSettings>(`${BASE}/settings`);
}

/** Partial, atomic update (`full` token only). The answer is the `GET` shape. */
export function patchNotificationSettings(
  patch: NotificationSettingsPatch,
): Promise<NotificationSettings> {
  return getJson<NotificationSettings>(`${BASE}/settings`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
}

/**
 * Sends one trial notification through the active channels, or the named one.
 * Uses the STORED settings (save first, then test); always `200` with
 * `results[]`, and `429` with `Retry-After` when called again too fast.
 */
export function testNotifications(channel?: ChannelName): Promise<NotificationTestResponse> {
  return getJson<NotificationTestResponse>(`${BASE}/test`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(channel === undefined ? {} : { channel }),
  });
}
