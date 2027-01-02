/**
 * Shapes of the outbound notification routes (`docs/api.md`, section
 * "Notifications (outbound alerts)").
 *
 * A secret is never returned, not even in part: the payload carries only
 * `{ set: true | false }` for `bot_token`, `webhook_url` and `url`. `chat_id`
 * is not a secret and travels as text (`null` when unset).
 */

/** The four channels, in the contract's order. */
export const CHANNEL_NAMES = ["telegram", "discord", "slack", "webhook"] as const;
export type ChannelName = (typeof CHANNEL_NAMES)[number];

/** The seven events, in the contract's order and spelling. */
export const EVENT_NAMES = [
  "approval_pending",
  "question",
  "brake",
  "candidate_upheld",
  "turn_failed",
  "run_closed",
  "finding_created",
] as const;
export type EventName = (typeof EVENT_NAMES)[number];

/** Presence of a stored secret: the value itself never leaves the server. */
export interface SecretPresence {
  set: boolean;
}

/** Telegram: bot token (secret) and chat id (plain text). */
export interface TelegramChannel {
  enabled: boolean;
  ready: boolean;
  reason: string | null;
  bot_token: SecretPresence;
  chat_id: string | null;
}

/** Discord and Slack: a webhook URL (secret). */
export interface WebhookChannel {
  enabled: boolean;
  ready: boolean;
  reason: string | null;
  webhook_url: SecretPresence;
}

/** Generic webhook: its URL (secret). */
export interface GenericWebhookChannel {
  enabled: boolean;
  ready: boolean;
  reason: string | null;
  url: SecretPresence;
}

export interface NotificationChannels {
  telegram: TelegramChannel;
  discord: WebhookChannel;
  slack: WebhookChannel;
  webhook: GenericWebhookChannel;
}

/** `GET /api/v1/pwnagent/notifications/settings` and the `PATCH` answer. */
export interface NotificationSettings {
  enabled: boolean;
  include_details: boolean;
  events: Record<EventName, boolean>;
  channels: NotificationChannels;
}

/** One channel's result of `POST /test`. `error` is `null` when `ok`. */
export interface NotificationTestResult {
  channel: ChannelName;
  ok: boolean;
  error: string | null;
}

/** `POST /api/v1/pwnagent/notifications/test` always answers `200` with this. */
export interface NotificationTestResponse {
  results: NotificationTestResult[];
}

/**
 * Body of `PATCH /settings`: only the fields that change. Absent = keep.
 * In a secret, `null` clears it and a text replaces it; `""` is a `422`.
 */
export interface NotificationSettingsPatch {
  enabled?: boolean;
  include_details?: boolean;
  events?: Partial<Record<EventName, boolean>>;
  channels?: Partial<Record<ChannelName, ChannelPatch>>;
}

export interface TelegramChannelPatch {
  enabled?: boolean;
  bot_token?: string | null;
  chat_id?: string | null;
}

export interface WebhookChannelPatch {
  enabled?: boolean;
  webhook_url?: string | null;
}

export interface GenericWebhookChannelPatch {
  enabled?: boolean;
  url?: string | null;
}

export type ChannelPatch = TelegramChannelPatch | WebhookChannelPatch | GenericWebhookChannelPatch;
