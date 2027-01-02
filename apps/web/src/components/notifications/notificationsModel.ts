/**
 * Pure logic of the Notifications section in Settings.
 *
 * Contract: `docs/api.md`, "Notifications (outbound alerts)"; the server is
 * `pwnproxy/transport/rest/notifications.py`. The model only shapes what is
 * shown and builds the `PATCH` body — it never decides readiness, limits or
 * percentages, and it never invents a secret: the server reports `{set}` and
 * the value typed into the form lives only in the draft.
 *
 * A secret follows the rule the server enforces: absent = keep, `null` =
 * clear, text = replace, `""` is a `422`. The UI simply never sends `""`.
 */

import {
  CHANNEL_NAMES,
  EVENT_NAMES,
  type ChannelName,
  type ChannelPatch,
  type EventName,
  type GenericWebhookChannel,
  type NotificationSettings,
  type NotificationSettingsPatch,
  type NotificationTestResult,
  type TelegramChannel,
  type WebhookChannel,
} from "../../api/notifications/types.ts";
import {
  notificationDetailText,
  parseNotificationRejection,
  parseRetryAfter,
} from "../../api/notifications/errorDetail.ts";

export { CHANNEL_NAMES, EVENT_NAMES };
export type { ChannelName, EventName };

/**
 * The wording each event gets on screen. `candidate_upheld` is the reviewer's
 * `upheld` verdict on a review task bound to a candidate — the server emits
 * the event from that verdict (`_record_upheld_notice`), so the wording says
 * "upheld", not "confirmed": it is the review that upheld the candidate, not
 * the finding being confirmed.
 */
export const EVENT_LABELS: Record<EventName, { label: string; hint: string }> = {
  approval_pending: {
    label: "Approval needed",
    hint: "A tool call is waiting for a person to approve it.",
  },
  question: {
    label: "Question",
    hint: "The agent asked the operator something.",
  },
  brake: {
    label: "Limit reached (brake)",
    hint: "A spend or turn limit stopped the run.",
  },
  candidate_upheld: {
    label: "Candidate upheld by review",
    hint: "The reviewer's verdict was “upheld” for a candidate's review.",
  },
  turn_failed: {
    label: "Turn failed",
    hint: "A turn ended with an error.",
  },
  run_closed: {
    label: "Run closed",
    hint: "The run finished, for whatever reason.",
  },
  finding_created: {
    label: "New finding",
    hint: "PwnAgent saved a new finding.",
  },
};

/** The label of the channel switch itself (`channels.<name>.enabled`). */
export const ENABLED_FIELD = "enabled";

export interface ChannelFieldSpec {
  /** The field key the server's 422 path ends in (`bot_token`, `chat_id`). */
  field: string;
  /** Label on screen. */
  label: string;
  /** Placeholder shown while the field is empty. */
  placeholder: string;
}

export interface ChannelSpec {
  name: ChannelName;
  label: string;
  fields: ChannelFieldSpec[];
}

/** The four channels in the contract's order, with their fields. */
export const CHANNEL_SPECS: ChannelSpec[] = [
  {
    name: "telegram",
    label: "Telegram",
    fields: [
      { field: "bot_token", label: "Bot token", placeholder: "123456789:AA…" },
      { field: "chat_id", label: "Chat ID", placeholder: "123456789" },
    ],
  },
  {
    name: "discord",
    label: "Discord",
    fields: [
      {
        field: "webhook_url",
        label: "Webhook URL",
        placeholder: "https://discord.com/api/webhooks/…",
      },
    ],
  },
  {
    name: "slack",
    label: "Slack",
    fields: [
      {
        field: "webhook_url",
        label: "Webhook URL",
        placeholder: "https://hooks.slack.com/services/…",
      },
    ],
  },
  {
    name: "webhook",
    label: "Webhook",
    fields: [{ field: "url", label: "URL", placeholder: "https://example.test/hook" }],
  },
];

/** The secret field of each channel (the one `GET` never returns). */
export const SECRET_FIELD: Record<ChannelName, "bot_token" | "webhook_url" | "url"> = {
  telegram: "bot_token",
  discord: "webhook_url",
  slack: "webhook_url",
  webhook: "url",
};

/** The plain-text field of each channel (only Telegram has one). */
export const TEXT_FIELD: Partial<Record<ChannelName, string>> = { telegram: "chat_id" };

/** Dot path of a channel field, as the server's 422 names it. */
export function fieldPath(channel: ChannelName, field: string): string {
  return `channels.${channel}.${field}`;
}

/** Whether a channel field holds a secret (`type="password"`, never shown back). */
export function fieldIsSecret(channel: ChannelName, field: string): boolean {
  return SECRET_FIELD[channel] === field;
}

/**
 * Whether a channel field is plain text the server returns back (`chat_id`):
 * untouched = keep, emptied = `null`, typed = replace.
 */
export function fieldIsPlainText(channel: ChannelName, field: string): boolean {
  return TEXT_FIELD[channel] === field;
}

/** Presence of a channel's secret, as the server reported it. */
export function secretPresence(channel: ChannelName, settings: NotificationSettings): boolean {
  switch (channel) {
    case "telegram":
      return (settings.channels.telegram as TelegramChannel).bot_token.set;
    case "discord":
      return (settings.channels.discord as WebhookChannel).webhook_url.set;
    case "slack":
      return (settings.channels.slack as WebhookChannel).webhook_url.set;
    case "webhook":
      return (settings.channels.webhook as GenericWebhookChannel).url.set;
  }
}

/** The stored plain-text value of a channel field (`null` when unset). */
export function storedText(
  channel: ChannelName,
  field: string,
  settings: NotificationSettings,
): string | null {
  if (channel === "telegram" && field === "chat_id") {
    return (settings.channels.telegram as TelegramChannel).chat_id;
  }
  return null;
}

/** Whether a channel's secret reads as stored, so there is something to remove. */
export function canRemoveSecret(channel: ChannelName, settings: NotificationSettings): boolean {
  return secretPresence(channel, settings);
}

/** What a secret field reports next to its label: `Saved` or `Not set`. */
export function secretLabel(hasSecret: boolean): string {
  return hasSecret ? "Saved" : "Not set";
}

/**
 * Text a plain-text field shows: what the visitor typed once the field was
 * touched (so emptying it really reads empty), the stored value before that.
 */
export function textFieldValue(
  draft: NotificationDraft,
  channel: ChannelName,
  field: string,
  settings: NotificationSettings,
): string {
  if (textFieldTouched(draft, channel, field)) {
    return fieldText(draft.channels, channel, field);
  }
  return storedText(channel, field, settings) ?? "";
}

// ── the draft ───────────────────────────────────────────────────────────────

/** Text typed into one channel field; `""` means "nothing typed". */
export type ChannelFieldTexts = Partial<Record<string, string>>;

/** What the visitor has typed into a channel, not yet saved. */
export type ChannelDraft = Partial<Record<ChannelName, ChannelFieldTexts>>;

/** The part of the form a `PATCH` would change. */
export interface NotificationDraft {
  enabled: boolean;
  includeDetails: boolean;
  events: Record<EventName, boolean>;
  /** Per channel: its switch as the draft has it (the stored value when untouched). */
  channelEnabled: Partial<Record<ChannelName, boolean>>;
  /** Per channel: the text typed into its inputs (`""` = nothing typed). */
  channels: ChannelDraft;
  /**
   * Plain-text fields the visitor actually edited (`channels.telegram.chat_id`).
   * Untouched, a text field keeps whatever the server stored; touched, the
   * typed text replaces it and an empty text clears it (`null`).
   */
  touchedText: string[];
}

/** Draft of a channel field: the typed text, or `""` when nothing was typed. */
export function fieldText(draft: ChannelDraft, channel: ChannelName, field: string): string {
  return draft[channel]?.[field] ?? "";
}

/** Replace one channel field's typed text. */
export function setFieldText(
  draft: ChannelDraft,
  channel: ChannelName,
  field: string,
  value: string,
): ChannelDraft {
  return { ...draft, [channel]: { ...(draft[channel] ?? {}), [field]: value } };
}

/** Clear one channel field's typed text (a secret never stays once saved). */
export function clearFieldText(draft: ChannelDraft, channel: ChannelName, field: string): ChannelDraft {
  return setFieldText(draft, channel, field, "");
}

/** The draft matching *settings*, with every typed field empty. */
export function draftFromSettings(settings: NotificationSettings): NotificationDraft {
  const channelEnabled: Partial<Record<ChannelName, boolean>> = {};
  for (const spec of CHANNEL_SPECS) channelEnabled[spec.name] = settings.channels[spec.name].enabled;
  return {
    enabled: settings.enabled,
    includeDetails: settings.include_details,
    events: { ...settings.events },
    channelEnabled,
    channels: {},
    touchedText: [],
  };
}

/** A channel's switch as the draft has it. */
export function channelSwitch(draft: NotificationDraft, channel: ChannelName): boolean {
  return draft.channelEnabled[channel] ?? false;
}

/** Flip one channel's switch in the draft. */
export function setChannelSwitch(
  draft: NotificationDraft,
  channel: ChannelName,
  enabled: boolean,
): NotificationDraft {
  return { ...draft, channelEnabled: { ...draft.channelEnabled, [channel]: enabled } };
}

/** Mark a plain-text field as edited (an empty one then clears it, never keeps it). */
export function touchTextField(
  draft: NotificationDraft,
  channel: ChannelName,
  field: string,
): NotificationDraft {
  const path = fieldPath(channel, field);
  if (draft.touchedText.includes(path)) return draft;
  return { ...draft, touchedText: [...draft.touchedText, path] };
}

/** Whether a plain-text field was edited. */
export function textFieldTouched(
  draft: NotificationDraft,
  channel: ChannelName,
  field: string,
): boolean {
  return draft.touchedText.includes(fieldPath(channel, field));
}

/**
 * The draft after a secret was removed: the old typed text for that secret is
 * dropped (the server's `{set: false}` now describes it) while every other
 * unsaved change — the switches, the events, the details, the other fields and
 * a switch the visitor already flipped on that channel — stays.
 */
export function draftAfterSecretRemoval(prev: NotificationDraft, channel: ChannelName): NotificationDraft {
  const field = SECRET_FIELD[channel];
  const prevTexts = prev.channels[channel] ?? {};
  const otherTexts: ChannelFieldTexts = {};
  for (const [key, value] of Object.entries(prevTexts)) {
    if (key !== field && value !== "") otherTexts[key] = value;
  }
  const channels: ChannelDraft = { ...prev.channels };
  if (Object.keys(otherTexts).length > 0) channels[channel] = otherTexts;
  else delete channels[channel];
  return {
    ...prev,
    channels,
    touchedText: prev.touchedText.filter((path) => path !== fieldPath(channel, field)),
  };
}

/** Whether anything on screen differs from what is stored. */
export function draftTouched(draft: NotificationDraft, settings: NotificationSettings): boolean {
  return Object.keys(changesFromDraft(draft, settings)).length > 0;
}

/** A field a `422` names, with the message shown next to it. */
export interface FieldError {
  /** Dotted path (`channels.telegram.bot_token`), or `null` for the whole form. */
  field: string | null;
  message: string;
}

/** Where a `422` belongs on screen: next to one input, or at the form level. */
export interface ErrorSlot {
  kind: "channel" | "form";
  /** The channel the message belongs to; `null` for the form-level slot. */
  channel: ChannelName | null;
  /** The input's field key inside that channel; `null` for the form-level slot. */
  field: string | null;
}

/**
 * Place a `422` field path on the screen. A path naming a channel field (its
 * switch included) is painted next to it; anything else (a global field, an
 * `events.*` key, `null`, an unknown path) stays at the form level.
 */
export function errorSlot(field: string | null): ErrorSlot {
  const match = field === null ? null : /^channels\.([a-z]+)\.([a-z_]+)$/.exec(field);
  if (match === null) return { kind: "form", channel: null, field: null };
  const channel = match[1] as ChannelName;
  const fieldName = match[2];
  const known =
    fieldName === ENABLED_FIELD ||
    CHANNEL_SPECS.some(
      (spec) => spec.name === channel && spec.fields.some((f) => f.field === fieldName),
    );
  if (!known) return { kind: "form", channel: null, field: null };
  return { kind: "channel", channel, field: fieldName };
}

/** The `PATCH` body for the changed parts only; `{}` when nothing changed. */
export function changesFromDraft(
  draft: NotificationDraft,
  settings: NotificationSettings,
): NotificationSettingsPatch {
  const patch: NotificationSettingsPatch = {};

  if (draft.enabled !== settings.enabled) patch.enabled = draft.enabled;
  if (draft.includeDetails !== settings.include_details) patch.include_details = draft.includeDetails;

  const events: NotificationSettingsPatch["events"] = {};
  for (const name of EVENT_NAMES) {
    if (draft.events[name] !== settings.events[name]) events[name] = draft.events[name];
  }
  if (Object.keys(events).length > 0) patch.events = events;

  const channels: NonNullable<NotificationSettingsPatch["channels"]> = {};
  for (const spec of CHANNEL_SPECS) {
    const entry = settings.channels[spec.name];
    const channelPatch: ChannelPatch = {};
    let hasChange = false;

    if (channelSwitch(draft, spec.name) !== entry.enabled) {
      (channelPatch as { enabled?: boolean }).enabled = channelSwitch(draft, spec.name);
      hasChange = true;
    }

    for (const field of spec.fields) {
      const typed = fieldText(draft.channels, spec.name, field.field);
      if (fieldIsPlainText(spec.name, field.field)) {
        // Plain text returned by the server: untouched = keep, emptied = `null`.
        if (textFieldTouched(draft, spec.name, field.field)) {
          const stored = storedText(spec.name, field.field, settings);
          const value = typed === "" ? null : typed;
          if (value !== stored) {
            (channelPatch as Record<string, unknown>)[field.field] = value;
            hasChange = true;
          }
        }
      } else if (typed !== "") {
        // A secret: untouched is never sent (nor as `""`); typed replaces it.
        (channelPatch as Record<string, unknown>)[field.field] = typed;
        hasChange = true;
      }
    }

    if (hasChange) channels[spec.name] = channelPatch;
  }
  if (Object.keys(channels).length > 0) patch.channels = channels;

  return patch;
}

/** The `PATCH` body that removes a channel's secret (`null`, never `""`). */
export function removeSecretPatch(channel: ChannelName): NotificationSettingsPatch {
  const field = SECRET_FIELD[channel];
  return { channels: { [channel]: { [field]: null } } };
}

// ── reading a failed answer ─────────────────────────────────────────────────

/** A `422` on a field: the message to show next to that field. */
export function rejectionFromBody(body: unknown): FieldError | null {
  const rejection = parseNotificationRejection(body);
  if (rejection === null) return null;
  return { field: rejection.field, message: rejection.message };
}

/** The message for any failed answer: the field rejection, the list, or the status. */
export function failureMessage(body: unknown, status: number): string {
  return notificationDetailText(body, status);
}

/** Seconds to wait from a `Retry-After` header, or `null` when the header has none. */
export function retryAfterFromHeader(value: string | null): number | null {
  return parseRetryAfter(value);
}

/** Sentence shown when a `429` names how long to wait. */
export function rateLimitedMessage(retryAfterSeconds: number | null): string {
  if (retryAfterSeconds === null) return "Too many tests. Wait a moment and try again.";
  return `Too many tests. Wait ${retryAfterSeconds} second${retryAfterSeconds === 1 ? "" : "s"} and try again.`;
}

// ── the test answer ─────────────────────────────────────────────────────────

export interface TestResultView {
  channel: ChannelName;
  ok: boolean;
  /** The server's own `error` text; `null` when the channel succeeded. */
  error: string | null;
}

function isChannelName(value: unknown): value is ChannelName {
  return typeof value === "string" && (CHANNEL_SPECS as { name: string }[]).some((s) => s.name === value);
}

function isResultItem(value: unknown): value is NotificationTestResult {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  if (!isChannelName(record["channel"])) return false;
  if (typeof record["ok"] !== "boolean") return false;
  const error = record["error"];
  return error === null || error === undefined || typeof error === "string";
}

/**
 * The `results[]` of `POST /test`, when the body has the contract's shape.
 * Anything else answers `null` so the caller can say the answer was not
 * understood instead of showing a half-read list.
 */
export function readTestResults(body: unknown): TestResultView[] | null {
  if (typeof body !== "object" || body === null) return null;
  const results = (body as Record<string, unknown>)["results"];
  if (!Array.isArray(results)) return null;
  const views: TestResultView[] = [];
  for (const item of results) {
    if (!isResultItem(item)) return null;
    const record = item as unknown as Record<string, unknown>;
    const error = record["error"];
    views.push({
      channel: record["channel"] as ChannelName,
      ok: record["ok"] as boolean,
      error: typeof error === "string" && error.length > 0 ? error : null,
    });
  }
  return views;
}

/** Whether a channel can be tested right now: only once saved and not saving. */
export function canSendTest(touched: boolean, saving: boolean): boolean {
  return !touched && !saving;
}

/** Whether the token can write: `agent` (or a `403`) only reads. */
export function canWrite(scope: "full" | "agent" | null): boolean {
  return scope !== "agent";
}
