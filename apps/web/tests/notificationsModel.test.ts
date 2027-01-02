/**
 * Behaviour tests for `notificationsModel.ts` and the `422`/`429` reading of
 * the notification routes.
 *
 * Expected values come from `docs/api.md` ("Notifications (outbound alerts)")
 * and `pwnproxy/transport/rest/notifications.py` — never from what the
 * implementation returns. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  CHANNEL_SPECS,
  EVENT_LABELS,
  EVENT_NAMES,
  SECRET_FIELD,
  canRemoveSecret,
  canSendTest,
  canWrite,
  changesFromDraft,
  clearFieldText,
  draftAfterSecretRemoval,
  draftFromSettings,
  draftTouched,
  errorSlot,
  failureMessage,
  fieldIsPlainText,
  fieldIsSecret,
  fieldPath,
  fieldText,
  rateLimitedMessage,
  readTestResults,
  rejectionFromBody,
  removeSecretPatch,
  retryAfterFromHeader,
  secretLabel,
  secretPresence,
  setChannelSwitch,
  setFieldText,
  storedText,
  textFieldTouched,
  textFieldValue,
  touchTextField,
  type NotificationDraft,
} from "../src/components/notifications/notificationsModel.ts";
import type { NotificationSettings } from "../src/api/notifications/types.ts";

/** The settings payload of the contract, all off and nothing stored. */
function settings(over: Partial<NotificationSettings> = {}): NotificationSettings {
  return {
    enabled: false,
    include_details: false,
    events: {
      approval_pending: true,
      question: true,
      brake: true,
      candidate_upheld: true,
      turn_failed: true,
      run_closed: true,
      finding_created: true,
    },
    channels: {
      telegram: {
        enabled: false,
        ready: false,
        reason: "Bot token is not set",
        bot_token: { set: false },
        chat_id: null,
      },
      discord: {
        enabled: false,
        ready: false,
        reason: "Webhook URL is not set",
        webhook_url: { set: false },
      },
      slack: {
        enabled: false,
        ready: false,
        reason: "Webhook URL is not set",
        webhook_url: { set: false },
      },
      webhook: {
        enabled: false,
        ready: false,
        reason: "Webhook URL is not set",
        url: { set: false },
      },
    },
    ...over,
  };
}

/** A draft that starts from *stored* (with its stored switches and events). */
function draftOn(
  stored: NotificationSettings,
  over: Partial<NotificationDraft> = {},
): NotificationDraft {
  return { ...draftFromSettings(stored), ...over };
}

// ── contract surface ────────────────────────────────────────────────────────

test("the seven events are the contract's, in order, each with wording", () => {
  assert.deepEqual(
    [...EVENT_NAMES],
    [
      "approval_pending",
      "question",
      "brake",
      "candidate_upheld",
      "turn_failed",
      "run_closed",
      "finding_created",
    ],
  );
  for (const name of EVENT_NAMES) {
    assert.ok(EVENT_LABELS[name].label.length > 0, `${name} needs a label`);
    assert.ok(EVENT_LABELS[name].hint.length > 0, `${name} needs a hint`);
  }
  assert.equal(EVENT_LABELS.brake.label, "Limit reached (brake)");
  assert.equal(EVENT_LABELS.approval_pending.label, "Approval needed");
  // The event is the reviewer's `upheld` verdict, not a confirmed finding.
  assert.equal(EVENT_LABELS.candidate_upheld.label, "Candidate upheld by review");
  assert.equal(EVENT_LABELS.finding_created.label, "New finding");
  assert.equal(EVENT_LABELS.finding_created.hint, "PwnAgent saved a new finding.");
});

test("each channel has its own secret field, never cross-wired", () => {
  assert.deepEqual(
    CHANNEL_SPECS.map((s) => s.name),
    ["telegram", "discord", "slack", "webhook"],
  );
  assert.deepEqual(
    SECRET_FIELD,
    { telegram: "bot_token", discord: "webhook_url", slack: "webhook_url", webhook: "url" },
  );
  assert.equal(fieldIsSecret("telegram", "bot_token"), true);
  assert.equal(fieldIsSecret("telegram", "chat_id"), false);
  assert.equal(fieldIsSecret("discord", "bot_token"), false);
  assert.equal(fieldPath("telegram", "bot_token"), "channels.telegram.bot_token");
});

// ── the PATCH body ──────────────────────────────────────────────────────────

test("a draft with nothing changed sends an empty PATCH", () => {
  const stored = settings();
  assert.deepEqual(changesFromDraft(draftFromSettings(stored), stored), {});
  assert.equal(draftTouched(draftFromSettings(stored), stored), false);
});

test("an untouched secret never appears in the PATCH", () => {
  const stored = settings();
  stored.channels.telegram.bot_token = { set: true };
  stored.channels.telegram.chat_id = "42";
  stored.channels.telegram.ready = true;
  stored.channels.telegram.reason = null;
  const d = draftFromSettings(stored);
  // Only the global switch flips; the secret is left as stored.
  d.enabled = true;
  const patch = changesFromDraft(d, stored);
  assert.deepEqual(patch, { enabled: true });
  assert.equal(JSON.stringify(patch).includes("bot_token"), false);
  assert.equal(JSON.stringify(patch).includes("webhook_url"), false);
});

test("a typed secret is sent, and only that field", () => {
  const stored = settings();
  const d = draftOn(stored, { channels: setFieldText({}, "telegram", "bot_token", "123:AA-secret") });
  assert.deepEqual(changesFromDraft(d, stored), {
    channels: { telegram: { bot_token: "123:AA-secret" } },
  });
});

test("removing a secret sends null, never an empty string", () => {
  assert.deepEqual(removeSecretPatch("telegram"), { channels: { telegram: { bot_token: null } } });
  assert.deepEqual(removeSecretPatch("discord"), { channels: { discord: { webhook_url: null } } });
  assert.deepEqual(removeSecretPatch("webhook"), { channels: { webhook: { url: null } } });
  assert.equal(JSON.stringify(removeSecretPatch("slack")).includes('""'), false);
});

test("an emptied secret field is NOT a removal: nothing is sent for it", () => {
  const stored = settings();
  stored.channels.discord.webhook_url = { set: true };
  const d = draftFromSettings(stored);
  // Typed then deleted: an empty secret input means "nothing typed", never "".
  d.channels = clearFieldText(
    setFieldText({}, "discord", "webhook_url", "https://discord.com/api/webhooks/1/x"),
    "discord",
    "webhook_url",
  );
  assert.deepEqual(changesFromDraft(d, stored), {});
});

test("chat_id is plain text: clearing it sends null, typing replaces it", () => {
  const stored = settings();
  stored.channels.telegram.chat_id = "99";
  stored.channels.telegram.bot_token = { set: true };
  stored.channels.telegram.ready = true;
  stored.channels.telegram.reason = null;

  const untouched = draftFromSettings(stored);
  assert.deepEqual(changesFromDraft(untouched, stored), {});
  assert.equal(storedText("telegram", "chat_id", stored), "99");

  const typed = draftOn(stored, {
    channels: { telegram: { chat_id: "100" } },
    touchedText: [fieldPath("telegram", "chat_id")],
  });
  assert.deepEqual(changesFromDraft(typed, stored), {
    channels: { telegram: { chat_id: "100" } },
  });

  // Touched and emptied: sends null, never "".
  const emptied = draftOn(stored, {
    channels: {},
    touchedText: [fieldPath("telegram", "chat_id")],
  });
  assert.deepEqual(changesFromDraft(emptied, stored), {
    channels: { telegram: { chat_id: null } },
  });
  assert.equal(JSON.stringify(changesFromDraft(emptied, stored)).includes('""'), false);
});

test("chat_id typed back to its stored text is no change at all", () => {
  const stored = settings();
  stored.channels.telegram.chat_id = "99";
  stored.channels.telegram.bot_token = { set: true };
  stored.channels.telegram.ready = true;
  stored.channels.telegram.reason = null;
  const d = draftOn(stored, {
    channels: { telegram: { chat_id: "99" } },
    touchedText: [fieldPath("telegram", "chat_id")],
  });
  assert.deepEqual(changesFromDraft(d, stored), {});
  assert.equal(draftTouched(d, stored), false);
});

test("a plain-text field shows what was typed once touched, the stored value before", () => {
  const stored = settings();
  stored.channels.telegram.chat_id = "99";
  stored.channels.telegram.bot_token = { set: true };
  stored.channels.telegram.ready = true;
  stored.channels.telegram.reason = null;

  const untouched = draftFromSettings(stored);
  assert.equal(textFieldValue(untouched, "telegram", "chat_id", stored), "99");

  // Touched and emptied: the input reads empty, not the stored "99" again.
  const emptied = touchTextField(untouched, "telegram", "chat_id");
  assert.equal(textFieldTouched(emptied, "telegram", "chat_id"), true);
  assert.equal(textFieldValue(emptied, "telegram", "chat_id", stored), "");

  // Typed: the typed text.
  const typed = touchTextField(
    { ...untouched, channels: { telegram: { chat_id: "7" } } },
    "telegram",
    "chat_id",
  );
  assert.equal(textFieldValue(typed, "telegram", "chat_id", stored), "7");
});

test("touching a plain-text field marks it; a secret is never in that set", () => {
  let d = draftFromSettings(settings());
  assert.equal(textFieldTouched(d, "telegram", "chat_id"), false);
  d = touchTextField(d, "telegram", "chat_id");
  assert.equal(textFieldTouched(d, "telegram", "chat_id"), true);
  assert.equal(textFieldTouched(d, "telegram", "bot_token"), false);
  assert.equal(fieldIsPlainText("telegram", "chat_id"), true);
  assert.equal(fieldIsPlainText("telegram", "bot_token"), false);
  assert.equal(fieldIsPlainText("discord", "webhook_url"), false);
});

test("the PATCH carries only the fields that changed, event by event", () => {
  const stored = settings();
  const d = draftFromSettings(stored);
  d.events.brake = false;
  assert.deepEqual(changesFromDraft(d, stored), { events: { brake: false } });

  d.includeDetails = true;
  assert.deepEqual(changesFromDraft(d, stored), {
    include_details: true,
    events: { brake: false },
  });
});

test("a channel switch change is the only thing sent for that channel", () => {
  const stored = settings();
  const d = setChannelSwitch(draftFromSettings(stored), "slack", true);
  assert.deepEqual(changesFromDraft(d, stored), { channels: { slack: { enabled: true } } });
});

test("removing a secret keeps every other unsaved change", () => {
  const stored = settings();
  stored.channels.telegram.bot_token = { set: true };
  stored.channels.telegram.chat_id = "99";
  stored.channels.telegram.ready = true;
  stored.channels.telegram.reason = null;

  const d = draftOn(stored);
  d.enabled = true;
  d.includeDetails = true;
  d.events.brake = false;
  d.channelEnabled.telegram = true;
  d.channels = { telegram: { bot_token: "leftover-typed", chat_id: "100" } };
  d.touchedText = [fieldPath("telegram", "chat_id")];

  // The server answers the removal: the secret is gone, the channel is off and
  // its chat_id stayed as stored.
  const saved = settings();
  saved.channels.telegram.bot_token = { set: false };
  saved.channels.telegram.chat_id = "99";
  saved.channels.telegram.ready = false;
  saved.channels.telegram.reason = "Bot token is not set";

  const next = draftAfterSecretRemoval(d, "telegram");
  assert.equal(next.enabled, true);
  assert.equal(next.includeDetails, true);
  assert.equal(next.events.brake, false);
  // The switch the visitor flipped on this channel is kept too.
  assert.equal(next.channelEnabled.telegram, true);
  assert.equal(next.channelEnabled.discord, false);
  // The typed secret is dropped; the typed chat_id is kept (still unsaved).
  assert.equal(fieldText(next.channels, "telegram", "bot_token"), "");
  assert.equal(fieldText(next.channels, "telegram", "chat_id"), "100");
  assert.deepEqual(next.touchedText, [fieldPath("telegram", "chat_id")]);
  assert.deepEqual(changesFromDraft(next, saved), {
    enabled: true,
    include_details: true,
    events: { brake: false },
    channels: { telegram: { enabled: true, chat_id: "100" } },
  });
});

test("removing a secret leaves a channel with nothing typed clean", () => {
  const stored = settings();
  stored.channels.discord.webhook_url = { set: true };
  const d = draftOn(stored, {
    includeDetails: true,
    channels: { discord: { webhook_url: "typed-then-removed" } },
  });
  const saved = settings();
  const next = draftAfterSecretRemoval(d, "discord");
  assert.deepEqual(next.channels, {});
  assert.equal(next.includeDetails, true);
  assert.equal(next.channelEnabled.discord, false);
  assert.deepEqual(changesFromDraft(next, saved), { include_details: true });
});

test("a secret reads Saved / Not set from {set}, and Remove is offered only when set", () => {
  const stored = settings();
  assert.equal(secretLabel(secretPresence("telegram", stored)), "Not set");
  assert.equal(canRemoveSecret("telegram", stored), false);
  stored.channels.telegram.bot_token = { set: true };
  assert.equal(secretLabel(secretPresence("telegram", stored)), "Saved");
  assert.equal(canRemoveSecret("telegram", stored), true);
});

// ── the two 422 forms ───────────────────────────────────────────────────────

test("a 422 naming a field is placed on that channel input", () => {
  const body = {
    detail: {
      reason: "invalid_format",
      field: "channels.telegram.bot_token",
      message: "Telegram bot token is malformed",
    },
  };
  const rejection = rejectionFromBody(body);
  assert.deepEqual(rejection, {
    field: "channels.telegram.bot_token",
    message: "Telegram bot token is malformed",
  });
  assert.deepEqual(errorSlot(rejection?.field ?? null), {
    kind: "channel",
    channel: "telegram",
    field: "bot_token",
  });
  assert.equal(failureMessage(body, 422), "Telegram bot token is malformed");
});

test("every contract reason maps to a channel slot, or to the form slot outside it", () => {
  for (const [field, expected] of [
    ["channels.discord.webhook_url", { kind: "channel", channel: "discord", field: "webhook_url" }],
    ["channels.slack.webhook_url", { kind: "channel", channel: "slack", field: "webhook_url" }],
    ["channels.webhook.url", { kind: "channel", channel: "webhook", field: "url" }],
    ["channels.telegram.chat_id", { kind: "channel", channel: "telegram", field: "chat_id" }],
    ["channels.telegram.enabled", { kind: "channel", channel: "telegram", field: "enabled" }],
    ["channel", { kind: "form", channel: null, field: null }],
    ["enabled", { kind: "form", channel: null, field: null }],
    ["events.brake", { kind: "form", channel: null, field: null }],
    [null, { kind: "form", channel: null, field: null }],
    ["channels.nope.url", { kind: "form", channel: null, field: null }],
    ["channels.telegram.unknown", { kind: "form", channel: null, field: null }],
  ] as const) {
    assert.deepEqual(errorSlot(field), expected, `${String(field)}`);
  }
});

test("the FastAPI 422 list form keeps its messages and has no field slot", () => {
  const body = {
    detail: [
      { type: "extra_forbidden", loc: ["body", "nope"], msg: "Extra inputs are not permitted" },
      { type: "bool_type", loc: ["body", "enabled"], msg: "Input should be a valid boolean" },
    ],
  };
  assert.equal(rejectionFromBody(body), null);
  assert.equal(errorSlot(null).kind, "form");
  assert.equal(
    failureMessage(body, 422),
    "Extra inputs are not permitted; Input should be a valid boolean",
  );
});

test("a body that is none of the three shapes still reports the HTTP status", () => {
  assert.equal(failureMessage(null, 500), "Request failed (500)");
  assert.equal(failureMessage("<html>oops</html>", 502), "Request failed (502)");
  assert.equal(
    failureMessage({ detail: "Too many notification tests; wait a second" }, 429),
    "Too many notification tests; wait a second",
  );
});

// ── 429 ─────────────────────────────────────────────────────────────────────

test("Retry-After is read as whole seconds, or absent", () => {
  assert.equal(retryAfterFromHeader("1"), 1);
  assert.equal(retryAfterFromHeader("45"), 45);
  assert.equal(retryAfterFromHeader(null), null);
  assert.equal(retryAfterFromHeader(""), null);
  assert.equal(retryAfterFromHeader("soon"), null);
  assert.equal(retryAfterFromHeader("-3"), null);
  assert.equal(retryAfterFromHeader("1.5"), null);
});

test("the 429 sentence says how many seconds to wait, singular and plural", () => {
  assert.equal(rateLimitedMessage(1), "Too many tests. Wait 1 second and try again.");
  assert.equal(rateLimitedMessage(20), "Too many tests. Wait 20 seconds and try again.");
  assert.equal(rateLimitedMessage(null), "Too many tests. Wait a moment and try again.");
});

// ── the test answer ─────────────────────────────────────────────────────────

test("results[] of POST /test is read channel by channel", () => {
  const body = {
    results: [
      { channel: "telegram", ok: true, error: null },
      { channel: "discord", ok: false, error: "Webhook URL is not set" },
    ],
  };
  assert.deepEqual(readTestResults(body), [
    { channel: "telegram", ok: true, error: null },
    { channel: "discord", ok: false, error: "Webhook URL is not set" },
  ]);
});

test("an empty results list is a valid answer (no active channel)", () => {
  assert.deepEqual(readTestResults({ results: [] }), []);
});

test("a test answer with the wrong shape is refused instead of half-read", () => {
  const bad: unknown[] = [
    null,
    "ok",
    {},
    { results: "nope" },
    { results: [{ channel: "sms", ok: true, error: null }] },
    { results: [{ channel: "telegram", ok: "yes", error: null }] },
    { results: [{ channel: "telegram", ok: true, error: 42 }] },
    { results: [{ channel: "telegram", ok: true }, { channel: "nope", ok: true, error: null }] },
  ];
  for (const body of bad) {
    assert.equal(readTestResults(body), null, JSON.stringify(body));
  }
});

// ── switches and late answers ───────────────────────────────────────────────

test("Send test is off while anything is unsaved or a save is running", () => {
  assert.equal(canSendTest(false, false), true);
  assert.equal(canSendTest(true, false), false);
  assert.equal(canSendTest(false, true), false);
  assert.equal(canSendTest(true, true), false);
});

test("only a full token can write", () => {
  assert.equal(canWrite("full"), true);
  assert.equal(canWrite("agent"), false);
  assert.equal(canWrite(null), true);
});

test("every event name is one the draft can flip", () => {
  const stored = settings();
  for (const name of EVENT_NAMES) {
    const d = draftFromSettings(stored);
    d.events[name] = false;
    assert.deepEqual(changesFromDraft(d, stored), { events: { [name]: false } });
  }
});

test("each channel's secret field is reachable by its own channel", () => {
  for (const spec of CHANNEL_SPECS) {
    const field = SECRET_FIELD[spec.name];
    const d = draftOn(settings(), { channels: { [spec.name]: { [field]: "x" } } });
    assert.equal(
      JSON.stringify(changesFromDraft(d, settings())),
      JSON.stringify({ channels: { [spec.name]: { [field]: "x" } } }),
      `${spec.name}.${field}`,
    );
  }
});
