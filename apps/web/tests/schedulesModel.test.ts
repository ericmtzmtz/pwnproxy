/**
 * The Schedules page's pure logic (`src/components/pwnagent/schedulesModel.ts`):
 * the words each kind and action reads as, the form validation and the EXACT
 * request bodies, the time-zone list, the error classification (422 + «Use
 * UTC», 409, 503), the read-only rule and the late-answer guard.
 *
 * Expected strings and bodies come from the contract (docs/api.md «Schedules
 * and external messages», lot 6/D9) and the task brief, never from the
 * implementation:
 *
 * - actions: `turn` «Run a turn on the active run», `cartographer` «Map the
 *   app», `kick` «Start a new run»;
 * - kinds: `interval` (`spec.minutes`, >= 15), `daily` (`spec.time`),
 *   `weekly` (`spec.time` + `spec.weekdays` ISO 1..7);
 * - the body of `POST /schedules` is exactly `{kind, spec, tz, action, enabled}`
 *   — never `next_run_at` nor `last_result`.
 *
 * Run with `node --test tests/schedulesModel.test.ts` (node --test, type
 * stripping). Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  ACTION_WORDS,
  EMPTY_IDS,
  KICK_ACTION_NOTE,
  MIN_INTERVAL_MINUTES,
  READ_ONLY_NOTE,
  REFRESH_FAILED_NOTE,
  REFRESH_INTERVAL_MS,
  SCHEDULE_RUNTIME_NOTE,
  SCOPE_UNKNOWN_NOTE,
  browserTimeZone,
  buildCreateBody,
  buildEditPatch,
  buildTogglePatch,
  canWriteWithScope,
  classifyError,
  createTokenSource,
  draftDiffers,
  draftOfSchedule,
  fieldElementId,
  focusTargetIndex,
  isCurrentToken,
  isReadOnlyScope,
  lastResultText,
  lastRunFallback,
  nextRunText,
  parseSpec,
  removeSchedule,
  rowControlLabel,
  savedNotice,
  scheduleWords,
  syncScheduleList,
  timeZoneOptions,
  toggleWeekday,
  upsertSchedule,
  withUtcZone,
  type ScheduleDraft,
} from "../src/components/pwnagent/schedulesModel.ts";
import type { Schedule } from "../src/api/schedules/types.ts";

function schedule(over: Partial<Schedule> = {}): Schedule {
  return {
    id: "11111111-1111-1111-1111-111111111111",
    kind: "interval",
    spec: { minutes: 30 },
    tz: "UTC",
    action: "turn",
    enabled: true,
    next_run_at: "2026-12-31T12:00:00+00:00",
    last_result: null,
    last_run_at: null,
    created_at: "2026-12-31T10:00:00+00:00",
    updated_at: "2026-12-31T10:00:00+00:00",
    ...over,
  };
}

function draft(over: Partial<ScheduleDraft> = {}): ScheduleDraft {
  return {
    action: "turn",
    kind: "interval",
    minutes: "30",
    time: "09:00",
    weekdays: [1],
    tz: "UTC",
    ...over,
  };
}

/* ── The words of each action ─────────────────────────────────────────── */

test("every action has its fixed sentence, and only the three contract actions exist", () => {
  assert.deepEqual(ACTION_WORDS, {
    turn: "Run a turn on the active run",
    cartographer: "Map the app",
    kick: "Start a new run",
  });
  assert.deepEqual(Object.keys(ACTION_WORDS).sort(), ["cartographer", "kick", "turn"]);
});

test("the runtime note names the on+active-session rule and the single collapsed run", () => {
  assert.equal(
    SCHEDULE_RUNTIME_NOTE,
    "Schedules only run while pwnproxy is on and this session is active. " +
      "If firings were missed while it was off, only one run happens when it comes back.",
  );
});

test("the kick warning says it spends without a person and refuses when a run is active", () => {
  assert.match(KICK_ACTION_NOTE, /spends on the model with nobody watching/);
  assert.match(KICK_ACTION_NOTE, /does not start if a run is already active/);
});

test("the read-only note exists for an agent token", () => {
  assert.match(READ_ONLY_NOTE, /read-only/);
  assert.match(READ_ONLY_NOTE, /full-access token/);
});

/* ── What each schedule reads as ───────────────────────────────────────── */

test("an interval schedule reads «Every N minutes» and rounds a whole hour", () => {
  assert.equal(scheduleWords(schedule({ kind: "interval", spec: { minutes: 30 } })), "Every 30 minutes");
  assert.equal(scheduleWords(schedule({ kind: "interval", spec: { minutes: 15 } })), "Every 15 minutes");
  assert.equal(scheduleWords(schedule({ kind: "interval", spec: { minutes: 60 } })), "Every 1 hour");
  assert.equal(scheduleWords(schedule({ kind: "interval", spec: { minutes: 90 } })), "Every 90 minutes");
  assert.equal(scheduleWords(schedule({ kind: "interval", spec: { minutes: 120 } })), "Every 2 hours");
});

test("a daily schedule reads «Daily at HH:MM» and a weekly one «Mon, Wed at HH:MM»", () => {
  assert.equal(scheduleWords(schedule({ kind: "daily", spec: { time: "09:00" } })), "Daily at 09:00");
  assert.equal(
    scheduleWords(schedule({ kind: "weekly", spec: { time: "09:00", weekdays: [1, 3] } })),
    "Mon, Wed at 09:00",
  );
  // Stored out of order or duplicated (a hand-written row): sorted and unique.
  assert.equal(
    scheduleWords(schedule({ kind: "weekly", spec: { time: "18:30", weekdays: [7, 1, 7] } })),
    "Mon, Sun at 18:30",
  );
});

test("a schedule whose stored spec is broken never invents a number or a time", () => {
  // Negative case: missing/garbage fields are not turned into 0 or 00:00.
  assert.equal(scheduleWords(schedule({ kind: "interval", spec: {} })), "Every (minutes unknown)");
  assert.equal(scheduleWords(schedule({ kind: "interval", spec: { minutes: "30" } })), "Every (minutes unknown)");
  assert.equal(scheduleWords(schedule({ kind: "daily", spec: { time: "9:00" } })), "Daily at (time unknown)");
  assert.equal(
    scheduleWords(schedule({ kind: "weekly", spec: { time: "09:00", weekdays: [] } })),
    "Weekly at 09:00 (no days)",
  );
  // Out-of-range weekdays are dropped, never rendered as a fake day.
  assert.deepEqual(parseSpec("weekly", { time: "09:00", weekdays: [0, 8, 2] }), {
    kind: "weekly",
    minutes: null,
    time: "09:00",
    weekdays: [2],
  });
});

/* ── Next run / last run / last result ─────────────────────────────────── */

test("next_run_at is shown as sent; absent is «Not scheduled», never a guess", () => {
  assert.equal(nextRunText("2026-12-31T12:00:00+00:00"), "2026-12-31T12:00:00+00:00");
  assert.equal(nextRunText(null), "Not scheduled");
  assert.equal(nextRunText(""), "Not scheduled");
});

test("last_run_at absent is «No data», never a zero date", () => {
  assert.equal(lastRunFallback(null), "No data");
  assert.equal(lastRunFallback(""), "No data");
  assert.equal(lastRunFallback("2026-12-31T11:00:00+00:00"), "2026-12-31T11:00:00+00:00");
});

test("last_result is kept exactly as the server sent it (whitespace and punctuation included)", () => {
  assert.equal(lastResultText("ok"), "ok");
  assert.equal(lastResultText("skipped: no active run"), "skipped: no active run");
  assert.equal(lastResultText("opened run r-1"), "opened run r-1");
  assert.equal(lastResultText(null), null);
  // Blank is no data, not a blank line.
  assert.equal(lastResultText("   "), null);
  // Never trimmed nor rewritten: two spaces survive verbatim.
  assert.equal(lastResultText("failed:  unexpected error"), "failed:  unexpected error");
});

/* ── Validation and the exact request bodies ───────────────────────────── */

test("the create body for an interval is exactly the five contract fields", () => {
  const checked = buildCreateBody(draft({ kind: "interval", minutes: "30", tz: "UTC", action: "turn" }));
  assert.deepEqual(checked, {
    ok: true,
    fields: { kind: "interval", spec: { minutes: 30 }, tz: "UTC", action: "turn", enabled: true },
    patch: { kind: "interval", spec: { minutes: 30 }, tz: "UTC", action: "turn" },
  });
  assert.equal(JSON.stringify(checked).includes("next_run_at"), false);
  assert.equal(JSON.stringify(checked).includes("last_result"), false);
});

test("the create body for daily and weekly carries the right spec shapes", () => {
  assert.deepEqual(buildCreateBody(draft({ kind: "daily", time: "09:00", tz: "Europe/Madrid", action: "cartographer" })), {
    ok: true,
    fields: {
      kind: "daily",
      spec: { time: "09:00" },
      tz: "Europe/Madrid",
      action: "cartographer",
      enabled: true,
    },
    patch: { kind: "daily", spec: { time: "09:00" }, tz: "Europe/Madrid", action: "cartographer" },
  });
  assert.deepEqual(
    buildCreateBody(draft({ kind: "weekly", time: "09:00", weekdays: [3, 1, 3], tz: "UTC", action: "kick" })),
    {
      ok: true,
      fields: {
        kind: "weekly",
        spec: { time: "09:00", weekdays: [1, 3] },
        tz: "UTC",
        action: "kick",
        enabled: true,
      },
      patch: { kind: "weekly", spec: { time: "09:00", weekdays: [1, 3] }, tz: "UTC", action: "kick" },
    },
  );
});

test("an interval under 15 minutes is refused before sending, with its own sentence", () => {
  assert.equal(MIN_INTERVAL_MINUTES, 15);
  for (const minutes of ["14", "0", "1", "-5", "", "abc", "1.5", "  "]) {
    const checked = buildCreateBody(draft({ kind: "interval", minutes }));
    assert.equal(checked.ok, false, JSON.stringify(minutes));
    if (!checked.ok) assert.equal(checked.field, "minutes");
  }
  const exact = buildCreateBody(draft({ kind: "interval", minutes: "15" }));
  assert.equal(exact.ok, true);
  const below = buildCreateBody(draft({ kind: "interval", minutes: "14" }));
  assert.deepEqual(below, {
    ok: false,
    field: "minutes",
    message: "The shortest interval is 15 minutes.",
  });
});

test("an interval over a year is refused too (the server ceiling, not a typo)", () => {
  const over = buildCreateBody(draft({ kind: "interval", minutes: String(365 * 24 * 60 + 1) }));
  assert.equal(over.ok, false);
  if (!over.ok) assert.equal(over.field, "minutes");
  const atCap = buildCreateBody(draft({ kind: "interval", minutes: String(365 * 24 * 60) }));
  assert.equal(atCap.ok, true);
});

test("bad time, empty weekday list and blank zone are refused before any request", () => {
  for (const time of ["9:00", "25:00", "09:60", "", "0900"]) {
    const checked = buildCreateBody(draft({ kind: "daily", time }));
    assert.equal(checked.ok, false, JSON.stringify(time));
    if (!checked.ok) assert.equal(checked.field, "time");
  }
  const noDays = buildCreateBody(draft({ kind: "weekly", time: "09:00", weekdays: [] }));
  assert.equal(noDays.ok, false);
  if (!noDays.ok) assert.equal(noDays.field, "weekdays");
  // A weekday outside 1..7 is dropped and, alone, leaves nothing to run on.
  const badDay = buildCreateBody(draft({ kind: "weekly", time: "09:00", weekdays: [9] }));
  assert.equal(badDay.ok, false);
  const noZone = buildCreateBody(draft({ tz: "   " }));
  assert.equal(noZone.ok, false);
  if (!noZone.ok) assert.equal(noZone.field, "tz");
});

test("the edit patch carries the four definition fields and never `enabled` nor server fields", () => {
  const patch = buildEditPatch(draft({ kind: "daily", time: "07:15", tz: "UTC", action: "turn" }));
  assert.deepEqual(patch, {
    ok: true,
    fields: { kind: "daily", spec: { time: "07:15" }, tz: "UTC", action: "turn", enabled: true },
    patch: { kind: "daily", spec: { time: "07:15" }, tz: "UTC", action: "turn" },
  });
  assert.deepEqual(buildTogglePatch(false), { enabled: false });
  assert.deepEqual(buildTogglePatch(true), { enabled: true });
});

test("an edit form opens with the server's own values and reports whether it changed", () => {
  const saved = schedule({
    kind: "weekly",
    spec: { time: "18:30", weekdays: [5, 1] },
    tz: "Europe/Madrid",
    action: "cartographer",
  });
  const opened = draftOfSchedule(saved);
  assert.deepEqual(opened, {
    action: "cartographer",
    kind: "weekly",
    minutes: "",
    time: "18:30",
    weekdays: [1, 5],
    tz: "Europe/Madrid",
  });
  assert.equal(draftDiffers(opened, saved), false);
  // A same-order re-check: weekday order alone is not a change.
  assert.equal(draftDiffers({ ...opened, weekdays: [5, 1] }, saved), false);
  assert.equal(draftDiffers({ ...opened, time: "18:31" }, saved), true);
  assert.equal(draftDiffers({ ...opened, weekdays: [1] }, saved), true);
  assert.equal(draftDiffers({ ...opened, action: "turn" }, saved), true);
  assert.equal(draftDiffers({ ...opened, tz: "UTC" }, saved), true);
});

test("toggleWeekday adds or removes one ISO day and keeps the list sorted", () => {
  assert.deepEqual(toggleWeekday([1], 3), [1, 3]);
  assert.deepEqual(toggleWeekday([3, 1], 3), [1]);
  assert.deepEqual(toggleWeekday([5, 1], 7), [1, 5, 7]);
  assert.deepEqual(toggleWeekday([], 1), [1]);
});

/* ── Time zones ────────────────────────────────────────────────────────── */

test("the time-zone list always contains UTC, the browser zone and rows' zones, UTC first", () => {
  const zones = timeZoneOptions("Europe/Madrid", ["America/New_York", "UTC"]);
  assert.equal(zones[0], "UTC");
  assert.ok(zones.includes("Europe/Madrid"));
  assert.ok(zones.includes("America/New_York"));
  // No duplicates, and sorted after UTC.
  assert.equal(new Set(zones).size, zones.length);
  const rest = zones.slice(1);
  assert.deepEqual(rest, [...rest].sort());
  // UTC appears exactly once even though every input named it.
  assert.equal(zones.filter((z) => z === "UTC").length, 1);
});

test("the browser zone is never empty: an unresolvable Intl falls back to UTC", () => {
  const zone = browserTimeZone();
  assert.equal(typeof zone, "string");
  assert.ok(zone.length > 0);
  // A real IANA name (or UTC): it is a non-blank token without spaces.
  assert.equal(/\s/.test(zone), false);
});

test("a refusal naming the time zone offers «Use UTC», which only swaps the zone", () => {
  const refused = classifyError(
    422,
    "Unknown or unavailable time zone: 'Europe/Madrid' (install the 'tzdata' package on Windows to use named zones)",
  );
  assert.deepEqual(refused, {
    status: 422,
    text: "Unknown or unavailable time zone: 'Europe/Madrid' (install the 'tzdata' package on Windows to use named zones)",
    offerUtc: true,
  });
  const draftBefore = draft({ kind: "daily", time: "09:00", tz: "Europe/Madrid", action: "kick" });
  assert.deepEqual(withUtcZone(draftBefore), {
    action: "kick",
    kind: "daily",
    minutes: "30",
    time: "09:00",
    weekdays: [1],
    tz: "UTC",
  });
  // The original draft object is untouched.
  assert.equal(draftBefore.tz, "Europe/Madrid");
});

test("a 422 that does not name the zone keeps the server's text and offers nothing extra", () => {
  const refused = classifyError(422, "interval must be at least 15 minutes");
  assert.deepEqual(refused, {
    status: 422,
    text: "interval must be at least 15 minutes",
    offerUtc: false,
  });
  // `time` of an HH:MM spec is not a zone refusal either.
  assert.equal(classifyError(422, "spec.time must be HH:MM (24-hour)").offerUtc, false);
});

test("409 and 503 keep the server's own sentence, never rewritten", () => {
  assert.deepEqual(classifyError(409, "No active session — select or create a session first"), {
    status: 409,
    text: "No active session — select or create a session first",
    offerUtc: false,
  });
  assert.deepEqual(classifyError(503, "Pwnagent storage engine not available"), {
    status: 503,
    text: "Pwnagent storage engine not available",
    offerUtc: false,
  });
  // A blank detail falls back to the page's own sentence for the status.
  assert.equal(classifyError(409, "  ").text, "No active session.");
  assert.equal(classifyError(503, "").text, "The schedules storage is not available.");
  assert.equal(classifyError(null, "").text, "No answer from the API.");
  assert.equal(classifyError(422, "").text, "The server refused this schedule.");
});

/* ── List updates and the late-answer guard ─────────────────────────────── */

test("a created row is appended, an edited one replaces its place, never mutating the input", () => {
  const first = schedule({ id: "a" });
  const second = schedule({ id: "b" });
  const list = [first, second];
  const created = schedule({ id: "c" });
  const afterCreate = upsertSchedule(list, created);
  assert.deepEqual(afterCreate.map((s) => s.id), ["a", "b", "c"]);
  assert.equal(list.length, 2);

  const edited = { ...first, enabled: false };
  const afterEdit = upsertSchedule(list, edited);
  assert.deepEqual(afterEdit.map((s) => [s.id, s.enabled]), [
    ["a", false],
    ["b", true],
  ]);
  assert.equal(list[0].enabled, true);
});

test("a row is replaced only by an answer with the same or a newer updated_at", () => {
  const stored = schedule({ id: "a", updated_at: "2026-12-31T10:00:02+00:00", enabled: false });
  const list = [stored];

  // An older answer (`updated_at` 1 s before the row's) is ignored.
  const older = schedule({ id: "a", updated_at: "2026-12-31T10:00:01+00:00", enabled: true });
  assert.equal(upsertSchedule(list, older), list);
  assert.equal(upsertSchedule(list, older)[0].enabled, false);

  // A newer answer replaces the row.
  const newer = schedule({ id: "a", updated_at: "2026-12-31T10:00:03+00:00", enabled: true });
  assert.deepEqual(upsertSchedule(list, newer).map((s) => [s.id, s.enabled, s.updated_at]), [
    ["a", true, "2026-12-31T10:00:03+00:00"],
  ]);

  // An equal timestamp replaces (the server keeps the last write).
  const same = schedule({ id: "a", updated_at: "2026-12-31T10:00:02+00:00", enabled: true });
  assert.deepEqual(upsertSchedule(list, same).map((s) => [s.id, s.enabled, s.updated_at]), [
    ["a", true, "2026-12-31T10:00:02+00:00"],
  ]);

  // Microseconds compare by instant, not by string: `.500000` is newer than
  // the same second without them.
  const whole = schedule({ id: "a", updated_at: "2026-12-31T10:00:00+00:00", enabled: false });
  const withMicros = schedule({ id: "a", updated_at: "2026-12-31T10:00:00.500000+00:00", enabled: true });
  assert.deepEqual(upsertSchedule([whole], withMicros).map((s) => [s.id, s.enabled, s.updated_at]), [
    ["a", true, "2026-12-31T10:00:00.500000+00:00"],
  ]);
  // And going back from microseconds to the whole second is older: ignored.
  assert.equal(upsertSchedule([withMicros], whole)[0].updated_at, "2026-12-31T10:00:00.500000+00:00");
});

test("an unparseable updated_at replaces, like an equal one", () => {
  const stored = schedule({ id: "a", updated_at: "not a date", enabled: false });
  const incoming = schedule({ id: "a", updated_at: "2026-12-31T10:00:00+00:00", enabled: true });
  assert.deepEqual(upsertSchedule([stored], incoming).map((s) => [s.id, s.enabled]), [["a", true]]);
  const stored2 = schedule({ id: "a", updated_at: "2026-12-31T10:00:00+00:00", enabled: false });
  const incoming2 = schedule({ id: "a", updated_at: "garbage", enabled: true });
  assert.deepEqual(upsertSchedule([stored2], incoming2).map((s) => [s.id, s.enabled]), [["a", true]]);
});

test("a deleted row is dropped by id and the others keep their order", () => {
  const list = [schedule({ id: "a" }), schedule({ id: "b" }), schedule({ id: "c" })];
  assert.deepEqual(removeSchedule(list, "b").map((s) => s.id), ["a", "c"]);
  assert.deepEqual(removeSchedule(list, "zzz").map((s) => s.id), ["a", "b", "c"]);
  assert.equal(list.length, 3);
});

test("only the newest call token may write state; a late answer of an old call is dropped", () => {
  const source = createTokenSource();
  const first = source.next();
  const second = source.next();
  assert.equal(isCurrentToken(second, second), true);
  assert.equal(isCurrentToken(second, first), false);
  // No current token yet: nothing may write (the component is closed).
  assert.equal(isCurrentToken(null, first), false);
});

/* ── Scope, refresh and row state (the corrections) ─────────────────────── */

test("only a confirmed full token writes; the read-only note belongs to a confirmed agent token", () => {
  // `unknown` (whoAmI failed) never writes, and never claims read-only.
  assert.equal(canWriteWithScope("unknown"), false);
  assert.equal(canWriteWithScope("agent"), false);
  assert.equal(canWriteWithScope("full"), true);
  assert.equal(isReadOnlyScope("unknown"), false);
  assert.equal(isReadOnlyScope("agent"), true);
  assert.equal(isReadOnlyScope("full"), false);
  // The two sentences are different things: a failed check is not a read-only token.
  assert.equal(SCOPE_UNKNOWN_NOTE, "Could not check your permissions.");
  assert.notEqual(SCOPE_UNKNOWN_NOTE, READ_ONLY_NOTE);
  assert.equal(SCOPE_UNKNOWN_NOTE.includes("read-only"), false);
});

test("the refresh cadence and the short failure note are fixed", () => {
  assert.equal(REFRESH_INTERVAL_MS, 30_000);
  assert.equal(REFRESH_FAILED_NOTE, "Could not refresh.");
});

test("a row deleted on this page is never appended back by a late answer or a stale read", () => {
  const deleted = new Set(["b"]);
  const list = [schedule({ id: "a" })];
  // A late toggle answer for the deleted row: the list is returned untouched.
  const afterLate = upsertSchedule(list, schedule({ id: "b", enabled: false }), deleted);
  assert.deepEqual(afterLate.map((s) => s.id), ["a"]);
  assert.equal(afterLate, list);
  // A stale read that still holds the row: it is filtered out.
  assert.deepEqual(
    syncScheduleList([schedule({ id: "a" }), schedule({ id: "b" })], deleted).map((s) => s.id),
    ["a"],
  );
  // An empty tombstone set leaves the read exactly as it came.
  const read = [schedule({ id: "a" }), schedule({ id: "b" })];
  assert.equal(syncScheduleList(read, EMPTY_IDS), read);
});

test("each row control's accessible name starts with its visible word and names the schedule", () => {
  const weekly = schedule({
    kind: "weekly",
    spec: { time: "09:00", weekdays: [1, 3] },
    tz: "Europe/Madrid",
    action: "cartographer",
  });
  assert.equal(
    rowControlLabel("edit", weekly),
    "Edit — Mon, Wed at 09:00 (Europe/Madrid) — Map the app",
  );
  assert.equal(
    rowControlLabel("delete", weekly),
    "Delete — Mon, Wed at 09:00 (Europe/Madrid) — Map the app",
  );
  assert.equal(
    rowControlLabel("toggle", weekly),
    "Enabled — Mon, Wed at 09:00 (Europe/Madrid) — Map the app",
  );
  // Two different schedules never read the same.
  const other = schedule({ kind: "interval", spec: { minutes: 30 }, tz: "UTC", action: "turn" });
  assert.notEqual(rowControlLabel("edit", weekly), rowControlLabel("edit", other));
  // A blank stored zone reads as UTC, never as an empty parenthesis.
  assert.equal(
    rowControlLabel("edit", schedule({ tz: "  " })),
    "Edit — Every 30 minutes (UTC) — Run a turn on the active run",
  );
});

test("after a delete focus goes to the row that took its place, the one before, or none", () => {
  // Middle row of three: the one after slides into its index.
  assert.equal(focusTargetIndex(1, 2), 1);
  // Last row: the one before it.
  assert.equal(focusTargetIndex(2, 2), 1);
  // First of two: the one after is now first.
  assert.equal(focusTargetIndex(0, 1), 0);
  // The only row: no row left (the page focuses «New schedule»).
  assert.equal(focusTargetIndex(0, 0), -1);
  // A row not in the list: the first one.
  assert.equal(focusTargetIndex(-1, 3), 0);
});

test("a validation refusal names its field's element id", () => {
  assert.equal(fieldElementId("minutes"), "schedule-minutes");
  assert.equal(fieldElementId("time"), "schedule-time");
  assert.equal(fieldElementId("weekdays"), "schedule-weekdays");
  assert.equal(fieldElementId("tz"), "schedule-tz");
  assert.equal(fieldElementId("action"), "schedule-action");
  assert.equal(fieldElementId("kind"), "schedule-kind");
});

test("the write notices are the three fixed sentences", () => {
  assert.equal(savedNotice("create"), "Schedule created.");
  assert.equal(savedNotice("edit"), "Schedule saved.");
  assert.equal(savedNotice("delete"), "Schedule deleted.");
});
