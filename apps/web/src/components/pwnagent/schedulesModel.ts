/**
 * Pure logic of the Schedules page (`/agents/schedules`): the words a schedule
 * reads as, the form draft → request bodies, the time-zone list and the error
 * classification. No DOM, no `window`, no clock: every function takes its input
 * and returns a value, so the page only renders and wires events.
 *
 * Expected values come from the contract (docs/api.md «Schedules and external
 * messages» and `pwnproxy/services/pwnagent/schedule_calc.py`), never from what
 * the page happens to do:
 *
 * - `kind` is `interval` (`spec.minutes`, minimum 15), `daily`
 *   (`spec.time` "HH:MM") or `weekly` (`spec.time` + `spec.weekdays` ISO 1..7,
 *   1 = Monday).
 * - `action` is `turn` (a scheduled turn on the active run), `cartographer`
 *   (a cartographer pass) or `kick` (a new run).
 * - `next_run_at` and `last_result` are server-owned; no body this module
 *   builds ever carries them.
 * - The server refuses `422` for a time zone it cannot resolve. On Windows
 *   without the `tzdata` package every named zone is refused and `UTC` still
 *   resolves — the page then offers «Use UTC».
 */

import type {
  Schedule,
  ScheduleAction,
  ScheduleCreateBody,
  ScheduleKind,
  SchedulePatchBody,
  ScheduleSpec,
} from "../../api/schedules/types.ts";

/** D9 floor for an interval schedule, in minutes (`MIN_INTERVAL_MINUTES`). */
export const MIN_INTERVAL_MINUTES = 15;

/** D9 ceiling for an interval schedule, in minutes (`MAX_INTERVAL_MINUTES`). */
export const MAX_INTERVAL_MINUTES = 365 * 24 * 60;

/** The closed `action` vocabulary, in the order the form lists it. */
export const SCHEDULE_ACTIONS: ScheduleAction[] = ["turn", "cartographer", "kick"];

/** The closed `kind` vocabulary, in the order the form lists it. */
export const SCHEDULE_KINDS: ScheduleKind[] = ["interval", "daily", "weekly"];

/** One-line description of what each action does, in plain words. */
export const ACTION_WORDS: Record<ScheduleAction, string> = {
  turn: "Run a turn on the active run",
  cartographer: "Map the app",
  kick: "Start a new run",
};

/** ISO weekday numbers as the form lists them (1 = Monday, 7 = Sunday). */
export const WEEKDAYS: Array<{ iso: number; short: string; long: string }> = [
  { iso: 1, short: "Mon", long: "Monday" },
  { iso: 2, short: "Tue", long: "Tuesday" },
  { iso: 3, short: "Wed", long: "Wednesday" },
  { iso: 4, short: "Thu", long: "Thursday" },
  { iso: 5, short: "Fri", long: "Friday" },
  { iso: 6, short: "Sat", long: "Saturday" },
  { iso: 7, short: "Sun", long: "Sunday" },
];

/**
 * The one thing a reader must know about a schedule: it only runs while
 * pwnproxy is on and this session is active, and missed firings collapse.
 * Shown once, on the page, never per row.
 */
export const SCHEDULE_RUNTIME_NOTE =
  "Schedules only run while pwnproxy is on and this session is active. " +
  "If firings were missed while it was off, only one run happens when it comes back.";

/** The warning next to the «Start a new run» action (it spends without a person watching). */
export const KICK_ACTION_NOTE =
  "Start a new run spends on the model with nobody watching, and it does not " +
  "start if a run is already active — the refusal is recorded in the last result.";

/** The note for a read-only token (`agent` scope): reads work, writes need `full`. */
export const READ_ONLY_NOTE =
  "This token is read-only: you can see the schedules, but changing them needs a full-access token.";

/**
 * The token scope as far as the page knows it: `unknown` is a `whoAmI()` that
 * never answered (the page says so and offers Retry, instead of pretending
 * the token is read-only), `full` writes, `agent` only reads.
 */
export type ScopeState = "unknown" | "full" | "agent";

/** Whether the page may write: only a confirmed `full` token. */
export function canWriteWithScope(scope: ScopeState): boolean {
  return scope === "full";
}

/** Whether the read-only note and its `title` belong on the page (a confirmed `agent` token only). */
export function isReadOnlyScope(scope: ScopeState): boolean {
  return scope === "agent";
}

/** The note under a list that could not be refreshed in the background. */
export const REFRESH_FAILED_NOTE = "Could not refresh.";

/** The note when `whoAmI()` failed: the page does not know whether writing is allowed. */
export const SCOPE_UNKNOWN_NOTE = "Could not check your permissions.";

/** How often (ms) a visible tab re-reads `next_run_at` / `last_run_at` / `last_result`. */
export const REFRESH_INTERVAL_MS = 30_000;

/** Calendar day + wall time, from the schedule's own stored spec. */
export interface ParsedSchedule {
  kind: ScheduleKind;
  minutes: number | null;
  time: string | null;
  weekdays: number[];
}

/** `HH:MM`, 24-hour, minutes 00-59. Mirrors `_TIME_RE` in `schedule_calc.py`. */
const TIME_PATTERN = /^([01]\d|2[0-3]):([0-5]\d)$/;

/** Read a stored `spec` object by `kind`. Missing or wrong-typed fields stay null (never 0). */
export function parseSpec(kind: ScheduleKind, spec: Record<string, unknown>): ParsedSchedule {
  if (kind === "interval") {
    const minutes = spec.minutes;
    return {
      kind,
      minutes: typeof minutes === "number" && Number.isInteger(minutes) ? minutes : null,
      time: null,
      weekdays: [],
    };
  }
  const time = typeof spec.time === "string" && TIME_PATTERN.test(spec.time) ? spec.time : null;
  if (kind === "daily") return { kind, minutes: null, time, weekdays: [] };
  const raw = Array.isArray(spec.weekdays) ? spec.weekdays : [];
  const weekdays = raw.filter(
    (entry): entry is number =>
      typeof entry === "number" && Number.isInteger(entry) && entry >= 1 && entry <= 7,
  );
  const unique = [...new Set(weekdays)].sort((a, b) => a - b);
  return { kind, minutes: null, time, weekdays: unique };
}

/** `"Every 30 minutes"` / `"Every 1 hour"` (a round hour reads better than 60 minutes). */
function intervalWords(minutes: number): string {
  if (minutes % 60 === 0 && minutes >= 60) {
    const hours = minutes / 60;
    return hours === 1 ? "Every 1 hour" : `Every ${hours} hours`;
  }
  return minutes === 1 ? "Every minute" : `Every ${minutes} minutes`;
}

/**
 * The schedule in words, from its stored kind/spec only — never the clock:
 * «Every 30 minutes», «Daily at 09:00», «Mon, Wed at 09:00» (this is the
 * format `parseScheduleWords` output takes). A daily/weekly row whose time
 * does not parse keeps a plain `null` slot instead of inventing a time.
 */
export function scheduleWords(schedule: Pick<Schedule, "kind" | "spec">): string {
  const parsed = parseSpec(schedule.kind, schedule.spec);
  if (parsed.kind === "interval") {
    if (parsed.minutes === null) return "Every (minutes unknown)";
    return intervalWords(parsed.minutes);
  }
  const at = parsed.time === null ? "(time unknown)" : parsed.time;
  if (parsed.kind === "daily") return `Daily at ${at}`;
  if (parsed.weekdays.length === 0) return `Weekly at ${at} (no days)`;
  const days = parsed.weekdays
    .map((iso) => WEEKDAYS.find((day) => day.iso === iso)?.short ?? `?${iso}`)
    .join(", ");
  return `${days} at ${at}`;
}

/** What the «Next run» cell reads: the server timestamp, or «Not scheduled». */
export function nextRunText(nextRunAt: string | null): string {
  return nextRunAt === null || nextRunAt.trim() === "" ? "Not scheduled" : nextRunAt;
}

/** What the «Last run» cell reads when the server has no run: «No data». */
export function lastRunFallback(lastRunAt: string | null): string {
  return lastRunAt === null || lastRunAt.trim() === "" ? "No data" : lastRunAt;
}

/** `last_result` exactly as the server sent it; null when absent (never a placeholder). */
export function lastResultText(lastResult: string | null): string | null {
  if (lastResult === null) return null;
  const trimmed = lastResult.trim();
  return trimmed.length === 0 ? null : lastResult;
}

/** Browser default time zone, or `"UTC"` when `Intl` cannot say (SSR, odd host). */
export function browserTimeZone(): string {
  try {
    const resolved = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (typeof resolved === "string" && resolved.trim().length > 0) return resolved;
  } catch {
    // No Intl resolution available: fall through to UTC.
  }
  return "UTC";
}

/**
 * Every IANA zone the runtime offers plus the ones the form always needs
 * (`UTC` first, the browser's own zone when the list omits it, and any extra
 * zone a row already holds). Sorted, no duplicates — `UTC` stays visible.
 */
export function timeZoneOptions(browserZone: string, extra: string[] = []): string[] {
  const set = new Set<string>(["UTC"]);
  try {
    const supported = (Intl as unknown as { supportedValuesOf?: (key: string) => string[] })
      .supportedValuesOf;
    if (typeof supported === "function") {
      for (const zone of supported("timeZone")) set.add(zone);
    }
  } catch {
    // Older or partial Intl: keep the seeded zones only.
  }
  if (browserZone.trim().length > 0) set.add(browserZone);
  for (const zone of extra) if (zone.trim().length > 0) set.add(zone);
  return [...set].sort((a, b) => {
    if (a === "UTC") return -1;
    if (b === "UTC") return 1;
    return a < b ? -1 : a > b ? 1 : 0;
  });
}

/** What the form edits: plain strings/number inputs, one shape per kind. */
export interface ScheduleDraft {
  action: ScheduleAction;
  kind: ScheduleKind;
  /** Interval length in minutes, as typed (a string so the field can be empty or invalid). */
  minutes: string;
  /** Wall time `HH:MM`, 24-hour, in the schedule's own zone. */
  time: string;
  /** ISO weekdays selected (1..7); order and duplicates are fixed on build. */
  weekdays: number[];
  tz: string;
}

/** A schedule as the form opens with it (edit mode). */
export function draftOfSchedule(schedule: Schedule): ScheduleDraft {
  const parsed = parseSpec(schedule.kind, schedule.spec);
  return {
    action: schedule.action,
    kind: schedule.kind,
    minutes: parsed.minutes === null ? "" : String(parsed.minutes),
    time: parsed.time ?? "09:00",
    weekdays: parsed.weekdays,
    tz: schedule.tz,
  };
}

/** The draft a new schedule starts on: an interval every 60 minutes at the browser's zone. */
export function newDraft(browserZone: string): ScheduleDraft {
  return {
    action: "turn",
    kind: "interval",
    minutes: "60",
    time: "09:00",
    weekdays: [1],
    tz: browserZone,
  };
}

/** The form's own validation outcome: either the request fields or the sentence to show. */
export type DraftCheck =
  | { ok: true; fields: ScheduleCreateBody; patch: SchedulePatchBody }
  | { ok: false; field: string; message: string };

/** A validated draft: the body of both a create and an edit. */
export type CheckedDraft = Extract<DraftCheck, { ok: true }>;

/**
 * Validate the draft and build the exact `POST /schedules` body.
 *
 * The body carries only the five contract fields (`kind`, `spec`, `tz`,
 * `action`, `enabled`) — `next_run_at`/`last_result` are never built here.
 * `enabled` is `true` on create; a patch that only flips the switch uses
 * {@link buildTogglePatch} instead.
 */
export function buildCreateBody(draft: ScheduleDraft): DraftCheck {
  const tz = draft.tz.trim();
  if (tz === "") return { ok: false, field: "tz", message: "Pick a time zone." };
  if (!SCHEDULE_ACTIONS.includes(draft.action)) {
    return { ok: false, field: "action", message: "Pick an action." };
  }
  if (!SCHEDULE_KINDS.includes(draft.kind)) {
    return { ok: false, field: "kind", message: "Pick how often it runs." };
  }
  if (draft.kind === "interval") {
    // `minutes` is kept as typed (a string) so an empty or bad value is a
    // sentence, not a NaN request.
    const raw = draft.minutes.trim();
    if (!/^\d+$/.test(raw)) {
      return { ok: false, field: "minutes", message: "Minutes must be a whole number." };
    }
    const minutes = Number(raw);
    if (minutes < MIN_INTERVAL_MINUTES) {
      return {
        ok: false,
        field: "minutes",
        message: `The shortest interval is ${MIN_INTERVAL_MINUTES} minutes.`,
      };
    }
    if (minutes > MAX_INTERVAL_MINUTES) {
      return {
        ok: false,
        field: "minutes",
        message: `The longest interval is ${MAX_INTERVAL_MINUTES} minutes.`,
      };
    }
    const spec: ScheduleSpec = { minutes };
    return checkedOf({ kind: "interval", spec, tz, action: draft.action, enabled: true });
  }
  const time = draft.time.trim();
  if (!TIME_PATTERN.test(time)) {
    return { ok: false, field: "time", message: "Time must be HH:MM (24-hour)." };
  }
  if (draft.kind === "daily") {
    return checkedOf({
      kind: "daily",
      spec: { time },
      tz,
      action: draft.action,
      enabled: true,
    });
  }
  const weekdays = [...new Set(draft.weekdays)]
    .filter((iso) => Number.isInteger(iso) && iso >= 1 && iso <= 7)
    .sort((a, b) => a - b);
  if (weekdays.length === 0) {
    return { ok: false, field: "weekdays", message: "Pick at least one day." };
  }
  return checkedOf({
    kind: "weekly",
    spec: { time, weekdays },
    tz,
    action: draft.action,
    enabled: true,
  });
}

/** Wrap a validated create body with the matching edit patch (same fields, no `enabled`). */
function checkedOf(fields: ScheduleCreateBody): CheckedDraft {
  const { kind, spec, tz, action } = fields;
  return { ok: true, fields, patch: { kind, spec, tz, action } };
}

/**
 * The `PATCH` body of an edit: the four editable fields (`kind`, `spec`, `tz`,
 * `action`) so the server recomputes `next_run_at` from the new definition.
 * Never includes `next_run_at`, `last_result`, nor `enabled` (the switch has
 * its own call).
 */
export function buildEditPatch(draft: ScheduleDraft): DraftCheck {
  return buildCreateBody(draft);
}

/** The `PATCH` body of the Enabled switch: `{enabled}` and nothing else. */
export function buildTogglePatch(enabled: boolean): SchedulePatchBody {
  return { enabled };
}

/**
 * Whether the draft still matches the schedule it was opened from (the Save
 * button stays off until something changed).
 */
export function draftDiffers(draft: ScheduleDraft, schedule: Schedule): boolean {
  const saved = draftOfSchedule(schedule);
  const sortedA = [...new Set(draft.weekdays)].sort((a, b) => a - b);
  const sortedB = [...new Set(saved.weekdays)].sort((a, b) => a - b);
  return (
    draft.action !== saved.action ||
    draft.kind !== saved.kind ||
    draft.minutes.trim() !== saved.minutes ||
    draft.time.trim() !== saved.time ||
    draft.tz.trim() !== saved.tz ||
    sortedA.length !== sortedB.length ||
    sortedA.some((iso, index) => iso !== sortedB[index])
  );
}

/** Toggle one ISO weekday in a selection (keeps it sorted). */
export function toggleWeekday(selected: number[], iso: number): number[] {
  const next = selected.includes(iso)
    ? selected.filter((day) => day !== iso)
    : [...selected, iso];
  return next.sort((a, b) => a - b);
}

/** The sentence shown for one refused write, classified by status only. */
export interface FormError {
  status: number | null;
  text: string;
  /** A `422` naming the time zone: the «Use UTC» shortcut applies. */
  offerUtc: boolean;
}

/**
 * Turn a failed write into what the page shows. `detail` is always the
 * server's own text (never rewritten); `status` decides which extra action
 * the banner offers:
 *
 * - `422`: next to the form, keeping every typed value; when the text names a
 *   time zone the banner also offers «Use UTC» (Windows without `tzdata`
 *   refuses every named zone and `UTC` still resolves).
 * - `409`: no active session (or analogous gate) — the server's sentence.
 * - `503`: the storage engine is missing — the server's sentence.
 * - `403`: the token cannot write.
 * - any other status (or `null` for no answer): the text as it came.
 */
export function classifyError(status: number | null, detail: string): FormError {
  const text = detail.trim().length > 0 ? detail : defaultStatusText(status);
  return {
    status,
    text,
    offerUtc: status === 422 && /time zone|zoneinfo|tzdata/i.test(text),
  };
}

/** The page's own sentence when the server sent no detail at all. */
export function defaultStatusText(status: number | null): string {
  if (status === null) return "No answer from the API.";
  if (status === 409) return "No active session.";
  if (status === 503) return "The schedules storage is not available.";
  if (status === 403) return "This token cannot change schedules.";
  if (status === 422) return "The server refused this schedule.";
  if (status === 404) return "The schedule no longer exists.";
  return `Request failed (${status})`;
}

/**
 * Apply one answered row to the list: replace it by id when present, append
 * it otherwise (a create). Returns a new array; the input is never mutated.
 * A row id in `deleted` is never appended back: a late answer of a write that
 * was already deleted must not resurrect it.
 *
 * The server stamps `updated_at` on every write, so the row with the newest
 * `updated_at` wins — not the last answer to arrive. An answer whose
 * `updated_at` is older than the row already in the list is dropped (the list
 * is returned as is). Equal or unparseable timestamps replace, so a row with
 * no usable stamp is still updated.
 */
export function upsertSchedule(
  list: Schedule[],
  row: Schedule,
  deleted: ReadonlySet<string> = EMPTY_IDS,
): Schedule[] {
  if (deleted.has(row.id)) return list;
  const index = list.findIndex((entry) => entry.id === row.id);
  if (index === -1) return [...list, row];
  const current = Date.parse(list[index].updated_at);
  const incoming = Date.parse(row.updated_at);
  if (!Number.isNaN(current) && !Number.isNaN(incoming) && incoming < current) return list;
  const next = list.slice();
  next[index] = row;
  return next;
}

/** Drop one row by id (a delete). Returns a new array; the input is never mutated. */
export function removeSchedule(list: Schedule[], id: string): Schedule[] {
  return list.filter((entry) => entry.id !== id);
}

/** The empty tombstone set (no row was deleted). */
export const EMPTY_IDS: ReadonlySet<string> = new Set<string>();

/**
 * Replace the list by one read from the server, keeping out any row whose
 * delete this page is still carrying: a read that started before the delete
 * still holds the row and must not bring it back.
 */
export function syncScheduleList(
  rows: Schedule[],
  deleted: ReadonlySet<string>,
): Schedule[] {
  if (deleted.size === 0) return rows;
  return rows.filter((row) => !deleted.has(row.id));
}

/**
 * A response guard for late answers: `pending` is the token of the call that
 * is still allowed to write state; anything stale is dropped.
 */
export interface CallToken {
  readonly id: number;
}

/** Simple increasing token source (one page instance owns one). */
export function createTokenSource(): { next: () => CallToken } {
  let current = 0;
  return {
    next: () => ({ id: ++current }),
  };
}

/** Whether an answer carrying `token` may still change the page (`latest` is the current one). */
export function isCurrentToken(latest: CallToken | null, token: CallToken): boolean {
  return latest !== null && latest.id === token.id;
}

/** The zone to offer in «Use UTC»: the form's zone replaced by `UTC`. */
export function withUtcZone(draft: ScheduleDraft): ScheduleDraft {
  return { ...draft, tz: "UTC" };
}

/**
 * The accessible name of a row's control: the control's own visible word
 * first (WCAG 2.5.3 «label in name») plus what schedule it acts on, so two
 * rows never read as the same «Edit» / «Delete» / «Enabled».
 */
export function rowControlLabel(control: "toggle" | "edit" | "delete", schedule: Schedule): string {
  const words = scheduleWords(schedule);
  const zone = scheduleZoneWords(schedule);
  const target = `${words} (${zone}) — ${ACTION_WORDS[schedule.action]}`;
  if (control === "toggle") {
    return `Enabled — ${target}`;
  }
  return control === "edit" ? `Edit — ${target}` : `Delete — ${target}`;
}

/** The schedule's zone as it reads in a label: its stored `tz`, or `UTC` when blank. */
function scheduleZoneWords(schedule: Pick<Schedule, "tz">): string {
  const tz = schedule.tz.trim();
  return tz.length > 0 ? tz : "UTC";
}

/**
 * Which control takes focus after the row at `removedIndex` is deleted: the
 * row that took its place (the one after, now at the same index), the one
 * before it, or none (the list is empty — the page then focuses «New
 * schedule»). `remainingCount` is the length of the list after the delete.
 */
export function focusTargetIndex(removedIndex: number, remainingCount: number): number {
  if (remainingCount <= 0) return -1;
  if (removedIndex < 0) return 0;
  return removedIndex < remainingCount ? removedIndex : remainingCount - 1;
}

/**
 * The `id` prefix the form's field uses for a validation target. The draft
 * check names the field (`minutes`, `time`, `weekdays`, `tz`, `action`,
 * `kind`); a weekly "no days" refusal has no single input, so it points at
 * the fieldset that holds the checkboxes.
 */
export function fieldElementId(field: string): string {
  if (field === "time") return "schedule-time";
  if (field === "weekdays") return "schedule-weekdays";
  return `schedule-${field}`;
}

/** The sentence for a successful write, by what was done. */
export function savedNotice(mode: "create" | "edit" | "delete"): string {
  if (mode === "create") return "Schedule created.";
  if (mode === "edit") return "Schedule saved.";
  return "Schedule deleted.";
}
