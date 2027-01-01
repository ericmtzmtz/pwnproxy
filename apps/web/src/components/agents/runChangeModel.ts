/**
 * Pure logic behind the «Change limits» dialog of a run: the draft filled from
 * the run's OWN limits (`run.autonomy.limits`), the validation against the
 * ranges `GET /limits` publishes, and the body of
 * `PATCH /pwnagent/runs/{run_id}/limits` built from what changed.
 *
 * Different from `runLimitsModel.ts` (which serves «New run» and Settings):
 * here a limit the run does not set (`null`) prints as an EMPTY field, and an
 * untouched empty field is neither an error nor a change. `mode` is not part of
 * this draft at all — a run's mode is fixed at kick.
 *
 * No DOM and no network: components interpolate every returned string as JSX
 * text. The server decides every bound, value and label.
 */
import type { RunLimitsResponse } from "@/api/pwnagent/limits/types";
import type { RunAutonomyLimits } from "@/api/pwnagent/types";
import { acceptsDecimals, fieldBounds, parseError, type RunLimitsDraft } from "./runLimitsModel";

/** The limit edited in hours and sent in whole seconds. */
const HOURS_KEY = "duration_s";

/** A number as the person reads it: no trailing zeros, no exponent. */
function formatNumber(value: number): string {
  if (Number.isInteger(value)) return String(value);
  const text = String(value);
  return text.includes("e") ? value.toFixed(10).replace(/\.?0+$/, "") : text;
}

/** Duration hours are shown with at most two decimals, no trailing zeros. */
function formatHours(hours: number): string {
  return hours.toFixed(2).replace(/\.?0+$/, "");
}

/** A finite number, or `null` (an absent/`null`/NaN value is "not set"). */
function finite(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/**
 * The text the field shows for a limit of the run: the value in the unit the
 * form edits it in (hours for `duration_s`), or `""` when the run sets none.
 */
export function runLimitText(key: string, value: number | null): string {
  if (value === null) return "";
  if (key === HOURS_KEY) return formatHours(value / 3600);
  return formatNumber(value);
}

/**
 * The draft of one open: every limit of `GET /limits`, filled from the RUN's
 * own values (`autonomy.limits`), never from the saved defaults the answer
 * carries. A key the run sets to `null` (or does not have) starts empty.
 */
export function runDraftFrom(res: RunLimitsResponse, runLimits: RunAutonomyLimits | null): RunLimitsDraft {
  const values: Record<string, string> = {};
  for (const entry of res.limits) {
    const own = finite(runLimits?.[entry.key as keyof RunAutonomyLimits]);
    values[entry.key] = runLimitText(entry.key, own);
  }
  return { mode: "", values };
}

/**
 * The whole seconds a duration text stands for, or `null` when it is not a
 * valid duration inside the published bounds (the same rule `runLimitsModel`
 * applies to «New run»).
 */
function parseDuration(entry: RunLimitsResponse["limits"][number], raw: string): number | null {
  if (!/^-?\d+(\.\d+)?$/.test(raw)) return null;
  const hours = Number(raw);
  if (!Number.isFinite(hours)) return null;
  const { min, max } = fieldBounds(entry);
  if (hours < min || hours > max) return null;
  const seconds = Math.round(hours * 3600);
  if (seconds < entry.min || seconds > entry.max) return null;
  return seconds;
}

/** The number a field's text stands for, in the unit the server stores, or `null`. */
function parseForSend(
  key: string,
  entry: RunLimitsResponse["limits"][number],
  raw: string,
): number | null {
  if (key === HOURS_KEY) return parseDuration(entry, raw);
  if (!/^-?\d+(\.\d+)?$/.test(raw)) return null;
  const value = Number(raw);
  if (!Number.isFinite(value)) return null;
  if (!acceptsDecimals(entry) && !Number.isInteger(value)) return null;
  const { min, max } = fieldBounds(entry);
  if (value < min || value > max) return null;
  return value;
}

/**
 * Errors keyed by limit key; empty when every field is valid. An untouched
 * field (its text is exactly what the draft started with) is valid whatever
 * it holds — an empty one included: a limit the run does not set is neither
 * an error nor a change. An untouched field is `undefined` in the draft.
 */
export function validateRunDraft(
  res: RunLimitsResponse,
  start: RunLimitsDraft,
  draft: RunLimitsDraft,
): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const entry of res.limits) {
    const text = draft.values[entry.key];
    if (text === undefined) continue;
    if (text === start.values[entry.key]) continue;
    if (text.trim() === "") {
      errors[entry.key] = `${entry.label} is required.`;
      continue;
    }
    const error = parseError(entry, text);
    if (error !== null) errors[entry.key] = error;
  }
  return errors;
}

/**
 * The limits the `PATCH` sends: ONLY the keys whose text changed, with the
 * value the server stores (`duration_s` in whole seconds). An empty body means
 * nothing changed — the caller does not send at all. A key the draft left
 * invalid is skipped (the caller validates first and never sends then).
 */
export function runChangesFrom(
  res: RunLimitsResponse,
  start: RunLimitsDraft,
  draft: RunLimitsDraft,
): Record<string, number> {
  const limits: Record<string, number> = {};
  for (const entry of res.limits) {
    const text = draft.values[entry.key];
    if (text === undefined) continue;
    if (text === start.values[entry.key]) continue;
    const sent = parseForSend(entry.key, entry, text.trim());
    if (sent === null) continue;
    limits[entry.key] = sent;
  }
  return limits;
}

/** Whether a draft differs from where the open started (any field's text). */
export function runDraftChanged(start: RunLimitsDraft, draft: RunLimitsDraft): boolean {
  for (const [key, text] of Object.entries(draft.values)) {
    if (text !== start.values[key]) return true;
  }
  return false;
}

/**
 * The usage sentence shown next to a field: the measured figure for that key
 * (`usageRows(autonomy)` gives it ready to print), or `null` when there is no
 * row for it (a key the server does not measure).
 */
export function usedSoFarText(usedText: string | null | undefined): string | null {
  if (typeof usedText !== "string" || usedText.trim() === "") return null;
  return `Used so far: ${usedText}`;
}

/** Whether the «Change limits» BUTTON is shown and the dialog may be mounted. */
export interface ChangeLimitsVisibility {
  /** The button beside RunControls. A run with no limits (older server, external
   * run) or one already closed or pausing offers nothing to change. */
  showButton: boolean;
  /**
   * The dialog stays MOUNTED while it is open, whatever the state became: a run
   * that hits a limit goes `pausing` while the person types, and unmounting
   * then would throw the draft away (and leave the dialog open with nobody on
   * screen). It only mounts otherwise when the button that opens it is shown.
   */
  mountDialog: boolean;
}

/**
 * The control that takes focus back when the «Change limits» dialog closes
 * and the button that opened it is gone, or `null` when there is nothing to
 * focus. `active` is what the document has focused at that moment:
 *
 * - a control outside the bar (or inside it) already holds focus: it is left
 *   alone (`null`);
 * - nothing is focused, or focus fell to the body (a dialog that closed and
 *   left focus behind): the first enabled `<button>` of `bar`.
 */
export function dialogCloseFocusTarget(
  active: Element | null,
  bar: Element | null,
): HTMLButtonElement | null {
  if (bar === null) return null;
  if (active !== null && active !== bar.ownerDocument.body) return null;
  return bar.querySelector<HTMLButtonElement>("button:not([disabled])");
}

/**
 * The one rule for the button and the dialog of «Change limits»: the button
 * follows the server's `autonomy`, the dialog stays mounted while `open`.
 */
export function changeLimitsVisibility(
  autonomy: { state?: string | null; limits?: unknown } | null | undefined,
  open: boolean,
): ChangeLimitsVisibility {
  const state = (autonomy?.state ?? "").trim();
  const hasLimits = autonomy?.limits !== null && autonomy?.limits !== undefined;
  const showButton = autonomy !== null && autonomy !== undefined && hasLimits && state !== "closed" && state !== "pausing";
  return { showButton, mountDialog: open || showButton };
}
