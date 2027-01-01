/**
 * Pure logic behind the mode and limits fields of «New run»: the draft the
 * person edits, the validation against the range the server publishes, and
 * the kick body built from what actually changed.
 *
 * No DOM and no network: components interpolate every returned string as JSX
 * text. The server decides every bound, value and label; nothing here invents
 * one.
 *
 * Units: only a limit whose `unit` is `usd` accepts decimals (a whole limit
 * with a decimal point is refused). `duration_s` is edited in hours (decimals
 * allowed) and sent in whole seconds.
 */
import type { RunLimitEntry, RunLimitsResponse } from "../../api/pwnagent/limits/types.ts";

/** What the form holds: the chosen mode id and the text of every limit field. */
export interface RunLimitsDraft {
  mode: string;
  values: Record<string, string>;
}

/** The unit whose limit accepts decimals (only `cost_usd`, `docs/api.md`). */
const DECIMAL_UNIT = "usd";

/** The limit edited in hours and sent in whole seconds. */
const HOURS_KEY = "duration_s";

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function isEntry(input: unknown): input is RunLimitEntry {
  if (input === null || typeof input !== "object") return false;
  const e = input as Record<string, unknown>;
  return (
    typeof e.key === "string" &&
    e.key.trim() !== "" &&
    typeof e.label === "string" &&
    typeof e.unit === "string" &&
    isFiniteNumber(e.value) &&
    isFiniteNumber(e.default) &&
    isFiniteNumber(e.min) &&
    isFiniteNumber(e.max) &&
    Array.isArray(e.required_in) &&
    e.required_in.every((m) => typeof m === "string")
  );
}

function isMode(input: unknown): input is { id: string; label: string } {
  if (input === null || typeof input !== "object") return false;
  const m = input as Record<string, unknown>;
  return typeof m.id === "string" && m.id.trim() !== "" && typeof m.label === "string";
}

/**
 * Whether *body* has the published shape of `GET /limits`: an object with a
 * mode id, a non-empty `modes` list of `{id, label}` and a `limits` list of
 * entries carrying key, label, unit, the four numbers and `required_in`.
 */
export function isRunLimitsResponse(body: unknown): body is RunLimitsResponse {
  if (body === null || typeof body !== "object") return false;
  const b = body as Record<string, unknown>;
  if (typeof b.mode !== "string" || b.mode === "") return false;
  if (!Array.isArray(b.modes) || b.modes.length === 0) return false;
  if (!b.modes.every(isMode)) return false;
  if (!Array.isArray(b.limits)) return false;
  return b.limits.every(isEntry);
}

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

/** The value of *entry* in the unit the form edits it in, as text. */
function formatEdited(entry: RunLimitEntry, edited: number): string {
  return entry.key === HOURS_KEY ? formatHours(edited) : formatNumber(edited);
}

function formatLimit(entry: RunLimitEntry): string {
  return formatEdited(entry, entry.value / (entry.key === HOURS_KEY ? 3600 : 1));
}

/** The draft of a fresh answer: the mode the server reports and every value. */
export function draftFrom(res: RunLimitsResponse): RunLimitsDraft {
  const values: Record<string, string> = {};
  for (const entry of res.limits) values[entry.key] = formatLimit(entry);
  return { mode: res.mode, values };
}

export function acceptsDecimals(entry: RunLimitEntry): boolean {
  return entry.unit === DECIMAL_UNIT;
}

/** The smallest and the largest a field may carry, in the unit it is edited in. */
export function fieldBounds(entry: RunLimitEntry): { min: number; max: number } {
  if (entry.key === HOURS_KEY) {
    // Hours are edited with at most two decimals: the shown minimum rounds UP
    // and the shown maximum rounds DOWN, so every shown endpoint is accepted.
    return {
      min: Math.ceil((entry.min / 3600) * 100) / 100,
      max: Math.floor((entry.max / 3600) * 100) / 100,
    };
  }
  return { min: entry.min, max: entry.max };
}

/** The unit the field is edited in (`hours` for the duration, else the server's). */
export function fieldUnit(entry: RunLimitEntry): string {
  return entry.key === HOURS_KEY ? "hours" : entry.unit;
}

/** The range text the form shows next to a field, in its edited unit. */
export function fieldRange(entry: RunLimitEntry): string {
  const { min, max } = fieldBounds(entry);
  return `${formatEdited(entry, min)}–${formatEdited(entry, max)} ${fieldUnit(entry)}`;
}

/**
 * The number *entry* must be within, read from the text the person typed.
 * Returns `null` when the text is not a valid value for the field (empty,
 * not a number, decimal in a whole limit, below `min` or above `max`).
 *
 * Duration text is in hours; the returned seconds must be a whole number.
 */
function parseField(entry: RunLimitEntry, text: string): number | null {
  const raw = text.trim();
  if (raw === "") return null;
  // Only the shape a plain number has: no hex, no exponent, no separators.
  if (!/^-?\d+(\.\d+)?$/.test(raw)) return null;
  const value = Number(raw);
  if (!Number.isFinite(value)) return null;
  const { min, max } = fieldBounds(entry);
  // Duration is edited in hours (decimals allowed) and sent in whole seconds;
  // every other limit keeps its own unit and its whole/decimal rule.
  if (entry.key === HOURS_KEY) {
    if (value < min || value > max) return null;
    const seconds = Math.round(value * 3600);
    if (seconds < entry.min || seconds > entry.max) return null;
    return seconds;
  }
  if (!acceptsDecimals(entry) && !Number.isInteger(value)) return null;
  if (value < min || value > max) return null;
  return value;
}

/** The sentence shown next to a field that has an error of its own. */
export function parseError(entry: RunLimitEntry, text: string): string | null {
  const raw = text.trim();
  if (raw === "") return `${entry.label} is required.`;
  if (parseField(entry, raw) === null) {
    const what = acceptsDecimals(entry) || entry.key === HOURS_KEY ? "number" : "whole number";
    const { min, max } = fieldBounds(entry);
    return `${entry.label} must be a ${what} between ${formatEdited(entry, min)} and ${formatEdited(entry, max)} ${fieldUnit(entry)}.`;
  }
  return null;
}

/**
 * Whether the field of *entry* is untouched: its text is exactly what
 * `draftFrom(res)` wrote. An untouched field is valid whatever its text,
 * because a value the server itself saved (e.g. 1000 s shown as `0.28`) must
 * neither fail nor travel as a change.
 */
function isUntouched(res: RunLimitsResponse, entry: RunLimitEntry, text: string | undefined): boolean {
  if (text === undefined) return true;
  return text.trim() === formatLimit(entry);
}

/**
 * Errors keyed by limit key; empty when every field is valid. The mode error
 * is keyed `mode` (only when the chosen id is not one the server offered).
 */
export function validateDraft(
  res: RunLimitsResponse,
  draft: RunLimitsDraft,
): Record<string, string> {
  const errors: Record<string, string> = {};
  if (!res.modes.some((mode) => mode.id === draft.mode)) {
    errors.mode = "Choose one of the modes the server offers.";
  }
  for (const entry of res.limits) {
    const text = draft.values[entry.key];
    if (isUntouched(res, entry, text)) continue;
    const error = parseError(entry, text ?? "");
    if (error !== null) errors[entry.key] = error;
  }
  return errors;
}

/**
 * The kick body built from the draft: only what the person changed with
 * respect to the value the server reported (`value`, not the factory one).
 * `limits` is omitted when nothing changed; an invalid draft sends nothing
 * for the keys that are invalid (the caller validates first).
 *
 * A text equal to the one `draftFrom(res)` wrote is untouched and never
 * counts as a change, even when the rounded text parses to another number.
 */
export function changesFrom(
  res: RunLimitsResponse,
  draft: RunLimitsDraft,
): { mode?: string; limits?: Record<string, number> } {
  const changes: { mode?: string; limits?: Record<string, number> } = {};
  if (draft.mode !== res.mode) changes.mode = draft.mode;
  const limits: Record<string, number> = {};
  for (const entry of res.limits) {
    const text = draft.values[entry.key];
    if (text === undefined) continue;
    if (isUntouched(res, entry, text)) continue;
    const sent = parseField(entry, text);
    if (sent === null) continue;
    if (sent !== entry.value) limits[entry.key] = sent;
  }
  if (Object.keys(limits).length > 0) changes.limits = limits;
  return changes;
}

/**
 * The limit key a `422` field names: `limits.cost_usd` -> `cost_usd`,
 * `mode` -> `mode`, anything else -> `null`.
 */
export function fieldKey(field: string | null): string | null {
  if (field === null) return null;
  const trimmed = field.trim();
  if (trimmed === "mode") return "mode";
  if (trimmed.startsWith("limits.")) {
    const key = trimmed.slice("limits.".length);
    return key !== "" ? key : null;
  }
  return null;
}
