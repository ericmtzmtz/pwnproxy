/**
 * Parse a timestamp for display. A value that ALREADY carries an offset (`Z`,
 * `+00:00`, `-06:00`) keeps its own instant; one without any offset is read
 * as UTC (the API writes naive timestamps in UTC). Both display functions go
 * through here, so the rule lives in exactly one place.
 */
function parseTimestamp(ts: string): Date {
  const hasOffset = ts.endsWith("Z") || /[+-]\d{2}:?\d{2}$/.test(ts);
  return new Date(hasOffset ? ts : `${ts}+00:00`);
}

/**
 * Formatters built once per module instead of one per call: constructing an
 * `Intl.DateTimeFormat` is the expensive part (tens of microseconds), and a
 * 100-row table rebuild calls these twice per row on every render.
 *
 * The output is exactly what `toLocaleString()` and
 * `toLocaleString(undefined, options)` render: `toLocaleString()` with no
 * options is the six numeric fields below (the default of
 * `Intl.DateTimeFormat` alone is date-only, not the same thing).
 */
const DATE_TIME = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "numeric",
  day: "numeric",
  hour: "numeric",
  minute: "numeric",
  second: "numeric",
});

const DATE_TIME_SHORT = new Intl.DateTimeFormat(undefined, {
  day: "2-digit",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

export function formatTimestamp(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = parseTimestamp(ts);
  if (isNaN(d.getTime())) return ts;
  return DATE_TIME.format(d);
}

/** Compact date + time, e.g. "23 dic, 04:17:05". */
export function formatDateTimeShort(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = parseTimestamp(ts);
  if (isNaN(d.getTime())) return ts;
  return DATE_TIME_SHORT.format(d);
}
