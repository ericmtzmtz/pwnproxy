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

export function formatTimestamp(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = parseTimestamp(ts);
  if (isNaN(d.getTime())) return ts;
  return d.toLocaleString();
}

/** Compact date + time, e.g. "23 dic, 04:17:05". */
export function formatDateTimeShort(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = parseTimestamp(ts);
  if (isNaN(d.getTime())) return ts;
  return d.toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}
