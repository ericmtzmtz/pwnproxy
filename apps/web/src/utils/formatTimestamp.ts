export function formatTimestamp(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = new Date(ts.endsWith("Z") ? ts : ts + "+00:00");
  if (isNaN(d.getTime())) return ts;
  return d.toLocaleString();
}

/** Compact date + time, e.g. "23 dic, 04:17:05". */
export function formatDateTimeShort(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = new Date(ts.endsWith("Z") ? ts : ts + "+00:00");
  if (isNaN(d.getTime())) return ts;
  return d.toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}
