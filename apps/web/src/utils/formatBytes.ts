/**
 * Byte count for display, e.g. "1.5 KB". A missing or non-finite value
 * renders as the em dash used elsewhere for "no data" — some backends
 * legitimately omit `length`, and formatting must never throw.
 */
export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return "—";
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes.toLocaleString("en-US")} bytes`;
}
