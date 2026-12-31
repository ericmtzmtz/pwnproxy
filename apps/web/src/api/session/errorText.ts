/**
 * The sentence to show for a failed `/sessions/manage` call.
 *
 * FastAPI answers `{"detail": "..."}` for a plain error but
 * `{"detail": [{loc, msg, ...}, ...]}` for a 422 validation error; that list
 * would print as `[object Object]` if used as the message. Only a string
 * detail is shown; anything else falls back to the fixed sentence.
 */
export function sessionErrorText(detail: unknown, fallback: string): string {
  return typeof detail === "string" && detail.length > 0 ? detail : fallback;
}
