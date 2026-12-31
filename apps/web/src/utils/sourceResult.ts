/**
 * Outcome of one page data request, before it becomes what the user sees.
 *
 * A failed request is never turned into a zero: the surface either shows a
 * value the server sent or reads "Unavailable" with the fixed reason line.
 * The reason is always a sentence built here (or `HTTP <status>`), never the
 * raw exception text, which can carry internals a person cannot act on.
 */
export type SourceResult<T> = { ok: true; value: T } | { ok: false; detail: string };

/** The HTTP status an error carries, or `null` when the request never answered. */
function statusOf(error: unknown): number | null {
  if (typeof error === "object" && error !== null && "status" in error) {
    const status = (error as { status: unknown }).status;
    if (typeof status === "number") return status;
  }
  return null;
}

/** Fixed reason line for a failed request made with `apiFetch` or a calls module. */
export function failureDetail(error: unknown): string {
  const status = statusOf(error);
  if (status === 404) return "Not provided by this server";
  if (status === null) return "No answer from the API";
  return `Request failed (HTTP ${status})`;
}
