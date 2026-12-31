/**
 * Pure editing logic for the sidebar session modals.
 *
 * The sidebar persists across ClientRouter navigations, but the modals live
 * in the swapped document, so the sidebar script resolves them by id every
 * time it acts instead of holding references. The rules that do not need the
 * DOM live here so tests can pin them.
 */

/** The error sentence for a failed session request. */
export function sessionErrorMessage(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  return "The request failed";
}

/**
 * Whether a session button may send its request: there is a name and no
 * request is running (a second click would send the action twice).
 */
export function canSubmit(name: string, busy: boolean): boolean {
  return name.trim().length > 0 && !busy;
}

/** Text placeholders of the switch list: loading first, then no sessions. */
export function sessionListPlaceholder(state: "loading" | "empty"): string {
  return state === "loading" ? "Loading sessions…" : "No sessions yet";
}
