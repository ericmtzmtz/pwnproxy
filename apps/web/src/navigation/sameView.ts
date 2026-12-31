/**
 * Pure rules for the pages that keep their view in the query string.
 *
 * Proxy writes its own history entries and restores the view from the URL in
 * its popstate listener. The ClientRouter would otherwise ALSO react to the
 * same popstate (it swaps the whole page and remounts the island, losing the
 * loaded pages and scroll), so a guard registered before the router swallows
 * a traversal that stays inside the same view.
 *
 * The router reads `window.location` and its destination entry's state; the
 * guard that runs first is an inline classic script in Base.astro (before the
 * ClientRouter module runs). This module holds the same rule for unit tests
 * and for the pages, and `baseGuardMatches` checks the inline copy stays in
 * sync.
 */

/** Query keys a page owns for its own in-page view state. */
export const VIEW_QUERY_KEYS: Record<string, readonly string[]> = {
  "/proxy": ["q", "method", "status_class", "status", "host", "flow"],
  // The saved-reports reader keeps the open report and the run filter in the
  // query; Back/Forward between two reports must not swap the page.
  "/reports": ["report", "run_id"],
};

function normalizePath(pathname: string): string {
  const trimmed = pathname.replace(/\/+$/, "");
  return trimmed === "" ? "/" : trimmed;
}

/** Whether the pathname belongs to a page that keeps its view in the query. */
export function isViewPath(pathname: string): boolean {
  return VIEW_QUERY_KEYS[normalizePath(pathname)] !== undefined;
}

/** The keys the page at this pathname owns (undefined when the page is not a view page). */
export function viewKeysFor(pathname: string): readonly string[] | undefined {
  return VIEW_QUERY_KEYS[normalizePath(pathname)];
}

/**
 * Whether a history traversal `from` -> `to` stays in the same page view:
 * same pathname and only keys the page owns differ.
 */
export function isSameViewTraversal(
  from: URL,
  to: URL,
  keys: readonly string[] | undefined,
): boolean {
  if (!keys) return false;
  if (normalizePath(from.pathname) !== normalizePath(to.pathname)) return false;
  const a = new URLSearchParams(from.search);
  const b = new URLSearchParams(to.search);
  const owned = new Set(keys);
  for (const key of new Set([...a.keys(), ...b.keys()])) {
    if (owned.has(key)) continue;
    if (a.get(key) !== b.get(key)) return false;
  }
  return true;
}

/**
 * Compare the inline guard table in Base.astro against VIEW_QUERY_KEYS.
 * Each entry is `"<pathname>": "<comma separated keys>"`. Returns the paths
 * where the two disagree (empty when in sync).
 */
export function guardTableDrift(rows: Record<string, string>): string[] {
  const drift: string[] = [];
  for (const [path, keys] of Object.entries(rows)) {
    const expected = VIEW_QUERY_KEYS[path];
    const got = keys
      .split(",")
      .map((k) => k.trim())
      .filter((k) => k !== "")
      .sort();
    if (!expected) {
      drift.push(path);
      continue;
    }
    if ([...expected].sort().join(",") !== got.join(",")) drift.push(path);
  }
  for (const path of Object.keys(VIEW_QUERY_KEYS)) {
    if (!(path in rows)) drift.push(path);
  }
  return drift;
}
