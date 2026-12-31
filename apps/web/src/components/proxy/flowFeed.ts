/**
 * Pure state for the Proxy traffic feed: how loaded pages and live flows are
 * merged, how the "N new" counter works, and how the compact summary line is
 * worded. All of it is decided here so each rule can be tested without a
 * browser.
 *
 * Ordering contract: the server answers newest-first (`id` descending).
 * "Load older" appends older flows below; a live flow is newer than
 * everything loaded and goes on top.
 */

/** Anything the feed needs from a flow: just its id. */
export interface WithId {
  id: number;
}

/**
 * Merge a freshly loaded page of older flows below the ones already shown.
 * Duplicates are dropped (a flow that landed in two pages is shown once),
 * order is newest-first.
 */
export function appendOlder<T extends WithId>(loaded: T[], older: T[]): T[] {
  const seen = new Set(loaded.map((f) => f.id));
  const fresh = older.filter((f) => !seen.has(f.id));
  if (fresh.length === 0) return loaded;
  return [...loaded, ...fresh].sort((a, b) => b.id - a.id);
}

/**
 * Put a live flow on top. A flow whose id is already loaded replaces that
 * row in place (the server may publish a flow twice) instead of showing
 * twice; anything older than the newest loaded row is still placed by id.
 */
export function mergeLive<T extends WithId>(loaded: T[], incoming: T): T[] {
  const index = loaded.findIndex((f) => f.id === incoming.id);
  if (index >= 0) {
    const next = loaded.slice();
    next[index] = incoming;
    return next;
  }
  if (loaded.length === 0) return [incoming];
  // The common case: a brand-new flow newer than everything we hold.
  if (incoming.id > loaded[0]!.id) return [incoming, ...loaded];
  return [...loaded, incoming].sort((a, b) => b.id - a.id);
}

/** Merge many live flows at once through the same rule. */
export function mergeLiveMany<T extends WithId>(loaded: T[], incoming: T[]): T[] {
  let out = loaded;
  // Oldest first so the newest ends up on top after sorting has settled.
  for (const flow of [...incoming].sort((a, b) => a.id - b.id)) {
    out = mergeLive(out, flow);
  }
  return out;
}

/**
 * Merge a freshly loaded head page with the live flows that arrived while
 * the request was in flight: a flow newer than the page's newest row (or
 * the whole list, when the page is empty) is kept on top so it is never
 * lost when `setFlows(page)` replaces the list. A page already containing a
 * row for that id wins (the server's copy is the one to keep).
 */
export function fresherThanPage<T extends WithId>(page: T[], live: T[]): T[] {
  if (live.length === 0) return page;
  const newestInPage = page.length > 0 ? page[0]!.id : -1;
  const inPage = new Set(page.map((f) => f.id));
  const fresh = live.filter((f) => f.id > newestInPage && !inPage.has(f.id));
  if (fresh.length === 0) return page;
  return [...fresh.sort((a, b) => b.id - a.id), ...page];
}

/**
 * The id to ask the server for older flows with: one below the oldest row
 * loaded. `null` when nothing is loaded yet (there is nothing to go older
 * than).
 */
export function oldestFlowId(flows: WithId[]): number | null {
  if (flows.length === 0) return null;
  let min = flows[0]!.id;
  for (const f of flows) if (f.id < min) min = f.id;
  return min;
}

/**
 * What to do with the scroll position when new flows arrive on top.
 * `atTop` means the person is at the top of the list and is looking at the
 * newest rows already; otherwise rows are prepended above him and would
 * shift what he is reading, so they only raise the "N new" notice.
 */
export interface PendingNew {
  count: number;
}

export function liveArrival(
  atTop: boolean,
  pending: PendingNew,
  arrivalCount: number,
): { pending: PendingNew; followScroll: boolean } {
  if (arrivalCount <= 0) return { pending, followScroll: atTop };
  if (atTop) return { pending: { count: 0 }, followScroll: true };
  return { pending: { count: pending.count + arrivalCount }, followScroll: false };
}

/** Counts of the loaded rows by band. Only over what is loaded. */
export interface BandCounts {
  informational: number;
  success: number;
  redirect: number;
  clientError: number;
  serverError: number;
  /** A flow with an error string (connection refused, timeout, ...). */
  failed: number;
  /** A flow with no status and no error: the request got no response at all. */
  noResponse: number;
}

export function bandCounts(
  flows: { status_code: number | null; error?: string | null }[],
): BandCounts {
  const counts: BandCounts = {
    informational: 0,
    success: 0,
    redirect: 0,
    clientError: 0,
    serverError: 0,
    failed: 0,
    noResponse: 0,
  };
  for (const flow of flows) {
    if (flow.error) {
      counts.failed += 1;
      continue;
    }
    const hundred = flow.status_code === null ? 0 : Math.floor(flow.status_code / 100);
    if (hundred === 1) counts.informational += 1;
    else if (hundred === 2) counts.success += 1;
    else if (hundred === 3) counts.redirect += 1;
    else if (hundred === 4) counts.clientError += 1;
    else if (hundred === 5) counts.serverError += 1;
    else counts.noResponse += 1;
  }
  return counts;
}

/**
 * The compact summary line segments, in order, from the loaded rows only.
 * A zero for a band is not printed: with nothing loaded it is not a fact
 * about the session, only an empty list. "failed" is a real error and
 * "no response" is a flow that never got a status (or an error) — the two
 * are not the same thing.
 */
export function summarySegments(counts: BandCounts): { label: string; count: number }[] {
  const segments: { label: string; count: number }[] = [];
  const push = (label: string, count: number) => {
    if (count > 0) segments.push({ label, count });
  };
  push("1xx", counts.informational);
  push("2xx", counts.success);
  push("3xx", counts.redirect);
  push("4xx", counts.clientError);
  push("5xx", counts.serverError);
  push("failed", counts.failed);
  push("no response", counts.noResponse);
  return segments;
}

/** The wording of the "nothing older to load" note. "start of session" is
 *  only true with no filter active: with a filter, the rows older than the
 *  page may exist but simply do not match it. */
export function endOfListLabel(hasActiveFilters: boolean): string {
  return hasActiveFilters ? "nothing older matches these filters" : "start of session";
}

/** Page size of the head load and of every "Load older" step. */
export const FLOW_PAGE_SIZE = 100;

/**
 * How many pages a catch-up may fetch before giving up and reloading the
 * head: the server has no limit on `since_id`, so a catch-up walks the
 * filtered head page by page (`before_id`) until it meets the loaded rows.
 */
export const MAX_CATCH_UP_PAGES = 5;

/** What to do after one catch-up page came back.
 *  - `done`: the page meets the loaded rows (or nothing is loaded): merge it.
 *  - `more`: the page is full and does not meet them yet: ask below its
 *    oldest row (`beforeId`).
 *  - `reload`: after `maxPages` full pages there is still no overlap, or the
 *    server ran out before meeting them: replacing the head is the only
 *    honest answer (a silent hole in the list is not).
 */
export type CatchUpAction =
  | { kind: "done" }
  | { kind: "more"; beforeId: number }
  | { kind: "reload" };

export function catchUpAction(
  loadedIds: ReadonlySet<number>,
  page: WithId[],
  pagesFetched: number,
  pageSize: number = FLOW_PAGE_SIZE,
  maxPages: number = MAX_CATCH_UP_PAGES,
): CatchUpAction {
  if (loadedIds.size === 0) return { kind: "done" };
  if (page.some((f) => loadedIds.has(f.id))) return { kind: "done" };
  // The server had nothing more to give (short page) and still did not
  // meet what is loaded: the loaded rows are stale.
  if (page.length < pageSize) return { kind: "reload" };
  if (pagesFetched >= maxPages) return { kind: "reload" };
  // Newest-first: the next page goes below the oldest row of this one.
  const oldest = page[page.length - 1]!.id;
  return { kind: "more", beforeId: oldest };
}

/** The older-page cursor: one below the oldest loaded id, or undefined. */
export function olderCursor(flows: WithId[]): number | undefined {
  const oldest = oldestFlowId(flows);
  return oldest === null ? undefined : oldest;
}

/** What a keyboard move does to the focused row index. `-1` is "no row". */
export function moveRowFocus(current: number, count: number, key: "ArrowDown" | "ArrowUp" | "Home" | "End"): number {
  if (count <= 0) return -1;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  if (key === "ArrowDown") return current < 0 ? 0 : Math.min(count - 1, current + 1);
  // ArrowUp
  return current < 0 ? count - 1 : Math.max(0, current - 1);
}

/** Row of the flow with this id, or -1 when it is not loaded. */
export function rowIndexFor(flows: WithId[], id: number | null): number {
  if (id === null) return -1;
  return flows.findIndex((f) => f.id === id);
}

/**
 * A batching queue for bursts of live rows (flows or findings).
 *
 * A burst of 50 rows must cost one state update, not 50: each arrival is
 * pushed into the queue and a single flush is scheduled through the clock
 * the caller hands in. The caller uses a 100 ms `setTimeout` — not
 * `requestAnimationFrame`, which is paused completely in a hidden tab — so a
 * burst is never stuck waiting for the tab to become visible and there are at
 * most about ten redraws per second. The flush empties the queue in one go —
 * nothing is dropped — and a second flush is only scheduled once the first
 * has run, so a burst never overlaps its own updates.
 *
 * `dispose` stops any scheduled flush and makes later pushes a no-op: a
 * component that unmounted must not update its state.
 */
export interface FlushQueue<T> {
  push: (item: T) => void;
  /** Drop everything and stop scheduling. */
  dispose: () => void;
}

export interface FlushQueueOptions<T> {
  /** Schedule a callback on the next tick (setTimeout, ...). */
  schedule: (callback: () => void) => number;
  /** Cancel a scheduled callback. */
  cancel: (handle: number) => void;
  /** Receive the queued items in the order they were pushed. */
  onFlush: (items: T[]) => void;
}

export function createFlushQueue<T>(options: FlushQueueOptions<T>): FlushQueue<T> {
  const { schedule, cancel, onFlush } = options;
  let queue: T[] = [];
  let handle: number | null = null;
  let disposed = false;

  const run = () => {
    handle = null;
    if (disposed) return;
    if (queue.length === 0) return;
    const items = queue;
    queue = [];
    onFlush(items);
  };

  return {
    push(item) {
      if (disposed) return;
      queue.push(item);
      if (handle === null) handle = schedule(run);
    },
    dispose() {
      disposed = true;
      queue = [];
      if (handle !== null) {
        cancel(handle);
        handle = null;
      }
    },
  };
}

/**
 * Whether a batch of incoming live rows adds any id not already loaded.
 * Used to raise the "N new" notice: it counts rows that would be new to the
 * list, so a repeated id (the server publishing the same flow twice) does
 * not inflate it.
 */
export function countFresh(loadedIds: ReadonlySet<number>, incoming: readonly WithId[]): number {
  let fresh = 0;
  const seen = new Set<number>();
  for (const row of incoming) {
    if (loadedIds.has(row.id) || seen.has(row.id)) continue;
    seen.add(row.id);
    fresh += 1;
  }
  return fresh;
}
