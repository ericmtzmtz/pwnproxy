/**
 * Traffic feed state: merging older pages and live flows without gaps or
 * duplicates, the "N new" counter, and the summary line over the loaded
 * rows only.
 *
 * Expected values come from the contract (newest-first by id, dedupe by
 * id, "N loaded" never a total, a band with zero is not printed), never
 * from the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  FLOW_PAGE_SIZE,
  MAX_CATCH_UP_PAGES,
  appendOlder,
  bandCounts,
  catchUpAction,
  countFresh,
  createFlushQueue,
  endOfListLabel,
  fresherThanPage,
  liveArrival,
  mergeLive,
  mergeLiveMany,
  moveRowFocus,
  olderCursor,
  oldestFlowId,
  rowIndexFor,
  summarySegments,
} from "../src/components/proxy/flowFeed.ts";

const f = (id: number, status: number | null = 200, error: string | null = null) => ({
  id,
  status_code: status,
  error,
});

test("first page then Load older: contiguous, newest first, no duplicates", () => {
  const head = [f(10), f(9), f(8)];
  const older = [f(7), f(6), f(5)];
  const merged = appendOlder(head, older);
  assert.deepEqual(merged.map((x) => x.id), [10, 9, 8, 7, 6, 5]);
  assert.equal(new Set(merged.map((x) => x.id)).size, merged.length);
  // Load older again with a page that overlaps the boundary: shown once.
  const third = appendOlder(merged, [f(5), f(4), f(3)]);
  assert.deepEqual(third.map((x) => x.id), [10, 9, 8, 7, 6, 5, 4, 3]);
});

test("a page that overlaps the head is placed by id, not appended blindly", () => {
  // A flow already loaded from the head arrives again in an older page.
  const merged = appendOlder([f(10), f(9), f(8)], [f(8), f(7), f(6)]);
  assert.deepEqual(merged.map((x) => x.id), [10, 9, 8, 7, 6]);
});

test("an empty older page changes nothing", () => {
  const loaded = [f(3), f(2), f(1)];
  assert.equal(appendOlder(loaded, []), loaded);
});

test("a live flow newer than everything goes on top; a repeat replaces its row", () => {
  const loaded = [f(10), f(9), f(8)];
  const next = mergeLive(loaded, f(11));
  assert.deepEqual(next.map((x) => x.id), [11, 10, 9, 8]);
  // The server may publish the same id twice: replace in place, never twice.
  const repeated = mergeLive(next, { id: 11, status_code: 500, error: null });
  assert.deepEqual(repeated.map((x) => x.id), [11, 10, 9, 8]);
  assert.equal(repeated[0]!.status_code, 500);
  // A late flow that is older than the head is still placed by id.
  const late = mergeLive(loaded, f(9.5));
  assert.deepEqual(late.map((x) => x.id), [10, 9.5, 9, 8]);
  // Into an empty feed a live flow is the whole list.
  assert.deepEqual(mergeLive([], f(1)).map((x) => x.id), [1]);
});

test("merging a batch of live flows keeps newest on top and drops repeats", () => {
  const loaded = [f(10), f(9)];
  const merged = mergeLiveMany(loaded, [f(12), f(13), f(11), f(12)]);
  assert.deepEqual(merged.map((x) => x.id), [13, 12, 11, 10, 9]);
});

test("oldest id drives the older cursor", () => {
  assert.equal(oldestFlowId([]), null);
  assert.equal(oldestFlowId([f(9), f(4), f(7)]), 4);
});

test("a live flow that arrived during loadHead is kept on top of the page", () => {
  // Page is newest-first [10..8]; a live flow 12 arrived while in flight.
  const page = [f(10), f(9), f(8)];
  assert.deepEqual(fresherThanPage(page, [f(12)]).map((x) => x.id), [12, 10, 9, 8]);
  // Several, out of order.
  assert.deepEqual(fresherThanPage(page, [f(11), f(13)]).map((x) => x.id), [13, 11, 10, 9, 8]);
  // A live flow that the page already contains is not duplicated.
  assert.deepEqual(fresherThanPage(page, [f(9)]).map((x) => x.id), [10, 9, 8]);
  // Nothing live, or live flows older than the page: page untouched.
  assert.equal(fresherThanPage(page, []), page);
  assert.equal(fresherThanPage(page, [f(5)]), page);
  // Empty page + live flow: the live flow is the whole list.
  assert.deepEqual(fresherThanPage([], [f(4), f(2)]).map((x) => x.id), [4, 2]);
});

test("at the top new flows follow the scroll; below the top they only raise the notice", () => {
  const top = liveArrival(true, { count: 2 }, 3);
  assert.deepEqual(top, { pending: { count: 0 }, followScroll: true });
  const scrolled = liveArrival(false, { count: 2 }, 3);
  assert.deepEqual(scrolled, { pending: { count: 5 }, followScroll: false });
  // Another arrival while scrolled keeps counting.
  const again = liveArrival(false, scrolled.pending, 1);
  assert.deepEqual(again, { pending: { count: 6 }, followScroll: false });
  // Nothing new: no change at all.
  assert.deepEqual(liveArrival(false, { count: 6 }, 0), {
    pending: { count: 6 },
    followScroll: false,
  });
  // Back at the top with nothing new: the notice is cleared on the next look.
  assert.deepEqual(liveArrival(true, { count: 6 }, 0), { pending: { count: 6 }, followScroll: true });
});

test("summary counts the loaded rows only, by band, with failures separate from no response", () => {
  const counts = bandCounts([
    f(1, 200),
    f(2, 204),
    f(3, 302),
    f(4, 404),
    f(5, 500),
    f(6, 101),
    f(7, null, "timeout"),
    f(8, null, null),
    f(9, null, null),
  ]);
  assert.deepEqual(counts, {
    informational: 1,
    success: 2,
    redirect: 1,
    clientError: 1,
    serverError: 1,
    failed: 1,
    noResponse: 2,
  });
  assert.deepEqual(summarySegments(counts), [
    { label: "1xx", count: 1 },
    { label: "2xx", count: 2 },
    { label: "3xx", count: 1 },
    { label: "4xx", count: 1 },
    { label: "5xx", count: 1 },
    { label: "failed", count: 1 },
    { label: "no response", count: 2 },
  ]);
});

test("no zero bands are printed", () => {
  const counts = bandCounts([f(1, 200), f(2, 403)]);
  assert.deepEqual(summarySegments(counts), [
    { label: "2xx", count: 1 },
    { label: "4xx", count: 1 },
  ]);
  assert.deepEqual(summarySegments(bandCounts([])), []);
});

test("the end-of-list note never claims the session start while filtering", () => {
  assert.equal(endOfListLabel(false), "start of session");
  assert.equal(endOfListLabel(true), "nothing older matches these filters");
});

test("there is no silent 200-row cap: the head page is 100 and a 250-row list stays whole", () => {
  assert.equal(FLOW_PAGE_SIZE, 100);
  const head = Array.from({ length: 100 }, (_, i) => f(200 - i));
  const older = Array.from({ length: 100 }, (_, i) => f(100 - i));
  const all = appendOlder(head, older);
  assert.equal(all.length, 200);
  assert.equal(all[0]!.id, 200);
  assert.equal(all[199]!.id, 1);
});

test("the older cursor is one below the oldest loaded id, undefined when empty", () => {
  assert.equal(olderCursor([]), undefined);
  assert.equal(olderCursor([f(9), f(4), f(7)]), 4);
});

test("keyboard row focus: arrows clamp, Home/End jump, empty list stays on no row", () => {
  assert.equal(moveRowFocus(-1, 5, "ArrowDown"), 0);
  assert.equal(moveRowFocus(0, 5, "ArrowDown"), 1);
  assert.equal(moveRowFocus(4, 5, "ArrowDown"), 4);
  assert.equal(moveRowFocus(2, 5, "ArrowUp"), 1);
  assert.equal(moveRowFocus(0, 5, "ArrowUp"), 0);
  assert.equal(moveRowFocus(-1, 5, "ArrowUp"), 4);
  assert.equal(moveRowFocus(3, 5, "Home"), 0);
  assert.equal(moveRowFocus(1, 5, "End"), 4);
  assert.equal(moveRowFocus(-1, 0, "ArrowDown"), -1);
  assert.equal(moveRowFocus(0, 0, "End"), -1);
});

test("row index for an open flow id is -1 when that flow is not loaded", () => {
  const flows = [f(9), f(6), f(2)];
  assert.equal(rowIndexFor(flows, 6), 1);
  assert.equal(rowIndexFor(flows, 4), -1);
  assert.equal(rowIndexFor(flows, null), -1);
});

// ---- Catch-up (polling fallback and reconnect): walks the filtered head ----

const ids = (xs: number[]) => new Set(xs);
const pageOf = (first: number, count: number) => Array.from({ length: count }, (_, i) => f(first - i));

test("catch-up: a page that meets the loaded rows is the answer (done)", () => {
  // Loaded 100..1; a catch-up page 105..6 overlaps at 100..6.
  const loaded = ids(Array.from({ length: 100 }, (_, i) => 100 - i));
  assert.deepEqual(catchUpAction(loaded, pageOf(105, 100), 1, 100), { kind: "done" });
  // Only the newest row of the page being loaded is enough to meet it.
  const page = [f(150), f(120), f(100), f(60)];
  assert.deepEqual(catchUpAction(loaded, page, 1, 100), { kind: "done" });
});

test("catch-up: nothing loaded takes the page as is (done)", () => {
  assert.deepEqual(catchUpAction(ids([]), pageOf(300, 100), 1, 100), { kind: "done" });
});

test("catch-up: a full page that does not meet the loaded rows goes on below it", () => {
  // Loaded 100..1; page 1 is 300..201 (full, no overlap) -> more before 201.
  const loaded = ids(Array.from({ length: 100 }, (_, i) => 100 - i));
  assert.deepEqual(catchUpAction(loaded, pageOf(300, 100), 1, 100), { kind: "more", beforeId: 201 });
  // Page 2 is 200..101 (full, still no overlap) -> more before 101.
  assert.deepEqual(catchUpAction(loaded, pageOf(200, 100), 2, 100), { kind: "more", beforeId: 101 });
  // Page 3 is 100..1: overlap -> done.
  assert.deepEqual(catchUpAction(loaded, pageOf(100, 100), 3, 100), { kind: "done" });
});

test("catch-up: after the page budget without overlap the head is reloaded, never a hole", () => {
  const loaded = ids(Array.from({ length: 100 }, (_, i) => 100 - i));
  // Five full pages far above the loaded rows: 1000..501.
  assert.equal(MAX_CATCH_UP_PAGES, 5);
  assert.deepEqual(catchUpAction(loaded, pageOf(1000, 100), MAX_CATCH_UP_PAGES, 100), { kind: "reload" });
  // Still counting below the budget.
  assert.deepEqual(catchUpAction(loaded, pageOf(1000, 100), MAX_CATCH_UP_PAGES - 1, 100), {
    kind: "more",
    beforeId: 901,
  });
});

test("catch-up: a short page with no overlap means the server ran out; reload", () => {
  const loaded = ids(Array.from({ length: 100 }, (_, i) => 100 - i));
  // 3 rows, none loaded: there is no older row that meets the list.
  assert.deepEqual(catchUpAction(loaded, pageOf(500, 3), 1, 100), { kind: "reload" });
  // An empty page with rows loaded is the same case.
  assert.deepEqual(catchUpAction(loaded, [], 1, 100), { kind: "reload" });
});


// ---- Live bursts: one flush every 100 ms, nothing dropped ----------------

/** A fake frame clock: `schedule` only records the pending callback. */
function fakeClock() {
  const pending = new Map<number, () => void>();
  let next = 0;
  return {
    schedule(callback: () => void) {
      const id = ++next;
      pending.set(id, callback);
      return id;
    },
    cancel(id: number) {
      pending.delete(id);
    },
    /** Run the one pending callback, as a frame would. */
    tick() {
      const entries = [...pending.entries()];
      pending.clear();
      for (const [, cb] of entries) cb();
    },
    pendingCount: () => pending.size,
  };
}

test("a burst of 50 live rows costs one flush, in arrival order, nothing dropped", () => {
  const clock = fakeClock();
  const flushes: number[][] = [];
  const queue = createFlushQueue<number>({
    schedule: clock.schedule,
    cancel: clock.cancel,
    onFlush: (items) => flushes.push(items),
  });
  for (let i = 1; i <= 50; i += 1) queue.push(i);
  // Nothing flushed until the frame runs; only one frame is scheduled.
  assert.deepEqual(flushes, []);
  assert.equal(clock.pendingCount(), 1);
  clock.tick();
  assert.deepEqual(flushes, [Array.from({ length: 50 }, (_, i) => i + 1)]);
  assert.equal(clock.pendingCount(), 0);
});

test("a second burst after a flush is a second flush, never merged with the first", () => {
  const clock = fakeClock();
  const flushes: number[][] = [];
  const queue = createFlushQueue<number>({
    schedule: clock.schedule,
    cancel: clock.cancel,
    onFlush: (items) => flushes.push(items),
  });
  queue.push(1);
  clock.tick();
  queue.push(2);
  queue.push(3);
  clock.tick();
  assert.deepEqual(flushes, [[1], [2, 3]]);
});

test("disposing the queue cancels the pending flush and ignores later pushes", () => {
  const clock = fakeClock();
  const flushes: number[][] = [];
  const queue = createFlushQueue<number>({
    schedule: clock.schedule,
    cancel: clock.cancel,
    onFlush: (items) => flushes.push(items),
  });
  queue.push(1);
  queue.dispose();
  assert.equal(clock.pendingCount(), 0);
  clock.tick();
  queue.push(2);
  clock.tick();
  assert.deepEqual(flushes, []);
});

test("the 'N new' pill sits below the sticky thead, never on a column title", () => {
  // It is `absolute` over the table wrapper; the sticky <thead> is 28px tall
  // (py-1.5 + text-[11px] measured in Chrome). Centered horizontally, `top-2`
  // landed on the URL column, which absorbs the slack and puts its centre over
  // the Status column's title. `top-10` (40px) clears the header with ~12px to
  // spare and overlaps the first row only, which the click discards.
  const source = readFileSync(new URL("../src/components/proxy/FlowTable.tsx", import.meta.url), "utf8");
  const pill = source.slice(source.indexOf("pendingNew > 0 &&"));
  assert.match(pill, /class="absolute left-1\/2 top-10 z-20/);
  assert.doesNotMatch(pill, /top-2\b/, "top-2 is inside the thead height");
  assert.match(source, /<thead class="sticky top-0 z-10/);
});

test("countFresh counts only ids not already loaded, and a repeated id once", () => {
  const loaded = new Set([100, 101]);
  // 102 and 103 are new; 100 is loaded; 102 repeats within the batch.
  assert.equal(countFresh(loaded, [{ id: 102 }, { id: 100 }, { id: 103 }, { id: 102 }]), 2);
  assert.equal(countFresh(loaded, []), 0);
  assert.equal(countFresh(loaded, [{ id: 100 }, { id: 101 }]), 0);
});
