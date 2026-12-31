/**
 * Tests for `components/repeater/saveQueue.ts`: the pending debounced saves
 * of the Repeater raw editor. Leaving the page unmounts the island, so the
 * flush must send whatever is still pending once, with the last value, and
 * never resend what a timer already claimed or what belongs to a closed tab.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { createSaveQueue } from "../src/components/repeater/saveQueue.ts";

test("a pending edit is flushed once on leave with its value", () => {
  const queue = createSaveQueue();
  queue.schedule(7, "GET /one HTTP/1.1\r\n\r\n");
  assert.equal(queue.has(7), true);
  assert.deepEqual(queue.drain(), [{ id: 7, value: "GET /one HTTP/1.1\r\n\r\n" }]);
  // Nothing is left: a second flush (or a second leave) sends nothing.
  assert.equal(queue.has(7), false);
  assert.deepEqual(queue.drain(), []);
});

test("an already fired timer claims the save and is never resent on leave", () => {
  const queue = createSaveQueue();
  const token = queue.schedule(3, "GET /saved HTTP/1.1\r\n\r\n");
  assert.deepEqual(queue.claim(3, token), { id: 3, value: "GET /saved HTTP/1.1\r\n\r\n" });
  assert.equal(queue.has(3), false);
  assert.deepEqual(queue.drain(), []);
  // The same timer firing again (stale token) gets nothing.
  assert.equal(queue.claim(3, token), null);
});

test("two edits before the timer send only the last value, once", () => {
  const queue = createSaveQueue();
  const first = queue.schedule(5, "GET /a HTTP/1.1\r\n\r\n");
  const second = queue.schedule(5, "GET /ab HTTP/1.1\r\n\r\n");
  // The first timer was superseded: its claim is refused, the second edit's
  // value is still pending.
  assert.equal(queue.claim(5, first), null);
  assert.deepEqual(queue.claim(5, second), { id: 5, value: "GET /ab HTTP/1.1\r\n\r\n" });
  assert.deepEqual(queue.drain(), []);
});

test("two edits on one tab, then leave: only the last value is flushed", () => {
  const queue = createSaveQueue();
  queue.schedule(5, "GET /a HTTP/1.1\r\n\r\n");
  queue.schedule(5, "GET /ab HTTP/1.1\r\n\r\n");
  assert.deepEqual(queue.drain(), [{ id: 5, value: "GET /ab HTTP/1.1\r\n\r\n" }]);
});

test("several tabs are each flushed with their own last value", () => {
  const queue = createSaveQueue();
  queue.schedule(1, "GET /one HTTP/1.1\r\n\r\n");
  queue.schedule(2, "POST /two HTTP/1.1\r\n\r\n");
  queue.schedule(1, "GET /one-b HTTP/1.1\r\n\r\n");
  assert.deepEqual(queue.drain(), [
    { id: 1, value: "GET /one-b HTTP/1.1\r\n\r\n" },
    { id: 2, value: "POST /two HTTP/1.1\r\n\r\n" },
  ]);
  assert.deepEqual(queue.drain(), []);
});

test("a closed tab's pending edit is dropped and never flushed", () => {
  const queue = createSaveQueue();
  queue.schedule(1, "GET /stay HTTP/1.1\r\n\r\n");
  queue.schedule(2, "GET /closed HTTP/1.1\r\n\r\n");
  queue.cancel(2);
  assert.equal(queue.has(2), false);
  assert.deepEqual(queue.drain(), [{ id: 1, value: "GET /stay HTTP/1.1\r\n\r\n" }]);
});

test("closing a tab cancels its timer claim as well", () => {
  const queue = createSaveQueue();
  const token = queue.schedule(9, "GET /gone HTTP/1.1\r\n\r\n");
  queue.cancel(9);
  assert.equal(queue.claim(9, token), null);
  assert.deepEqual(queue.drain(), []);
});

test("claiming or cancelling an unknown tab is a no-op", () => {
  const queue = createSaveQueue();
  assert.equal(queue.claim(42, 1), null);
  queue.cancel(42);
  assert.equal(queue.has(42), false);
  assert.deepEqual(queue.drain(), []);
});
