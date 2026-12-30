/**
 * Tests for the overlapping-request guard (`latestOnly.ts`).
 *
 * A slow answer from an earlier request (an old scanner filter, an old
 * page) must be dropped when it arrives after a newer one, so what the page
 * shows always belongs to the newest thing the user asked for.
 *
 * Expected values come from the rule itself, never from the implementation.
 * Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { createLatestGuard } from "../src/utils/latestOnly.ts";

test("only the newest ticket stays current", () => {
  const guard = createLatestGuard();
  const first = guard.next();
  assert.equal(guard.isCurrent(first), true);
  const second = guard.next();
  assert.equal(guard.isCurrent(second), true);
  assert.equal(guard.isCurrent(first), false);
});

test("an old answer that arrives late is dropped, the newest is applied", () => {
  const guard = createLatestGuard();
  // The table asks for scanner A, then for scanner B before A answers.
  const ticketA = guard.next();
  const ticketB = guard.next();
  const applied: string[] = [];
  // B answers first and is applied.
  if (guard.isCurrent(ticketB)) applied.push("B");
  // A answers late: it belongs to a request the user already left behind.
  if (guard.isCurrent(ticketA)) applied.push("A");
  assert.deepEqual(applied, ["B"]);
});

test("two guards do not cancel each other's tickets", () => {
  const first = createLatestGuard();
  const second = createLatestGuard();
  const ticketFirst = first.next();
  second.next();
  second.next();
  assert.deepEqual(
    [first.isCurrent(ticketFirst), second.isCurrent(1), second.isCurrent(2)],
    [true, false, true],
  );
});

test("a retry invalidates the answer of the request it replaces", () => {
  const guard = createLatestGuard();
  const failed = guard.next();
  const retried = guard.next();
  assert.deepEqual([guard.isCurrent(failed), guard.isCurrent(retried)], [false, true]);
});
