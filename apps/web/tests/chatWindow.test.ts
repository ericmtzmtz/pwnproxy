/**
 * Tests for the conversation's painted window (`chatWindow.ts`).
 *
 * Rules: the window paints the last N messages; "Show earlier" adds a step
 * without moving the reading position; the window follows the tail only when
 * the person was at the bottom (otherwise new messages must not shift what
 * they are reading); a link can widen the window to an old message.
 *
 * Expected values come from those rules, never from the implementation.
 * Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  CHAT_WINDOW_SIZE,
  CHAT_WINDOW_STEP,
  anchoredScrollTop,
  earlierWindowStart,
  initialWindowStart,
  revealStart,
  windowAfterGrowth,
} from "../src/components/agents/chatWindow.ts";

test("a long conversation starts painting only the last window", () => {
  assert.equal(initialWindowStart(1700), 1700 - CHAT_WINDOW_SIZE);
  assert.equal(initialWindowStart(1700), 1600);
});

test("a short conversation paints everything (start 0)", () => {
  assert.equal(initialWindowStart(0), 0);
  assert.equal(initialWindowStart(1), 0);
  assert.equal(initialWindowStart(100), 0);
  assert.equal(initialWindowStart(101), 1);
});

test("Show earlier moves the start by one step, never past 0", () => {
  assert.equal(earlierWindowStart(500), 500 - CHAT_WINDOW_STEP);
  assert.equal(earlierWindowStart(50), 0);
  assert.equal(earlierWindowStart(0), 0);
  assert.equal(earlierWindowStart(101), 1);
});

test("several Show earlier clicks reach the first message and stop", () => {
  let start = initialWindowStart(1700);
  start = earlierWindowStart(start); // 1500
  start = earlierWindowStart(start); // 1400
  assert.equal(start, 1400);
  let small = initialWindowStart(130);
  small = earlierWindowStart(small); // 30 -> 0 (step 100 > 30)
  assert.equal(small, 0);
  assert.equal(earlierWindowStart(small), 0);
});

test("at the bottom, growth slides the window to the newest messages (DOM stays ~N)", () => {
  assert.equal(windowAfterGrowth(1600, 1700, 1701, "bottom"), 1601);
  assert.equal(windowAfterGrowth(1600, 1700, 1710, "bottom"), 1610);
});

test("reading older messages, growth keeps the window start (no jump) and offers the new ones", () => {
  assert.equal(windowAfterGrowth(1600, 1700, 1701, "offer"), 1600);
  assert.equal(windowAfterGrowth(1500, 1700, 1705, "offer"), 1500);
  assert.equal(windowAfterGrowth(1600, 1700, 1701, "stay"), 1600);
});

test("a shorter or equal list never moves the window through growth", () => {
  assert.equal(windowAfterGrowth(1600, 1700, 1700, "bottom"), 1600);
  assert.equal(windowAfterGrowth(1600, 1700, 1699, "bottom"), 1600);
});

test("growing back from 100 paint: first load from 0 goes to the tail", () => {
  // 0 -> 150 messages: the panel was at the bottom (empty list) -> last 100.
  assert.equal(windowAfterGrowth(0, 0, 150, "bottom"), 50);
});

test("anchoredScrollTop keeps the same message under the same pixel after rows are added above", () => {
  // 1200 px of new rows were inserted above the reading position.
  assert.equal(anchoredScrollTop(300, 1200), 1500);
  assert.equal(anchoredScrollTop(0, 500), 500);
  // Never negative even if the measurement is odd.
  assert.equal(anchoredScrollTop(100, -500), 0);
  assert.equal(Number.isNaN(anchoredScrollTop(Number.NaN, 500)), true);
});

test("revealStart widens the window to include an old message index", () => {
  assert.equal(revealStart(1600, 12), 12); // old message: include it
  assert.equal(revealStart(1600, 1600), 1600); // already the first painted
  assert.equal(revealStart(1600, 1650), 1600); // already painted
  assert.equal(revealStart(1600, -1), 1600); // not in the list
  assert.equal(revealStart(0, 0), 0);
});


