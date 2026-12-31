/**
 * Rules for the padding at the end of a column's scroll under the floating
 * ask notice (Eric, 31-dic-2026). Expected values come from the rule.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { endPaddingForObstacle, type Rect } from "../src/components/agents/scrollObstacle.ts";

// A column of 500 px height starting at y=100, x=[200, 368].
const scroller: Rect = { left: 200, top: 100, right: 368, bottom: 600 };
// A notice of 210 px high covering x=[12, 364] (left third), bottom at y=592.
const obstacle: Rect = { left: 12, top: 382, right: 364, bottom: 592 };

test("endPaddingForObstacle: no obstacle -> 0", () => {
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 480, obstacle: null }), 0);
});

test("endPaddingForObstacle: empty column -> 0 (no scroll is created)", () => {
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 0, obstacle }), 0);
});

test("endPaddingForObstacle: short column (content ends above the notice) -> 0", () => {
  // clientHeight 500, covered 210 -> visible above the notice = 290; 200 fits.
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 200, obstacle }), 0);
  // exactly at the boundary: 290 fits without scrolling.
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 290, obstacle }), 0);
});

test("endPaddingForObstacle: content fits the column but its last card is under the notice -> covered", () => {
  // 400 < 500 (would fit) but 400 > 500 - 210 = 290: the last card is covered.
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 400, obstacle }), 210);
});

test("endPaddingForObstacle: overflowing column -> covered", () => {
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 900, obstacle }), 210);
});

test("endPaddingForObstacle: no horizontal overlap -> 0", () => {
  const farRight: Rect = { left: 400, top: 382, right: 700, bottom: 592 };
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 480, obstacle: farRight }), 0);
  // touching edge is not overlap
  const touching: Rect = { left: 368, top: 382, right: 600, bottom: 592 };
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 480, obstacle: touching }), 0);
});

test("endPaddingForObstacle: obstacle above or below the scroller -> 0", () => {
  const above: Rect = { left: 12, top: 0, right: 364, bottom: 90 };
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 480, obstacle: above }), 0);
  const below: Rect = { left: 12, top: 610, right: 364, bottom: 700 };
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 480, obstacle: below }), 0);
});

test("endPaddingForObstacle: partial vertical overlap counts only the overlap inside the scroller", () => {
  const half: Rect = { left: 12, top: 500, right: 364, bottom: 700 };
  // covered = 600 - 500 = 100
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 480, obstacle: half }), 100);
});

test("endPaddingForObstacle: obstacle higher than the scroller covers the whole column", () => {
  const tall: Rect = { left: 12, top: 0, right: 364, bottom: 700 };
  // covered = 500, visible above the notice = 0: any content needs the padding.
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 400, obstacle: tall }), 500);
  assert.equal(endPaddingForObstacle({ scroller, contentHeight: 0, obstacle: tall }), 0);
});
