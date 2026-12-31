/**
 * In-body search: case-insensitive literal matches counted over the whole
 * body, and a bounded window of text around the active match with at most
 * MAX_MARKS mark ranges (plain text, never HTML).
 *
 * Expected values come from the contract (literal case-insensitive
 * substring, non-overlapping, the active index wraps, the window shows the
 * active match wherever it is, marks stay capped), never from the
 * implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  BODY_PREVIEW_CHARS,
  MAX_MARKS,
  SEARCH_WINDOW_CHARS,
  bodyView,
  countMatches,
  matchLabel,
  matchOffset,
  stepMatch,
} from "../src/components/proxy/bodySearch.ts";

test("an empty term finds nothing", () => {
  assert.equal(countMatches('{"a":1}', ""), 0);
  assert.equal(matchOffset('{"a":1}', "", 0), -1);
  const view = bodyView('{"a":1}', "", 0);
  assert.deepEqual(view, {
    text: '{"a":1}',
    start: 0,
    marks: [],
    activeMark: -1,
    clipped: false,
    count: 0,
    hidden: 0,
  });
});

test("matches are case-insensitive, literal and never overlap", () => {
  assert.equal(countMatches('{"Name":"n","name":"NAME"}', "name"), 3);
  assert.equal(countMatches("a.b a+b", "a.b"), 1);
  assert.equal(countMatches("<img src=x onerror=alert(1)>", "<img src=x onerror=alert(1)>"), 1);
  // "aa" in "aaaa" is two non-overlapping occurrences, not three.
  assert.equal(countMatches("aaaa", "aa"), 2);
  assert.equal(matchOffset("aaaa", "aa", 1), 2);
  assert.equal(matchOffset("aaaa", "aa", 2), -1);
});

test("marks are character ranges into the rendered text, never HTML", () => {
  const body = '{"Name":"n","name":"NAME"}';
  const view = bodyView(body, "name", 0);
  assert.equal(view.count, 3);
  assert.equal(view.activeMark, 0);
  assert.equal(view.start, 0);
  assert.equal(view.text, body);
  assert.deepEqual(view.marks, [
    { start: 2, end: 6 },
    { start: 13, end: 17 },
    { start: 20, end: 24 },
  ]);
  for (const m of view.marks) {
    assert.equal(body.slice(m.start, m.end).toLowerCase(), "name");
  }
  assert.equal(view.clipped, false);
  assert.equal(view.hidden, 0);
});

test("an HTML-looking body stays text: the mark ranges are offsets only", () => {
  const body = "<html><body><SCRIPT>alert(1)</SCRIPT></body></html>";
  const view = bodyView(body, "script", 1);
  assert.equal(view.count, 2);
  assert.equal(view.activeMark, 1);
  assert.equal(view.text, body);
  assert.deepEqual(view.marks, [
    { start: 13, end: 19 },
    { start: 30, end: 36 },
  ]);
});

test("the active index is clamped into the found range", () => {
  const view = bodyView("one two three", "t", 99);
  assert.equal(view.count, 2);
  assert.equal(view.activeMark, 1);
  assert.equal(bodyView("one", "x", 5).count, 0);
  assert.equal(bodyView("one", "x", 5).activeMark, -1);
});

test("stepping wraps around at both ends and does nothing with no matches", () => {
  assert.deepEqual(
    [stepMatch(0, 3, 1), stepMatch(2, 3, 1), stepMatch(0, 3, -1), stepMatch(1, 3, -1), stepMatch(0, 0, 1), stepMatch(0, 1, 1)],
    [1, 0, 2, 0, 0, 0],
  );
});

test("the label says where the active match sits, and never a fake 0", () => {
  assert.equal(matchLabel(0, 0), "No matches");
  assert.equal(matchLabel(1, 0), "1 / 1 match");
  assert.equal(matchLabel(12, 2), "3 / 12 matches");
});

test("no search: the first 200 KB are shown and the rest is counted as hidden", () => {
  const body = "a".repeat(BODY_PREVIEW_CHARS + 500);
  const view = bodyView(body, "", 0);
  assert.equal(view.text.length, 200_000);
  assert.equal(view.hidden, 500);
  assert.equal(view.clipped, true);
  assert.equal(bodyView(body, "", 0, body.length).hidden, 0);
  const small = bodyView("short", "", 0);
  assert.equal(small.text, "short");
  assert.equal(small.clipped, false);
});

test("a search window follows the active match, even past the 200 KB cut", () => {
  // The active occurrence (index 1 of 2) is far past the 200 KB preview cut:
  // the old bug highlighted the first one instead. The window must include it.
  const before = "x".repeat(BODY_PREVIEW_CHARS + 50_000);
  const body = `${before}NEEDLE${"y".repeat(300_000)}NEEDLE${"z".repeat(300_000)}`;
  const view = bodyView(body, "needle", 1);
  assert.equal(view.count, 2);
  assert.equal(view.hidden, body.length - view.text.length);
  assert.ok(view.text.length <= SEARCH_WINDOW_CHARS);
  // The active mark is the second NEEDLE and the render includes it.
  assert.ok(view.activeMark >= 0);
  const mark = view.marks[view.activeMark]!;
  assert.equal(view.text.slice(mark.start, mark.end).toLowerCase(), "needle");
  const absolute = view.start + mark.start;
  assert.equal(body.slice(absolute, absolute + 6).toLowerCase(), "needle");
  assert.ok(absolute > BODY_PREVIEW_CHARS);
});

test("the term repeated in a 2 MB body stays bounded: count is whole, marks are capped", () => {
  const body = "a".repeat(2_000_000);
  const view = bodyView(body, "a", 500_000);
  assert.equal(view.count, 2_000_000);
  assert.equal(view.marks.length, MAX_MARKS);
  assert.ok(view.text.length <= SEARCH_WINDOW_CHARS);
  // The mark budget fills up before the active occurrence at the window's
  // centre, so the window starts at the occurrence itself: the active match
  // is the first mark and is always visible — never the first one by mistake.
  assert.equal(view.start, 500_000);
  assert.equal(view.activeMark, 0);
  assert.deepEqual(view.marks[0], { start: 0, end: 1 });
});

test("a rare term past the cut is still highlighted where it actually is", () => {
  const before = "x".repeat(400_000);
  const body = `${before}needle${"y".repeat(200_000)}`;
  const view = bodyView(body, "needle", 0);
  assert.equal(view.count, 1);
  assert.ok(view.activeMark >= 0);
  const mark = view.marks[view.activeMark]!;
  assert.equal(view.start + mark.start, 400_000);
  assert.equal(view.text.slice(mark.start, mark.end), "needle");
});

test("no matches in a huge body shows the plain preview", () => {
  const body = "q".repeat(BODY_PREVIEW_CHARS + 10);
  const view = bodyView(body, "absent", 0);
  assert.equal(view.count, 0);
  assert.equal(view.marks.length, 0);
  assert.equal(view.text.length, BODY_PREVIEW_CHARS);
});

test("stepping with an anchor finds the same offsets as a full scan", () => {
  const body = "zzneedlezzneedlezzneedle";
  // Full scan: offsets 2, 10, 18.
  assert.equal(matchOffset(body, "needle", 0), 2);
  assert.equal(matchOffset(body, "needle", 1), 10);
  assert.equal(matchOffset(body, "needle", 2), 18);
  // Anchored: resume from occurrence 0 → returns occurrence 1, etc.
  assert.equal(matchOffset(body, "needle", 1, 0, 2), 10);
  assert.equal(matchOffset(body, "needle", 2, 1, 10), 18);
  // An anchor index past the target falls back to -1 (caller uses full scan).
  assert.equal(matchOffset(body, "needle", 0, 1, 10), -1);
  // knownCount + anchor give the same window as a plain call.
  const plain = bodyView(body, "needle", 1);
  const fast = bodyView(body, "needle", 1, 200_000, 20_000, 3, { index: 0, offset: 2 });
  assert.deepEqual(fast, plain);
});

test("the window never starts in the middle of a match at its left edge", () => {
  // Every character is a match boundary risk: term "abab" tiled. Whatever
  // the aligned edge is, it must not fall inside an occurrence, so the
  // first visible mark is a whole "abab" starting at offset 0 of the text.
  const body = "abab".repeat(50_000);
  const view = bodyView(body, "abab", 20_000, 200_000, 1_000);
  const mark = view.marks[view.activeMark]!;
  assert.equal(view.text.slice(mark.start, mark.end), "abab");
  assert.deepEqual(view.marks[0], { start: 0, end: 4 });
  // The visible text starts on an occurrence boundary (a multiple of 4).
  assert.equal(view.text.slice(0, 4), "abab");
});

