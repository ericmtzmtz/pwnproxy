/**
 * Tests for the pure line diff of the role dialog (`lineDiff.ts`).
 *
 * The expectations come from the diff contract, not from running the code:
 * context is 3 lines around each change, a changed line shows its number on
 * each side, a removed line carries the old number, an added line the new one,
 * and a huge changed middle is reported as one removed block + one added block
 * (`collapsed`) instead of being paired line by line.
 *
 * Invented prompts only; nothing is read from the user's config or sessions.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  CONTEXT_LINES,
  MAX_EDIT_DISTANCE,
  lineDiff,
  type DiffRow,
} from "../src/components/pwnagent/lineDiff.ts";

/** Rows without their numbers: just `kind` + text, in paint order. */
function shape(rows: DiffRow[]): Array<[string, string]> {
  return rows.map((row) => [row.kind, row.text]);
}

test("identical texts: no rows, nothing removed or added, every line unchanged", () => {
  const text = "alpha\nbravo\ncharlie\n";
  assert.deepEqual(lineDiff(text, text), {
    rows: [],
    removed: 0,
    added: 0,
    unchanged: 3,
    collapsed: false,
    trimmed: false,
  });
});

test("one line replaced: three lines of context each side, numbered on both sides", () => {
  const before = ["a0", "a1", "a2", "old", "a4", "a5", "a6", "a7", "a8"].join("\n");
  const after = ["a0", "a1", "a2", "new", "a4", "a5", "a6", "a7", "a8"].join("\n");
  const diff = lineDiff(before, after);
  assert.equal(CONTEXT_LINES, 3);
  // Three context lines before (a0..a2) and three after (a4..a6); the two
  // lines left over at the end are not shown and are marked by one skip row.
  assert.deepEqual(
    shape(diff.rows),
    [
      ["context", "a0"],
      ["context", "a1"],
      ["context", "a2"],
      ["del", "old"],
      ["add", "new"],
      ["context", "a4"],
      ["context", "a5"],
      ["context", "a6"],
      ["skip", "... 2 unchanged lines"],
    ],
  );
  // The removed line keeps the old number, the added one takes the new number.
  const del = diff.rows.find((row) => row.kind === "del")!;
  const add = diff.rows.find((row) => row.kind === "add")!;
  assert.equal(del.oldLine, 4);
  assert.equal(del.newLine, undefined);
  assert.equal(add.newLine, 4);
  assert.equal(add.oldLine, undefined);
  // Unchanged lines carry the same number on both sides.
  assert.deepEqual(
    diff.rows.slice(0, 3).map((row) => [row.oldLine, row.newLine]),
    [
      [1, 1],
      [2, 2],
      [3, 3],
    ],
  );
  assert.deepEqual(
    [diff.removed, diff.added, diff.unchanged, diff.collapsed, diff.trimmed],
    [1, 1, 8, false, true],
  );
});

test("an added line: no `-` row, the `+` row has the new number", () => {
  const before = "one\ntwo\n";
  const after = "one\nextra\ntwo\n";
  const diff = lineDiff(before, after);
  assert.deepEqual(shape(diff.rows), [
    ["context", "one"],
    ["add", "extra"],
    ["context", "two"],
  ]);
  assert.deepEqual(
    diff.rows.map((row) => [row.kind, row.oldLine ?? null, row.newLine ?? null]),
    [
      ["context", 1, 1],
      ["add", null, 2],
      ["context", 2, 3],
    ],
  );
  assert.deepEqual([diff.removed, diff.added, diff.unchanged], [0, 1, 2]);
});

test("a removed line: no `+` row, the `-` row keeps the old number", () => {
  const before = "one\ngone\ntwo\n";
  const after = "one\ntwo\n";
  const diff = lineDiff(before, after);
  assert.deepEqual(shape(diff.rows), [
    ["context", "one"],
    ["del", "gone"],
    ["context", "two"],
  ]);
  assert.deepEqual(
    diff.rows.map((row) => [row.kind, row.oldLine ?? null, row.newLine ?? null]),
    [
      ["context", 1, 1],
      ["del", 2, null],
      ["context", 3, 2],
    ],
  );
  assert.deepEqual([diff.removed, diff.added, diff.unchanged], [1, 0, 2]);
});

test("two far changes are trimmed around, with the gap marked by one skip row", () => {
  // Changes on l2 and l28 of a 30-line text: l1..l5 and l25..l30 survive (three
  // lines of context around each change) and l6..l24 become one skip row of 19.
  const lines = Array.from({ length: 30 }, (_, i) => `l${i + 1}`);
  const before = lines.join("\n");
  const afterLines = [...lines];
  afterLines[1] = "l2 edited";
  afterLines[27] = "l28 edited";
  const diff = lineDiff(before, afterLines.join("\n"));

  assert.equal(diff.trimmed, true);
  assert.deepEqual(shape(diff.rows), [
    ["context", "l1"],
    ["del", "l2"],
    ["add", "l2 edited"],
    ["context", "l3"],
    ["context", "l4"],
    ["context", "l5"],
    ["skip", "... 19 unchanged lines"],
    ["context", "l25"],
    ["context", "l26"],
    ["context", "l27"],
    ["del", "l28"],
    ["add", "l28 edited"],
    ["context", "l29"],
    ["context", "l30"],
  ]);
  // A skip row is a marker: no line numbers, no text to copy.
  const skip = diff.rows.find((row) => row.kind === "skip")!;
  assert.deepEqual([skip.oldLine, skip.newLine], [undefined, undefined]);
  assert.deepEqual([diff.removed, diff.added, diff.unchanged], [2, 2, 28]);
});

test("a huge changed middle is one removed block then one added block, never paired", () => {
  // A middle of 60 old lines against 1 new line costs 60 comparisons, but the
  // caller's cap is 10: the walk is skipped and the whole middle is blocked.
  const base = Array.from({ length: 10 }, (_, i) => `b${i}`);
  const oldLines = Array.from({ length: 60 }, (_, i) => `old${i}`);
  const before = [...base, ...oldLines, "tail"].join("\n");
  const after = [...base, "brand new", "tail"].join("\n");

  const diff = lineDiff(before, after, { maxCost: 10 });
  assert.equal(diff.collapsed, true);
  const delRows = diff.rows.filter((row) => row.kind === "del");
  const addRows = diff.rows.filter((row) => row.kind === "add");
  assert.equal(delRows.length, 60);
  assert.equal(addRows.length, 1);
  // Every removal comes before the single addition: the block is two halves.
  const firstAdd = diff.rows.findIndex((row) => row.kind === "add");
  const lastDel = diff.rows.reduce((at, row, i) => (row.kind === "del" ? i : at), -1);
  assert.ok(lastDel < firstAdd, "the removed block ends before the added block starts");
  assert.deepEqual(delRows[0], { kind: "del", text: "old0", oldLine: 11 });
  assert.deepEqual(addRows[0], { kind: "add", text: "brand new", newLine: 11 });
  assert.deepEqual([diff.removed, diff.added], [60, 1]);
});

test("the same shape under the default cap: a small change in a long prompt stays a line diff", () => {
  // 400 unchanged lines before and after one edited line: peeling the common
  // head and tail leaves a one-line middle, so the cost cap is never hit.
  const head = Array.from({ length: 400 }, (_, i) => `h${i}`);
  const tail = Array.from({ length: 400 }, (_, i) => `t${i}`);
  const before = [...head, "the old sentence", ...tail].join("\n");
  const after = [...head, "the new sentence", ...tail].join("\n");
  const diff = lineDiff(before, after);
  assert.equal(diff.collapsed, false);
  assert.deepEqual([diff.removed, diff.added], [1, 1]);
  assert.equal(MAX_EDIT_DISTANCE, 2000);
  // h0..h396 are not shown (one skip row of 397), the 3 lines before the change
  // and the 3 lines after it are, and the 397 trailing lines are one more skip.
  assert.deepEqual(shape(diff.rows), [
    ["skip", "... 397 unchanged lines"],
    ["context", "h397"],
    ["context", "h398"],
    ["context", "h399"],
    ["del", "the old sentence"],
    ["add", "the new sentence"],
    ["context", "t0"],
    ["context", "t1"],
    ["context", "t2"],
    ["skip", "... 397 unchanged lines"],
  ]);
  assert.equal(diff.rows.find((row) => row.kind === "del")!.oldLine, 401);
  assert.equal(diff.rows.find((row) => row.kind === "add")!.newLine, 401);
  assert.deepEqual([diff.unchanged, diff.trimmed], [800, true]);
});

test("CRLF text is compared like LF, and a trailing break is not an extra line", () => {
  const before = "alpha\r\nbravo\r\ncharlie\r\n";
  const after = "alpha\nbravo\ncharlie";
  const diff = lineDiff(before, after);
  // Same three lines: only the line endings moved, which the view does not show.
  assert.deepEqual([diff.rows.length, diff.removed, diff.added, diff.unchanged], [0, 0, 0, 3]);
  // The other direction still catches a real edit made on CRLF text.
  const edited = lineDiff(before, "alpha\r\nBRAVO\r\ncharlie\r\n");
  assert.deepEqual(shape(edited.rows), [
    ["context", "alpha"],
    ["del", "bravo"],
    ["add", "BRAVO"],
    ["context", "charlie"],
  ]);
});

test("empty side: an all-new text is all adds, an emptied text is all removals", () => {
  const added = lineDiff("", "x\ny\n");
  assert.deepEqual(
    added.rows.map((row) => [row.kind, row.text, row.newLine]),
    [
      ["add", "x", 1],
      ["add", "y", 2],
    ],
  );
  assert.deepEqual([added.removed, added.added, added.unchanged], [0, 2, 0]);

  const removed = lineDiff("x\ny\n", "");
  assert.deepEqual(
    removed.rows.map((row) => [row.kind, row.text, row.oldLine]),
    [
      ["del", "x", 1],
      ["del", "y", 2],
    ],
  );
  assert.deepEqual([removed.removed, removed.added, removed.unchanged], [2, 0, 0]);

  // Both empty: nothing at all.
  assert.deepEqual(lineDiff("", ""), {
    rows: [],
    removed: 0,
    added: 0,
    unchanged: 0,
    collapsed: false,
    trimmed: false,
  });
});

test("context is configurable and zero context keeps only the changed lines", () => {
  const before = "a\nb\nc\nd\ne";
  const after = "a\nb\nX\nd\ne";
  // Zero context: only the changed lines, and each side of unchanged text is a
  // skip row (two lines before the change, two after).
  const tight = lineDiff(before, after, { context: 0 });
  assert.deepEqual(shape(tight.rows), [
    ["skip", "... 2 unchanged lines"],
    ["del", "c"],
    ["add", "X"],
    ["skip", "... 2 unchanged lines"],
  ]);
  // One context line: one unchanged line next to the change on each side, and
  // the single line left over on each side is skipped.
  const wide = lineDiff(before, after, { context: 1 });
  assert.deepEqual(shape(wide.rows), [
    ["skip", "... 1 unchanged line"],
    ["context", "b"],
    ["del", "c"],
    ["add", "X"],
    ["context", "d"],
    ["skip", "... 1 unchanged line"],
  ]);
});
