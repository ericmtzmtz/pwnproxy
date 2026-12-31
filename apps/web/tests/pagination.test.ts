/**
 * Tests for the server-side page arithmetic (`pagination.ts`).
 *
 * The label describes the rows actually on the page against the total the
 * server reported: a full page of 50 does not mean there are more rows, an
 * out-of-range page number falls back to the last real page, and 0 rows is
 * no range at all.
 *
 * Expected values come from the contract ("Showing 1–50 of 512"), never from
 * running the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { pageRange, pageRangeLabel } from "../src/utils/pagination.ts";

test("first page of 512 rows, 50 per page", () => {
  const range = pageRange(1, 50, 512);
  assert.deepEqual(
    [range, pageRangeLabel(range)],
    [
      { page: 1, totalPages: 11, from: 1, to: 50, total: 512 },
      "Showing 1–50 of 512",
    ],
  );
});

test("last page ends exactly on the total", () => {
  const range = pageRange(11, 50, 512);
  assert.deepEqual(
    [range, pageRangeLabel(range)],
    [
      { page: 11, totalPages: 11, from: 501, to: 512, total: 512 },
      "Showing 501–512 of 512",
    ],
  );
});

test("a page number past the end falls back to the last real page", () => {
  const range = pageRange(99, 50, 512);
  assert.deepEqual(
    [range, pageRangeLabel(range)],
    [
      { page: 11, totalPages: 11, from: 501, to: 512, total: 512 },
      "Showing 501–512 of 512",
    ],
  );
});

test("a full page is not a promise of more rows", () => {
  const range = pageRange(1, 50, 50);
  assert.deepEqual(
    [range, pageRangeLabel(range)],
    [
      { page: 1, totalPages: 1, from: 1, to: 50, total: 50 },
      "Showing 1–50 of 50",
    ],
  );
});

test("a single row on its own page still names its position", () => {
  const range = pageRange(2, 15, 16);
  assert.deepEqual(
    [range, pageRangeLabel(range)],
    [
      { page: 2, totalPages: 2, from: 16, to: 16, total: 16 },
      "Showing 16–16 of 16",
    ],
  );
});

test("no rows means no range to describe", () => {
  const range = pageRange(4, 50, 0);
  assert.deepEqual(
    [range, pageRangeLabel(range)],
    [{ page: 1, totalPages: 1, from: 0, to: 0, total: 0 }, ""],
  );
});

test("page zero or a non-number starts at the first page", () => {
  assert.deepEqual(
    [pageRange(0, 50, 120), pageRange(Number.NaN, 50, 120)],
    [
      { page: 1, totalPages: 3, from: 1, to: 50, total: 120 },
      { page: 1, totalPages: 3, from: 1, to: 50, total: 120 },
    ],
  );
});
