/**
 * Tests for `utils/formatTimestamp.ts`: a timestamp that ALREADY carries an
 * offset (`Z`, `+00:00`, `-06:00`) keeps its instant; one without any offset
 * is read as UTC (as before). Comparisons go through `new Date(...)` and the
 * same locale call, never a fixed-language string.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { formatDateTimeShort, formatTimestamp } from "../src/utils/formatTimestamp.ts";

const SAME_INSTANT = [
  "2026-12-28T06:12:03.123456Z", // explicit Z
  "2026-12-28T06:12:03.123456+00:00", // explicit +00:00 (the tested field's shape)
  "2026-12-28T06:12:03.123456", // no offset: read as UTC
];

/** What the contract says: exactly what `new Date(instant)` renders. */
function expectedLocal(ts: string): string {
  return new Date(ts).toLocaleString();
}

function expectedShort(ts: string): string {
  return new Date(ts).toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

test("all three spellings of one instant render identically", () => {
  for (const ts of SAME_INSTANT) {
    assert.equal(formatTimestamp(ts), expectedLocal(SAME_INSTANT[0]));
    assert.equal(formatDateTimeShort(ts), expectedShort(SAME_INSTANT[0]));
  }
});

test("a non-UTC offset gives its own correct instant", () => {
  // 2026-12-27T18:12:03-06:00 IS 2026-12-28T00:12:03Z.
  const z = "2026-12-28T00:12:03Z";
  const minusSix = "2026-12-27T18:12:03-06:00";
  assert.equal(new Date(minusSix).getTime(), new Date(z).getTime());
  assert.equal(formatTimestamp(minusSix), expectedLocal(z));
  assert.equal(formatDateTimeShort(minusSix), expectedShort(z));
});

test("invalid text comes back verbatim, empty stays an em dash", () => {
  assert.equal(formatTimestamp("not-a-date"), "not-a-date");
  assert.equal(formatDateTimeShort("not-a-date"), "not-a-date");
  assert.equal(formatTimestamp(""), "—");
  assert.equal(formatTimestamp(null), "—");
  assert.equal(formatTimestamp(undefined), "—");
  assert.equal(formatDateTimeShort(""), "—");
});
