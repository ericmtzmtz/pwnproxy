/**
 * Tests for `utils/formatBytes.ts`: real numbers keep the exact format the
 * old inline version in `FindingsTable.tsx` produced (bytes below 1024,
 * KB with 1 decimal, MB with 1 decimal); a missing/non-finite value
 * renders "—" instead of throwing.
 *
 * Regression background (verified against the old inline function before
 * this fix, with a throwaway Node script): the old version did
 * `bytes.toLocaleString("en-US")` unchecked, so `undefined` threw
 * `TypeError: Cannot read properties of undefined (reading 'toLocaleString')`
 * and `null` threw the same with `null`; `NaN` slipped through its
 * comparisons and rendered "NaN bytes". That path is reachable in
 * production: authorization-matrix findings legitimately carry
 * `response_data` with only `status` (no `length`), by design.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { formatBytes } from "../src/utils/formatBytes.ts";

test("real byte counts keep the previous format exactly", () => {
  assert.equal(formatBytes(0), "0 bytes");
  assert.equal(formatBytes(512), "512 bytes");
  assert.equal(formatBytes(999), "999 bytes");
  assert.equal(formatBytes(1024), "1.0 KB"); // KB boundary
  assert.equal(formatBytes(1536), "1.5 KB");
  assert.equal(formatBytes(2048), "2.0 KB");
  assert.equal(formatBytes(1024 * 1024), "1.0 MB"); // MB boundary
  assert.equal(formatBytes(1572864), "1.5 MB");
});

test("missing or non-finite values render an em dash, never throw", () => {
  assert.equal(formatBytes(undefined), "—");
  assert.equal(formatBytes(null), "—");
  assert.equal(formatBytes(NaN), "—");
});
