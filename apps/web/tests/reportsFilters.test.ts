/**
 * Tests for the Reports raw-findings filters (`reportsState.ts`).
 *
 * Filters come from the findings the session actually holds, in the server's
 * order, and each button carries its real count; "All" carries their sum.
 * A scanner with no findings never shows up as a button.
 *
 * Expected values come from that rule, never from the implementation.
 * Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { scannerFilters } from "../src/components/reports/reportsState.ts";

test("All sums the counts and every scanner keeps the server's order", () => {
  const filters = scannerFilters([
    { scanner: "sqli", count: 200 },
    { scanner: "xss", count: 200 },
    { scanner: "lfi", count: 112 },
  ]);
  assert.deepEqual(filters, [
    { scanner: "all", label: "All", count: 512 },
    { scanner: "sqli", label: "sqli", count: 200 },
    { scanner: "xss", label: "xss", count: 200 },
    { scanner: "lfi", label: "lfi", count: 112 },
  ]);
});

test("an empty session offers only All, with a real zero", () => {
  assert.deepEqual(scannerFilters([]), [{ scanner: "all", label: "All", count: 0 }]);
});

test("a single scanner is counted once in All", () => {
  assert.deepEqual(scannerFilters([{ scanner: "jwt", count: 3 }]), [
    { scanner: "all", label: "All", count: 3 },
    { scanner: "jwt", label: "jwt", count: 3 },
  ]);
});
