/**
 * Tests for the pure auto-scan model of the Workers strip
 * (`workersStripModel.ts`): whether the strip paints the auto-scan as
 * paused, and which sentence of the server it shows.
 *
 * The contract: the server publishes `auto_scan_allowed` and
 * `auto_scan_blocked_reason` next to the older `active_scan_*` pair.
 * When the new pair is present it wins; when it is absent (an older
 * server that predates the auto-scan switch) the older pair decides, and
 * an absent verdict is never read as paused.
 *
 * Run with `npm test` (node --test, type stripping; no extra
 * dependencies). Expected values come from the server contract, never
 * from the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { autoScanPause } from "../src/components/workers/workersStripModel.ts";
import type { WorkersResponse } from "../src/api/workers/calls.ts";

/* ---------- fixtures (invented data) ---------- */

const SCOPE_BLOCKED =
  "Turn the session scope on and add at least one include rule.";
const AUTO_SCAN_OFF = "The auto-scan switch is off.";

type ScanFields = Pick<
  WorkersResponse,
  | "auto_scan_allowed"
  | "auto_scan_blocked_reason"
  | "active_scan_allowed"
  | "active_scan_blocked_reason"
>;

function fields(overrides: Partial<ScanFields> = {}): ScanFields {
  return {
    active_scan_allowed: true,
    active_scan_blocked_reason: null,
    ...overrides,
  };
}

/* ---------- the auto-scan switch off ---------- */

test("switched off with the scope open, the strip is not paused", () => {
  // The switch being off is not a pause: flows are kept, nothing is
  // scanned, and the strip shows no pause sentence.
  assert.deepEqual(
    autoScanPause(
      fields({
        auto_scan_allowed: true,
        auto_scan_blocked_reason: null,
      }),
    ),
    { paused: false, reason: "" },
  );
});

/* ---------- switched on, scope closed ---------- */

test("switched on with the scope closed, the strip is paused with the server's sentence", () => {
  assert.deepEqual(
    autoScanPause(
      fields({
        auto_scan_allowed: false,
        auto_scan_blocked_reason: SCOPE_BLOCKED,
      }),
    ),
    { paused: true, reason: SCOPE_BLOCKED },
  );
});

/* ---------- everything allowed ---------- */

test("switched on and the scope open, the strip is not paused", () => {
  assert.deepEqual(
    autoScanPause(
      fields({
        auto_scan_allowed: true,
        auto_scan_blocked_reason: null,
      }),
    ),
    { paused: false, reason: "" },
  );
});

/* ---------- an older server without the switch fields ---------- */

test("an older server allowed: its active_scan pair decides and it is not paused", () => {
  // No auto_scan_* fields at all: the older pair is the verdict.
  assert.deepEqual(
    autoScanPause(
      fields({
        active_scan_allowed: true,
        active_scan_blocked_reason: null,
      }),
    ),
    { paused: false, reason: "" },
  );
});

test("an older server blocked: its active_scan pair decides and its sentence is shown", () => {
  assert.deepEqual(
    autoScanPause(
      fields({
        active_scan_allowed: false,
        active_scan_blocked_reason: SCOPE_BLOCKED,
      }),
    ),
    { paused: true, reason: SCOPE_BLOCKED },
  );
});

/* ---------- the new pair wins over the older one ---------- */

test("when both pairs are sent, the auto_scan pair wins over the active_scan pair", () => {
  // The older pair can still say blocked (scope), while the switch is
  // on and allowed: the strip follows the auto_scan verdict.
  assert.deepEqual(
    autoScanPause(
      fields({
        auto_scan_allowed: true,
        auto_scan_blocked_reason: null,
        active_scan_allowed: false,
        active_scan_blocked_reason: SCOPE_BLOCKED,
      }),
    ),
    { paused: false, reason: "" },
  );
});
