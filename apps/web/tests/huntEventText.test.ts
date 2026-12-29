/**
 * Tests for the pure hunt event text (`huntState.ts`): a server-sent
 * payload is data, never markup. A payload carrying
 * `<script>alert(1)</script>` must come back as the exact same
 * characters inside the rendered line — alive as a string, never
 * parsed as HTML — because the page paints it through JSX text
 * interpolation only (task 4.2 of `hunt-session-tracking`, D8/D11).
 *
 * Run with `npm test` (node --test, type stripping; no extra
 * dependencies). Expected values come from the contract, never from
 * the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  formatHuntEventLine,
  hasHuntEventGap,
  isTerminalHuntRunStatus,
  mergeHuntEvents,
  summarizeHuntEventsByRoleAndHost,
} from "../src/components/hunt/huntState.ts";
import type { HuntEvent } from "../src/api/hunt/types.ts";

function event(overrides: Partial<HuntEvent> = {}): HuntEvent {
  return {
    id: 7,
    run_id: "a1b2c3d4",
    ts: "2026-12-29T10:05:00+00:00",
    role: "checker",
    event_type: "progress",
    target_host: "api.target.test",
    payload: null,
    model_used: null,
    request_count: 3,
    ...overrides,
  };
}

test("a payload with <script>/HTML stays verbatim text in the event line", () => {
  const script = "<script>alert(1)</script>";
  const line = formatHuntEventLine(
    event({ payload: { note: script, html: "<b>bold</b>" } }),
  );
  // The exact characters survive, unparsed and unescaped away: the
  // line is plain data the page interpolates as text.
  assert.ok(line.includes(script));
  assert.ok(line.includes("<b>bold</b>"));
  assert.equal(
    line,
    `#7 checker/progress run=a1b2c3d4 host=api.target.test requests=3 payload={"note":"<script>alert(1)</script>","html":"<b>bold</b>"}`,
  );
});

test("an event without payload, host or model paints the bare line", () => {
  const line = formatHuntEventLine(
    event({
      id: 1,
      role: "system",
      event_type: "awaiting_approval",
      target_host: null,
      request_count: 0,
    }),
  );
  assert.equal(
    line,
    "#1 system/awaiting_approval run=a1b2c3d4 host=— requests=0",
  );
});

test("model_used rides in the line when the server sent one", () => {
  const line = formatHuntEventLine(event({ model_used: "opus-5" }));
  assert.equal(
    line,
    "#7 checker/progress run=a1b2c3d4 host=api.target.test requests=3 model=opus-5",
  );
});

test("merging events deduplicates by id and keeps ascending order", () => {
  const merged = mergeHuntEvents(
    [event({ id: 2 }), event({ id: 1 })],
    [event({ id: 2 }), event({ id: 3 })],
  );
  assert.deepEqual(
    merged.map((e) => e.id),
    [1, 2, 3],
  );
});

test("a live id past max+1 is a gap; the next id and old ids are not", () => {
  assert.equal(hasHuntEventGap(4, 6), true);
  assert.equal(hasHuntEventGap(4, 5), false);
  assert.equal(hasHuntEventGap(4, 4), false);
  assert.equal(hasHuntEventGap(0, 1), false);
});

test("terminal run statuses are exactly the four closers", () => {
  for (const status of ["completed", "failed", "stopped_on_proof", "abandoned"]) {
    assert.equal(isTerminalHuntRunStatus(status), true, status);
  }
  for (const status of ["running", "awaiting_approval"]) {
    assert.equal(isTerminalHuntRunStatus(status), false, status);
  }
});

test("role/host summary counts events and requests per pair of one run", () => {
  const rows = summarizeHuntEventsByRoleAndHost([
    event({ id: 1, role: "checker", target_host: "api.target.test", request_count: 3 }),
    event({ id: 2, role: "checker", target_host: "api.target.test", request_count: 2 }),
    event({ id: 3, role: "discovery", target_host: null, request_count: 0 }),
    // Another run's event never enters this run's summary.
    event({ id: 4, run_id: "other-run", role: "checker", target_host: "api.target.test", request_count: 9 }),
  ], "a1b2c3d4");
  assert.deepEqual(rows, [
    {
      role: "checker",
      host: "api.target.test",
      events: 2,
      requests: 5,
      lastEventType: "progress",
      lastTs: "2026-12-29T10:05:00+00:00",
    },
    {
      role: "discovery",
      host: "—",
      events: 1,
      requests: 0,
      lastEventType: "progress",
      lastTs: "2026-12-29T10:05:00+00:00",
    },
  ]);
});
