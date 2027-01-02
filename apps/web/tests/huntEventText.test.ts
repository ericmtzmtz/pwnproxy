/**
 * Tests for the pure hunt event text (`agents/huntState.ts`): the line is
 * human-readable (event type, role, host, requests in words) and a
 * server-sent payload is data, never markup. A payload carrying
 * `<script>alert(1)</script>` must come back as the exact same
 * characters — alive as a string, never parsed as HTML — because the page
 * paints it through JSX text interpolation only (task 4.2 of
 * `hunt-session-tracking`, D8/D11).
 *
 * Run with `npm test` (node --test, type stripping; no extra
 * dependencies). Expected values come from the contract, never from
 * the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  formatHuntEventLine,
  formatHuntEventPayload,
  hasHuntEventGap,
  isTerminalHuntRunStatus,
  mergeHuntEvents,
  selfCleanupNote,
  summarizeHuntEventsByRoleAndHost,
} from "../src/components/agents/huntState.ts";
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

test("the event line is words, never raw snake_case or JSON", () => {
  assert.equal(
    formatHuntEventLine(event()),
    "Progress · Checker · api.target.test · 3 requests",
  );
  assert.equal(
    formatHuntEventLine(event({ role: "chain_builder", event_type: "finding_candidate" })),
    "Finding candidate · Chain builder · api.target.test · 3 requests",
  );
  // Unknown vocabulary falls back to capitalised words, never the token.
  assert.equal(
    formatHuntEventLine(event({ role: "weird_role", event_type: "custom_step" })),
    "Custom step · Weird role · api.target.test · 3 requests",
  );
  // Missing vocabulary says so instead of printing emptiness.
  assert.equal(
    formatHuntEventLine(event({ role: "", event_type: "" })),
    "Unknown event · Unknown role · api.target.test · 3 requests",
  );
});

test("a payload with <script>/HTML stays verbatim text in the payload block", () => {
  const script = "<script>alert(1)</script>";
  const payload = { note: script, html: "<b>bold</b>" };
  const block = formatHuntEventPayload(event({ payload }));
  assert.ok(block !== null);
  // The exact characters survive, unparsed and unescaped away.
  assert.ok(block.includes(script));
  assert.ok(block.includes("<b>bold</b>"));
  assert.equal(block, JSON.stringify(payload, null, 2));
  // The line never embeds raw JSON at all.
  const line = formatHuntEventLine(event({ payload }));
  assert.equal(line, "Progress · Checker · api.target.test · 3 requests");
  assert.ok(!line.includes("<script>"));
});

test("an event without payload has no payload block", () => {
  assert.equal(formatHuntEventPayload(event({ payload: null })), null);
});

test("an event without host, requests or model paints the bare line", () => {
  const line = formatHuntEventLine(
    event({
      id: 1,
      role: "system",
      event_type: "awaiting_approval",
      target_host: null,
      request_count: 0,
    }),
  );
  assert.equal(line, "Awaiting approval · System");
});

test("one request is singular in the line", () => {
  assert.equal(
    formatHuntEventLine(event({ request_count: 1, target_host: "api.target.test" })),
    "Progress · Checker · api.target.test · 1 request",
  );
});

test("model_used rides in the line when the server sent one", () => {
  const line = formatHuntEventLine(event({ model_used: "opus-5" }));
  assert.equal(line, "Progress · Checker · api.target.test · 3 requests · opus-5");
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

test("a progress event with reason self_cleanup carries the cleanup note", () => {
  // Contract (`services/pwnagent/turn.py`): the server emits `event_type`
  // "progress" with payload {reason:"self_cleanup", tool, created_by_task}
  // BEFORE the DELETE is sent, so the note says it was allowed, never that
  // it succeeded.
  const line = "Allowed to delete a resource this run created, without asking";
  assert.equal(
    selfCleanupNote(
      event({
        event_type: "progress",
        payload: {
          reason: "self_cleanup",
          tool: "replay_flow",
          created_by_task: "9f1e2d3c-4b5a-4678-9012-3456789abcde",
        },
      }),
    ),
    line,
  );
  // The note never carries the task uuid of the payload.
  assert.equal(
    selfCleanupNote(
      event({
        payload: { reason: "self_cleanup", tool: "replay_flow", created_by_task: "9f1e2d3c-4b5a-4678-9012-3456789abcde" },
      }),
    )?.includes("9f1e2d3c") ?? false,
    false,
  );
});

test("selfCleanupNote is null for anything else and never throws", () => {
  const cases: Array<[string, HuntEvent]> = [
    ["null payload", event({ payload: null })],
    ["another reason", event({ payload: { reason: "host_budget", tool: "replay_flow" } })],
    ["no reason at all", event({ payload: { tool: "replay_flow" } })],
    ["reason is not a string", event({ payload: { reason: 7 } })],
    ["empty payload", event({ payload: {} })],
    ["another event type", event({ event_type: "finding_candidate", payload: { reason: "self_cleanup" } })],
    ["system event type", event({ event_type: "run_closed", payload: { reason: "self_cleanup" } })],
    ["payload is an array", event({ payload: ["self_cleanup"] as unknown as Record<string, unknown> })],
    ["payload is a string", event({ payload: "self_cleanup" as unknown as Record<string, unknown> })],
    ["payload is a number", event({ payload: 5 as unknown as Record<string, unknown> })],
  ];
  for (const [name, subject] of cases) {
    assert.equal(selfCleanupNote(subject), null, name);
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
