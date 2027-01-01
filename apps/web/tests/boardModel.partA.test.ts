/**
 * Behaviour tests for the Part A fixes of the Agents board model
 * (`agents/boardModel.ts`): task age text from a stamp without a zone and from
 * an invalid one, the band's detail separator and catalog names, the requests
 * text that cannot divide a run total by a per-host limit, and the station
 * state of the graph (every combination of its tasks).
 *
 * Run with `npm test` (node --test, type stripping). Expected values come from
 * the brief, never from the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  activeDetail,
  areaStationState,
  areaOf,
  formatAge,
  requestsBandLabel,
  specialistName,
  taskAgeSeconds,
  taskUpdatedLabel,
  taskStateOf,
  type BoardColumn,
} from "../src/components/agents/boardModel.ts";
import type { PwnAgentTask } from "../src/api/pwnagent/types.ts";

function task(over: Partial<PwnAgentTask> = {}): PwnAgentTask {
  return {
    id: "t1",
    run_id: "run-1",
    title: "Task",
    role: "api-audit",
    role_version: 1,
    host: null,
    question: null,
    hypothesis: null,
    request: null,
    expected: null,
    budget: null,
    status: "in_progress",
    priority: 50,
    parent_id: null,
    created_by: "orchestrator",
    created_at: "2026-12-31T10:00:00Z",
    updated_at: "2026-12-31T10:05:00Z",
    closed_at: null,
    summary: null,
    agent_state: null,
    ...over,
  };
}

// --- task age text --------------------------------------------------------

test("a stamp without a zone is read as UTC, exactly like the band's own times", () => {
  const now = Date.parse("2026-12-31T10:06:00Z");
  // Same instant written with and without the zone: same age, 60 s.
  assert.equal(taskAgeSeconds("2026-12-31T10:05:00", now), 60);
  assert.equal(taskAgeSeconds("2026-12-31T10:05:00Z", now), 60);
  assert.equal(taskAgeSeconds("2026-12-31T10:05:00+00:00", now), 60);
  assert.equal(taskAgeSeconds("2026-12-31T04:05:00-06:00", now), 60);
});

test("an invalid or missing stamp gives no age at all, never 0s", () => {
  const now = Date.parse("2026-12-31T10:06:00Z");
  for (const bad of ["", "   ", "not-a-date", "2026-13-45T99:99:99Z", null, undefined]) {
    assert.equal(taskAgeSeconds(bad as string | null | undefined, now), null, String(bad));
    assert.equal(taskUpdatedLabel(bad as string | null | undefined, now), null, String(bad));
  }
});

test("task age is labelled as an update, never as working time, with whole units", () => {
  const now = Date.parse("2026-12-31T10:06:00Z");
  assert.equal(taskUpdatedLabel("2026-12-31T10:05:15Z", now), "updated 45s ago");
  assert.equal(taskUpdatedLabel("2026-12-31T10:00:00Z", now), "updated 6m ago");
  assert.equal(taskUpdatedLabel("2026-12-31T07:06:00Z", now), "updated 3h ago");
  assert.equal(taskUpdatedLabel("2026-12-28T10:06:00Z", now), "updated 3d ago");
  assert.equal(formatAge(0), "0s");
  assert.equal(formatAge(59), "59s");
  assert.equal(formatAge(60), "1m");
  assert.equal(formatAge(3599), "59m");
  assert.equal(formatAge(3600), "1h");
  assert.equal(formatAge(86399), "23h");
  assert.equal(formatAge(86400), "1d");
});

test("a clock behind the stamp never produces a negative age", () => {
  const now = Date.parse("2026-12-31T09:00:00Z");
  assert.equal(taskAgeSeconds("2026-12-31T10:00:00Z", now), 0);
  assert.equal(taskUpdatedLabel("2026-12-31T10:00:00Z", now), "updated 0s ago");
});

// --- band detail: separator and catalog names ----------------------------

test("the band detail separates the specialist from the task title with a colon", () => {
  const tasks = [
    task({ id: "1", role: "auth-tester", status: "in_progress", title: "Probe the reset link" }),
    task({ id: "2", role: "api-audit", status: "in_progress", title: "Test order endpoints" }),
  ];
  assert.equal(
    activeDetail(tasks),
    "Auth tester: Probe the reset link · Api audit: Test order endpoints",
  );
  // Never the bare concatenation.
  assert.doesNotMatch(activeDetail(tasks), /Auth tester Probe/);
  assert.equal(activeDetail([]), "");
});

test("the specialist name comes from the catalog when it is known, key-derived otherwise", () => {
  const names = { "api-audit": "API audit", "auth-tester": "Auth tester", "web-vulns": "   " };
  const tasks = [
    task({ id: "1", role: "api-audit", status: "in_progress", title: "Test order endpoints" }),
    task({ id: "2", role: "web-vulns", status: "in_progress", title: "Check XSS" }),
    task({ id: "3", role: "my-agent", status: "in_progress", title: "Try the coupon" }),
  ];
  assert.equal(
    activeDetail(tasks, names),
    "API audit: Test order endpoints · Web vulns: Check XSS · My agent: Try the coupon",
  );
  assert.equal(specialistName("api-audit", names), "API audit");
  // A blank catalog name falls back to the derived label.
  assert.equal(specialistName("web-vulns", names), "Web vulns");
  // Unknown role: derived label.
  assert.equal(specialistName("my-agent", names), "My agent");
  // No catalog at all: derived label.
  assert.equal(specialistName("api-audit"), "Api audit");
  assert.equal(specialistName("api-audit", undefined), "Api audit");
  // Key casing/whitespace is normalised before the lookup.
  assert.equal(specialistName(" API-AUDIT ", names), "API audit");
  // A catalog name equal to the role key (how the imported hunt catalog
  // reads) is ignored: the key-derived label wins.
  const sameAsKey = { "pwnproxy-scope": "pwnproxy-scope", "api-audit": "api-audit" };
  assert.equal(specialistName("pwnproxy-scope", sameAsKey), "Pwnproxy scope");
  assert.equal(specialistName("api-audit", sameAsKey), "Api audit");
  // A distinct catalog name is respected as given.
  const distinct = { "pwnproxy-scope": "Pwnproxy scope", "api-audit": "API audit", "custom": "Cartógrafo" };
  assert.equal(specialistName("pwnproxy-scope", distinct), "Pwnproxy scope");
  assert.equal(specialistName("api-audit", distinct), "API audit");
  assert.equal(specialistName("custom", distinct), "Cartógrafo");
});

// --- requests: total only -------------------------------------------------

test("the requests text is only the run total: a per-host limit is never divided against it", () => {
  assert.equal(requestsBandLabel(214), "214");
  assert.equal(requestsBandLabel(0), "0");
  assert.equal(requestsBandLabel(null), "No data");
  assert.equal(requestsBandLabel(undefined), "No data");
  assert.equal(requestsBandLabel(Number.NaN), "No data");
  // The old two-argument shape ("214 / 400") is gone: the function takes the
  // total only, so a caller cannot even pass a per-host limit.
  assert.equal(requestsBandLabel.length, 1);
  assert.doesNotMatch(requestsBandLabel(214), /\//);
});

// --- station state of the graph -------------------------------------------

function column(tasks: PwnAgentTask[], paused = false): BoardColumn {
  const done = tasks.filter((t) => taskStateOf(t.status, paused).id === "done");
  const discarded = tasks.filter((t) => taskStateOf(t.status, paused).id === "discarded");
  const active = tasks.filter((t) => {
    const id = taskStateOf(t.status, paused).id;
    return id !== "done" && id !== "discarded";
  });
  return {
    area: areaOf(tasks[0]?.role ?? "api-audit"),
    active,
    done,
    discarded,
    total: tasks.length,
  };
}

test("station state: empty, done, discarded-only, working, needs you, blocked, proposed, unknown", () => {
  assert.equal(areaStationState(column([])), "empty");
  assert.equal(areaStationState(column([task({ status: "done" })])), "done");
  assert.equal(
    areaStationState(column([task({ status: "done" }), task({ status: "discarded" })])),
    "done",
  );
  // Only discarded: a closed station that was not finished.
  assert.equal(areaStationState(column([task({ status: "discarded" })])), "discarded");
  assert.equal(
    areaStationState(column([task({ status: "discarded" }), task({ status: "discarded" })])),
    "discarded",
  );
  assert.equal(areaStationState(column([task({ status: "in_progress" })])), "working");
  assert.equal(areaStationState(column([task({ status: "awaiting_human" })])), "needs_you");
  assert.equal(areaStationState(column([task({ status: "blocked" })])), "blocked");
  assert.equal(areaStationState(column([task({ status: "proposed" })])), "proposed");
  assert.equal(areaStationState(column([task({ status: "awaiting_review" })])), "unknown");
});

test("station state of a paused run: paused stands for in-progress, but needs you still wins over paused", () => {
  // Paused run: `in_progress` reads paused (kept for the resume).
  assert.equal(areaStationState(column([task({ status: "in_progress" })], true), true), "paused");
  // A task waiting for the person CAN be answered during the pause: the
  // station says so instead of «Paused».
  assert.equal(
    areaStationState(
      column([task({ status: "awaiting_human" }), task({ status: "in_progress" })], true),
      true,
    ),
    "needs_you",
  );
  // And paused wins over blocked and proposed (same order as a working task).
  assert.equal(
    areaStationState(
      column([task({ status: "blocked" }), task({ status: "in_progress" })], true),
      true,
    ),
    "paused",
  );
  assert.equal(
    areaStationState(
      column([task({ status: "proposed" }), task({ status: "in_progress" })], true),
      true,
    ),
    "paused",
  );
  // Negative: without the pause flag the same column is `working`, not `paused`.
  assert.equal(areaStationState(column([task({ status: "in_progress" })]), false), "working");
});

test("station state: a finished task next to an open one is not done", () => {
  const done = task({ status: "done" });
  assert.equal(areaStationState(column([done, task({ status: "proposed" })])), "proposed");
  assert.equal(areaStationState(column([done, task({ status: "blocked" })])), "blocked");
  assert.equal(areaStationState(column([done, task({ status: "in_progress" })])), "working");
  // Discarded does not make the station done either.
  assert.equal(areaStationState(column([task({ status: "discarded" }), task({ status: "proposed" })])), "proposed");
});

test("station state: working wins over needs you, which wins over blocked, which wins over proposed", () => {
  assert.equal(
    areaStationState(column([task({ status: "proposed" }), task({ status: "in_progress" })])),
    "working",
  );
  assert.equal(
    areaStationState(column([task({ status: "blocked" }), task({ status: "in_progress" })])),
    "working",
  );
  assert.equal(
    areaStationState(column([task({ status: "awaiting_human" }), task({ status: "in_progress" })])),
    "working",
  );
  assert.equal(
    areaStationState(column([task({ status: "blocked" }), task({ status: "awaiting_human" })])),
    "needs_you",
  );
  assert.equal(
    areaStationState(column([task({ status: "proposed" }), task({ status: "blocked" })])),
    "blocked",
  );
  assert.equal(
    areaStationState(column([task({ status: "proposed" }), task({ status: "awaiting_review" })])),
    "proposed",
  );
  // An unknown status next to a known open one does not override the known one.
  assert.equal(
    areaStationState(column([task({ status: "awaiting_review" }), task({ status: "blocked" })])),
    "blocked",
  );
});
