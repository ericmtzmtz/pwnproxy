import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CONNECTION_LOST_TEXT,
  INVALID_TOKEN_TEXT,
  SERVER_ERROR_TEXT,
  canPressStop,
  classifyPoll,
  formatDuration,
  formatElapsed,
  phaseLabel,
  progressLine,
  retryDelayMs,
  terminalNotice,
  durationSeconds,
  visibleRouteTotal,
  noticeCountsDown,
  noticeTextClass,
  noticeToneClass,
  overlayHeightPx,
  panelTopOffsetPx,
} from "../src/components/cartographer/runFeedback.ts";

test("each phase reads in plain words", () => {
  assert.equal(phaseLabel("catalog"), "Reading captured traffic");
  assert.equal(phaseLabel("manifest"), "Reading captured traffic");
  assert.equal(phaseLabel("static_assets"), "Fetching script files");
  assert.equal(phaseLabel("slicing"), "Reading JavaScript");
  assert.equal(phaseLabel("extension"), "Scanning the extension");
  assert.equal(phaseLabel("routes"), "Matching routes");
  assert.equal(phaseLabel("semantic"), "Reviewing risky routes");
  assert.equal(phaseLabel("saving"), "Saving the map");
  assert.equal(phaseLabel("node_labels"), "Naming hosts and routes");
});

test("an unknown or missing phase reads as Running, never the internal key", () => {
  assert.equal(phaseLabel(null), "Running");
  assert.equal(phaseLabel(undefined), "Running");
  assert.equal(phaseLabel(""), "Running");
  assert.equal(phaseLabel("something_new"), "Running");
  assert.equal(progressLine(null), "Running");
});

test("the slicing line carries the real counters", () => {
  assert.equal(
    progressLine({ phase: "slicing", current: 312, total: 715, cached: 203 }),
    "Reading JavaScript · 312 of 715 files · 203 from cache",
  );
  assert.equal(
    progressLine({ phase: "slicing", current: 0, total: 715, cached: 0 }),
    "Reading JavaScript · 0 of 715 files",
  );
  assert.equal(
    progressLine({ phase: "slicing", current: 1, total: 1, cached: 1 }),
    "Reading JavaScript · 1 of 1 files · 1 from cache",
  );
});

test("a phase that counts nothing shows only its words", () => {
  assert.equal(
    progressLine({ phase: "manifest", current: null, total: null, cached: null }),
    "Reading captured traffic",
  );
  assert.equal(progressLine({ phase: "saving", current: null, total: null, cached: null }), "Saving the map");
});

test("counters are never invented", () => {
  // current without a total: show the count alone, no made-up denominator
  assert.equal(
    progressLine({ phase: "static_assets", current: 12, total: null, cached: null }),
    "Fetching script files · 12",
  );
  // cached 0 is not "0 from cache"
  assert.equal(
    progressLine({ phase: "slicing", current: 4, total: 9, cached: 0 }),
    "Reading JavaScript · 4 of 9 files",
  );
  // total 0 is not "0 of 0 files"
  assert.equal(
    progressLine({ phase: "slicing", current: 0, total: 0, cached: null }),
    "Reading JavaScript",
  );
});

test("elapsed time counts from created_at as m:ss", () => {
  assert.equal(formatElapsed("2026-12-30T10:00:00Z", Date.parse("2026-12-30T10:01:12Z")), "1:12");
  assert.equal(formatElapsed("2026-12-30T10:00:00Z", Date.parse("2026-12-30T10:00:00Z")), "0:00");
  assert.equal(formatElapsed("2026-12-30T10:00:00Z", Date.parse("2026-12-30T10:00:59Z")), "0:59");
});

test("elapsed time survives a timezone-less server timestamp (read as UTC)", () => {
  assert.equal(formatElapsed("2026-12-30T10:00:00", Date.parse("2026-12-30T10:00:05Z")), "0:05");
});

test("a browser clock behind the server never yields a negative time", () => {
  // now is BEFORE created_at: a skewed clock must clamp at 0, never count down
  assert.equal(formatElapsed("2026-12-30T10:00:00Z", Date.parse("2026-12-30T09:59:30Z")), "0:00");
});

test("an hour or more reads h:mm:ss", () => {
  assert.equal(formatElapsed("2026-12-30T10:00:00Z", Date.parse("2026-12-30T11:02:03Z")), "1:02:03");
});

test("an unparseable or missing created_at yields 0:00 instead of NaN", () => {
  assert.equal(formatElapsed(null, Date.parse("2026-12-30T10:00:00Z")), "0:00");
  assert.equal(formatElapsed("not a date", Date.parse("2026-12-30T10:00:00Z")), "0:00");
});

test("duration between two timestamps and its m:ss shape", () => {
  assert.equal(durationSeconds("2026-12-30T10:00:00Z", "2026-12-30T10:01:52Z"), 112);
  assert.equal(durationSeconds("2026-12-30T10:00:00Z", "2026-12-30T09:59:00Z"), 0);
  assert.equal(durationSeconds(null, "2026-12-30T10:01:52Z"), null);
  assert.equal(formatDuration(112), "1:52");
  assert.equal(formatDuration(5), "0:05");
  assert.equal(formatDuration(3661), "1:01:01");
});

/* ---------- the visible route count (real session figures) ---------- */

// Real figures from the 30-dic session: the raw summary counted
// 15473 + 38 + 893 = 16,404 rows, while the map published 1,253 visible
// routes (kind_counts 1096 + 19 + 138). The notice must show 1,253 — never
// a number from the raw summary.
const REAL_MAP_KIND_COUNTS = { observed: 1096, shadow: 19, blocked: 138 };

test("the visible route count is the sum of kind_counts (1,253), not the raw summary (16,404)", () => {
  assert.equal(visibleRouteTotal({ kind_counts: REAL_MAP_KIND_COUNTS }), 1253);
  assert.equal(visibleRouteTotal(null), null);
  assert.equal(visibleRouteTotal({}), null);
  assert.equal(visibleRouteTotal({ kind_counts: null }), null);
});

test("finished notice: true duration first, the visible count added when it arrives", () => {
  const task = { status: "completed", created_at: "2026-12-30T10:00:00Z", completed_at: "2026-12-30T10:01:52Z" };
  // 1) the read has not landed: only the duration
  assert.deepEqual(
    terminalNotice(task, { createdAt: task.created_at, completedAt: task.completed_at, routeTotal: null }),
    { kind: "finished", text: "Run finished in 1:52", autoDismiss: true },
  );
  // 2) the unfiltered map read lands: the visible count (1,253) is added
  assert.deepEqual(
    terminalNotice(task, { createdAt: task.created_at, completedAt: task.completed_at, routeTotal: 1253 }),
    { kind: "finished", text: "Run finished in 1:52 · 1,253 routes", autoDismiss: true },
  );
  // 3) the previous count is known and equal: no delta line
  assert.equal(
    terminalNotice(task, {
      createdAt: task.created_at,
      completedAt: task.completed_at,
      routeTotal: 1253,
      previousRouteTotal: 1253,
    })?.text,
    "Run finished in 1:52 · 1,253 routes",
  );
});

test("finished notice adds the delta only when the previous count is known and the delta is not zero", () => {
  const task = { status: "completed", created_at: "2026-12-30T10:00:00Z", completed_at: "2026-12-30T10:01:52Z" };
  assert.equal(
    terminalNotice(task, {
      createdAt: task.created_at,
      completedAt: task.completed_at,
      routeTotal: 1253,
      previousRouteTotal: 1241,
    })?.text,
    "Run finished in 1:52 · 1,253 routes · 12 more than the previous run",
  );
  assert.equal(
    terminalNotice(task, {
      createdAt: task.created_at,
      completedAt: task.completed_at,
      routeTotal: 10,
      previousRouteTotal: 25,
    })?.text,
    "Run finished in 1:52 · 10 routes · 15 fewer than the previous run",
  );
  // Previous unknown (null) or zero (an empty map): the delta is omitted.
  assert.equal(
    terminalNotice(task, {
      createdAt: task.created_at,
      completedAt: task.completed_at,
      routeTotal: 1253,
      previousRouteTotal: null,
    })?.text,
    "Run finished in 1:52 · 1,253 routes",
  );
  assert.equal(
    terminalNotice(task, {
      createdAt: task.created_at,
      completedAt: task.completed_at,
      routeTotal: 1253,
      previousRouteTotal: 0,
    })?.text,
    "Run finished in 1:52 · 1,253 routes",
  );
});

test("finished notice without a route count never invents one", () => {
  const notice = terminalNotice(
    { status: "completed", created_at: "2026-12-30T10:00:00Z", completed_at: "2026-12-30T10:01:12Z" },
  );
  assert.deepEqual(notice, {
    kind: "finished",
    text: "Run finished in 1:12",
    autoDismiss: true,
  });
});

test("failed notice carries the server error verbatim and stays", () => {
  const notice = terminalNotice(
    { status: "failed", error: "Scope gate is closed for this session", created_at: null, completed_at: null },
  );
  assert.deepEqual(notice, {
    kind: "failed",
    text: "Run failed — Scope gate is closed for this session",
    autoDismiss: false,
  });
});

test("failed notice without an error still says it failed", () => {
  const notice = terminalNotice({ status: "failed", error: null, created_at: null, completed_at: null });
  assert.deepEqual(notice, { kind: "failed", text: "Run failed", autoDismiss: false });
});

test("cancelled notice says the previous map is kept and stays", () => {
  const notice = terminalNotice({ status: "cancelled", created_at: null, completed_at: null });
  assert.deepEqual(notice, {
    kind: "cancelled",
    text: "Run cancelled — previous map kept",
    autoDismiss: false,
  });
});

test("no notice while the task is still going", () => {
  assert.equal(terminalNotice({ status: "running", created_at: null, completed_at: null }), null);
  assert.equal(terminalNotice({ status: "queued", created_at: null, completed_at: null }), null);
});

test("a poll answer classifies into continue / ended / gone / retry", () => {
  assert.deepEqual(classifyPoll({ status: "queued" }, null), { action: "continue" });
  assert.deepEqual(classifyPoll({ status: "running" }, null), { action: "continue" });
  assert.deepEqual(classifyPoll({ status: "completed" }, null), { action: "ended", status: "completed" });
  assert.deepEqual(classifyPoll({ status: "failed" }, null), { action: "ended", status: "failed" });
  assert.deepEqual(classifyPoll({ status: "cancelled" }, null), { action: "ended", status: "cancelled" });
});

test("a 404 means the task is gone, not a retry", () => {
  assert.deepEqual(classifyPoll(null, { status: 404 }), { action: "gone" });
});

test("401 is not Connection lost: the token text, and no blind retry", () => {
  assert.deepEqual(classifyPoll(null, { status: 401 }), {
    action: "auth",
    message: INVALID_TOKEN_TEXT,
  });
  assert.equal(INVALID_TOKEN_TEXT, "The token this tab was using is no longer accepted. Paste the current one.");
});

test("403 stops too, showing the server's own error", () => {
  const error = Object.assign(new Error("Forbidden: token scope agent"), { status: 403 });
  assert.deepEqual(classifyPoll(null, error), {
    action: "auth",
    message: "Forbidden: token scope agent",
  });
});

test("a network error retries with a growing wait up to 5 s", () => {
  assert.deepEqual(classifyPoll(null, new TypeError("Failed to fetch")), {
    action: "retry",
    message: CONNECTION_LOST_TEXT,
    delayMs: 1000,
  });
  assert.deepEqual(classifyPoll(null, new TypeError("Failed to fetch"), 1), {
    action: "retry",
    message: CONNECTION_LOST_TEXT,
    delayMs: 2000,
  });
  assert.deepEqual(classifyPoll(null, new TypeError("Failed to fetch"), 2), {
    action: "retry",
    message: CONNECTION_LOST_TEXT,
    delayMs: 4000,
  });
  assert.deepEqual(classifyPoll(null, new TypeError("Failed to fetch"), 3), {
    action: "retry",
    message: CONNECTION_LOST_TEXT,
    delayMs: 5000,
  });
  assert.deepEqual(classifyPoll(null, null), {
    action: "retry",
    message: CONNECTION_LOST_TEXT,
    delayMs: 1000,
  });
});

test("a 5xx retries with the growing wait as a server error", () => {
  assert.deepEqual(classifyPoll(null, { status: 503 }, 2), {
    action: "retry",
    message: SERVER_ERROR_TEXT,
    delayMs: 4000,
  });
  assert.deepEqual(classifyPoll(null, { status: 500 }), {
    action: "retry",
    message: SERVER_ERROR_TEXT,
    delayMs: 1000,
  });
});

test("the retry waits never exceed 5 s", () => {
  assert.deepEqual(
    [0, 1, 2, 3, 4, 10].map((attempt) => retryDelayMs(attempt)),
    [1000, 2000, 4000, 5000, 5000, 5000],
  );
});

test("another 4xx stops and shows the server's error", () => {
  const error = Object.assign(new Error("Task config invalid"), { status: 422 });
  assert.deepEqual(classifyPoll(null, error), { action: "error", message: "Task config invalid" });
});

test("the retry text is the one the page shows", () => {
  assert.equal(CONNECTION_LOST_TEXT, "Connection lost — retrying");
});

test("Stop is one click: not repeatable once stopping, nor once stopped", () => {
  assert.equal(canPressStop(false, true), true);
  assert.equal(canPressStop(true, true), false);
  assert.equal(canPressStop(false, false), false);
  assert.equal(canPressStop(true, false), false);
});

test("the finished notice counts down only while visible and not paused", () => {
  const finished = { autoDismiss: true };
  assert.equal(noticeCountsDown(finished, true, false), true);
  // Hidden tab: the reader gets the notice when they come back.
  assert.equal(noticeCountsDown(finished, false, false), false);
  // Pointer or focus on the notice: it must not disappear under the reader.
  assert.equal(noticeCountsDown(finished, true, true), false);
  assert.equal(noticeCountsDown(finished, false, true), false);
  // A failure or a cancel never fades, whatever the page does.
  assert.equal(noticeCountsDown({ autoDismiss: false }, true, false), false);
  assert.equal(noticeCountsDown({ autoDismiss: false }, true, true), false);
  assert.equal(noticeCountsDown(null, true, false), false);
});

test("the overlay height is a non-negative whole number of px", () => {
  assert.equal(overlayHeightPx(29.4), 29);
  assert.equal(overlayHeightPx(0), 0);
  // A layout still settling or a browser reporting NaN never shifts the
  // controls off-screen.
  assert.equal(overlayHeightPx(-12), 0);
  assert.equal(overlayHeightPx(Number.NaN), 0);
  assert.equal(overlayHeightPx(Number.POSITIVE_INFINITY), 0);
});

test("the detail panel starts below the overlay stack on the Map tab", () => {
  // Map tab, strip measured: the panel is pushed down by the real height.
  assert.equal(panelTopOffsetPx("map", 29), 29);
  // Nothing covering the map: the panel spans from the very top.
  assert.equal(panelTopOffsetPx("map", 0), 0);
  assert.equal(panelTopOffsetPx("map", -5), 0);
  // Table tabs have no map body to shift (the spacer already pushes them).
  assert.equal(panelTopOffsetPx("other", 29), 0);
});

test("a failure wraps its text; the other outcomes stay on one line", () => {
  assert.equal(
    noticeTextClass("failed"),
    "min-w-0 flex-1 whitespace-pre-wrap break-words max-h-24 overflow-y-auto py-0.5",
  );
  assert.equal(noticeTextClass("finished"), "min-w-0 flex-1 truncate py-0.5");
  assert.equal(noticeTextClass("cancelled"), "min-w-0 flex-1 truncate py-0.5");
  // The failed class must never carry the one-line truncation.
  assert.equal(noticeTextClass("failed").includes("truncate"), false);
  // The three outcomes keep distinct tones.
  assert.equal(new Set([noticeToneClass("finished"), noticeToneClass("failed"), noticeToneClass("cancelled")]).size, 3);
});
