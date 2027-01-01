/**
 * Behaviour tests for `runUsageModel.ts`, the pure text of the run's usage
 * panel, its unknown-cost note, the next attempt line and the mode label.
 *
 * Expected values come from the published contract (`docs/api.md` "Pause and
 * resume": `run.autonomy` of `GET /pwnagent/state`) and never from what the
 * implementation returns. Invented data only.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  countdownText,
  nextAttemptView,
  runModeLabel,
  unknownCostNote,
  usageRows,
} from "../src/components/agents/runUsageModel.ts";
import type { RunAutonomy } from "../src/api/pwnagent/types.ts";

/** A full `run.autonomy` as the server sends it, with its limits and usage. */
function autonomy(over: Partial<RunAutonomy> = {}): RunAutonomy {
  return {
    state: "Running",
    state_label: "Running",
    can_pause: true,
    can_resume: false,
    resume_blocked_reason: null,
    pause: null,
    end_reason: null,
    mode: "ask_me",
    next_attempt: null,
    limits: { cost_usd: 5, duration_s: 14400, llm_calls: 1000, requests_per_host: 1000, idle_turns: 5 },
    usage: {
      cost_usd: 1.25,
      cost_unknown_calls: 0,
      duration_s: 8100,
      llm_calls: 120,
      idle_turns: 2,
      requests: [
        { host: "a.test", sent: 40, exhausted: false },
        { host: "b.test", sent: 260, exhausted: true },
      ],
    },
    ...over,
  };
}

/* ---------- usage rows ---------- */

test("usageRows: the five rows in the contract's order, with exact labels and values", () => {
  const rows = usageRows(autonomy());
  assert.deepEqual(rows, [
    { key: "cost_usd", label: "Cost", usedText: "$1.25", limitText: "$5.00", ratio: 0.25 },
    { key: "duration_s", label: "Active time", usedText: "2h 15m", limitText: "4h 00m", ratio: 8100 / 14400 },
    { key: "llm_calls", label: "Model calls", usedText: "120", limitText: "1000", ratio: 0.12 },
    {
      key: "requests_per_host",
      label: "Requests per host",
      usedText: "260",
      limitText: "1000",
      ratio: 0.26,
      hosts: [
        { host: "a.test", sent: 40, exhausted: false },
        { host: "b.test", sent: 260, exhausted: true },
      ],
    },
    { key: "idle_turns", label: "Turns without progress", usedText: "2", limitText: "5", ratio: 0.4 },
  ]);
});

test("a real zero is a measured zero (\"$0.00\", \"0s\"), never \"Not measured\"", () => {
  const rows = usageRows(
    autonomy({
      usage: { cost_usd: 0, cost_unknown_calls: 0, duration_s: 0, llm_calls: 0, idle_turns: 0, requests: [] },
    }),
  );
  assert.deepEqual(rows, [
    { key: "cost_usd", label: "Cost", usedText: "$0.00", limitText: "$5.00", ratio: 0 },
    { key: "duration_s", label: "Active time", usedText: "0s", limitText: "4h 00m", ratio: 0 },
    { key: "llm_calls", label: "Model calls", usedText: "0", limitText: "1000", ratio: 0 },
    { key: "requests_per_host", label: "Requests per host", usedText: "Not measured", limitText: "1000", ratio: null, hosts: [] },
    { key: "idle_turns", label: "Turns without progress", usedText: "0", limitText: "5", ratio: 0 },
  ]);
});

test("a positive cost under one cent is \"<$0.01\"", () => {
  const rows = usageRows(autonomy({ usage: { cost_usd: 0.004 } }));
  assert.equal(rows[0].usedText, "<$0.01");
  assert.equal(rows[0].limitText, "$5.00");
});

test("a partial usage: missing, null and NaN figures are \"Not measured\" with ratio null, never 0", () => {
  const rows = usageRows(
    autonomy({
      usage: {
        cost_usd: null,
        cost_unknown_calls: null,
        duration_s: Number.NaN,
        // llm_calls absent on purpose (older or partial payload)
        llm_calls: undefined as unknown as number,
        idle_turns: null,
        requests: null,
      },
    }),
  );
  assert.deepEqual(rows, [
    { key: "cost_usd", label: "Cost", usedText: "Not measured", limitText: "$5.00", ratio: null },
    { key: "duration_s", label: "Active time", usedText: "Not measured", limitText: "4h 00m", ratio: null },
    { key: "llm_calls", label: "Model calls", usedText: "Not measured", limitText: "1000", ratio: null },
    { key: "requests_per_host", label: "Requests per host", usedText: "Not measured", limitText: "1000", ratio: null, hosts: [] },
    { key: "idle_turns", label: "Turns without progress", usedText: "Not measured", limitText: "5", ratio: null },
  ]);
});

test("autonomy null or usage null: every figure is \"Not measured\"; limits null: every limitText and ratio null", () => {
  const noUsage = usageRows(autonomy({ usage: null }));
  assert.deepEqual(
    noUsage.map((row) => [row.key, row.usedText, row.limitText, row.ratio]),
    [
      ["cost_usd", "Not measured", "$5.00", null],
      ["duration_s", "Not measured", "4h 00m", null],
      ["llm_calls", "Not measured", "1000", null],
      ["requests_per_host", "Not measured", "1000", null],
      ["idle_turns", "Not measured", "5", null],
    ],
  );
  const nothing = usageRows(null);
  assert.deepEqual(
    nothing.map((row) => [row.key, row.usedText, row.limitText, row.ratio]),
    [
      ["cost_usd", "Not measured", null, null],
      ["duration_s", "Not measured", null, null],
      ["llm_calls", "Not measured", null, null],
      ["requests_per_host", "Not measured", null, null],
      ["idle_turns", "Not measured", null, null],
    ],
  );
  // An older run: limits null, usage still measured.
  const noLimits = usageRows(autonomy({ limits: null }));
  assert.equal(noLimits[0].usedText, "$1.25");
  assert.equal(noLimits[0].limitText, null);
  assert.equal(noLimits[0].ratio, null);
});

test("requests_per_host uses the busiest host and keeps every host with its exhausted flag", () => {
  const rows = usageRows(
    autonomy({
      usage: {
        requests: [
          { host: "a.test", sent: 10, exhausted: true },
          { host: "b.test", sent: 300, exhausted: false },
          { host: "c.test", sent: 50, exhausted: true },
        ],
      },
    }),
  );
  const row = rows[3];
  assert.equal(row.usedText, "300");
  assert.deepEqual(row.hosts, [
    { host: "a.test", sent: 10, exhausted: true },
    { host: "b.test", sent: 300, exhausted: false },
    { host: "c.test", sent: 50, exhausted: true },
  ]);
  assert.equal(row.hosts?.[0].exhausted, true);
});

test("over-limit figures clamp to ratio 1, never above", () => {
  const rows = usageRows(
    autonomy({
      limits: { cost_usd: 0.5, duration_s: 600, llm_calls: 10, requests_per_host: 100, idle_turns: 1 },
      usage: {
        cost_usd: 1.25,
        duration_s: 8100,
        llm_calls: 120,
        idle_turns: 9,
        requests: [{ host: "a.test", sent: 100, exhausted: true }],
      },
    }),
  );
  assert.deepEqual(
    rows.map((row) => row.ratio),
    [1, 1, 1, 1, 1],
  );
  assert.equal(rows[3].hosts?.[0].exhausted, true);
  assert.equal(rows[0].usedText, "$1.25");
  assert.equal(rows[0].limitText, "$0.50");
});

/* ---------- unknown cost note ---------- */

test("unknownCostNote says how many calls had no price, singular for one, null otherwise", () => {
  assert.equal(unknownCostNote(autonomy({ usage: { cost_unknown_calls: 3 } })), "3 calls had no price and are not included.");
  assert.equal(unknownCostNote(autonomy({ usage: { cost_unknown_calls: 1 } })), "1 call had no price and is not included.");
  assert.equal(unknownCostNote(autonomy({ usage: { cost_unknown_calls: 0 } })), null);
  assert.equal(unknownCostNote(autonomy({ usage: { cost_unknown_calls: null } })), null);
  assert.equal(unknownCostNote(autonomy({ usage: null })), null);
  assert.equal(unknownCostNote(null), null);
});

/* ---------- next attempt ---------- */

test("nextAttemptView: a retry and a continue print their own title, attempt and reason", () => {
  const retry = nextAttemptView(
    autonomy({
      next_attempt: {
        at: "2027-01-01T10:05:00Z",
        attempt: 2,
        max_attempts: 5,
        kind: "retry",
        reason: "  Rate limited by the provider.  ",
      },
    }),
  );
  assert.deepEqual(retry, {
    title: "Retrying",
    at: "2027-01-01T10:05:00Z",
    attemptText: "Attempt 2 of 5",
    reason: "Rate limited by the provider.",
  });
  const cont = nextAttemptView(
    autonomy({
      next_attempt: {
        at: "2027-01-01T10:05:00+02:00",
        attempt: 2,
        max_attempts: null,
        kind: "continue",
        reason: "continues after the pause",
      },
    }),
  );
  assert.deepEqual(cont, {
    title: "Continuing",
    at: "2027-01-01T10:05:00+02:00",
    attemptText: "Attempt 2",
    reason: "continues after the pause",
  });
});

test("nextAttemptView: an unknown kind still shows the line, titled \"Next attempt\"", () => {
  const view = nextAttemptView(
    autonomy({
      next_attempt: { at: "2027-01-01T10:05:00Z", attempt: 1, max_attempts: 3, kind: "backoff", reason: "" },
    }),
  );
  assert.deepEqual(view, {
    title: "Next attempt",
    at: "2027-01-01T10:05:00Z",
    attemptText: "Attempt 1 of 3",
    reason: null,
  });
});

test("nextAttemptView: no next attempt, or a paused, pausing or closed run, is null", () => {
  assert.equal(nextAttemptView(autonomy({ next_attempt: null })), null);
  assert.equal(nextAttemptView(null), null);
  const attempt = { at: "2027-01-01T10:05:00Z", attempt: 1, max_attempts: 3, kind: "retry", reason: "x" };
  for (const state of ["paused", "pausing", "closed"]) {
    assert.equal(nextAttemptView(autonomy({ state, next_attempt: attempt })), null);
  }
  // A live state with the same attempt object keeps the line.
  assert.notEqual(nextAttemptView(autonomy({ state: "waiting", next_attempt: attempt })), null);
});

test("nextAttemptView: a stamp without a zone or invalid is at null and never throws; a bad attempt is null", () => {
  const noZone = nextAttemptView(
    autonomy({ next_attempt: { at: "2027-01-01T10:05:00", attempt: 0, max_attempts: 5, kind: "retry", reason: "r" } }),
  );
  assert.deepEqual(noZone, { title: "Retrying", at: null, attemptText: null, reason: "r" });
  const invalid = nextAttemptView(
    autonomy({ next_attempt: { at: "not a date", attempt: 2, max_attempts: null, kind: "retry", reason: "r" } }),
  );
  assert.deepEqual(invalid, { title: "Retrying", at: null, attemptText: "Attempt 2", reason: "r" });
});

/* ---------- countdown ---------- */

test("countdownText counts in seconds, minutes and hours, and says \"any moment now\" once passed", () => {
  const now = Date.parse("2027-01-01T10:00:00Z");
  assert.equal(countdownText("2027-01-01T10:00:45Z", now), "in 45s");
  assert.equal(countdownText("2027-01-01T10:03:20Z", now), "in 3m 20s");
  assert.equal(countdownText("2027-01-01T11:05:00Z", now), "in 1h 5m");
  assert.equal(countdownText("2027-01-01T09:59:00Z", now), "any moment now");
  assert.equal(countdownText("2027-01-01T10:00:00Z", now), "any moment now");
  assert.equal(countdownText(null, now), null);
  assert.equal(countdownText("not a date", now), null);
});

/* ---------- mode label ---------- */

test("runModeLabel names the three known modes and returns null for null or an unknown one", () => {
  assert.equal(runModeLabel("ask_me"), "Ask me");
  assert.equal(runModeLabel("yolo"), "YOLO");
  assert.equal(runModeLabel("supervised"), "Supervised");
  assert.equal(runModeLabel(null), null);
  assert.equal(runModeLabel(undefined), null);
  assert.equal(runModeLabel("automatic"), null);
});
