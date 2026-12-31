/**
 * Tests for the Dashboard stat cards (`statCardsState.ts`).
 *
 * The rule under test: a figure the server did not send is never shown as a
 * zero. Every source follows its own request, the severity breakdown carries
 * every stored value (so its parts add up to the total), and a failure blanks
 * only the cards that read from the failing source.
 *
 * Expected values come from the contract (the stats summary and the fixed
 * reason lines), never from running the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { severityLines, statCardsView } from "../src/components/dashboard/statCardsState.ts";
import type { StatCardsSources } from "../src/components/dashboard/statCardsState.ts";
import type { StatsSummary } from "../src/api/stats/types.ts";

/* ---------- fixtures (invented data) ---------- */

const SUMMARY: StatsSummary = {
  flow_count: 1234,
  finding_count: 512,
  findings_by_severity: { critical: 10, high: 100, medium: 200, low: 160, info: 42 },
  findings_by_scanner: [
    { scanner: "sqli", count: 200 },
    { scanner: "xss", count: 200 },
    { scanner: "lfi", count: 112 },
  ],
};

const PLUGINS = { enabled: 2, total: 7 };
const SCOPE = { enabled: true, includeRules: 3 };

test("with every request in flight, all four cards say nothing yet", () => {
  const view = statCardsView({ summary: null, plugins: null, scope: null });
  assert.deepEqual(view, {
    traffic: { phase: "loading", value: null, detail: "Loading…" },
    findings: { phase: "loading", value: null, severities: [], detail: "Loading…" },
    scanners: { phase: "loading", value: null, detail: "Loading…" },
    scope: { phase: "loading", value: null, detail: "Loading…" },
  });
});

test("every card shows the server's figures, with the severity split in fixed order", () => {
  const sources: StatCardsSources = {
    summary: { ok: true, value: SUMMARY },
    plugins: { ok: true, value: PLUGINS },
    scope: { ok: true, value: SCOPE },
  };
  assert.deepEqual(statCardsView(sources), {
    traffic: { phase: "ready", value: 1234, detail: "flows captured" },
    findings: {
      phase: "ready",
      value: 512,
      severities: [
        { name: "critical", count: 10, known: true },
        { name: "high", count: 100, known: true },
        { name: "medium", count: 200, known: true },
        { name: "low", count: 160, known: true },
        { name: "info", count: 42, known: true },
      ],
      detail: "",
    },
    scanners: { phase: "ready", value: 2, detail: "active of 7 installed" },
    scope: { phase: "ready", value: 3, detail: "include rules · scope on" },
  });
});

test("a session with no findings shows a real zero, with no invented levels", () => {
  const empty: StatsSummary = {
    flow_count: 0,
    finding_count: 0,
    findings_by_severity: {},
    findings_by_scanner: [],
  };
  const sources: StatCardsSources = {
    summary: { ok: true, value: empty },
    plugins: { ok: true, value: { enabled: 0, total: 0 } },
    scope: { ok: true, value: { enabled: false, includeRules: 0 } },
  };
  assert.deepEqual(statCardsView(sources), {
    traffic: { phase: "ready", value: 0, detail: "flows captured" },
    findings: { phase: "ready", value: 0, severities: [], detail: "no findings yet" },
    scanners: { phase: "ready", value: 0, detail: "active of 0 installed" },
    scope: { phase: "ready", value: 0, detail: "include rules · scope off" },
  });
});

test("levels with no findings are left out, and unknown severities are counted", () => {
  const bySeverity: Record<string, number> = {
    critical: 0,
    high: 2,
    info: 0,
    low: 1,
    none: 3,
    unknown: 2,
  };
  const lines = severityLines(bySeverity);
  assert.deepEqual(
    [lines, lines.reduce((sum, line) => sum + line.count, 0)],
    [
      [
        { name: "high", count: 2, known: true },
        { name: "low", count: 1, known: true },
        { name: "none", count: 3, known: false },
        { name: "unknown", count: 2, known: false },
      ],
      8,
    ],
  );
});

test("a failing summary blanks only the two cards that read it", () => {
  const sources: StatCardsSources = {
    summary: { ok: false, detail: "Request failed (HTTP 503)" },
    plugins: { ok: true, value: PLUGINS },
    scope: { ok: true, value: SCOPE },
  };
  assert.deepEqual(statCardsView(sources), {
    traffic: { phase: "unavailable", value: null, detail: "Request failed (HTTP 503)" },
    findings: {
      phase: "unavailable",
      value: null,
      severities: [],
      detail: "Request failed (HTTP 503)",
    },
    scanners: { phase: "ready", value: 2, detail: "active of 7 installed" },
    scope: { phase: "ready", value: 3, detail: "include rules · scope on" },
  });
});

test("a missing stats endpoint reads as not provided, not as an error", () => {
  const sources: StatCardsSources = {
    summary: { ok: false, detail: "Not provided by this server" },
    plugins: null,
    scope: { ok: false, detail: "No answer from the API" },
  };
  assert.deepEqual(statCardsView(sources), {
    traffic: { phase: "unavailable", value: null, detail: "Not provided by this server" },
    findings: {
      phase: "unavailable",
      value: null,
      severities: [],
      detail: "Not provided by this server",
    },
    scanners: { phase: "loading", value: null, detail: "Loading…" },
    scope: { phase: "unavailable", value: null, detail: "No answer from the API" },
  });
});

test("a catalog that could not be built is unavailable, never zero scanners", () => {
  const sources: StatCardsSources = {
    summary: { ok: true, value: SUMMARY },
    plugins: { ok: false, detail: "Plugin catalog could not be built" },
    scope: null,
  };
  const view = statCardsView(sources);
  assert.deepEqual(
    [view.scanners, view.findings.value, view.traffic.value],
    [
      { phase: "unavailable", value: null, detail: "Plugin catalog could not be built" },
      512,
      1234,
    ],
  );
});
