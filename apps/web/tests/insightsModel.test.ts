/**
 * Pure logic of the Coverage tab (`components/agents/insightsModel.ts`).
 *
 * The contract is `docs/api.md` ("Run coverage" and "Metrics per role"). These
 * tests pin the wording the panel shows: never "safe" nor "complete", a `null`
 * or absent value is "No data" and never `0`, the server's own numbers are
 * used verbatim, and the "Showing X of Y" note only appears when the server
 * counted more gaps than it sent.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  NO_DATA,
  NO_RATIO,
  coverageHeadline,
  costText,
  costUnknownNote,
  costUnknownNoteTitle,
  refutedCellText,
  gapRows,
  gapsShowingNote,
  proposalCells,
  refutedPercentText,
  reviewCells,
  sortedRoles,
  taskCells,
  visibleTaskCells,
  visibleTaskColumns,
} from "../src/components/agents/insightsModel.ts";
import type {
  RoleMetrics,
  RunCoverage,
  RunMetrics,
} from "../src/api/pwnagent/insights/types.ts";

const coverage: RunCoverage = {
  run_id: "r-1",
  available: true,
  reason: null,
  hosts: { covered: 3, total: 5, percent: 60.0 },
  gaps: [
    { host: "api.shop.test", reason: "No finished task" },
    { host: "www.shop.test", reason: "No finished task" },
  ],
  gaps_total: 2,
};

test("coverageHeadline uses the server's numbers and never says safe or complete", () => {
  assert.equal(coverageHeadline(coverage), "Hosts with finished work: 3 of 5 (60%)");
  assert.doesNotMatch(coverageHeadline(coverage), /\bsafe\b|\bcomplete\b/i);
});

test("coverageHeadline keeps a zero percent and a one-decimal percent as sent", () => {
  assert.equal(
    coverageHeadline({ ...coverage, hosts: { covered: 0, total: 4, percent: 0.0 } }),
    "Hosts with finished work: 0 of 4 (0%)",
  );
  assert.equal(
    coverageHeadline({ ...coverage, hosts: { covered: 1, total: 3, percent: 33.3 } }),
    "Hosts with finished work: 1 of 3 (33.3%)",
  );
});

test("coverageHeadline says No data when a host count or percent is null, never 0", () => {
  assert.equal(coverageHeadline({ ...coverage, hosts: null }), "Hosts with finished work: No data");
  assert.equal(
    coverageHeadline({ ...coverage, hosts: { covered: null, total: 5, percent: null } }),
    "Hosts with finished work: No data of 5 (No data)",
  );
  assert.doesNotMatch(
    coverageHeadline({ ...coverage, hosts: { covered: null, total: null, percent: null } }),
    /\b0\b/,
  );
});

test("coverageHeadline ignores the unavailable reason's absence: available false with hosts null still reads No data", () => {
  const unavailable: RunCoverage = {
    run_id: "r-1",
    available: false,
    reason: "No application map for this session",
    hosts: null,
    gaps: null,
    gaps_total: null,
  };
  assert.equal(coverageHeadline(unavailable), "Hosts with finished work: No data");
});

test("gapsShowingNote is null when every gap is listed or the total is unknown", () => {
  assert.equal(gapsShowingNote(coverage), null);
  assert.equal(gapsShowingNote({ ...coverage, gaps_total: null }), null);
  assert.equal(
    gapsShowingNote({ ...coverage, gaps: coverage.gaps!.slice(0, 1), gaps_total: 2 }),
    "Showing 1 of 2",
  );
  assert.equal(gapsShowingNote({ ...coverage, gaps: [], gaps_total: 0 }), null);
});

test("gapRows keeps the server's host and reason verbatim, empty list when gaps is null", () => {
  assert.deepEqual(gapRows(coverage), [
    { host: "api.shop.test", reason: "No finished task" },
    { host: "www.shop.test", reason: "No finished task" },
  ]);
  assert.deepEqual(gapRows({ ...coverage, gaps: null, gaps_total: null }), []);
  assert.deepEqual(gapRows({ ...coverage, gaps: [] }), []);
});

test("taskCells marks a real zero as zero and a missing counter as No data, never 0", () => {
  const cells = taskCells({
    total: 6,
    open: 1,
    candidate: 2,
    clean: 1,
    partial: 1,
    blocked: 0,
    discarded: 1,
    unknown: 0,
  });
  assert.deepEqual(
    cells.map((cell) => cell.text),
    ["6", "1", "2", "1", "1", "0", "1", "0"],
  );
  assert.deepEqual(
    cells.map((cell) => cell.zero),
    [false, false, false, false, false, true, false, true],
  );
  assert.ok(cells.every((cell) => cell.missing === false));

  const missing = taskCells(null);
  assert.ok(missing.every((cell) => cell.text === NO_DATA && cell.missing === true && cell.zero === false));
});

test("proposalCells paints the five counters, zeros muted, never invents one", () => {
  const cells = proposalCells({ proposed: 4, approved: 2, discarded: 1, pending: 1, useful: 1 });
  assert.deepEqual(
    cells.map((cell) => cell.text),
    ["4", "2", "1", "1", "1"],
  );
  const empty = proposalCells({ proposed: 0, approved: 0, discarded: 0, pending: 0, useful: 0 });
  assert.deepEqual(
    empty.map((cell) => cell.text),
    ["0", "0", "0", "0", "0"],
  );
  assert.ok(empty.every((cell) => cell.zero === true));
  const absent = proposalCells(null);
  assert.ok(absent.every((cell) => cell.text === NO_DATA && cell.missing));
});

test("costText shows the USD figure, and No data for a null cost, never $0.00", () => {
  assert.equal(costText(0.42), "$0.42");
  assert.equal(costText(0), "$0.00");
  assert.equal(costText(null), NO_DATA);
  assert.equal(costText(undefined), NO_DATA);
});

test("costText shows a positive sub-half-cent cost as <$0.01, never $0.00", () => {
  assert.equal(costText(0.0049), "<$0.01");
  assert.equal(costText(0.001), "<$0.01");
  assert.equal(costText(0.005), "$0.01");
  assert.equal(costText(0.0051), "$0.01");
  assert.notEqual(costText(0.004), "$0.00");
});

test("costUnknownNote appears only when the server counted uncosted calls, short form for the table", () => {
  assert.equal(costUnknownNote(3), "+3 unpriced");
  assert.equal(costUnknownNote(0), null);
  assert.equal(costUnknownNote(1), "+1 unpriced");
  assert.equal(costUnknownNote(2), "+2 unpriced");
  assert.equal(costUnknownNote(null), null);
  assert.equal(costUnknownNote(undefined), null);
  assert.equal(costUnknownNote(-1), null);
});

test("costUnknownNoteTitle carries the full sentence for title and screen readers, one call reads call", () => {
  assert.equal(costUnknownNoteTitle(3), "+3 calls without a price");
  assert.equal(costUnknownNoteTitle(1), "+1 call without a price");
  assert.equal(costUnknownNoteTitle(0), null);
  assert.equal(costUnknownNoteTitle(null), null);
  assert.equal(costUnknownNoteTitle(undefined), null);
  // The short note never replaces the full sentence: both exist together.
  assert.notEqual(costUnknownNote(2), costUnknownNoteTitle(2));
});

test("refutedPercentText is an em dash when refuted_percent is null, never 0%", () => {
  assert.equal(refutedPercentText(50.0), "50%");
  assert.equal(refutedPercentText(0), "0%");
  assert.equal(refutedPercentText(null), NO_RATIO);
  assert.equal(refutedPercentText(undefined), NO_RATIO);
  assert.notEqual(refutedPercentText(null), "0%");
});

test("refutedCellText reads count and the server's own percent, never computes one", () => {
  assert.equal(refutedCellText(1, 100.0), "1 (100%)");
  assert.equal(refutedCellText(0, 0.0), "0 (0%)");
  // No server percent: just the count, never a placeholder and never a derived ratio.
  assert.equal(refutedCellText(2, null), "2");
  assert.equal(refutedCellText(0, null), "0");
  assert.equal(refutedCellText(1, undefined), "1");
  // Missing count is "No data", never 0.
  assert.equal(refutedCellText(null, null), "No data");
  assert.equal(refutedCellText(undefined, 50.0), "No data (50%)");
  assert.notEqual(refutedCellText(2, null), "2 (0%)");
});

test("reviewCells pairs reviewed, refuted and the ratio, No data for missing counts", () => {
  const full = reviewCells({ reviewed: 2, refuted: 1, refuted_percent: 50.0 });
  assert.deepEqual(
    {
      reviewed: full.reviewed.text,
      refuted: full.refuted.text,
      refutedWithPercent: full.refutedWithPercent,
    },
    { reviewed: "2", refuted: "1", refutedWithPercent: "1 (50%)" },
  );
  const empty = reviewCells({ reviewed: 0, refuted: 0, refuted_percent: null });
  assert.deepEqual(
    {
      reviewed: empty.reviewed.text,
      refuted: empty.refuted.text,
      refutedWithPercent: empty.refutedWithPercent,
    },
    { reviewed: "0", refuted: "0", refutedWithPercent: "0" },
  );
  assert.equal(empty.reviewed.zero, true);
  assert.equal(empty.refuted.zero, true);
  const missing = reviewCells(null);
  assert.equal(missing.reviewed.text, NO_DATA);
  assert.equal(missing.refuted.text, NO_DATA);
  assert.equal(missing.refutedWithPercent, NO_DATA);
});

test("sortedRoles orders by the display name the catalog gives, then by key", () => {
  const names: Record<string, string> = { "api-audit": "API audit", "web-vulns": "Web tester" };
  const role = (key: string): RoleMetrics => ({
    role: key,
    tasks: { total: 0, open: 0, candidate: 0, clean: 0, partial: 0, blocked: 0, discarded: 0, unknown: 0 },
    cost: null,
    cost_unknown_calls: null,
    reviewed: 0,
    refuted: 0,
    refuted_percent: null,
    proposals: { proposed: 0, approved: 0, discarded: 0, pending: 0, useful: 0 },
  });
  const metrics: RunMetrics = {
    run_id: "r-1",
    roles: [role("web-vulns"), role("orchestrator"), role("api-audit")],
  };
  const sorted = sortedRoles(metrics, (key) => names[key] ?? key);
  assert.deepEqual(
    sorted.map((row) => row.role),
    ["api-audit", "orchestrator", "web-vulns"],
  );
  // The input list is never mutated.
  assert.deepEqual(
    metrics.roles.map((row) => row.role),
    ["web-vulns", "orchestrator", "api-audit"],
  );
});

test("sortedRoles keeps an empty roles list empty: no synthetic row", () => {
  const empty: RunMetrics = { run_id: "r-1", roles: [] };
  assert.deepEqual(sortedRoles(empty, (key) => key), []);
});

const ALL_TASK_KEYS = [
  "total",
  "open",
  "candidate",
  "clean",
  "partial",
  "blocked",
  "discarded",
  "unknown",
] as const;

function roleRow(key: string, unknown: number | null | undefined, withTasks = true): RoleMetrics {
  const base: RoleMetrics = {
    role: key,
    tasks: {
      total: 3,
      open: 1,
      candidate: 1,
      clean: 0,
      partial: 0,
      blocked: 1,
      discarded: 0,
      unknown: unknown as number,
    },
    cost: null,
    cost_unknown_calls: null,
    reviewed: 0,
    refuted: 0,
    refuted_percent: null,
    proposals: { proposed: 0, approved: 0, discarded: 0, pending: 0, useful: 0 },
  };
  return withTasks ? base : { ...base, tasks: null } as unknown as RoleMetrics;
}

test("visibleTaskColumns hides Unknown when every role has unknown 0 or the server sent none", () => {
  const allZero = visibleTaskColumns({ roles: [roleRow("a", 0), roleRow("b", 0)] });
  assert.deepEqual(
    allZero.map((column) => column.key),
    ALL_TASK_KEYS.slice(0, 7),
  );
  // Absent/numberless unknown never counts as "some role has a value".
  const absent = visibleTaskColumns({ roles: [roleRow("a", 0), roleRow("b", null), roleRow("c", undefined)] });
  assert.deepEqual(
    absent.map((column) => column.key),
    ALL_TASK_KEYS.slice(0, 7),
  );
  // A role with no tasks at all does not bring the column in either.
  const noTasks = visibleTaskColumns({ roles: [roleRow("a", 0), roleRow("b", 0, false)] });
  assert.deepEqual(
    noTasks.map((column) => column.key),
    ALL_TASK_KEYS.slice(0, 7),
  );
  // Empty run: never a column nobody asked for.
  assert.deepEqual(
    visibleTaskColumns({ roles: [] }).map((column) => column.key),
    ALL_TASK_KEYS.slice(0, 7),
  );
});

test("visibleTaskColumns keeps Unknown as soon as one role has a non-zero unknown", () => {
  const one = visibleTaskColumns({ roles: [roleRow("a", 0), roleRow("b", 1), roleRow("c", 0)] });
  assert.deepEqual(
    one.map((column) => column.key),
    ALL_TASK_KEYS,
  );
  // Order stays the contract's own and the labels are untouched.
  assert.deepEqual(
    one.map((column) => column.label),
    ["Total", "Open", "Candidate", "Clean", "Partial", "Blocked", "Discarded", "Unknown"],
  );
  const missing = visibleTaskColumns({ roles: [roleRow("a", undefined), roleRow("b", 4)] });
  assert.deepEqual(
    missing.map((column) => column.key),
    ALL_TASK_KEYS,
  );
});

test("visibleTaskCells follows the visible columns: no Unknown cell when the column is hidden", () => {
  const row = roleRow("a", 0).tasks;
  const hidden = visibleTaskColumns({ roles: [roleRow("a", 0)] });
  assert.deepEqual(
    visibleTaskCells(row, hidden).map((cell) => cell.text),
    ["3", "1", "1", "0", "0", "1", "0"],
  );
  const shown = visibleTaskColumns({ roles: [roleRow("a", 2)] });
  assert.deepEqual(
    visibleTaskCells(roleRow("a", 2).tasks, shown).map((cell) => cell.text),
    ["3", "1", "1", "0", "0", "1", "0", "2"],
  );
  assert.deepEqual(
    visibleTaskCells(null, hidden).map((cell) => cell.text),
    [NO_DATA, NO_DATA, NO_DATA, NO_DATA, NO_DATA, NO_DATA, NO_DATA],
  );
});
