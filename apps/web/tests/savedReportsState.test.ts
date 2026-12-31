/**
 * Pure rules of the saved-reports section (`components/reports/savedReportsState.ts`).
 *
 * Expected values come from the contract in `docs/api.md` ("Saved reports", v1)
 * and the task brief: `?report=<id>` and `?run_id=` in the URL, the label
 * verbatim, the truncation sentence, the "View latest" rule and the 409/404
 * copy. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  EMPTY_REPORTS_COPY,
  NO_SESSION_COPY,
  SAVED_REPORT_PAGE_SIZE,
  TRUNCATED_NOTICE,
  appendReportsPage,
  buildSavedReportsQuery,
  hasMoreReports,
  isOlderVersion,
  latestVersion,
  latestVersionId,
  missingReportMessage,
  parseSavedReportsQuery,
  rowMatchesOpenReport,
  sourceNotice,
  validationBadge,
  versionLabel,
  versionOptionLabel,
} from "../src/components/reports/savedReportsState.ts";
import type { SavedReportSummary } from "../src/api/pwnagent/reports/types.ts";

function summary(over: Partial<SavedReportSummary> = {}): SavedReportSummary {
  return {
    id: 1,
    version: 1,
    title: "Report",
    run_id: "run-1",
    task_id: "task-1",
    agent: "pentest-report",
    created_at: "2026-12-30T10:00:00Z",
    finding_ids: [],
    source: "tool",
    validation: "unvalidated",
    validation_label: "Not validated",
    may_be_truncated: false,
    ...over,
  };
}

/* ------------------------------------------------------------------------- */
/* Query string                                                              */
/* ------------------------------------------------------------------------- */

test("an empty query opens nothing and filters nothing", () => {
  assert.deepEqual(parseSavedReportsQuery(""), { report: null, runId: null });
  assert.deepEqual(parseSavedReportsQuery("?"), { report: null, runId: null });
});

test("`?report=<id>&run_id=<id>` parses to the report id and the filter", () => {
  assert.deepEqual(parseSavedReportsQuery("?report=12&run_id=abc-123"), {
    report: 12,
    runId: "abc-123",
  });
});

test("a non-numeric or zero report id opens nothing (never guesses)", () => {
  for (const bad of ["?report=abc", "?report=0", "?report=-3", "?report=1.5", "?report=", "?report=1e3"]) {
    assert.deepEqual(parseSavedReportsQuery(bad), { report: null, runId: null }, bad);
  }
});

test("a blank run_id reads as no filter", () => {
  assert.deepEqual(parseSavedReportsQuery("?run_id=&report=3"), { report: 3, runId: null });
});

test("the built query keeps only the keys the section owns", () => {
  assert.equal(buildSavedReportsQuery({ report: 5, runId: null }), "?report=5");
  assert.equal(buildSavedReportsQuery({ report: null, runId: "run-7" }), "?run_id=run-7");
  assert.equal(buildSavedReportsQuery({ report: 5, runId: "run-7" }), "?run_id=run-7&report=5");
  assert.equal(buildSavedReportsQuery({ report: null, runId: null }), "");
});

test("query round-trip keeps the same report and run", () => {
  const query = parseSavedReportsQuery(buildSavedReportsQuery({ report: 42, runId: "abc" }));
  assert.deepEqual(query, { report: 42, runId: "abc" });
});

/* ------------------------------------------------------------------------- */
/* Validation badge                                                          */
/* ------------------------------------------------------------------------- */

test("the label is always the server's own words, never re-spelled", () => {
  for (const [validation, label] of [
    ["confirmed", "Confirmed"],
    ["rejected", "Rejected"],
    ["unvalidated", "Not validated"],
  ] as const) {
    assert.equal(validationBadge(validation, label).label, label);
  }
});

test("rejected looks like a settled verdict, not a system failure", () => {
  const badge = validationBadge("rejected", "Rejected");
  // Grey, not red: a rejected finding is a decision the person took.
  assert.ok(badge.className.includes("neutral"), badge.className);
  assert.ok(!badge.className.includes("danger") && !badge.className.includes("red"), badge.className);
  assert.ok(badge.glyph.length > 0);
});

test("unvalidated never looks confirmed, and confirmed never looks red", () => {
  const confirmed = validationBadge("confirmed", "Confirmed");
  const unvalidated = validationBadge("unvalidated", "Not validated");
  assert.ok(confirmed.className.includes("success"), confirmed.className);
  assert.ok(unvalidated.className.includes("warning"), unvalidated.className);
  assert.notEqual(confirmed.className, unvalidated.className);
  // State is never colour alone: each badge has its own glyph too.
  assert.notEqual(confirmed.glyph, unvalidated.glyph);
});

test("an unknown validation keeps the server label in neutral grey", () => {
  const badge = validationBadge("weird", "Whatever");
  assert.equal(badge.label, "Whatever");
  assert.ok(badge.className.includes("neutral"));
});

/* ------------------------------------------------------------------------- */
/* Versions                                                                  */
/* ------------------------------------------------------------------------- */

test("latestVersion is the largest version number, whatever the order", () => {
  assert.equal(
    latestVersion([
      { id: 2, version: 2, created_at: "b" },
      { id: 1, version: 1, created_at: "a" },
      { id: 3, version: 3, created_at: "c" },
    ]),
    3,
  );
  assert.equal(latestVersion([]), null);
});

test("a report older than the latest version offers View latest", () => {
  const older = {
    version: 1,
    versions: [
      { id: 1, version: 1, created_at: "a" },
      { id: 2, version: 2, created_at: "b" },
    ],
  };
  assert.equal(isOlderVersion(older), true);
});

test("the latest version and a single-version report show no notice", () => {
  assert.equal(
    isOlderVersion({
      version: 2,
      versions: [
        { id: 1, version: 1, created_at: "a" },
        { id: 2, version: 2, created_at: "b" },
      ],
    }),
    false,
  );
  assert.equal(isOlderVersion({ version: 1, versions: [{ id: 1, version: 1, created_at: "a" }] }), false);
  assert.equal(isOlderVersion({ version: 1, versions: [] }), false);
});

test("latestVersionId points at the newest version's row", () => {
  assert.equal(
    latestVersionId([
      { id: 7, version: 1, created_at: "a" },
      { id: 9, version: 3, created_at: "c" },
      { id: 8, version: 2, created_at: "b" },
    ]),
    9,
  );
  assert.equal(latestVersionId([]), null);
});

test("a row matches the open report directly, or through its version series", () => {
  const detail = {
    versions: [
      { id: 7, version: 1, created_at: "a" },
      { id: 9, version: 2, created_at: "b" },
    ],
  };
  // The row of the newest version is marked when an older version is open.
  assert.equal(rowMatchesOpenReport(9, 7, detail), true);
  // A row of another series is never marked.
  assert.equal(rowMatchesOpenReport(42, 7, detail), false);
  // Before the detail arrives, only the exact id matches.
  assert.equal(rowMatchesOpenReport(9, 7, null), false);
  assert.equal(rowMatchesOpenReport(7, 7, null), true);
  // Nothing open: nothing marked.
  assert.equal(rowMatchesOpenReport(7, null, detail), false);
});

/* ------------------------------------------------------------------------- */
/* List paging                                                               */
/* ------------------------------------------------------------------------- */

test("hasMoreReports is true only while fewer rows are loaded than the total", () => {
  assert.equal(hasMoreReports(50, 120), true);
  assert.equal(hasMoreReports(50, 50), false);
  assert.equal(hasMoreReports(0, 0), false);
});

test("the first page asks for the server's usual page size", () => {
  assert.equal(SAVED_REPORT_PAGE_SIZE, 50);
});

test("appending a page skips ids already listed and keeps server order", () => {
  const first = [summary({ id: 3 }), summary({ id: 2 })];
  const second = [summary({ id: 2 }), summary({ id: 1 })];
  assert.deepEqual(
    appendReportsPage(first, second).map((item) => item.id),
    [3, 2, 1],
  );
});

/* ------------------------------------------------------------------------- */
/* Copy                                                                      */
/* ------------------------------------------------------------------------- */

test("the truncation notice is the exact contract sentence", () => {
  assert.equal(TRUNCATED_NOTICE, "This report may be incomplete.");
});

test("a task_summary source says so in words; a tool report needs no note", () => {
  assert.equal(sourceNotice("task_summary"), "Recovered from the task summary");
  assert.equal(sourceNotice("tool"), null);
  assert.equal(sourceNotice("anything-else"), null);
});

test("the empty state explains how a report appears", () => {
  assert.ok(EMPTY_REPORTS_COPY.title.length > 0);
  assert.ok(EMPTY_REPORTS_COPY.detail.includes("save_report"));
  assert.ok(EMPTY_REPORTS_COPY.filteredDetail.includes("filter"));
});

test("the no-session state names the missing session and points at the sidebar", () => {
  assert.equal(NO_SESSION_COPY.title, "No active session");
  assert.ok(NO_SESSION_COPY.detail.includes("session"));
  assert.ok(NO_SESSION_COPY.detail.toLowerCase().includes("sidebar"));
});

test("a missing report says it is not in this session, naming the id", () => {
  const message = missingReportMessage(17);
  assert.ok(message.includes("17"));
  assert.ok(message.includes("not in this session"));
});

test("version labels read as 'Version N' and 'vN · date'", () => {
  assert.equal(versionLabel(3), "Version 3");
  assert.equal(
    versionOptionLabel({ id: 9, version: 2, created_at: "2026-12-30T10:00:00Z" }, "30 dic, 10:00:00"),
    "v2 · 30 dic, 10:00:00",
  );
});
