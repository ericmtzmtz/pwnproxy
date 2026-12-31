/**
 * Pure rules of the light board (contract v1, `docs/api.md` «Light board and
 * task detail»), in `components/agents/summaryPreview.ts`:
 *
 * - a cut preview's visible text never reads as the whole result (it ends in
 *   «…»); a complete summary is shown verbatim;
 * - a preview answer of a row already held COMPLETE never replaces it for the
 *   same result (same `updated_at`, or the same cut prefix when one side has
 *   no stamp) — that is what keeps an open task detail from falling back to
 *   the cut text on a relay or reconnect;
 * - a preview whose result CHANGED (a new stamp, or a different prefix) does
 *   replace the full row, so the panel can ask for the detail again;
 * - `404` is the «task is gone» signal.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  SUMMARY_PREVIEW_CHARS,
  isSummaryPreview,
  isTaskGone,
  previewIsSameResult,
  settleTaskOverPreview,
  settleWholeTask,
  visibleSummary,
} from "../src/components/agents/summaryPreview.ts";
import { applyReadWithLive, LiveMarks } from "../src/components/agents/runRules.ts";
import type { PwnAgentTask } from "../src/api/pwnagent/types.ts";

const PREFIX = "x".repeat(SUMMARY_PREVIEW_CHARS);

function task(over: Partial<PwnAgentTask> = {}): PwnAgentTask {
  return {
    id: "task-1",
    run_id: "run-1",
    title: "Check the login form",
    role: "api-audit",
    role_version: 1,
    host: null,
    question: null,
    hypothesis: null,
    request: null,
    expected: null,
    budget: null,
    status: "done",
    priority: 50,
    parent_id: null,
    created_by: "human",
    created_at: "2026-12-31T00:00:00Z",
    updated_at: "2026-12-31T00:01:00Z",
    closed_at: null,
    summary: PREFIX,
    agent_state: null,
    ...over,
  };
}

/**
 * A cut preview and the whole row it was cut from: their summaries share the
 * same first 300 characters, which is what the server's preview mode does.
 */
const preview = (over: Partial<PwnAgentTask> = {}): PwnAgentTask =>
  task({ summary_truncated: true, ...over });
const complete = (over: Partial<PwnAgentTask> = {}): PwnAgentTask => {
  // A whole summary starts with the same 300 characters its preview carries:
  // when `over` brings another summary, that one is the whole text of it.
  const summary = over.summary !== undefined ? over.summary : `${PREFIX} and the whole rest of the result`;
  return task({ ...over, summary, summary_truncated: undefined });
};

/* ------------------------------------------------------------------------- */
/* 1. A cut text never reads as complete                                     */
/* ------------------------------------------------------------------------- */

test("visibleSummary: a complete summary is shown verbatim", () => {
  assert.equal(visibleSummary(task({ summary: "All good. No findings." })), "All good. No findings.");
});

test("visibleSummary: a cut preview ends in an ellipsis", () => {
  assert.equal(visibleSummary(preview()), `${PREFIX}…`);
});

test("visibleSummary: a preview already ending in an ellipsis is not doubled", () => {
  assert.equal(visibleSummary(preview({ summary: `${PREFIX}…` })), `${PREFIX}…`);
});

test("visibleSummary: trailing blanks before the ellipsis are trimmed", () => {
  assert.equal(visibleSummary(preview({ summary: `${PREFIX}   ` })), `${PREFIX}…`);
});

test("visibleSummary: no summary is null, preview or not", () => {
  assert.equal(visibleSummary(preview({ summary: null })), null);
  assert.equal(visibleSummary(task({ summary: "" })), null);
});

test("isSummaryPreview: only an explicit true is a preview (a missing field is complete)", () => {
  assert.deepEqual(
    [
      isSummaryPreview(preview()),
      isSummaryPreview(complete()),
      isSummaryPreview(task({ summary_truncated: undefined })),
      isSummaryPreview(task({ summary_truncated: false })),
    ],
    [true, false, false, false],
  );
});

/* ------------------------------------------------------------------------- */
/* 2. Settling a read answer over a row already on screen                    */
/* ------------------------------------------------------------------------- */

test("settleTaskOverPreview: an unchanged preview keeps the complete row", () => {
  const kept = complete();
  const answer = preview();
  assert.equal(settleTaskOverPreview(kept, answer), kept);
});

test("settleTaskOverPreview: a preview with a new update stamp replaces the complete row", () => {
  const kept = complete();
  const answer = preview({ updated_at: "2026-12-31T00:09:00Z" });
  assert.equal(settleTaskOverPreview(kept, answer), answer);
});

test("settleTaskOverPreview: without a stamp on one side, the cut prefix decides", () => {
  // Same prefix (the two sides describe the same result): the complete row stays.
  const kept = complete({ updated_at: "" });
  const same = preview({ updated_at: "", summary: PREFIX });
  assert.equal(settleTaskOverPreview(kept, same), kept);
  // A different prefix (a changed result): the preview is the newer truth.
  const changed = preview({ updated_at: "", summary: "y".repeat(SUMMARY_PREVIEW_CHARS) });
  assert.equal(settleTaskOverPreview(kept, changed), changed);
});

test("settleTaskOverPreview: a complete answer always wins (same content keeps the old object)", () => {
  const kept = preview();
  const whole = complete();
  assert.equal(settleTaskOverPreview(kept, whole), whole);
  const held = complete();
  assert.equal(settleTaskOverPreview(held, complete()), held);
});

test("settleTaskOverPreview: a newer preview replaces an older preview", () => {
  const old = preview({ updated_at: "2026-12-31T00:01:00Z" });
  const newer = preview({ updated_at: "2026-12-31T00:05:00Z" });
  assert.equal(settleTaskOverPreview(old, newer), newer);
});

test("settleTaskOverPreview: a preview of a changed result replaces the complete row even without a stamp", () => {
  // The whole text and the preview share the first 300 characters; the
  // preview's own summary IS the cut prefix. A different prefix is a changed
  // result and the preview wins.
  const kept = complete({ updated_at: "" });
  const same = preview({ updated_at: "", summary: PREFIX });
  assert.equal(settleTaskOverPreview(kept, same), kept);
  const changed = preview({ updated_at: "", summary: "z".repeat(300) });
  assert.equal(settleTaskOverPreview(kept, changed), changed);
});

test("settleTaskOverPreview: an unchanged preview keeps the arriving row's other fields and only the whole text survives", () => {
  // `updated_at` did not move (same result) yet the arriving row carries
  // fields derived from other tables: `report_id` comes from a different
  // table, and the server can add `review`/`proposal`/`waiting` from related
  // rows. Those must not be lost when the open row is kept: the settled row
  // is the ARRIVING row with the previous WHOLE summary and
  // `summary_truncated: false` — never the previous row's stale fields.
  const kept: PwnAgentTask = {
    ...complete({ report_id: null }),
  };
  const answer: PwnAgentTask = {
    ...preview({ report_id: 7 }),
    // Fields the server may derive from other tasks (not on the TS type yet).
    ...({ review: { verdict: "dup" }, proposal: { state: "open" }, waiting: 2 } as object),
  };
  const settled: PwnAgentTask = settleTaskOverPreview(kept, answer);
  assert.deepEqual(settled, {
    ...answer,
    summary: kept.summary,
    summary_truncated: false,
  });
  assert.equal(settled.report_id, 7);
  assert.deepEqual((settled as unknown as { review?: unknown }).review, { verdict: "dup" });
});

test("settleTaskOverPreview: the same complete row without summary_truncated vs false keeps the old object", () => {
  // A complete row whose flag is absent and one whose flag is `false`
  // describe the same thing: that difference alone is NOT a change and must
  // keep the previous object (no re-render, no churn on every relay).
  const kept = complete();
  const answer: PwnAgentTask = {
    ...preview({ summary: kept.summary ?? undefined }),
    summary_truncated: false,
  };
  assert.deepEqual(answer, { ...kept, summary_truncated: false });
  assert.equal(settleTaskOverPreview(kept, answer), kept);
  // And the reverse: a row carrying `false` against an identical row without it.
  const withFalse: PwnAgentTask = { ...kept, summary_truncated: false };
  assert.equal(settleTaskOverPreview(withFalse, kept), withFalse);
});

test("previewIsSameResult: true only for a preview of the same result", () => {
  const kept = complete({ updated_at: "" });
  assert.deepEqual(
    [
      // Same stamp, same prefix: same result.
      previewIsSameResult(complete(), preview()),
      // No stamp: the cut prefix decides (the preview's summary is the cut).
      previewIsSameResult(kept, preview({ updated_at: "", summary: PREFIX })),
      previewIsSameResult(kept, preview({ updated_at: "", summary: "y".repeat(300) })),
      // A new stamp: changed result.
      previewIsSameResult(complete(), preview({ updated_at: "2026-12-31T00:20:00Z" })),
    ],
    [true, true, false, false],
  );
});

test("settleWholeTask: the newer update stamp wins and identical content keeps the row", () => {
  const held = complete({ updated_at: "2026-12-31T00:05:00Z", summary: "LIVE WHOLE" });
  const olderRead = complete({ updated_at: "2026-12-31T00:01:00Z", summary: "OLD READ" });
  const newerRead = complete({ updated_at: "2026-12-31T00:09:00Z", summary: "NEW READ" });
  // A late whole read older than a live notice never replaces the notice.
  assert.equal(settleWholeTask(held, olderRead), held);
  // A newer whole read replaces the row.
  assert.equal(settleWholeTask(held, newerRead), newerRead);
  // Same content: the previous object is kept (no re-render).
  assert.equal(settleWholeTask(held, complete({ updated_at: "2026-12-31T00:05:00Z", summary: "LIVE WHOLE" })), held);
  // No stamp on one side: the whole read is taken (it is a complete row).
  const noStamp = complete({ updated_at: "" });
  assert.equal(settleWholeTask(held, noStamp), noStamp);
  assert.equal(settleWholeTask(noStamp, held), held);
});

/* ------------------------------------------------------------------------- */
/* 3. The board read settles its rows through the same rule (applyReadWithLive) */
/* ------------------------------------------------------------------------- */

test("applyReadWithLive: a relay preview does not pull a complete row back to the cut text", () => {
  const held = complete();
  const answer = preview();
  // No live mark: a plain 30 s relay.
  const next = applyReadWithLive([held], [answer], new LiveMarks<PwnAgentTask>(), (t) => t.id, settleTaskOverPreview);
  // Nothing differs but the flag (absent vs `false`, the same complete row):
  // the previous object stays (no re-render), whole text intact.
  assert.equal(next[0], held);
  assert.equal(next[0]?.summary, held.summary);
  assert.notEqual(next[0]?.summary_truncated, true, "the row is never cut");
});

test("applyReadWithLive: a preview read with a live-marked row and no settle keeps the plain rule", () => {
  // The board's `settleTaskOverPreview` is what protects the complete row;
  // this pins that the plain helper (turns, any other list) is unchanged.
  const held = complete();
  const answer = preview();
  const marks = new LiveMarks<PwnAgentTask>();
  marks.mark(answer.id, answer);
  const next = applyReadWithLive([held], [answer], marks, (t) => t.id);
  assert.equal(next[0], answer);
});

test("applyReadWithLive: a live notice merged during a preview read wins and stays complete", () => {
  const held = complete();
  const marks = new LiveMarks<PwnAgentTask>();
  const liveNotice = complete({ updated_at: "2026-12-31T00:02:00Z", summary: `${PREFIX} (live notice)` });
  marks.mark(liveNotice.id, liveNotice);
  const next = applyReadWithLive([held], [preview()], marks, (t) => t.id, settleTaskOverPreview);
  assert.equal(next[0], liveNotice);
});

test("applyReadWithLive: a live notice marked with a preview of a new result is replaced by it", () => {
  const held = complete();
  const marks = new LiveMarks<PwnAgentTask>();
  const liveNotice = preview({ updated_at: "2026-12-31T00:03:00Z" });
  marks.mark(liveNotice.id, liveNotice);
  const next = applyReadWithLive([held], [preview()], marks, (t) => t.id, settleTaskOverPreview);
  assert.equal(next[0], liveNotice);
});

test("applyReadWithLive: without settle, the plain behaviour is unchanged", () => {
  const held = complete();
  const answer = preview();
  const next = applyReadWithLive([held], [answer], new LiveMarks<PwnAgentTask>(), (t) => t.id);
  assert.equal(next[0], answer);
});

/* ------------------------------------------------------------------------- */
/* 4. `404` is the «task is gone» signal                                     */
/* ------------------------------------------------------------------------- */

test("isTaskGone: true only for a status of 404", () => {
  assert.deepEqual(
    [
      isTaskGone({ status: 404 }),
      isTaskGone({ status: 500 }),
      isTaskGone(new Error("Task not found")),
      isTaskGone(null),
      isTaskGone(undefined),
      isTaskGone("404"),
    ],
    [true, false, false, false, false, false],
  );
});
