/**
 * Tests for the run's read-model rules (`runRules.ts`).
 *
 * Rules:
 * 1. A row merged live while a read of its source is in flight is NEWER than
 *    that read's answer, so it wins when the answer lands; a row created live
 *    is kept even when the answer does not carry it; a row the read drops that
 *    never arrived live during the read is a real deletion.
 * 2. An error only clears when every source that failed has been read again
 *    successfully; a good cheap read never hides a failed board.
 *
 * Expected values come from those rules, never from the implementation.
 * Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  LiveMarks,
  applyReadWithLive,
  failedAfterAttempt,
  hasFailedSources,
  noFailedSources,
  type FailedSources,
} from "../src/components/agents/runRules.ts";
import {
  CHEAP_WANT,
  FULL_WANT,
  wantCovers,
  type LoadWant,
} from "../src/components/agents/workspaceLoad.ts";
import { reconcileList } from "../src/components/agents/pwnagentState.ts";

interface Task {
  id: string;
  status: string;
  updated_at: string;
}

const idOf = (t: Task): string => t.id;

const task = (id: string, status: string, updated = "2026-12-31T09:00:00+00:00"): Task => ({
  id,
  status,
  updated_at: updated,
});

test("a fresh mark set has nothing to override", () => {
  const marks = new LiveMarks<Task>();
  assert.equal(marks.size, 0);
  marks.mark("t-001", task("t-001", "done"));
  assert.equal(marks.size, 1);
  marks.clear();
  assert.equal(marks.size, 0);
});

test("a task merged live during a board read wins over the read's older answer", () => {
  const a = task("t-001", "proposed");
  const b = task("t-002", "proposed");
  // The board read started before the notice; its answer still has t-001 proposed.
  const marks = new LiveMarks<Task>();
  const live = task("t-001", "done", "09:01");
  marks.mark("t-001", live);
  const answer = [task("t-001", "proposed"), task("t-002", "proposed")];
  const next = applyReadWithLive([a, b], answer, marks, idOf);
  assert.deepEqual(
    next.map((t) => `${t.id}:${t.status}:${t.updated_at}`),
    ["t-001:done:09:01", "t-002:proposed:2026-12-31T09:00:00+00:00"],
  );
  // The untouched row keeps its object; the live row is the object that was marked.
  assert.equal(next[0], live);
  assert.equal(next[1], b);
});

test("a task created live while the read was in flight is kept when the answer does not carry it", () => {
  const a = task("t-001", "proposed");
  const created = task("t-new", "proposed", "09:02");
  const marks = new LiveMarks<Task>();
  marks.mark("t-new", created);
  const answer = [task("t-001", "proposed")];
  const next = applyReadWithLive([a], answer, marks, idOf);
  assert.deepEqual(next.map((t) => t.id), ["t-001", "t-new"]);
  assert.equal(next[0], a);
  assert.equal(next[1], created);
});

test("a task the answer drops that did NOT arrive live during the read is deleted", () => {
  const a = task("t-001", "proposed");
  const b = task("t-002", "proposed");
  const marks = new LiveMarks<Task>();
  marks.mark("t-001", task("t-001", "done", "09:03"));
  // The answer no longer carries t-002 and it was never seen live: real deletion.
  const next = applyReadWithLive([a, b], [task("t-001", "proposed")], marks, idOf);
  assert.deepEqual(next.map((t) => t.id), ["t-001"]);
  assert.equal(next[0]?.status, "done");
});

test("with no live marks the answer is applied as-is, deletions and order included", () => {
  const a = task("t-001", "proposed");
  const b = task("t-002", "proposed");
  const answer = [task("t-002", "done", "09:05")];
  const next = applyReadWithLive([a, b], answer, new LiveMarks<Task>(), idOf);
  assert.deepEqual(next, [task("t-002", "done", "09:05")]);
});

test("the last live notice of an id wins over an earlier live notice", () => {
  const marks = new LiveMarks<Task>();
  marks.mark("t-001", task("t-001", "in_progress", "09:01"));
  const latest = task("t-001", "done", "09:02");
  marks.mark("t-001", latest);
  const next = applyReadWithLive([], [task("t-001", "proposed")], marks, idOf);
  assert.equal(next.length, 1);
  assert.equal(next[0], latest);
});

test("kept live-only rows come out in id order alongside the answer's rows", () => {
  const marks = new LiveMarks<Task>();
  marks.mark("t-050", task("t-050", "proposed"));
  marks.mark("t-005", task("t-005", "proposed"));
  const next = applyReadWithLive([], [task("t-010", "proposed")], marks, idOf);
  assert.deepEqual(next.map((t) => t.id), ["t-005", "t-010", "t-050"]);
});

test("numeric ids (turns) match and sort by number, not by text", () => {
  const marks = new LiveMarks<{ id: number; state: string }>();
  marks.mark(9, { id: 9, state: "running" });
  marks.mark(10, { id: 10, state: "done" });
  const next = applyReadWithLive(
    [{ id: 2, state: "done" }],
    [
      { id: 2, state: "done" },
      { id: 9, state: "queued" },
    ],
    marks,
    (t) => t.id,
  );
  assert.deepEqual(next, [
    { id: 2, state: "done" },
    { id: 9, state: "running" },
    { id: 10, state: "done" },
  ]);
});

test("an unchanged answer keeps the old array and the old row objects", () => {
  const a = task("t-001", "proposed");
  const b = task("t-002", "done");
  const before = [a, b];
  const next = reconcileList(before, [task("t-001", "proposed"), task("t-002", "done")], idOf);
  assert.equal(next, before);
  assert.equal(next[0], a);
  assert.equal(next[1], b);
  // And through applyReadWithLive with marks that change nothing either.
  const marks = new LiveMarks<Task>();
  marks.mark("t-002", task("t-002", "done"));
  const next2 = applyReadWithLive(before, [task("t-001", "proposed"), task("t-002", "done")], marks, idOf);
  assert.equal(next2, before);
});

test("a changed row replaces only itself; the rest keep their objects", () => {
  const a = task("t-001", "proposed");
  const b = task("t-002", "proposed");
  const before = [a, b];
  const changed = task("t-002", "done", "09:07");
  const next = reconcileList(before, [task("t-001", "proposed"), changed], idOf);
  assert.notEqual(next, before);
  assert.equal(next[0], a);
  assert.equal(next[1], changed);
});

/* ------------------------------------------------------------------------- */
/* Failed sources                                                            */
/* ------------------------------------------------------------------------- */

const failed = (over: Partial<FailedSources> = {}): FailedSources => ({
  ...noFailedSources(),
  ...over,
});

test("a failed board stays failed after a successful cheap state read", () => {
  // The full read failed on board but brought state back.
  const afterFull = failedAfterAttempt(noFailedSources(), FULL_WANT, {
    ok: failed({ state: true, approvals: true, turns: true }),
    failed: failed({ board: true }),
  });
  assert.deepEqual(afterFull, failed({ board: true }));
  assert.equal(hasFailedSources(afterFull), true);
  // Then a cheap state notice reads state fine: the board failure must stay.
  const afterCheap = failedAfterAttempt(afterFull, CHEAP_WANT, {
    ok: failed({ state: true }),
    failed: noFailedSources(),
  });
  assert.deepEqual(afterCheap, failed({ board: true }));
  assert.equal(hasFailedSources(afterCheap), true);
});

test("the error clears only when every failed source is read again successfully", () => {
  let failedSet = failedAfterAttempt(noFailedSources(), FULL_WANT, {
    ok: failed({ state: true, approvals: true }),
    failed: failed({ board: true, turns: true }),
  });
  failedSet = failedAfterAttempt(failedSet, CHEAP_WANT, {
    ok: failed({ state: true }),
    failed: noFailedSources(),
  });
  assert.deepEqual(failedSet, failed({ board: true, turns: true }));
  // A full read that fixes board but still fails turns leaves turns marked.
  failedSet = failedAfterAttempt(failedSet, FULL_WANT, {
    ok: failed({ state: true, approvals: true, board: true }),
    failed: failed({ turns: true }),
  });
  assert.deepEqual(failedSet, failed({ turns: true }));
  // A full read that fixes everything clears it.
  failedSet = failedAfterAttempt(failedSet, FULL_WANT, {
    ok: failed({ state: true, approvals: true, board: true, turns: true }),
    failed: noFailedSources(),
  });
  assert.deepEqual(failedSet, noFailedSources());
  assert.equal(hasFailedSources(failedSet), false);
});

test("a source the want did not ask for keeps its mark", () => {
  const before = failed({ approvals: true });
  const next = failedAfterAttempt(before, CHEAP_WANT, {
    ok: failed({ state: true }),
    failed: noFailedSources(),
  });
  assert.deepEqual(next, failed({ approvals: true }));
});

test("a fresh failure is recorded even when nothing failed before, and only for asked sources", () => {
  const next = failedAfterAttempt(noFailedSources(), FULL_WANT, {
    ok: failed({ state: true }),
    failed: failed({ approvals: true, board: true, turns: true }),
  });
  assert.deepEqual(next, failed({ approvals: true, board: true, turns: true }));
});

/* ------------------------------------------------------------------------- */
/* wantCovers lives in workspaceLoad (single copy, not duplicated in the hook) */
/* ------------------------------------------------------------------------- */

test("wantCovers: a full read covers every want and a cheap read covers only itself", () => {
  const approves: LoadWant = { ...CHEAP_WANT, approvals: true };
  assert.equal(wantCovers(FULL_WANT, approves), true);
  assert.equal(wantCovers(CHEAP_WANT, approves), false);
  assert.equal(wantCovers(CHEAP_WANT, CHEAP_WANT), true);
  assert.equal(wantCovers(approves, FULL_WANT), false);
});
