import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ACCOUNT_WAIT_INSTRUCTION,
  DISCARD_REASON_MAX,
  acceptanceRows,
  criterionRows,
  discardPatchBody,
  discardReasonText,
  proposalView,
  reasonTooLong,
  reviewView,
  taskResultView,
  verdictView,
  waitingView,
} from "../src/components/agents/taskReviewModel.ts";

/**
 * Board contract sections 1, 2 and 3 (openspec/changes/pwnagent-framework-gaps/
 * contracts/board-api.md). Every rule has its negative case: absent, null and
 * malformed read as "no data" — never 0, never a guessed label.
 */

test("criteria are joined by id: missing, extra and out-of-order answers", () => {
  const acceptance = [
    { id: "c1", text: "A second account reads the record" },
    { id: "c2", text: "The flow shows the leaked email" },
    { id: "c3", text: "No result yet" },
  ];
  const criteriaResult = [
    // Out of order, plus an answer whose id is not a criterion (dropped).
    { id: "c2", met: "yes", evidence: "flow 1850" },
    { id: "zz", met: "no", evidence: null },
    { id: "c1", met: "no", evidence: "same account in both flows" },
  ];
  assert.deepEqual(criterionRows(acceptance, criteriaResult), [
    {
      id: "c1",
      text: "A second account reads the record",
      outcome: "not_met",
      label: "Not met",
      evidence: "same account in both flows",
    },
    {
      id: "c2",
      text: "The flow shows the leaked email",
      outcome: "met",
      label: "Met",
      evidence: "flow 1850",
    },
    {
      id: "c3",
      text: "No result yet",
      outcome: "unanswered",
      label: "No result",
      evidence: null,
    },
  ]);
});

test("criteria_result null (task not closed) leaves every criterion without result", () => {
  const acceptance = [{ id: "c1", text: "Only one" }];
  assert.deepEqual(criterionRows(acceptance, null), [
    { id: "c1", text: "Only one", outcome: "unanswered", label: "No result", evidence: null },
  ]);
  assert.deepEqual(criterionRows(acceptance, undefined), [
    { id: "c1", text: "Only one", outcome: "unanswered", label: "No result", evidence: null },
  ]);
});

test("criteria: unknown met value keeps the server's text, neutral; empty evidence is null", () => {
  const rows = criterionRows(
    [
      { id: "c1", text: "Something else" },
      { id: "c2", text: "Blank evidence" },
      { id: "c3", text: "Unknown met" },
    ],
    [
      { id: "c1", met: "probably", evidence: "  " },
      { id: "c2", met: "yes", evidence: "" },
      { id: "c3", met: "unknown", evidence: null },
    ],
  );
  assert.deepEqual(rows, [
    { id: "c1", text: "Something else", outcome: "unrecognized", label: "probably", evidence: null },
    { id: "c2", text: "Blank evidence", outcome: "met", label: "Met", evidence: null },
    { id: "c3", text: "Unknown met", outcome: "unknown", label: "Unknown", evidence: null },
  ]);
});

test("acceptance rows drop malformed items and duplicate ids", () => {
  assert.deepEqual(
    acceptanceRows([
      { id: "c1", text: "ok" },
      { id: "c1", text: "duplicate id" },
      { id: "c2" },
      { text: "no id" },
      { id: "c3", text: "   " },
      null,
      "text",
    ]),
    [{ id: "c1", text: "ok" }],
  );
  assert.deepEqual(criterionRows(null, [{ id: "c1", met: "yes" }]), []);
  assert.deepEqual(criterionRows(undefined, undefined), []);
});

test("result in words; unknown keeps the server's text and an absent result is null", () => {
  assert.deepEqual(taskResultView("candidate"), { id: "candidate", label: "Candidate", unknown: false });
  assert.deepEqual(taskResultView("clean"), { id: "clean", label: "Clean", unknown: false });
  assert.deepEqual(taskResultView("partial"), { id: "partial", label: "Partial", unknown: false });
  assert.deepEqual(taskResultView("blocked"), { id: "blocked", label: "Blocked", unknown: false });
  assert.deepEqual(taskResultView("hacked"), { id: "unknown", label: "hacked", unknown: true });
  assert.equal(taskResultView(null), null);
  assert.equal(taskResultView(undefined), null);
  assert.equal(taskResultView(""), null);
  assert.equal(taskResultView("   "), null);
  assert.equal(taskResultView(7), null);
});

test("verdicts in words; an unknown verdict is neutral and absent is null", () => {
  assert.deepEqual(verdictView("upheld"), { id: "upheld", label: "Upheld", unknown: false });
  assert.deepEqual(verdictView("refuted"), { id: "refuted", label: "Refuted", unknown: false });
  assert.deepEqual(verdictView("inconclusive"), { id: "inconclusive", label: "Inconclusive", unknown: false });
  assert.deepEqual(verdictView("maybe"), { id: "unknown", label: "maybe", unknown: true });
  assert.equal(verdictView(null), null);
  assert.equal(verdictView(undefined), null);
  assert.equal(verdictView(""), null);
  assert.equal(verdictView({}), null);
});

test("review object: verdict, reasons and status; null when absent or all-empty", () => {
  assert.deepEqual(
    reviewView({
      task_id: "t-3",
      status: "done",
      verdict: "refuted",
      reasons: "Same account in both flows",
    }),
    {
      taskId: "t-3",
      status: "done",
      verdict: { id: "refuted", label: "Refuted", unknown: false },
      reasons: "Same account in both flows",
    },
  );
  assert.deepEqual(reviewView({ task_id: "t-3", status: "in_progress", verdict: null, reasons: null }), {
    taskId: "t-3",
    status: "in_progress",
    verdict: null,
    reasons: null,
  });
  assert.equal(reviewView(null), null);
  assert.equal(reviewView(undefined), null);
  assert.equal(reviewView({}), null);
  assert.equal(reviewView({ task_id: null, status: null, verdict: null, reasons: "  " }), null);
  assert.equal(reviewView("t-3"), null);
});

test("waiting: kind in words, its text, and the exact account instruction", () => {
  assert.deepEqual(
    waitingView({
      kind: "account",
      text: "Log in with a second account on shop.test",
      message_id: 91,
      since: "2026-12-31T18:02:11Z",
    }),
    {
      kind: "account",
      kindLabel: "Needs your account",
      text: "Log in with a second account on shop.test",
    },
  );
  assert.deepEqual(waitingView({ kind: "approval", text: null, message_id: null, since: "" }), {
    kind: "approval",
    kindLabel: "Needs your approval",
    text: null,
  });
  assert.deepEqual(waitingView({ kind: "question", text: "Which account?" }), {
    kind: "question",
    kindLabel: "Needs an answer",
    text: "Which account?",
  });
  assert.deepEqual(waitingView({ kind: "coffee", text: "x" }), {
    kind: "unknown",
    kindLabel: "coffee",
    text: "x",
  });
  assert.equal(waitingView(null), null);
  assert.equal(waitingView(undefined), null);
  assert.equal(waitingView({}), null);
  assert.equal(waitingView({ kind: "", text: "x" }), null);
  assert.equal(
    ACCOUNT_WAIT_INSTRUCTION,
    "Sign in from your own browser through the proxy, then reply that you are done. " +
      "Do not write passwords or codes in the chat.",
  );
});

test("proposal: role, reason and evidence count; zero evidence is a real zero, absent is null", () => {
  assert.deepEqual(
    proposalView({
      by_role: "api-audit",
      reason: "The endpoint returns another user's email",
      evidence: [{ type: "flow", id: "1842" }, { type: "flow", id: "1843" }],
    }),
    { byRole: "api-audit", reason: "The endpoint returns another user's email", evidenceCount: 2 },
  );
  assert.deepEqual(proposalView({ by_role: "api-audit", reason: "x", evidence: [] }), {
    byRole: "api-audit",
    reason: "x",
    evidenceCount: 0,
  });
  assert.deepEqual(proposalView({ by_role: "api-audit", reason: "x", evidence: null }), {
    byRole: "api-audit",
    reason: "x",
    evidenceCount: 0,
  });
  assert.equal(proposalView(null), null);
  assert.equal(proposalView(undefined), null);
  assert.equal(proposalView({}), null);
  assert.equal(proposalView({ by_role: "", reason: "  ", evidence: [] }), null);
});

test("discard_reason: text when present, null for absent, null and blank", () => {
  assert.equal(discardReasonText("Out of scope for this run"), "Out of scope for this run");
  assert.equal(discardReasonText(null), null);
  assert.equal(discardReasonText(undefined), null);
  assert.equal(discardReasonText(""), null);
  assert.equal(discardReasonText("   "), null);
  assert.equal(discardReasonText(42), null);
});

test("PATCH body for a discard: with and without a reason", () => {
  assert.deepEqual(discardPatchBody("Duplicated by another task"), {
    status: "discarded",
    reason: "Duplicated by another task",
  });
  assert.deepEqual(discardPatchBody("  Duplicated by another task  "), {
    status: "discarded",
    reason: "Duplicated by another task",
  });
  assert.deepEqual(discardPatchBody(""), { status: "discarded" });
  assert.deepEqual(discardPatchBody("   \n\t "), { status: "discarded" });
  // Absent reason key, never `reason: ""` (the server rejects min_length=1).
  assert.equal("reason" in discardPatchBody("  "), false);
  assert.equal("reason" in discardPatchBody("x"), true);
});

test("reason over 500 trimmed characters is flagged before the call (server would 422)", () => {
  assert.equal(reasonTooLong("a".repeat(DISCARD_REASON_MAX)), false);
  assert.equal(reasonTooLong(`  ${"a".repeat(DISCARD_REASON_MAX)}  `), false);
  assert.equal(reasonTooLong("a".repeat(DISCARD_REASON_MAX + 1)), true);
  assert.equal(reasonTooLong(""), false);
  assert.equal(DISCARD_REASON_MAX, 500);
});

test("an old task without any of the new fields reads as no data everywhere", () => {
  // A row as an older server publishes it: none of the contract fields exist.
  const old: Record<string, unknown> = {
    id: "t-1",
    title: "Old task",
    status: "done",
    summary: "Done long ago",
  };
  assert.equal(proposalView(old.proposal), null);
  assert.deepEqual(criterionRows(old.acceptance, old.criteria_result), []);
  assert.equal(taskResultView(old.result), null);
  assert.equal(reviewView(old.review), null);
  assert.equal(verdictView(old.verdict), null);
  assert.equal(waitingView(old.waiting), null);
  assert.equal(discardReasonText(old.discard_reason), null);
});

test("a discarded task with no reason shows nothing, not an empty box", () => {
  assert.equal(discardReasonText(undefined), null);
  assert.equal(discardReasonText(null), null);
});
