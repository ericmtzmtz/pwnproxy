/**
 * Regression tests for approval pauses vs REAL questions (31-dic-2026).
 *
 * The approval pause posts a `question` message whose payload names
 * `approval_id`; it is decided on its own route and never gets a reply. Those
 * messages must never count as questions — neither as an ask in the notice
 * nor as an unanswered message in `resolveQuestionLink` — and a task that had
 * an approval decided can still ask a REAL question afterwards.
 *
 * Expected values come from the rule (Eric, 31-dic-2026), not from the code.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  askId,
  buildAsks,
  isApprovalPauseMessage,
  openQuestions,
  resolveQuestionLink,
  type AskMessage,
} from "../src/components/agents/asks.ts";
import type { HuntApprovalItem } from "../src/api/hunt/types.ts";
import type { PwnAgentTask } from "../src/api/pwnagent/types.ts";

function approval(id: number, status = "pending"): HuntApprovalItem {
  return {
    id,
    run_id: "run-1",
    status,
    action: { method: "POST", host: "juice.test:3000", route_template: "/api/BasketItems", reason: "why" },
    requested_at: "2026-12-31T10:00:00Z",
    // What the server publishes for a pending approval of a person's full token.
    decider: "person",
    decider_label: "Person",
    decider_reason: null,
    can_decide: status === "pending",
  } as HuntApprovalItem;
}

function task(id: string, status: string, over: Partial<PwnAgentTask> = {}): PwnAgentTask {
  return {
    id,
    run_id: "run-1",
    title: `Task ${id}`,
    role: "web-vulns",
    role_version: 1,
    host: null,
    question: null,
    hypothesis: null,
    request: null,
    expected: null,
    budget: null,
    status,
    priority: 50,
    parent_id: null,
    created_by: "orchestrator",
    created_at: "2026-12-31T10:00:00Z",
    updated_at: "2026-12-31T10:00:00Z",
    closed_at: null,
    summary: null,
    agent_state: null,
    ...over,
  } as PwnAgentTask;
}

/** The approval pause message, exactly as `turn.py` NEEDS_APPROVAL posts it. */
function approvalPause(id: number, taskId: string, approvalId: number, body = "Needs approval: replay_flow on juice.test"): AskMessage {
  return {
    id,
    kind: "question",
    task_id: taskId,
    in_reply_to: null,
    body,
    payload: { approval_id: approvalId, task_id: taskId, tool: "replay_flow", arguments: {} },
  };
}

function realQuestion(id: number, taskId: string, body: string, over: Partial<AskMessage> = {}): AskMessage {
  return { id, kind: "question", task_id: taskId, in_reply_to: null, body, payload: null, ...over };
}

/* ---- isApprovalPauseMessage ------------------------------------------------ */

test("isApprovalPauseMessage: only a question message whose payload names an approval id", () => {
  assert.equal(isApprovalPauseMessage(approvalPause(1, "t", 9)), true);
  assert.equal(isApprovalPauseMessage(realQuestion(2, "t", "Q?")), false);
  // payload without approval_id, or approval_id null/undefined, is a real question
  assert.equal(isApprovalPauseMessage({ kind: "question", payload: { task_id: "t" } }), false);
  assert.equal(isApprovalPauseMessage({ kind: "question", payload: { approval_id: null } }), false);
  assert.equal(isApprovalPauseMessage({ kind: "question", payload: { approval_id: undefined } }), false);
  assert.equal(isApprovalPauseMessage({ kind: "question", payload: null }), false);
  // another kind never counts, even carrying an approval_id
  assert.equal(isApprovalPauseMessage({ kind: "text", payload: { approval_id: 9 } }), false);
});

/* ---- openQuestions --------------------------------------------------------- */

test("openQuestions: approval pauses are never open questions, even without a reply", () => {
  const messages: AskMessage[] = [
    approvalPause(10, "t-1", 7),
    approvalPause(11, "t-1", 8),
  ];
  assert.deepEqual(openQuestions("t-1", messages), []);
});

test("openQuestions: a real question after a decided approval is the one open question", () => {
  const messages: AskMessage[] = [
    approvalPause(10, "t-1", 7), // decided long ago (no reply ever points at it)
    realQuestion(12, "t-1", "Which basket?"),
  ];
  assert.deepEqual(
    openQuestions("t-1", messages).map((m) => m.id),
    [12],
  );
});

test("openQuestions: oldest first, answered dropped, other tasks and blank bodies ignored", () => {
  const messages: AskMessage[] = [
    realQuestion(20, "t-1", "Second?"),
    realQuestion(15, "t-1", "First?"),
    realQuestion(21, "t-1", "   "),
    { id: 22, kind: "text", task_id: "t-1", in_reply_to: 15, body: "the answer omit", payload: null },
    realQuestion(30, "t-2", "Other task"),
    approvalPause(31, "t-1", 4),
  ];
  assert.deepEqual(
    openQuestions("t-1", messages).map((m) => [m.id, m.body]),
    [[20, "Second?"]],
  );
});

/* ---- buildAsks with approval pauses ---------------------------------------- */

test("buildAsks: a decided approval plus a NEW question on the same task = ONE question, with the new text", () => {
  const asks = buildAsks(
    [approval(7, "approved")], // already decided
    [task("t-1", "awaiting_human", { question: "Needs approval: replay_flow" })],
    true,
    true,
    [
      approvalPause(10, "t-1", 7),
      realQuestion(12, "t-1", "Which basket did you mean?"),
    ],
  );
  assert.deepEqual(asks.approvals, []);
  assert.deepEqual(
    asks.questions.map((q) => ({ id: q.taskId, text: q.question })),
    [{ id: "t-1", text: "Which basket did you mean?" }],
  );
  assert.deepEqual(asks.all.map(askId), ["q:t-1"]);
});

test("buildAsks: a task that only ever had a decided approval pause (no real question) is nothing at all", () => {
  const asks = buildAsks(
    [approval(7, "approved")],
    [task("t-1", "awaiting_human", { question: "Needs approval: replay_flow" })],
    true,
    true,
    [approvalPause(10, "t-1", 7)],
  );
  assert.deepEqual(asks.all, []);
  assert.deepEqual(asks.approvals, []);
  assert.deepEqual(asks.questions, []);
});

test("buildAsks: a pending approval pause is ONE approval and ZERO questions, whatever the task.question says", () => {
  const asks = buildAsks(
    [approval(9, "pending")],
    [
      task("t-approval", "awaiting_human", { question: "Should the replay touch the admin basket?" }),
      task("t-real", "awaiting_human", { question: "Which basket?" }),
    ],
    true,
    true,
    [approvalPause(30, "t-approval", 9)],
  );
  assert.deepEqual(asks.all.map(askId), ["a:9", "q:t-real"]);
  assert.deepEqual(
    asks.questions.map((q) => [q.taskId, q.question]),
    [["t-real", "Which basket?"]],
  );
});

test("buildAsks: a decided approval pause with a task.question field still shows nothing as a question", () => {
  // The task row's own `question` may read "Needs approval: ..." (or anything
  // the pause carried). With only approval pauses in its chat, the task is no
  // question ask.
  const asks = buildAsks(
    [approval(9, "rejected")],
    [task("t-1", "awaiting_human", { question: "Needs approval: POST /api/BasketItems" })],
    true,
    true,
    [approvalPause(30, "t-1", 9)],
  );
  assert.deepEqual(asks.all, []);
});

/* ---- resolveQuestionLink with approval pauses ------------------------------ */

test("resolveQuestionLink: approval pauses are not candidates, so the one real question links", () => {
  const messages: AskMessage[] = [
    approvalPause(10, "t-1", 7),
    approvalPause(11, "t-1", 8),
    realQuestion(12, "t-1", "Which basket?"),
  ];
  assert.deepEqual(resolveQuestionLink("t-1", messages), {
    replyToId: 12,
    reason: "linked",
    // candidates stays every question message of the task, pauses included
    candidates: [10, 11, 12],
  });
});

test("resolveQuestionLink: only approval pauses (decided, no reply) is no-message, never ambiguous", () => {
  const messages: AskMessage[] = [approvalPause(10, "t-1", 7), approvalPause(11, "t-1", 8)];
  assert.deepEqual(resolveQuestionLink("t-1", messages), {
    replyToId: null,
    reason: "no-message",
    candidates: [10, 11],
  });
});

test("resolveQuestionLink: two REAL unanswered questions stay ambiguous", () => {
  const messages: AskMessage[] = [
    approvalPause(10, "t-1", 7),
    realQuestion(12, "t-1", "A?"),
    realQuestion(14, "t-1", "B?"),
  ];
  assert.deepEqual(resolveQuestionLink("t-1", messages), {
    replyToId: null,
    reason: "ambiguous",
    candidates: [10, 12, 14],
  });
});
