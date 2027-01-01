/**
 * Tests for the pure rules of what a run asks of the person (`asks.ts`):
 * order and count of approvals vs questions, the waiting pill, what comes
 * after a decision, what the modal reads out of `route_template`, the one
 * line of the action, and the amber `blocked` vs the filled `needs_you`.
 *
 * Run with `npm test` (node --test, type stripping). Expected values come
 * from the design (31-dic-2026), never from what the code returns.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  actionHost,
  actionReason,
  actionSummary,
  approvalAskId,
  approvalDecidable,
  approvalWaitsForPersonReadOnly,
  approvalWaitsForYou,
  askDeparture,
  askId,
  askTitle,
  buildAsks,
  composerKeyAction,
  deciderNote,
  departureLatchAfter,
  positionLabel,
  questionAskId,
  questionSummary,
  questionText,
  resolveQuestionLink,
  routeTemplateRows,
  routeValueText,
  selectionIndex,
  taskStatePaint,
  waitingLabel,
  type ShownAsks,
} from "../src/components/agents/asks.ts";
import type { HuntApprovalItem } from "../src/api/hunt/types.ts";
import type { PwnAgentTask } from "../src/api/pwnagent/types.ts";

function approval(id: number, over: Partial<HuntApprovalItem> = {}): HuntApprovalItem {
  return {
    id,
    run_id: "run-1",
    status: "pending",
    action: { method: "POST", host: "juice.test:3000", route_template: "/api/BasketItems", reason: "why" },
    requested_at: "2026-12-31T10:00:00Z",
    // A pending approval of a person's `full` token, as the server publishes
    // it: the tests that want the opposite say so with can_decide: false.
    decider: "person",
    decider_label: "Person",
    decider_reason: null,
    can_decide: true,
    ...over,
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

test("buildAsks: pending approvals first (server order), then awaiting_human tasks (priority, then oldest)", () => {
  const asks = buildAsks(
    [
      approval(23),
      approval(11, { status: "approved" }),
      approval(12),
    ],
    [
      task("t-b", "awaiting_human", { priority: 2, question: "Second?", created_at: "2026-12-31T09:00:00Z" }),
      task("t-a", "awaiting_human", { priority: 1, question: "First?", created_at: "2026-12-31T11:00:00Z" }),
      task("t-c", "awaiting_human", { priority: 1, question: "Same priority, older", created_at: "2026-12-31T08:00:00Z" }),
      task("t-d", "in_progress", { question: "not waiting" }),
      task("t-e", "blocked", { question: "blocked with a question" }),
    ],
    true,
  );
  assert.deepEqual(
    asks.all.map((a) => (a.kind === "approval" ? `a:${a.approval.id}` : `q:${a.taskId}`)),
    ["a:23", "a:12", "q:t-c", "q:t-a", "q:t-b"],
  );
  assert.equal(asks.approvals.length, 2);
  assert.equal(asks.questions.length, 3);
});

test("buildAsks: a task paused for an approval (question payload with approval_id) is not also a question ask", () => {
  const asks = buildAsks(
    [approval(9)],
    [
      task("t-approval", "awaiting_human", { question: "Needs approval: replay_flow" }),
      task("t-real", "awaiting_human", { question: "Which basket?" }),
    ],
    true,
    true,
    [
      {
        id: 30,
        kind: "question",
        task_id: "t-approval",
        in_reply_to: null,
        body: "Needs approval: replay_flow on juice.test",
        payload: { approval_id: 9, task_id: "t-approval" },
      },
    ],
  );
  assert.deepEqual(
    asks.all.map(askId),
    ["a:9", "q:t-real"],
  );
});

test("buildAsks: a question's text comes from its open question message when the task's own field is null", () => {
  const asks = buildAsks(
    [],
    [task("t-real", "awaiting_human")],
    true,
    true,
    [
      { id: 5, kind: "question", task_id: "t-real", in_reply_to: null, body: "Should I test the second basket?" },
      { id: 6, kind: "question", task_id: "t-real", in_reply_to: null, body: "old" },
      { id: 7, kind: "text", task_id: "t-real", in_reply_to: 6 },
    ],
  );
  assert.deepEqual(asks.questions.map((q) => q.question), ["Should I test the second basket?"]);
});

test("buildAsks: a task no longer waiting, or an answered question, is not a question ask", () => {
  const asks = buildAsks(
    [],
    [task("t-done", "in_progress"), task("t-wait", "awaiting_human")],
    true,
    true,
    [
      { id: 8, kind: "question", task_id: "t-wait", in_reply_to: null, body: "Q?" },
      { id: 9, kind: "text", task_id: "t-wait", in_reply_to: 8 },
    ],
  );
  assert.deepEqual(asks.questions, []);
});

test("buildAsks: an external/ended run (cannot answer questions) gets no question ask", () => {
  const asks = buildAsks(
    [approval(1)],
    [task("t-wait", "awaiting_human", { question: "Q?" })],
    true,
    false,
  );
  assert.deepEqual(asks.all.map(askId), ["a:1"]);
});

test("buildAsks: a run that can answer questions but cannot decide approvals gets the question ask only", () => {
  const asks = buildAsks([approval(11)], [task("t-a", "awaiting_human", { question: "Q?" })], false, true);
  assert.deepEqual(
    asks.all.map(askId),
    ["q:t-a"],
  );
  assert.equal(asks.approvals.length, 0);
});

test("buildAsks: an awaiting_human task without its question text is not an ask; a whitespace one is not either", () => {
  const asks = buildAsks([], [task("t-a", "awaiting_human"), task("t-b", "awaiting_human", { question: "   " })], true);
  assert.deepEqual(asks.all, []);
});

test("buildAsks: duplicate approval ids and non-pending ones collapse to one pending ask", () => {
  const asks = buildAsks(
    [approval(7), approval(7), approval(8, { status: "rejected" }), approval(9, { status: "pending" })],
    [],
    true,
  );
  assert.deepEqual(
    asks.approvals.map((a) => a.approval.id),
    [7, 9],
  );
});

test("positionLabel and waitingLabel: exact wording", () => {
  assert.equal(positionLabel(0, 1), "1 of 1");
  assert.equal(positionLabel(0, 3), "1 of 3");
  assert.equal(positionLabel(2, 3), "3 of 3");
  assert.equal(waitingLabel(1), "1 waiting for you");
  assert.equal(waitingLabel(2), "2 waiting for you");
  assert.equal(waitingLabel(15), "15 waiting for you");
});

test("askTitle: «Approval needed» alone for one, «· 1 of 3» for several; a question says «Question for you»", () => {
  const one = buildAsks([approval(1)], [], true);
  assert.equal(askTitle(one.approvals[0], 0, 1), "Approval needed");

  const three = buildAsks([approval(1), approval(2), approval(3)], [], true);
  assert.equal(askTitle(three.approvals[1], 1, 3), "Approval needed · 2 of 3");

  const q = buildAsks([], [task("t-a", "awaiting_human", { question: "Q?" })], true);
  assert.equal(askTitle(q.questions[0], 0, 0), "Question for you");
});

test("actionSummary: method and path on the first line, the host on the second; never the host inside the path; tool names are words", () => {
  assert.deepEqual(
    actionSummary({ method: "POST", host: "juice.test:3000", route_template: "/api/BasketItems" }),
    { line: "POST /api/BasketItems", host: "juice.test:3000" },
  );
  assert.deepEqual(
    actionSummary({ method: "get", host: " juice.test ", route_template: " /x " }),
    { line: "GET /x", host: "juice.test" },
  );
  assert.deepEqual(
    actionSummary({
      method: "REPLAY_FLOW",
      host: "juice.test:3000",
      route_template: '{"flow_id": 37, "save_tab": true}',
    }),
    { line: "Replay flow", host: "juice.test:3000" },
  );
  assert.deepEqual(actionSummary({ method: "POST", host: "juice.test", route_template: "" }), {
    line: "POST",
    host: "juice.test",
  });
  assert.deepEqual(actionSummary({ method: "", host: "", route_template: "" }), {
    line: "No request details",
    host: "No host",
  });
  assert.deepEqual(actionSummary(null), { line: "No request details", host: "No host" });
});

test("actionSummary: a plain-path route_template is shown once (not repeated as «Parameters») and a JSON one says «See request details»", () => {
  assert.deepEqual(
    actionSummary({ method: "POST", host: "juice.test:3000", route_template: "/password-reset" }),
    { line: "POST /password-reset", host: "juice.test:3000" },
  );
  // Sanity: a route that IS the path is not repeated in the modal's Parameters.
  assert.deepEqual(routeTemplateRows("/password-reset"), { kind: "text", text: "/password-reset" });
  assert.deepEqual(
    actionSummary({
      method: "REPLAY_FLOW",
      host: "juice.test:3000",
      route_template: '{"flow_id": 37}',
    }),
    { line: "Replay flow", host: "juice.test:3000" },
  );
});

test("actionHost and actionReason: the real blank says so instead of an empty box", () => {
  assert.equal(actionHost({ host: "juice.test:3000" }), "juice.test:3000");
  assert.equal(actionHost({ host: "  " }), "No host");
  assert.equal(actionHost(null), "No host");
  assert.equal(actionReason({ reason: "  ¿Puede la sesión B añadir un ítem?  " }), "¿Puede la sesión B añadir un ítem?");
  assert.equal(actionReason({ reason: "" }), "No reason given");
  assert.equal(actionReason(undefined), "No reason given");
});

test("routeTemplateRows: a JSON object STRING becomes key/value rows", () => {
  assert.deepEqual(
    routeTemplateRows('{"flow_id": 37, "save_tab": true, "tab_name": "PoC: read-after basket6", "note": null}'),
    {
      kind: "rows",
      rows: [
        ["flow_id", "37"],
        ["save_tab", "true"],
        ["tab_name", "PoC: read-after basket6"],
        ["note", "null"],
      ],
    },
  );
});

test("routeTemplateRows: nested values are compact JSON, strings stay as typed", () => {
  assert.deepEqual(
    routeTemplateRows('{"flow_id":37,"headers":{"Cookie":"a=b"},"ids":[1,2,"x"],"nested":{"deep":{"k":"v"}}}'),
    {
      kind: "rows",
      rows: [
        ["flow_id", "37"],
        ["headers", '{"Cookie":"a=b"}'],
        ["ids", '[1,2,"x"]'],
        ["nested", '{"deep":{"k":"v"}}'],
      ],
    },
  );
  assert.equal(routeValueText(0), "0");
  assert.equal(routeValueText(false), "false");
  assert.equal(routeValueText("16"), "16");
  assert.equal(routeValueText(null), "null");
});

test("routeTemplateRows: a plain path is text as is; invalid JSON is text as is (never dropped)", () => {
  assert.deepEqual(routeTemplateRows("/password-reset"), { kind: "text", text: "/password-reset" });
  assert.deepEqual(routeTemplateRows('{"flow_id": 37, '), { kind: "text", text: '{"flow_id": 37,' });
  assert.deepEqual(routeTemplateRows("not json at all"), { kind: "text", text: "not json at all" });
  assert.deepEqual(routeTemplateRows('"/just-a-string"'), { kind: "text", text: "/just-a-string" });
  assert.deepEqual(routeTemplateRows("[1, 2, 3]"), { kind: "text", text: "[1, 2, 3]" });
  assert.deepEqual(routeTemplateRows("42"), { kind: "text", text: "42" });
  assert.deepEqual(routeTemplateRows("{}"), { kind: "text", text: "{}" });
});

test("routeTemplateRows: empty or missing template is empty, never a row of blanks", () => {
  assert.deepEqual(routeTemplateRows(""), { kind: "empty" });
  assert.deepEqual(routeTemplateRows("   "), { kind: "empty" });
  assert.deepEqual(routeTemplateRows(null), { kind: "empty" });
  assert.deepEqual(routeTemplateRows(undefined), { kind: "empty" });
});

test("taskStatePaint: blocked is amber with NO fill and a pause glyph; needs_you is the only filled one with «!»", () => {
  const blocked = taskStatePaint("blocked");
  const needs = taskStatePaint("needs_you");
  // Same amber border/word for both, no red anywhere.
  assert.equal(blocked.ring, "border-warning-700");
  assert.equal(blocked.text, "text-warning-300");
  assert.equal(blocked.dot, "bg-warning-400");
  assert.equal(blocked.ring.includes("bg-"), false);
  assert.equal(blocked.filled, false);
  // needs_you: filled amber wash and "!".
  assert.equal(needs.ring, "border-warning-700 bg-warning-900/20");
  assert.equal(needs.filled, true);
  assert.equal(needs.glyph, "!");
  // They differ without colour: fill and glyph.
  assert.notEqual(blocked.glyph, needs.glyph);
  assert.notEqual(blocked.stationCls, needs.stationCls);
  assert.equal(blocked.stationCls.includes("bg-warning-900"), false);
  assert.equal(needs.stationCls.includes("bg-warning-900"), true);
  // Neither carries the red danger tokens or the failure "×".
  for (const paint of [blocked, needs]) {
    assert.equal(paint.ring.includes("danger"), false);
    assert.equal(paint.text.includes("danger"), false);
    assert.equal(paint.stationCls.includes("danger"), false);
    assert.equal(paint.glyph.includes("×"), false);
  }
  // The glyph is a pause (bars), not a cross.
  assert.equal(blocked.glyph, "❚❚");
});

test("taskStatePaint: failed/error words stay red only where they are failures; discarded is grey; unknown is neutral", () => {
  const discarded = taskStatePaint("discarded");
  assert.equal(discarded.ring, "border-neutral-600");
  assert.equal(discarded.text, "text-neutral-400");
  assert.equal(discarded.dot, "bg-neutral-600");
  assert.equal(discarded.filled, false);
  assert.equal(discarded.stationCls.includes("danger"), false);
  // An id this UI does not know falls back to the neutral paint.
  assert.deepEqual(taskStatePaint("awaiting_review"), taskStatePaint("unknown"));
  assert.equal(taskStatePaint("awaiting_review").text.includes("warning"), false);
});

test("resolveQuestionLink: a second question after the first is answered links to the new, unanswered one", () => {
  // The task asked twice: the first question (9) was answered (13 replies to
  // it); the task is `awaiting_human` again on the second (20) with no reply.
  assert.deepEqual(
    resolveQuestionLink("t-1", [
      { id: 9, kind: "question", task_id: "t-1", in_reply_to: null },
      { id: 13, kind: "text", task_id: "t-1", in_reply_to: 9 },
      { id: 20, kind: "question", task_id: "t-1", in_reply_to: null },
    ]),
    { replyToId: 20, reason: "linked", candidates: [9, 20] },
  );
});

test("resolveQuestionLink: zero remaining candidates (all answered, or a question for another task) is no-message", () => {
  assert.deepEqual(
    resolveQuestionLink("t-1", [
      { id: 9, kind: "question", task_id: "t-1", in_reply_to: null },
      { id: 10, kind: "text", task_id: "t-1", in_reply_to: 9 },
    ]),
    { replyToId: null, reason: "no-message", candidates: [9] },
  );
  assert.deepEqual(
    resolveQuestionLink("t-1", [
      { id: 9, kind: "question", task_id: "t-2", in_reply_to: null },
    ]),
    { replyToId: null, reason: "no-message", candidates: [] },
  );
});

test("resolveQuestionLink: two unanswered questions for one task is ambiguous and locks to nothing", () => {
  assert.deepEqual(
    resolveQuestionLink("t-1", [
      { id: 12, kind: "question", task_id: "t-1", in_reply_to: null },
      { id: 9, kind: "question", task_id: "t-1", in_reply_to: null },
    ]),
    { replyToId: null, reason: "ambiguous", candidates: [9, 12] },
  );
});

test("resolveQuestionLink: one unanswered question message for the task is linked by its id", () => {
  assert.deepEqual(
    resolveQuestionLink("t-1", [
      { id: 5, kind: "text", task_id: null, in_reply_to: null },
      { id: 9, kind: "question", task_id: "t-1", in_reply_to: null },
      { id: 10, kind: "text", task_id: "t-2", in_reply_to: 7 },
      { id: 11, kind: "question", task_id: "t-2", in_reply_to: null },
    ]),
    { replyToId: 9, reason: "linked", candidates: [9] },
  );
});

test("resolveQuestionLink: no question message (or a question for another task) is no-message, never a guess", () => {
  assert.deepEqual(
    resolveQuestionLink("t-1", [
      { id: 9, kind: "question", task_id: "t-2", in_reply_to: null },
      { id: 10, kind: "text", task_id: "t-1", in_reply_to: null },
    ]),
    { replyToId: null, reason: "no-message", candidates: [] },
  );
  assert.deepEqual(resolveQuestionLink("t-1", []), { replyToId: null, reason: "no-message", candidates: [] });
});

test("questionSummary and questionText: the task's own words, with a plain fallback when empty", () => {
  assert.equal(questionSummary({ title: "  Check the basket IDOR  " }), "Check the basket IDOR");
  assert.equal(questionSummary({ title: "   " }), "Task");
  assert.equal(questionText({ question: "  Should I test the second basket?  " }), "Should I test the second basket?");
  assert.equal(questionText({ question: null }), "No question text was recorded for this task.");
  assert.equal(questionText({ question: "  " }), "No question text was recorded for this task.");
});

test("askId: approvals and questions never share an id", () => {
  const asks = buildAsks([approval(1)], [task("1", "awaiting_human", { question: "Q?" })], true);
  assert.deepEqual(asks.all.map(askId), ["a:1", "q:1"]);
});

/* ---- can_decide: the server says who may decide ----- */

test("approvalDecidable: only the literal `can_decide: true` decides; false, missing and non-boolean are NO", () => {
  assert.equal(approvalDecidable(approval(1, { can_decide: true })), true);
  assert.equal(approvalDecidable(approval(1, { can_decide: false })), false);
  assert.equal(approvalDecidable(approval(1, { can_decide: undefined })), false); // field absent
  assert.equal(approvalDecidable(approval(1, { can_decide: null })), false);
  // Truthy lookalikes never pass: the server sends a boolean or nothing.
  assert.equal(approvalDecidable(approval(1, { can_decide: "true" as unknown as boolean })), false);
  assert.equal(approvalDecidable(approval(1, { can_decide: 1 as unknown as boolean })), false);
  assert.equal(approvalDecidable(null), false);
  assert.equal(approvalDecidable(undefined), false);
  // Never derived from `decider` or `status`: pending + person without the flag is NO.
  assert.equal(
    approvalDecidable(
      approval(1, {
        status: "pending",
        decider: "person",
        decider_label: "Person",
        can_decide: undefined,
      }),
    ),
    false,
  );
});

test("approvalWaitsForYou: the ONE rule for Workspace count/notice, buildAsks ask and the Activity banner", () => {
  // Decidable now: yes.
  assert.equal(approvalWaitsForYou(approval(1, { can_decide: true })), true);
  // A person's decision this token cannot make: yes (shown read-only).
  assert.equal(
    approvalWaitsForYou(approval(1, { can_decide: false, decider: "person" })),
    true,
  );
  assert.equal(
    approvalWaitsForYou(approval(1, { can_decide: undefined, decider: "person" })),
    true,
  );
  // An orchestrator's request: never (no count, no notice, no Activity banner).
  assert.equal(
    approvalWaitsForYou(approval(1, { can_decide: false, decider: "orchestrator" })),
    false,
  );
  assert.equal(
    approvalWaitsForYou(approval(1, { can_decide: undefined, decider: "orchestrator" })),
    false,
  );
  // A decided approval is never waiting, whatever its flags say.
  assert.equal(
    approvalWaitsForYou(approval(1, { status: "approved", can_decide: true, decider: "person" })),
    false,
  );
  // No decider at all with can_decide false: does not invent a person.
  assert.equal(
    approvalWaitsForYou(approval(1, { can_decide: false, decider: undefined })),
    false,
  );
  assert.equal(approvalWaitsForYou(null), false);
  assert.equal(approvalWaitsForYou(undefined), false);
});

test("buildAsks: a pending approval with can_decide false (orchestrator) does not count and does not open the notice", () => {
  const asks = buildAsks(
    [
      approval(1, { can_decide: false, decider: "orchestrator", decider_label: "Orchestrator" }),
      approval(2, { can_decide: true }),
      approval(3, { can_decide: undefined, decider: "orchestrator", decider_label: "Orchestrator" }),
      approval(4, { can_decide: false, decider: "orchestrator", decider_label: "Orchestrator" }),
    ],
    [],
    true,
  );
  assert.deepEqual(
    asks.approvals.map((a) => a.approval.id),
    [2],
  );
  assert.deepEqual(asks.all.map(askId), ["a:2"]);
});

test("buildAsks: only orchestrator (non-decidable) pending approvals -> nothing waiting for you at all", () => {
  const asks = buildAsks(
    [
      approval(1, { can_decide: false, decider: "orchestrator" }),
      approval(2, { can_decide: undefined, decider: "orchestrator" }),
    ],
    [],
    true,
  );
  assert.deepEqual(asks.all, []);
  assert.equal(asks.all.length, 0);
});

test("buildAsks: the SAME approval handed over (orchestrator -> person, can_decide true, with reason) opens the notice", () => {
  // While the orchestrator decides it: no notice, no count.
  const before = buildAsks(
    [
      approval(7, {
        can_decide: false,
        decider: "orchestrator",
        decider_label: "Orchestrator",
        decider_reason: null,
      }),
    ],
    [],
    true,
  );
  assert.deepEqual(before.all, []);
  // After `HuntService.hand_over_approval`: same id, decider person, a person's
  // full token may decide it and the server sends the reason -> the ask is new.
  const after = buildAsks(
    [
      approval(7, {
        can_decide: true,
        decider: "person",
        decider_label: "Person",
        decider_reason: "the orchestrator cannot decide this one",
      }),
    ],
    [],
    true,
  );
  assert.deepEqual(after.all.map(askId), ["a:7"]);
  assert.deepEqual(
    after.all.map((ask) => (ask.kind === "approval" ? ask.approval.decider_reason : null)),
    ["the orchestrator cannot decide this one"],
  );
});

test("buildAsks: an orchestrator approval with an awaiting_human question still shows the question ask", () => {
  const asks = buildAsks(
    [approval(1, { can_decide: false, decider: "orchestrator" })],
    [task("t-q", "awaiting_human", { question: "Which basket?" })],
    true,
    true,
  );
  assert.deepEqual(asks.all.map(askId), ["q:t-q"]);
  assert.deepEqual(asks.approvals, []);
});

test("approvalWaitsForPersonReadOnly: only a PERSON's pending decision with can_decide false (a token without full) is kept read-only", () => {
  // A person's decision this token cannot make: kept, read-only.
  const personNoToken = approval(1, { can_decide: false, decider: "person", decider_label: "Person" });
  assert.equal(approvalWaitsForPersonReadOnly(personNoToken), true);
  // Orchestrator's: not this person's to wait for.
  assert.equal(
    approvalWaitsForPersonReadOnly(approval(1, { can_decide: false, decider: "orchestrator" })),
    false,
  );
  // Decidable now: not read-only.
  assert.equal(
    approvalWaitsForPersonReadOnly(approval(1, { can_decide: true, decider: "person" })),
    false,
  );
  // A decided one: never waits.
  assert.equal(
    approvalWaitsForPersonReadOnly(approval(1, { status: "approved", can_decide: false, decider: "person" })),
    false,
  );
  // No decider published at all: does not invent one.
  assert.equal(approvalWaitsForPersonReadOnly(approval(1, { can_decide: false, decider: undefined })), false);
  assert.equal(approvalWaitsForPersonReadOnly(null), false);
  assert.equal(approvalWaitsForPersonReadOnly(undefined), false);
});

test("buildAsks: can_decide false on a PERSON's decision (token without full) is KEPT read-only, not hidden", () => {
  const asks = buildAsks(
    [
      approval(1, { can_decide: false, decider: "person", decider_label: "Person" }),
      approval(2, { can_decide: true }),
      approval(3, { can_decide: false, decider: "orchestrator", decider_label: "Orchestrator" }),
    ],
    [],
    true,
  );
  assert.deepEqual(
    asks.approvals.map((a) => a.approval.id),
    [1, 2],
  );
  assert.deepEqual(asks.all.map(askId), ["a:1", "a:2"]);
});

test("buildAsks: a pending approval without can_decide but decider person (token without full) is also kept read-only", () => {
  const asks = buildAsks(
    [approval(1, { can_decide: undefined, decider: "person", decider_label: "Person" })],
    [],
    true,
  );
  assert.deepEqual(asks.all.map(askId), ["a:1"]);
});

test("deciderNote: the server's decider_label verbatim, its decider_reason only when it sends one", () => {
  assert.deepEqual(
    deciderNote(
      approval(1, {
        decider: "orchestrator",
        decider_label: "Orchestrator",
        decider_reason: "destructive replay  <b>as text</b>",
        can_decide: false,
      }),
    ),
    { label: "Orchestrator", reason: "destructive replay  <b>as text</b>" },
  );
  // A pending handover to the orchestrator often carries no reason yet.
  assert.deepEqual(
    deciderNote(approval(1, { decider_label: "Orchestrator", decider_reason: null })),
    { label: "Orchestrator", reason: null },
  );
  assert.deepEqual(
    deciderNote(approval(1, { decider_label: "Orchestrator", decider_reason: "  \n " })),
    { label: "Orchestrator", reason: null },
  );
  // No label from the server: nothing is invented for «Who decides».
  assert.equal(deciderNote(approval(1, { decider_label: undefined })), null);
  assert.equal(deciderNote(approval(1, { decider_label: null })), null);
  assert.equal(deciderNote(approval(1, { decider_label: "  " })), null);
  // A decided approval names who did it in a DIFFERENT field (`decided_by_label`);
  // `decider_label` absent -> nothing shown even with `decided_by_label` present.
  assert.equal(
    deciderNote(
      approval(1, {
        status: "approved",
        decided_by: "person",
        decided_by_label: "Person",
        decider_label: undefined,
      }),
    ),
    null,
  );
});

/* ---- Selection by identity, not position ---- */

test("selectionIndex: the selected ask keeps its place by identity when another arrives before it", () => {
  // Approval 2 was selected when [2, 3] existed; a new one (1) arrives first.
  const before = buildAsks([approval(2), approval(3)], [], true);
  const selected = askId(before.all[0]!);
  assert.equal(selected, "a:2");
  const after = buildAsks([approval(1), approval(2), approval(3)], [], true);
  assert.equal(selectionIndex(after, selected), 1);
  assert.equal(askId(after.all[1]!), "a:2");
});

test("selectionIndex: the selected ask keeps its place when an earlier one leaves", () => {
  const before = buildAsks([approval(1), approval(2), approval(3)], [], true);
  const selected = askId(before.all[1]!);
  const after = buildAsks([approval(2), approval(3)], [], true);
  assert.equal(selectionIndex(after, selected), 0);
  assert.equal(askId(after.all[0]!), "a:2");
});

test("selectionIndex: the selected ask gone falls back to the same slot (next, or last) — never a different id", () => {
  // Selected a:2 at index 1 of [1,2,3]; gone -> [1,3] takes index 1 = a:3.
  const selected = "a:2";
  assert.equal(selectionIndex(buildAsks([approval(1), approval(3)], [], true), selected, 1), 1);
  // Selected the last one a:3 at index 2 of [1,2,3]; gone -> [1,2] clamps to index 1 = a:2.
  assert.equal(selectionIndex(buildAsks([approval(1), approval(2)], [], true), "a:3", 2), 1);
  // Nothing left -> -1.
  assert.equal(selectionIndex(buildAsks([], [], true), "a:1", 0), -1);
});

test("selectionIndex: an ask selected by id stays that ask across a mixed arrival (question before approvals)", () => {
  const before = buildAsks([approval(5)], [task("t-1", "awaiting_human", { question: "Q?" })], true);
  assert.equal(askId(before.all[1]!), "q:t-1");
  // Another question arrives that sorts first; q:t-1 must stay selected.
  const after = buildAsks(
    [approval(5)],
    [
      task("t-0", "awaiting_human", { question: "First?", priority: 1, created_at: "2026-12-31T09:00:00Z" }),
      task("t-1", "awaiting_human", { question: "Q?", priority: 2 }),
    ],
    true,
  );
  assert.equal(selectionIndex(after, "q:t-1"), 2);
  assert.equal(askId(after.all[2]!), "q:t-1");
});

/* ---- Enter in a message box ---- */

function key(over: Partial<import("../src/components/agents/asks.ts").ComposerKey> = {}) {
  return {
    key: "Enter",
    shiftKey: false,
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    repeat: false,
    isComposing: false,
    keyCode: 13,
    text: "hello",
    sending: false,
    listOpen: false,
    ...over,
  };
}

test("composerKeyAction: plain Enter with text sends; Shift+Enter adds a line break and never sends", () => {
  assert.equal(composerKeyAction(key()), "send");
  assert.equal(composerKeyAction(key({ shiftKey: true })), "newline");
  // Shift+Enter on an empty box is still a plain line break.
  assert.equal(composerKeyAction(key({ shiftKey: true, text: "" })), "newline");
});

test("composerKeyAction: an empty or whitespace-only box never sends and never adds a line", () => {
  assert.equal(composerKeyAction(key({ text: "" })), "block");
  assert.equal(composerKeyAction(key({ text: "   \n\t " })), "block");
  assert.equal(composerKeyAction(key({ text: "\n" })), "block");
});

test("composerKeyAction: never sends during IME composition (isComposing or keyCode 229)", () => {
  assert.equal(composerKeyAction(key({ isComposing: true })), "ignore");
  assert.equal(composerKeyAction(key({ keyCode: 229 })), "ignore");
  assert.equal(composerKeyAction(key({ isComposing: true, shiftKey: true })), "ignore");
  assert.equal(composerKeyAction(key({ keyCode: 229, ctrlKey: true })), "ignore");
});

test("composerKeyAction: a held key (repeat) or a send in flight blocks Enter — no send and no stray newline", () => {
  assert.equal(composerKeyAction(key({ repeat: true })), "block");
  assert.equal(composerKeyAction(key({ repeat: true, ctrlKey: true })), "block");
  assert.equal(composerKeyAction(key({ sending: true })), "block");
  assert.equal(composerKeyAction(key({ sending: true, ctrlKey: true })), "block");
  // Alt+Enter stays with the browser (never sends, never blocks).
  assert.equal(composerKeyAction(key({ altKey: true })), "ignore");
});

test("composerKeyAction: an open mention/autocomplete list owns Enter", () => {
  assert.equal(composerKeyAction(key({ listOpen: true })), "ignore");
  assert.equal(composerKeyAction(key({ listOpen: true, ctrlKey: true })), "ignore");
});

test("composerKeyAction: Ctrl+Enter keeps sending (old chat shortcut) when there is text; blank blocks", () => {
  assert.equal(composerKeyAction(key({ ctrlKey: true })), "send");
  assert.equal(composerKeyAction(key({ metaKey: true })), "send");
  assert.equal(composerKeyAction(key({ ctrlKey: true, text: "  " })), "block");
  // Ctrl+Shift+Enter and Alt+Enter are not this box's shortcuts.
  assert.equal(composerKeyAction(key({ ctrlKey: true, shiftKey: true })), "ignore");
  assert.equal(composerKeyAction(key({ altKey: true })), "ignore");
});

test("composerKeyAction: any key other than Enter is left alone", () => {
  assert.equal(composerKeyAction(key({ key: "a" })), "ignore");
  assert.equal(composerKeyAction(key({ key: "NumpadEnter" })), "ignore");
});

/* ---- What the page remembers about an ask that disappeared ---------------- */

test("askDeparture: the exact sequence of the bug — open the modal on A, close it, approve A from the notice (now showing B), press Details: B, never «already decided»", () => {
  // One timeline of what the page rendered, fed step by step.
  let shown: ShownAsks | null = null;
  // 1. [A, B] pending, notice shows A, modal closed.
  let r = askDeparture({
    previous: shown,
    currentIds: ["a:1", "a:2"],
    selectedId: "a:1",
    shownId: "a:1",
    modalOpen: false,
    decidedHere: null,
  });
  shown = r.next;
  assert.deepEqual(r, { next: { ids: ["a:1", "a:2"], modalOpen: false, modalAskId: null }, gone: null, selection: "a:1" });

  // 2. Modal opened on A (Details).
  r = askDeparture({ previous: shown, currentIds: ["a:1", "a:2"], selectedId: "a:1", shownId: "a:1", modalOpen: true, decidedHere: null });
  shown = r.next;
  assert.deepEqual(r, { next: { ids: ["a:1", "a:2"], modalOpen: true, modalAskId: "a:1" }, gone: null, selection: "a:1" });

  // 3. Modal closed.
  r = askDeparture({ previous: shown, currentIds: ["a:1", "a:2"], selectedId: "a:1", shownId: "a:1", modalOpen: false, decidedHere: null });
  shown = r.next;
  assert.deepEqual(r.next, { ids: ["a:1", "a:2"], modalOpen: false, modalAskId: null });

  // 4. Approve A from the notice (decided HERE): A gone, its slot now shows B.
  r = askDeparture({ previous: shown, currentIds: ["a:2"], selectedId: "a:1", shownId: "a:2", modalOpen: false, decidedHere: "a:1" });
  shown = r.next;
  // Selection follows what is shown; nothing is claimed as «decided elsewhere».
  assert.deepEqual(r, { next: { ids: ["a:2"], modalOpen: false, modalAskId: null }, gone: null, selection: "a:2" });

  // 5. Press Details: modal opens on B (the ask the notice shows).
  r = askDeparture({ previous: shown, currentIds: ["a:2"], selectedId: "a:2", shownId: "a:2", modalOpen: true, decidedHere: null });
  shown = r.next;
  assert.deepEqual(r, { next: { ids: ["a:2"], modalOpen: true, modalAskId: "a:2" }, gone: null, selection: "a:2" });
});

test("askDeparture: the legitimate case — modal open on A and A is decided elsewhere claims «elsewhere» for exactly A", () => {
  const previous: ShownAsks = { ids: ["a:1", "a:2"], modalOpen: true, modalAskId: "a:1" };
  const r = askDeparture({
    previous,
    currentIds: ["a:2"],
    selectedId: "a:1",
    shownId: "a:2",
    modalOpen: true,
    decidedHere: null,
  });
  assert.deepEqual(r.gone, { id: "a:1", reason: "elsewhere" });
  // The snapshot now says the modal is on whatever is shown (a:2).
  assert.deepEqual(r.next, { ids: ["a:2"], modalOpen: true, modalAskId: "a:2" });
});

test("askDeparture: decided here (in flight) is never «elsewhere», and an ask that left with the modal closed is never claimed", () => {
  // Own decision while the modal was open on A.
  assert.deepEqual(
    askDeparture({
      previous: { ids: ["a:1", "a:2"], modalOpen: true, modalAskId: "a:1" },
      currentIds: ["a:2"],
      selectedId: "a:1",
      shownId: "a:2",
      modalOpen: true,
      decidedHere: "a:1",
    }).gone,
    { id: "a:1", reason: "own" },
  );
  // A left while the modal was CLOSED on it (Details never pressed): not «elsewhere».
  assert.deepEqual(
    askDeparture({
      previous: { ids: ["a:1", "a:2"], modalOpen: false, modalAskId: null },
      currentIds: ["a:2"],
      selectedId: "a:1",
      shownId: "a:2",
      modalOpen: false,
      decidedHere: null,
    }).gone,
    null,
  );
  // Modal open on B while A leaves: A was not the one on screen, so nothing is claimed for A.
  assert.deepEqual(
    askDeparture({
      previous: { ids: ["a:1", "a:2"], modalOpen: true, modalAskId: "a:2" },
      currentIds: ["a:2"],
      selectedId: "a:2",
      shownId: "a:2",
      modalOpen: true,
      decidedHere: null,
    }).gone,
    null,
  );
  // No previous snapshot at all (first render): nothing is claimed.
  assert.deepEqual(
    askDeparture({
      previous: null,
      currentIds: [],
      selectedId: null,
      shownId: "",
      modalOpen: false,
      decidedHere: null,
    }).gone,
    null,
  );
});

test("askDeparture: a question answered from the chat of this page while the modal is CLOSED is not «elsewhere»; while the modal is OPEN on it, it is", () => {
  // Closed modal, q:t-1 answered from this page's chat: it leaves, nothing claimed.
  const closed = askDeparture({
    previous: { ids: ["q:t-1", "q:t-2"], modalOpen: false, modalAskId: null },
    currentIds: ["q:t-2"],
    selectedId: "q:t-1",
    shownId: "q:t-2",
    modalOpen: false,
    decidedHere: "q:t-1",
  });
  assert.deepEqual(closed, {
    next: { ids: ["q:t-2"], modalOpen: false, modalAskId: null },
    gone: null,
    selection: "q:t-2",
  });
  // Open modal on q:t-1, answered elsewhere (no decision from here).
  const open = askDeparture({
    previous: { ids: ["q:t-1", "q:t-2"], modalOpen: true, modalAskId: "q:t-1" },
    currentIds: ["q:t-2"],
    selectedId: "q:t-1",
    shownId: "q:t-2",
    modalOpen: true,
    decidedHere: null,
  });
  assert.deepEqual(open.gone, { id: "q:t-1", reason: "elsewhere" });
  // Open modal on q:t-1, answered from the modal itself (in flight here).
  const own = askDeparture({
    previous: { ids: ["q:t-1", "q:t-2"], modalOpen: true, modalAskId: "q:t-1" },
    currentIds: ["q:t-2"],
    selectedId: "q:t-1",
    shownId: "q:t-2",
    modalOpen: true,
    decidedHere: "q:t-1",
  });
  assert.deepEqual(own.gone, { id: "q:t-1", reason: "own" });
});

test("askDeparture: the «elsewhere» flag is a one-shot event — the render AFTER the departure (selection fixed to B) must not report it again, and B stays on screen", () => {
  // Regression: the modal was open on A; A is decided elsewhere. The
  // component records the note from `gone` of THIS render only. The next
  // render (same data, no person's move) has the selection already fixed to
  // B — the snapshot says the modal shows B — so `gone` is null and the note
  // must stay until the person moves (Next/Close/reopen/decide). Clearing it
  // from the derived `shownAskId` wiped it the very same commit it was set.
  const first = askDeparture({
    previous: { ids: ["a:1", "a:2"], modalOpen: true, modalAskId: "a:1" },
    currentIds: ["a:2"],
    selectedId: "a:1",
    shownId: "a:2",
    modalOpen: true,
    decidedHere: null,
  });
  assert.deepEqual(first.gone, { id: "a:1", reason: "elsewhere" });
  assert.equal(first.selection, "a:2");
  // Next render: the fixed selection (B) is what the modal shows now.
  const after = askDeparture({
    previous: first.next,
    currentIds: ["a:2"],
    selectedId: first.selection,
    shownId: "a:2",
    modalOpen: true,
    decidedHere: null,
  });
  assert.deepEqual(after, {
    next: { ids: ["a:2"], modalOpen: true, modalAskId: "a:2" },
    gone: null,
    selection: "a:2",
  });
  // Nothing about the departed A is claimed again on later renders.
  const quiet = askDeparture({
    previous: after.next,
    currentIds: ["a:2"],
    selectedId: "a:2",
    shownId: "a:2",
    modalOpen: true,
    decidedHere: null,
  });
  assert.deepEqual(quiet.gone, null);
});

test("departureLatchAfter: the «elsewhere» note lives while the selection stays where the departure fixed it, and a person's own move drops it", () => {
  // The departure fixed the selection to the next ask (a:2). The note was
  // raised for a:1 — comparing against the ask SHOWN (a:2) wiped it the same
  // render it was set; latching it to the selection left behind keeps it.
  const latch = { note: { approvalId: 1 }, selectionAfter: "a:2" };
  assert.deepEqual(departureLatchAfter(latch, "a:2"), latch);
  // A person's own move (Next to a:3, or closing the modal when nothing is
  // left) changes the selection: the note is dropped.
  assert.equal(departureLatchAfter(latch, "a:3"), null);
  assert.equal(departureLatchAfter(latch, null), null);
  assert.equal(departureLatchAfter(null, "a:2"), null);
  // Nothing left to show after the departure (selection null): the note
  // stays as long as the selection is still null.
  const alone = { note: { approvalId: 1 }, selectionAfter: null };
  assert.deepEqual(departureLatchAfter(alone, null), alone);
  assert.equal(departureLatchAfter(alone, "a:3"), null);
});

test("askDeparture: the selection always names an ask that exists now, or null when nothing is left", () => {
  // A selection pointing at a gone ask is fixed to what is shown.
  assert.equal(
    askDeparture({
      previous: { ids: ["a:1", "a:2"], modalOpen: false, modalAskId: null },
      currentIds: ["a:2"],
      selectedId: "a:1",
      shownId: "a:2",
      modalOpen: false,
      decidedHere: null,
    }).selection,
    "a:2",
  );
  // A live selection is kept as is (identity, not position).
  assert.equal(
    askDeparture({
      previous: { ids: ["a:1", "a:2"], modalOpen: false, modalAskId: null },
      currentIds: ["a:1", "a:2", "a:3"],
      selectedId: "a:2",
      shownId: "a:2",
      modalOpen: false,
      decidedHere: null,
    }).selection,
    "a:2",
  );
  // Nothing left: the selection is cleared (never a dangling id).
  assert.equal(
    askDeparture({
      previous: { ids: ["a:1"], modalOpen: true, modalAskId: "a:1" },
      currentIds: [],
      selectedId: "a:1",
      shownId: "",
      modalOpen: true,
      decidedHere: null,
    }).selection,
    null,
  );
});

test("approvalAskId and questionAskId: the ids match askId for both kinds", () => {
  const asks = buildAsks([approval(7)], [task("t-9", "awaiting_human", { question: "Q?" })], true);
  assert.deepEqual(asks.all.map(askId), ["a:7", "q:t-9"]);
  assert.equal(approvalAskId(7), askId(asks.all[0]!));
  assert.equal(questionAskId("t-9"), askId(asks.all[1]!));
});
