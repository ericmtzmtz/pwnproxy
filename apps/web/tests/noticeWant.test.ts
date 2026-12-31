/**
 * Tests for the rule that decides WHICH read a live notice asks for
 * (`wantForNotice` in `workspaceLoad.ts`).
 *
 * The rules come from what the server really publishes when a run moves:
 *
 * - A task that pauses for an approval is NOT announced with a `hunt.event`:
 *   `turn._apply_result` calls `hunt.create_approval` and then posts a
 *   `pwnagent.message` (`kind: "question"`, `payload.approval_id`) and patches
 *   the task to `awaiting_human` (`pwnagent.board`). Those two notices are the
 *   ones that must ask for the approvals list, at once.
 * - A brake question (`payload.brake`) only moves the run's state.
 * - A board notice asks for the approvals list when the task enters or leaves
 *   `awaiting_human`; a burst of notices of a task that stays there changes
 *   nothing and must not re-read approvals every time.
 * - A turn notice (a turn starts or ends) moves the run's state.
 * - Presence and system hunt events keep asking what they asked before.
 *
 * Expected values come from those rules, never from the implementation.
 * Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  APPROVALS_WANT,
  CHEAP_WANT,
  NOTHING_WANT,
  wantForNotice,
  type LoadWant,
} from "../src/components/agents/workspaceLoad.ts";
import type { PwnAgentMessage, PwnAgentTask } from "../src/api/pwnagent/types.ts";

function task(id: string, status: string): PwnAgentTask {
  return {
    id,
    run_id: "run-1",
    title: "t",
    role: "pwnproxy",
    role_version: 1,
    host: "example.test",
    question: null,
    hypothesis: null,
    request: null,
    expected: null,
    budget: null,
    status,
    priority: 1,
    parent_id: null,
    created_by: "orchestrator",
    created_at: "2026-12-31T10:00:00Z",
    updated_at: "2026-12-31T10:00:00Z",
    closed_at: null,
    summary: null,
    agent_state: null,
  };
}

function message(payload: PwnAgentMessage["payload"], kind = "question"): PwnAgentMessage {
  return {
    id: 7,
    run_id: "run-1",
    ts: "2026-12-31T10:00:00Z",
    author_kind: "agent",
    author: "pwnproxy",
    kind,
    body: "Needs approval: delete on example.test",
    payload,
    in_reply_to: null,
    task_id: "task-1",
  };
}

function notice(type: string, data: unknown) {
  return { type, data };
}

function allWants(): LoadWant[] {
  return [NOTHING_WANT, CHEAP_WANT, APPROVALS_WANT];
}

/* ------------------------------------------------------------------------- */
/* pwnagent.message                                                          */
/* ------------------------------------------------------------------------- */

test("a question carrying an approval_id asks for approvals at once", () => {
  const got = wantForNotice(
    notice("pwnagent.message", message({ approval_id: 42, task_id: "task-1" })),
    undefined,
  );
  assert.deepEqual(got, APPROVALS_WANT);
});

test("a question carrying an approval_id asks for approvals even when it is a duplicate id", () => {
  const got = wantForNotice(
    notice("pwnagent.message", message({ approval_id: 42, task_id: "task-1" })),
    undefined,
    true,
  );
  assert.deepEqual(got, APPROVALS_WANT);
});

test("a brake question only asks for the run state", () => {
  for (const brake of ["cost", "turns", "suggest_stop"]) {
    const got = wantForNotice(notice("pwnagent.message", message({ brake })), undefined);
    assert.deepEqual(got, CHEAP_WANT, `brake=${brake}`);
  }
});

test("a brake question is cheap even when it is a duplicate id", () => {
  const got = wantForNotice(
    notice("pwnagent.message", message({ brake: "cost" })),
    undefined,
    true,
  );
  assert.deepEqual(got, CHEAP_WANT);
});

test("a plain question, a text message and a message with no payload only ask for the run state", () => {
  assert.deepEqual(
    wantForNotice(notice("pwnagent.message", message(null)), undefined),
    CHEAP_WANT,
  );
  assert.deepEqual(
    wantForNotice(notice("pwnagent.message", message({ title: "card" }, "card")), undefined),
    CHEAP_WANT,
  );
  assert.deepEqual(wantForNotice(notice("pwnagent.message", message({})), undefined), CHEAP_WANT);
});

test("an approval_id of 0 still counts as an approval", () => {
  // The id is a positive integer on the server; 0 is invented only to check
  // the rule keys on presence, never on truthiness.
  const got = wantForNotice(notice("pwnagent.message", message({ approval_id: 0 })), undefined);
  assert.deepEqual(got, APPROVALS_WANT);
});

/* ------------------------------------------------------------------------- */
/* pwnagent.board                                                            */
/* ------------------------------------------------------------------------- */

test("a board task entering awaiting_human asks for approvals", () => {
  const got = wantForNotice(
    notice("pwnagent.board", task("task-1", "awaiting_human")),
    task("task-1", "in_progress"),
  );
  assert.deepEqual(got, APPROVALS_WANT);
});

test("a board task that was in awaiting_human and left asks for approvals", () => {
  const got = wantForNotice(
    notice("pwnagent.board", task("task-1", "in_progress")),
    task("task-1", "awaiting_human"),
  );
  assert.deepEqual(got, APPROVALS_WANT);
});

test("a board task awaiting_human that stays awaiting_human only asks for the run state", () => {
  const got = wantForNotice(
    notice("pwnagent.board", task("task-1", "awaiting_human")),
    task("task-1", "awaiting_human"),
  );
  assert.deepEqual(got, CHEAP_WANT);
});

test("a board task nobody had seen before and already awaiting_human asks for approvals", () => {
  const got = wantForNotice(
    notice("pwnagent.board", task("task-9", "awaiting_human")),
    undefined,
  );
  assert.deepEqual(got, APPROVALS_WANT);
});

test("a board task nobody had seen before and not awaiting_human only asks for the run state", () => {
  const got = wantForNotice(notice("pwnagent.board", task("task-9", "proposed")), undefined);
  assert.deepEqual(got, CHEAP_WANT);
});

test("board notices that never touch awaiting_human only ask for the run state", () => {
  const cases: Array<[string, PwnAgentTask | undefined, string]> = [
    ["proposed", task("task-1", "proposed"), "in_progress"],
    ["done", task("task-1", "done"), "in_progress"],
    ["blocked", task("task-1", "blocked"), "in_progress"],
    ["cancelled", task("task-1", "cancelled"), "in_progress"],
  ];
  for (const [label, before, next] of cases) {
    assert.deepEqual(
      wantForNotice(notice("pwnagent.board", task("task-1", next)), before),
      CHEAP_WANT,
      label,
    );
  }
});

test("a burst of identical awaiting_human board notices asks for approvals once", () => {
  let previous: PwnAgentTask | undefined = task("task-1", "in_progress");
  const wants: LoadWant[] = [];
  for (let i = 0; i < 5; i += 1) {
    const row = task("task-1", "awaiting_human");
    wants.push(wantForNotice(notice("pwnagent.board", row), previous));
    previous = row;
  }
  assert.deepEqual(wants, [APPROVALS_WANT, CHEAP_WANT, CHEAP_WANT, CHEAP_WANT, CHEAP_WANT]);
});

test("a board notice of another task does not re-ask for approvals of one that stays awaiting_human", () => {
  const got = wantForNotice(
    notice("pwnagent.board", task("task-2", "in_progress")),
    task("task-2", "proposed"),
  );
  assert.deepEqual(got, CHEAP_WANT);
});

/* ------------------------------------------------------------------------- */
/* pwnagent.turn, pwnagent.presence, hunt.event                              */
/* ------------------------------------------------------------------------- */

test("a turn notice asks for the run state (a turn starting or ending moves the orchestrator)", () => {
  const got = wantForNotice(
    notice("pwnagent.turn", { id: 3, run_id: "run-1", state: "done" }),
    undefined,
  );
  assert.deepEqual(got, CHEAP_WANT);
});

test("a turn notice of a queued or running turn also asks for the run state", () => {
  for (const state of ["queued", "running", "done", "failed", "cancelled"]) {
    assert.deepEqual(
      wantForNotice(notice("pwnagent.turn", { id: 3, run_id: "run-1", state }), undefined),
      CHEAP_WANT,
      state,
    );
  }
});

test("a presence notice only asks for the run state", () => {
  assert.deepEqual(wantForNotice(notice("pwnagent.presence", { name: "eric" }), undefined), CHEAP_WANT);
});

test("a system hunt.event asks for approvals plus state", () => {
  const got = wantForNotice(
    notice("hunt.event", { run_id: "run-1", event_type: "awaiting_approval" }),
    undefined,
  );
  assert.deepEqual(got, APPROVALS_WANT);
});

test("a non-system hunt.event asks for nothing", () => {
  const got = wantForNotice(
    notice("hunt.event", { run_id: "run-1", event_type: "request_sent" }),
    undefined,
  );
  assert.deepEqual(got, NOTHING_WANT);
});

test("an unknown topic asks for nothing", () => {
  assert.deepEqual(wantForNotice(notice("pwnagent.other", { id: 1 }), undefined), NOTHING_WANT);
});

test("no notice ever asks for the expensive board or turns read", () => {
  const notices = [
    notice("pwnagent.message", message({ approval_id: 42 })),
    notice("pwnagent.message", message({ brake: "cost" })),
    notice("pwnagent.board", task("task-1", "awaiting_human")),
    notice("pwnagent.turn", { id: 3 }),
    notice("pwnagent.presence", {}),
    notice("hunt.event", { run_id: "run-1", event_type: "awaiting_approval" }),
  ];
  for (const n of notices) {
    for (const previous of [undefined, task("task-1", "in_progress")]) {
      const got = wantForNotice(n, previous);
      assert.deepEqual([got.board, got.turns, got.chat], [false, false, false], n.type);
      assert.ok(allWants().some((w) => JSON.stringify(w) === JSON.stringify(got)), n.type);
    }
  }
});

test("a question whose approval_id is null asks for nothing more than the run state", () => {
  const got = wantForNotice(
    notice("pwnagent.message", message({ approval_id: null as unknown as number, task_id: "task-1" })),
    undefined,
  );
  assert.deepEqual(got, CHEAP_WANT);
});
