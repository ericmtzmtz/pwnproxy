/**
 * `terminalReason` (`agents/boardModel.ts`) reads a blocked task's `summary`
 * for the reason a terminal run stopped. Since the light board
 * (`summary=preview`, contract v1) that row can be a cut preview
 * (`summary_truncated: true`): the reason printed must never read as the whole
 * text, so a cut summary ends in «…».
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { terminalReason } from "../src/components/agents/boardModel.ts";
import type { PwnAgentTask } from "../src/api/pwnagent/types.ts";

const PREFIX = "x".repeat(300);

function blockedTask(over: Partial<PwnAgentTask> = {}): PwnAgentTask {
  return {
    id: "t1",
    run_id: "run-1",
    title: "Task",
    role: "api-audit",
    role_version: 1,
    host: null,
    question: null,
    hypothesis: null,
    request: null,
    expected: null,
    budget: null,
    status: "blocked",
    priority: 50,
    parent_id: null,
    created_by: "orchestrator",
    created_at: "2026-12-31T10:00:00Z",
    updated_at: "2026-12-31T10:05:00Z",
    closed_at: null,
    summary: "no credentials for the staging login",
    agent_state: null,
    ...over,
  };
}

test("terminalReason: a blocked task's whole summary is printed as is", () => {
  assert.equal(
    terminalReason([blockedTask()], null, null),
    "Task blocked: no credentials for the staging login",
  );
});

test("terminalReason: a cut preview of a blocked task ends in an ellipsis", () => {
  const reason = terminalReason(
    [blockedTask({ summary: PREFIX, summary_truncated: true })],
    null,
    null,
  );
  assert.equal(reason, `Task blocked: ${PREFIX}…`);
  assert.equal(reason.endsWith("…"), true, "a cut reason never reads as complete");
});

test("terminalReason: the last failed turn's error and the run summary still come first", () => {
  const task = blockedTask({ summary: PREFIX, summary_truncated: true });
  assert.equal(
    terminalReason([task], { error: "provider refused the call" } as never, "run summary"),
    "provider refused the call",
  );
  assert.equal(terminalReason([task], null, "run summary"), "run summary");
  assert.equal(terminalReason([], null, null), "No reason recorded");
});
