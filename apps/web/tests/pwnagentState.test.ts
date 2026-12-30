/**
 * Tests for the pure pwnagent chat/board presentation
 * (`pwnagentState.ts`): a server-sent body is data, never markup. A
 * `body`/`payload.body` carrying HTML tags must come back as the exact
 * same characters in the painted text — alive as a string, never
 * parsed — because the page paints it through JSX text interpolation
 * only (task 7.3 of `pwnagent`, same rule as `huntEventText.test.ts`).
 * The link derivation is pinned too: a card's finding goes to
 * `/reports`, each evidence flow to `/repeater`.
 *
 * Run with `npm test` (node --test, type stripping; no extra
 * dependencies). Expected values come from the contract, never from
 * the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  formatPwnAgentMessageText,
  formatPwnAgentRunCost,
  groupPwnAgentTasksByStatus,
  hasPwnAgentMessageGap,
  isTerminalPwnAgentRunStatus,
  mergePwnAgentMessages,
  mergePwnAgentTasks,
  pwnAgentMessageLinks,
} from "../src/components/pwnagent/pwnagentState.ts";
import type {
  PwnAgentMessage,
  PwnAgentTask,
  PwnAgentTurn,
} from "../src/api/pwnagent/types.ts";

function message(overrides: Partial<PwnAgentMessage> = {}): PwnAgentMessage {
  return {
    id: 7,
    run_id: "a1b2c3d4",
    ts: "2026-12-29T10:05:00+00:00",
    author_kind: "human",
    author: "human",
    kind: "text",
    body: "hola",
    payload: null,
    in_reply_to: null,
    task_id: null,
    ...overrides,
  };
}

function card(overrides: Partial<PwnAgentMessage> = {}): PwnAgentMessage {
  return message({
    kind: "card",
    author_kind: "agent",
    author: "checker",
    body: "",
    payload: {
      type: "finding",
      title: "IDOR en facturas",
      body: "detalle libre",
      finding_id: 42,
      evidence_flow_ids: [11, 12],
    },
    ...overrides,
  });
}

function task(overrides: Partial<PwnAgentTask> = {}): PwnAgentTask {
  return {
    id: "task-1",
    run_id: "a1b2c3d4",
    title: "Revisar endpoint",
    role: "checker",
    role_version: null,
    host: "api.target.test",
    question: null,
    hypothesis: null,
    request: null,
    expected: null,
    budget: null,
    status: "proposed",
    priority: 50,
    parent_id: null,
    created_by: "human",
    created_at: "2026-12-29T10:00:00+00:00",
    updated_at: "2026-12-29T10:00:00+00:00",
    closed_at: null,
    summary: null,
    agent_state: null,
    ...overrides,
  };
}

function turn(overrides: Partial<PwnAgentTurn> = {}): PwnAgentTurn {
  return {
    id: 1,
    run_id: "a1b2c3d4",
    state: "done",
    trigger: "kickoff",
    trigger_ref: null,
    created_at: "2026-12-29T10:00:00+00:00",
    started_at: null,
    ended_at: null,
    cost: 0.1,
    cost_unknown_calls: 0,
    model: null,
    error: null,
    cancel_requested: false,
    ...overrides,
  };
}

test("a text body with <script>/HTML stays verbatim text", () => {
  const script = "<script>alert(1)</script>";
  const line = formatPwnAgentMessageText(message({ body: script }));
  assert.equal(line, script);
});

test("a card payload with <script>/HTML stays verbatim text (title, then body)", () => {
  const script = "<script>alert(1)</script>";
  const line = formatPwnAgentMessageText(
    card({
      payload: {
        type: "candidate",
        title: "<b>titulo</b>",
        body: script,
      },
    }),
  );
  assert.equal(line, `<b>titulo</b>\n${script}`);
});

test("a card without payload falls back to its body, verbatim", () => {
  const line = formatPwnAgentMessageText(
    card({ payload: null, body: "<i>cuerpo</i>" }),
  );
  assert.equal(line, "<i>cuerpo</i>");
});

test("a card links its finding to /reports and each evidence flow to /repeater", () => {
  assert.deepEqual(pwnAgentMessageLinks(card()), [
    { href: "/reports", label: "Hallazgo #42" },
    { href: "/repeater", label: "Flow #11" },
    { href: "/repeater", label: "Flow #12" },
  ]);
});

test("a card with a string finding_id links it the same way", () => {
  assert.deepEqual(
    pwnAgentMessageLinks(
      card({ payload: { type: "finding", title: "t", body: "b", finding_id: "f-9" } }),
    ),
    [{ href: "/reports", label: "Hallazgo #f-9" }],
  );
});

test("a text message and a card without ids carry no links", () => {
  assert.deepEqual(pwnAgentMessageLinks(message()), []);
  assert.deepEqual(
    pwnAgentMessageLinks(card({ payload: { type: "summary", title: "t", body: "b" } })),
    [],
  );
});

test("merging messages deduplicates by id and keeps ascending order", () => {
  const merged = mergePwnAgentMessages(
    [message({ id: 2 }), message({ id: 1 })],
    [message({ id: 2, body: "nuevo" }), message({ id: 3 })],
  );
  assert.deepEqual(
    merged.map((m) => m.id),
    [1, 2, 3],
  );
  assert.equal(merged[1].body, "nuevo");
});

test("a live id past max+1 is a gap; the next id and old ids are not", () => {
  assert.equal(hasPwnAgentMessageGap(4, 6), true);
  assert.equal(hasPwnAgentMessageGap(4, 5), false);
  assert.equal(hasPwnAgentMessageGap(4, 4), false);
  assert.equal(hasPwnAgentMessageGap(0, 1), false);
});

test("terminal run statuses are exactly the four closers", () => {
  for (const status of ["completed", "failed", "stopped_on_proof", "abandoned"]) {
    assert.equal(isTerminalPwnAgentRunStatus(status), true, status);
  }
  for (const status of ["running", "awaiting_approval"]) {
    assert.equal(isTerminalPwnAgentRunStatus(status), false, status);
  }
});

test("run cost sums priced turns; unpriced data marks the total partial", () => {
  assert.equal(
    formatPwnAgentRunCost([turn({ cost: 0.1 }), turn({ id: 2, cost: 0.32 })]),
    "$0.42",
  );
  assert.equal(
    formatPwnAgentRunCost([
      turn({ cost: 0.1 }),
      turn({ id: 2, cost: 0.32, cost_unknown_calls: 2 }),
    ]),
    "~$0.42 (partial cost, 2 calls with no data)",
  );
  assert.equal(formatPwnAgentRunCost([turn({ cost: null })]), "~$0.00 (partial cost, 0 calls with no data)");
  assert.equal(formatPwnAgentRunCost([]), "$0.00");
});

test("board grouping follows workflow order, urgent first inside a column", () => {
  const columns = groupPwnAgentTasksByStatus([
    task({ id: "a", status: "proposed", priority: 90 }),
    task({ id: "b", status: "proposed", priority: 10 }),
    task({ id: "c", status: "done", priority: 50 }),
    task({ id: "d", status: "in_progress", priority: 50 }),
  ]);
  assert.deepEqual(
    columns.map((c) => [c.status, c.tasks.map((t) => t.id)]),
    [
      ["proposed", ["b", "a"]],
      ["in_progress", ["d"]],
      ["awaiting_human", []],
      ["blocked", []],
      ["done", ["c"]],
      ["discarded", []],
    ],
  );
});

test("merging tasks upserts by id (live notice replaces the row)", () => {
  const merged = mergePwnAgentTasks(
    [task({ id: "a", status: "proposed" })],
    [task({ id: "a", status: "done" }), task({ id: "b" })],
  );
  assert.deepEqual(
    merged.map((t) => [t.id, t.status]),
    [
      ["a", "done"],
      ["b", "proposed"],
    ],
  );
});
