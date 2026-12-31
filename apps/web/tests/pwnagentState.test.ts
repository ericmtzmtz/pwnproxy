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
  hasPwnAgentMessageGap,
  isTerminalPwnAgentRunStatus,
  mergePwnAgentMessages,
  mergePwnAgentTasks,
  pwnAgentMessageLinks,
  reconcileHuntApprovals,
  reconcileList,
  sameJsonValue,
} from "../src/components/agents/pwnagentState.ts";
import type { PwnAgentMessage, PwnAgentTask } from "../src/api/pwnagent/types.ts";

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
    { href: "/reports", label: "Finding #42" },
    { href: "/repeater", label: "Flow #11" },
    { href: "/repeater", label: "Flow #12" },
  ]);
});

test("a card with a string finding_id links it the same way", () => {
  assert.deepEqual(
    pwnAgentMessageLinks(
      card({ payload: { type: "finding", title: "t", body: "b", finding_id: "f-9" } }),
    ),
    [{ href: "/reports", label: "Finding #f-9" }],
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

test("an unchanged row keeps its object and an unchanged list keeps its array", () => {
  const a = task({ id: "a", status: "proposed", priority: 50 });
  const b = task({ id: "b", status: "proposed", priority: 10 });
  const before = [a, b];
  const merged = mergePwnAgentTasks(before, [{ ...a }, { ...b }]);
  assert.equal(merged, before); // same array
  assert.equal(merged[0], a); // same object
  assert.equal(merged[1], b);
});

test("merging a live task that changed only one field keeps the other rows", () => {
  const a = task({ id: "a", status: "proposed", priority: 50 });
  const b = task({ id: "b", status: "proposed", priority: 10 });
  const bCopy = { ...b };
  const before = [a, b];
  const next = mergePwnAgentTasks(before, [{ ...a, priority: 99 }]);
  assert.notEqual(next, before); // the list changed
  assert.deepEqual(next[0].priority, 99);
  assert.equal(next[1], b); // untouched row keeps its object
  assert.notEqual(next[1], bCopy);
});

test("merging a message that did not change keeps the old object and the old array", () => {
  const one = message({ id: 1, body: "hola" });
  const two = message({ id: 2, body: "adios" });
  const before = [one, two];
  const next = mergePwnAgentMessages(before, [{ ...one }, { ...two }]);
  assert.equal(next, before);
  assert.equal(next[0], one);
});

test("sameJsonValue compares nested content, not just updated_at", () => {
  assert.equal(sameJsonValue({ a: 1, b: [1, { c: 2 }] }, { a: 1, b: [1, { c: 2 }] }), true);
  assert.equal(sameJsonValue({ a: 1, b: [1, { c: 2 }] }, { a: 1, b: [1, { c: 3 }] }), false);
  assert.equal(sameJsonValue({ a: 1, b: null }, { a: 1, b: null }), true);
  assert.equal(sameJsonValue({ a: 1 }, { a: 1, b: 2 }), false);
  assert.equal(sameJsonValue([1, 2], [2, 1]), false);
  assert.equal(sameJsonValue(null, undefined), false);
  assert.equal(sameJsonValue(1, 1), true);
  assert.equal(sameJsonValue("x", { x: "x" }), false);
});

test("reconcileList keeps old objects and returns the old array when nothing changed", () => {
  const a = task({ id: "a", status: "proposed" });
  const b = task({ id: "b", status: "done" });
  const before = [a, b];
  const next = reconcileList(before, [{ ...a }, { ...b }], (t) => t.id);
  assert.equal(next, before);
  // A real change replaces only that row.
  const changed = reconcileList(before, [{ ...a }, { ...b, status: "failed" }], (t) => t.id);
  assert.equal(changed[0], a);
  assert.deepEqual(changed[1].status, "failed");
  assert.notEqual(changed[1], b);
});

test("reconcileList respects a deletion (incoming list is the authority)", () => {
  const a = task({ id: "a" });
  const b = task({ id: "b" });
  const next = reconcileList([a, b], [{ ...b }], (t) => t.id);
  assert.deepEqual(
    next.map((t) => t.id),
    ["b"],
  );
  assert.equal(next[0], b); // the surviving row keeps its object
});

test("reconcileList handles reorder: same content, new order, new array", () => {
  const a = task({ id: "a" });
  const b = task({ id: "b" });
  const before = [a, b];
  const next = reconcileList(before, [{ ...b }, { ...a }], (t) => t.id);
  assert.notEqual(next, before);
  assert.equal(next[0], b);
  assert.equal(next[1], a);
});

test("reconcileHuntApprovals reuses unchanged approvals and drops decided ones", () => {
  const pending = { id: 1, run_id: "r", action: {}, status: "pending", requested_at: "t", decided_at: null, decided_by: null, decision_reason: null };
  const kept = { ...pending, id: 2 };
  const before = [pending, kept];
  const same = reconcileHuntApprovals(before, [{ ...pending }, { ...kept }]);
  assert.equal(same, before);
  // One approval decided and removed from the pending list.
  const next = reconcileHuntApprovals(before, [{ ...kept }]);
  assert.deepEqual(
    next.map((x) => x.id),
    [2],
  );
  assert.equal(next[0], kept);
});
