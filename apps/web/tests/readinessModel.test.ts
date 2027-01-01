/**
 * Behaviour tests for `readinessModel.ts`, the pure logic behind the roles
 * notice of «New run».
 *
 * Expected values come from the published contract
 * (`docs/api.md` «Roles readiness», `pwnproxy/services/pwnagent/readiness.py`)
 * and never from what the implementation returns. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  extractRoles,
  readinessNotice,
  readinessRows,
  settleReadiness,
} from "../src/components/agents/readinessModel.ts";

test("all ok: nothing is shown", () => {
  const notice = readinessNotice({
    roles: [
      { key: "orchestrator", status: "ok", text: null },
      { key: "reviewer", status: "ok", text: null },
    ],
  });
  assert.deepEqual(notice, { kind: "none" });
});

test("missing orchestrator: its row is shown with the server's own sentence, in order", () => {
  const notice = readinessNotice({
    roles: [
      {
        key: "orchestrator",
        status: "missing",
        text: "Runs use generic instructions and the default model",
      },
      { key: "reviewer", status: "ok", text: null },
    ],
  });
  assert.deepEqual(notice, {
    kind: "notice",
    roles: [
      {
        key: "orchestrator",
        name: "Orchestrator",
        status: "missing",
        text: "Runs use generic instructions and the default model",
      },
    ],
  });
});

test("both not ok: rows keep the server's order", () => {
  const notice = readinessNotice({
    roles: [
      {
        key: "orchestrator",
        status: "disabled",
        text: "The orchestrator is disabled but runs still use it",
      },
      {
        key: "reviewer",
        status: "disabled",
        text: "Reviews stay blocked until the reviewer role is enabled",
      },
    ],
  });
  assert.deepEqual(notice, {
    kind: "notice",
    roles: [
      {
        key: "orchestrator",
        name: "Orchestrator",
        status: "disabled",
        text: "The orchestrator is disabled but runs still use it",
      },
      {
        key: "reviewer",
        name: "Reviewer",
        status: "disabled",
        text: "Reviews stay blocked until the reviewer role is enabled",
      },
    ],
  });
});

test("unknown status with the server's sentence is shown as sent, name from its key", () => {
  const notice = readinessNotice({
    roles: [{ key: "reviewer", status: "stale", text: "Catalog version mismatch" }],
  });
  assert.deepEqual(notice, {
    kind: "notice",
    roles: [{ key: "reviewer", name: "Reviewer", status: "stale", text: "Catalog version mismatch" }],
  });
});

test("unknown status with no sentence is not shown: never an invented alarm", () => {
  const notice = readinessNotice({
    roles: [
      { key: "orchestrator", status: "ok", text: null },
      { key: "reviewer", status: "stale", text: null },
    ],
  });
  assert.deepEqual(notice, { kind: "none" });
});

test("unknown role key uses the label fallback, never the raw snake_case", () => {
  const notice = readinessNotice({
    roles: [{ key: "review_helper", status: "missing", text: "No helper role" }],
  });
  assert.deepEqual(notice, {
    kind: "notice",
    roles: [{ key: "review_helper", name: "Review helper", status: "missing", text: "No helper role" }],
  });
});

test("a known non-ok status with no text still shows the row, with no sentence invented", () => {
  const notice = readinessNotice({
    roles: [{ key: "reviewer", status: "missing", text: null }],
  });
  assert.deepEqual(notice, {
    kind: "notice",
    roles: [{ key: "reviewer", name: "Reviewer", status: "missing", text: null }],
  });
});

test("blank text counts as no sentence", () => {
  const notice = readinessNotice({
    roles: [{ key: "orchestrator", status: "missing", text: "   " }],
  });
  assert.deepEqual(notice, {
    kind: "notice",
    roles: [{ key: "orchestrator", name: "Orchestrator", status: "missing", text: null }],
  });
});

test("a row with an empty key is skipped", () => {
  assert.deepEqual(
    readinessRows([{ key: "  ", status: "missing", text: "Something" }]),
    [],
  );
});

test("empty roles list: nothing to show (not an error)", () => {
  assert.deepEqual(readinessNotice({ roles: [] }), { kind: "none" });
});

test("malformed answers are invalid, never a notice", () => {
  const bad: unknown[] = [
    null,
    undefined,
    "roles",
    42,
    [],
    {},
    { roles: "nope" },
    { roles: null },
    { roles: [null] },
    { roles: ["orchestrator"] },
    { roles: [{ status: "missing", text: "x" }] },
    { roles: [{ key: "reviewer", status: 3, text: "x" }] },
    { roles: [{ key: "reviewer", status: "missing", text: { html: "<b>x</b>" } }] },
  ];
  for (const value of bad) {
    assert.deepEqual(readinessNotice(value), { kind: "invalid" }, JSON.stringify(value) ?? "undefined");
    assert.equal(extractRoles(value), null);
  }
});

test("valid shapes extract their roles as sent", () => {
  assert.deepEqual(
    extractRoles({
      roles: [
        { key: "orchestrator", status: "ok", text: null },
        { key: "reviewer", status: "missing", text: "Reviews stay blocked" },
      ],
    }),
    [
      { key: "orchestrator", status: "ok", text: null },
      { key: "reviewer", status: "missing", text: "Reviews stay blocked" },
    ],
  );
  // `text` absent is the same as null.
  assert.deepEqual(extractRoles({ roles: [{ key: "reviewer", status: "ok" }] }), [
    { key: "reviewer", status: "ok", text: null },
  ]);
});

test("a failed request reads as could-not-check, never as an ok notice", () => {
  assert.deepEqual(settleReadiness({ ok: false }), { kind: "invalid" });
  assert.deepEqual(settleReadiness({ ok: true, body: { roles: [] } }), { kind: "none" });
  assert.deepEqual(settleReadiness({ ok: true, body: "nope" }), { kind: "invalid" });
  assert.deepEqual(
    settleReadiness({
      ok: true,
      body: { roles: [{ key: "reviewer", status: "missing", text: "Reviews stay blocked" }] },
    }),
    {
      kind: "notice",
      roles: [
        {
          key: "reviewer",
          name: "Reviewer",
          status: "missing",
          text: "Reviews stay blocked",
        },
      ],
    },
  );
});
