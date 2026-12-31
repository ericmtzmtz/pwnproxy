/**
 * Actions that build a request need the COMPLETE flow: list rows are
 * summaries whose headers and bodies are null. `resolveActionFlow` is the
 * single gate that fetches the full flow and never falls back to a summary.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { createActionGuard, resolveActionFlow } from "../src/components/proxy/flowResolve.ts";

const full = {
  id: 42,
  method: "POST",
  url: "https://shop.test/api/orders",
  status_code: 201,
  request_headers: { Host: "shop.test", "content-type": "application/json" },
  response_headers: { "content-type": "application/json" },
  request_body: '{"a":1}',
  response_body: '{"id":7}',
  timestamp: "2026-12-29T10:00:00Z",
  duration_ms: 12,
  tls: true,
  error: null,
};

const summary = {
  id: 42,
  method: "POST",
  url: "https://shop.test/api/orders",
  status_code: 201,
  request_headers: null,
  response_headers: null,
  request_body: null,
  response_body: null,
  timestamp: "2026-12-29T10:00:00Z",
  duration_ms: 12,
  tls: true,
  error: null,
};

test("an action on a summary fetches the full flow by id and uses it", async () => {
  const calls: number[] = [];
  const resolved = await resolveActionFlow(summary, async (id) => {
    calls.push(id);
    return full;
  });
  assert.deepEqual(calls, [42]);
  assert.deepEqual(resolved, { flow: full });
});

test("a failed fetch returns null and never falls back to the summary payload", async () => {
  const resolved = await resolveActionFlow(summary, async () => {
    throw new Error("HTTP 500");
  });
  assert.equal(resolved, null);
});

test("a rejected promise and a non-object answer both resolve to null", async () => {
  const a = await resolveActionFlow(summary, () => Promise.reject(new Error("network down")));
  assert.equal(a, null);
  const b = await resolveActionFlow(summary, async () => null as never);
  assert.equal(b, null);
});

test("a double click while the action loads runs it once, and a later click runs again", async () => {
  const guard = createActionGuard();
  let runs = 0;
  let release!: () => void;
  const action = () => {
    runs += 1;
    return new Promise<void>((resolve) => {
      release = resolve;
    });
  };
  const first = guard.run("repeater:42", action);
  const second = guard.run("repeater:42", action);
  assert.equal(runs, 1, "the second click must not start a second action");
  assert.equal(guard.isBusy("repeater:42"), true);
  release();
  await Promise.all([first, second]);
  assert.equal(guard.isBusy("repeater:42"), false);
  // After it settles, a new click works.
  await guard.run("repeater:42", async () => {
    runs += 1;
  });
  assert.equal(runs, 2);
});

test("the guard is per key: two different actions or flows are not blocked", async () => {
  const guard = createActionGuard();
  let released = 0;
  const action = () =>
    new Promise<void>((resolve) => {
      released += 1;
      resolve();
    });
  await Promise.all([guard.run("repeater:42", action), guard.run("intruder:42", action), guard.run("repeater:7", action)]);
  assert.equal(released, 3);
});

test("a failed action releases the guard so it can be retried", async () => {
  const guard = createActionGuard();
  await assert.rejects(
    guard.run("repeater:42", async () => {
      throw new Error("boom");
    }),
    /boom/,
  );
  assert.equal(guard.isBusy("repeater:42"), false);
  let ran = false;
  await guard.run("repeater:42", async () => {
    ran = true;
  });
  assert.equal(ran, true);
});
