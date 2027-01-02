/**
 * Pure model of the "Earlier runs" fields of "New run": the initial state and
 * the kick-body fields for every combination of the two checkboxes.
 *
 * Contract: `POST /pwnagent/kick` accepts `same_app` and `ignore_history`,
 * strict booleans, false by default. Only the flags in true travel, and
 * `ignore_history` drops `same_app` (both set is a contradiction).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const { INITIAL_RUN_HISTORY, historyBody } = await import(
  pathToFileURL(ROOT + "/src/components/agents/runHistoryModel.ts").href
);

test("the initial state has both flags false", () => {
  assert.deepEqual(INITIAL_RUN_HISTORY, { sameApp: false, ignoreHistory: false });
});

test("neither flag checked sends no history field", () => {
  assert.deepEqual(historyBody({ sameApp: false, ignoreHistory: false }), {});
});

test("same app alone sends same_app true only", () => {
  assert.deepEqual(historyBody({ sameApp: true, ignoreHistory: false }), { same_app: true });
});

test("start from scratch alone sends ignore_history true only", () => {
  assert.deepEqual(historyBody({ sameApp: false, ignoreHistory: true }), { ignore_history: true });
});

test("start from scratch drops same_app when both are set", () => {
  assert.deepEqual(historyBody({ sameApp: true, ignoreHistory: true }), { ignore_history: true });
});
