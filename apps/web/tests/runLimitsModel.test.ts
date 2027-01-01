/**
 * Behaviour tests for `runLimitsModel.ts`, the pure logic behind the mode and
 * limits fields of «New run».
 *
 * Expected values come from the published contract (`docs/api.md` "Run limits
 * and mode", `pwnproxy/services/pwnagent/run_limits.py`) and never from what
 * the implementation returns. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  acceptsDecimals,
  changesFrom,
  draftFrom,
  fieldKey,
  fieldRange,
  isRunLimitsResponse,
  validateDraft,
} from "../src/components/agents/runLimitsModel.ts";
import type { RunLimitsResponse } from "../src/api/pwnagent/limits/types.ts";

/** The `GET /limits` body of `docs/api.md`, with values as the server sends them. */
function answer(over: Partial<RunLimitsResponse> = {}): RunLimitsResponse {
  return {
    mode: "ask_me",
    modes: [
      { id: "ask_me", label: "Ask me" },
      { id: "yolo", label: "YOLO" },
    ],
    limits: [
      { key: "cost_usd", label: "Cost", unit: "usd", value: 5, default: 5, min: 0.5, max: 500, required_in: ["ask_me", "yolo"] },
      { key: "duration_s", label: "Duration", unit: "seconds", value: 14400, default: 14400, min: 600, max: 259200, required_in: ["ask_me", "yolo"] },
      { key: "llm_calls", label: "Model calls", unit: "calls", value: 1000, default: 1000, min: 10, max: 50000, required_in: ["ask_me", "yolo"] },
      { key: "requests_per_host", label: "Requests per host", unit: "requests", value: 1000, default: 1000, min: 1, max: 100000, required_in: ["ask_me", "yolo"] },
      { key: "idle_turns", label: "Turns without progress", unit: "turns", value: 5, default: 5, min: 1, max: 50, required_in: ["ask_me", "yolo"] },
    ],
    ...over,
  };
}

/* ---------- shape validation ---------- */

test("a real answer has the published shape", () => {
  assert.equal(isRunLimitsResponse(answer()), true);
});

test("an answer with a missing or malformed part is refused", () => {
  assert.equal(isRunLimitsResponse(null), false);
  assert.equal(isRunLimitsResponse("nope"), false);
  assert.equal(isRunLimitsResponse({ mode: "ask_me", modes: [], limits: [] }), false);
  assert.equal(isRunLimitsResponse({ mode: "ask_me", modes: [{ id: "ask_me" }], limits: [] }), false);
  assert.equal(isRunLimitsResponse({ mode: "", modes: [{ id: "ask_me", label: "Ask me" }], limits: [] }), false);
  const broken = answer();
  // @ts-expect-error deliberately malformed: a limit without its max bound
  delete (broken.limits[0] as Record<string, unknown>).max;
  assert.equal(isRunLimitsResponse(broken), false);
  const noRequired = answer();
  (noRequired.limits[0] as unknown as Record<string, unknown>).required_in = "yolo";
  assert.equal(isRunLimitsResponse(noRequired), false);
});

/* ---------- draft ---------- */

test("a draft shows the server's mode and values, the duration in hours", () => {
  const draft = draftFrom(answer());
  assert.deepEqual(draft, {
    mode: "ask_me",
    values: {
      cost_usd: "5",
      duration_s: "4",
      llm_calls: "1000",
      requests_per_host: "1000",
      idle_turns: "5",
    },
  });
});

test("a draft with decimals and an odd duration keeps the server's numbers", () => {
  const res = answer();
  res.limits[0].value = 0.75;
  res.limits[1].value = 5400;
  const draft = draftFrom(res);
  assert.equal(draft.values.cost_usd, "0.75");
  assert.equal(draft.values.duration_s, "1.5");
});

/* ---------- decimals ---------- */

test("only the usd limit accepts decimals", () => {
  const res = answer();
  assert.equal(acceptsDecimals(res.limits[0]), true);
  for (const entry of res.limits.slice(1)) assert.equal(acceptsDecimals(entry), false);
});

test("a whole limit with a decimal point is refused, and nothing is sent", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.values.llm_calls = "12.5";
  const errors = validateDraft(res, draft);
  assert.deepEqual(Object.keys(errors), ["llm_calls"]);
  assert.deepEqual(changesFrom(res, draft), {});
});

test("cost_usd accepts a decimal and sends it", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.values.cost_usd = "2.5";
  assert.deepEqual(validateDraft(res, draft), {});
  assert.deepEqual(changesFrom(res, draft), { limits: { cost_usd: 2.5 } });
});

/* ---------- validation against the server's range ---------- */

test("out-of-range values are refused at both bounds", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.values.cost_usd = "0.4";
  draft.values.llm_calls = "50001";
  draft.values.idle_turns = "0";
  draft.values.requests_per_host = "100001";
  const errors = validateDraft(res, draft);
  assert.deepEqual(Object.keys(errors).sort(), [
    "cost_usd",
    "idle_turns",
    "llm_calls",
    "requests_per_host",
  ]);
});

test("the exact bounds are accepted", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.values.cost_usd = "0.5";
  draft.values.llm_calls = "50000";
  draft.values.idle_turns = "1";
  draft.values.requests_per_host = "100000";
  draft.values.duration_s = "0.17";
  assert.deepEqual(validateDraft(res, draft), {});
});

test("the duration range is shown in hours with at most two decimals", () => {
  const res = answer();
  assert.deepEqual(fieldRange(res.limits[1]), "0.17–72 hours");
  assert.deepEqual(fieldRange(res.limits[0]), "0.5–500 usd");
  assert.deepEqual(fieldRange(res.limits[2]), "10–50000 calls");
});

test("the shown duration bounds are accepted and 0.17 h is 612 s", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.values.duration_s = "0.17";
  assert.deepEqual(validateDraft(res, draft), {});
  assert.deepEqual(changesFrom(res, draft), { limits: { duration_s: 612 } });
  draft.values.duration_s = "72";
  assert.deepEqual(validateDraft(res, draft), {});
  assert.deepEqual(changesFrom(res, draft), { limits: { duration_s: 259200 } });
});

test("a duration below the shown minimum is refused, with the message in hours", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.values.duration_s = "0.16";
  assert.deepEqual(validateDraft(res, draft), {
    duration_s: "Duration must be a number between 0.17 and 72 hours.",
  });
});

test("a saved duration of 1000 s shows as 0.28 and counts as untouched", () => {
  const res = answer();
  res.limits[1].value = 1000;
  const draft = draftFrom(res);
  assert.equal(draft.values.duration_s, "0.28");
  assert.deepEqual(validateDraft(res, draft), {});
  assert.deepEqual(changesFrom(res, draft), {});
});

test("touching the 1000 s duration sends the typed seconds", () => {
  const res = answer();
  res.limits[1].value = 1000;
  const draft = draftFrom(res);
  draft.values.duration_s = "0.3";
  assert.deepEqual(validateDraft(res, draft), {});
  assert.deepEqual(changesFrom(res, draft), { limits: { duration_s: 1080 } });
});

test("an empty or non-numeric field is refused", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.values.cost_usd = "";
  draft.values.llm_calls = "lots";
  const errors = validateDraft(res, draft);
  assert.deepEqual(Object.keys(errors).sort(), ["cost_usd", "llm_calls"]);
});

test("a mode the server did not offer is refused", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.mode = "automatic";
  assert.deepEqual(validateDraft(res, draft), { mode: "Choose one of the modes the server offers." });
});

/* ---------- what is sent ---------- */

test("nothing touched sends no mode and no limits", () => {
  const res = answer();
  assert.deepEqual(changesFrom(res, draftFrom(res)), {});
});

test("duration hours become whole seconds", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.values.duration_s = "2.5";
  assert.deepEqual(changesFrom(res, draft), { limits: { duration_s: 9000 } });
});

test("duration is compared with the server's effective value, not the factory one", () => {
  const res = answer();
  res.limits[1].value = 7200;
  res.limits[1].default = 14400;
  const draft = draftFrom(res);
  draft.values.duration_s = "2";
  assert.deepEqual(changesFrom(res, draft), {});
});

test("changing only the mode sends only the mode", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.mode = "yolo";
  assert.deepEqual(changesFrom(res, draft), { mode: "yolo" });
});

test("an unchanged limit is not sent next to a changed one", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.mode = "yolo";
  draft.values.llm_calls = "2000";
  assert.deepEqual(changesFrom(res, draft), { mode: "yolo", limits: { llm_calls: 2000 } });
});

test("a value equal to the effective one is not sent", () => {
  const res = answer();
  const draft = draftFrom(res);
  draft.values.cost_usd = "5.0";
  assert.deepEqual(changesFrom(res, draft), {});
});

/* ---------- 422 field names ---------- */

test("a 422 field is mapped to its key", () => {
  assert.equal(fieldKey("limits.cost_usd"), "cost_usd");
  assert.equal(fieldKey("limits.idle_turns"), "idle_turns");
  assert.equal(fieldKey("mode"), "mode");
  assert.equal(fieldKey("limits"), null);
  assert.equal(fieldKey("body"), null);
  assert.equal(fieldKey(null), null);
});
