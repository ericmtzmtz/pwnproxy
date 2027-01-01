/**
 * Behaviour tests for the shared `detail` readers (`@/api/ai/errorDetail`),
 * used by the `/agents/*` and `/ai/*` calls.
 *
 * The three shapes of a failed answer come from
 * `openspec/changes/pwnagent-framework-gaps/contracts/role-models-api.md`
 * section 3 and from the pre-existing FastAPI `422`: a string, a list, and
 * `{reason, field, message}`.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  LlmRequestError,
  detailText,
  parseLlmRejection,
} from "../src/api/ai/errorDetail.ts";

test("detail object: the message is shown and the field is kept", () => {
  const body = {
    detail: {
      reason: "incomplete_model",
      field: "llm.model",
      message: "llm.provider and llm.model must both be set or both be null",
    },
  };
  assert.deepEqual(parseLlmRejection(body), {
    reason: "incomplete_model",
    field: "llm.model",
    message: "llm.provider and llm.model must both be set or both be null",
  });
  assert.equal(detailText(body, 422), "llm.provider and llm.model must both be set or both be null");
});

test("detail list (FastAPI 422) keeps working: messages joined", () => {
  const body = {
    detail: [
      { loc: ["body", "llm", "effort"], msg: "Input should be 'none'", type: "enum" },
      { loc: ["body", "llm", "thinking"], msg: "Field required", type: "missing" },
    ],
  };
  assert.equal(parseLlmRejection(body), null);
  assert.equal(detailText(body, 422), "Input should be 'none'; Field required");
});

test("detail string keeps working", () => {
  assert.equal(detailText({ detail: "Missing or invalid API token" }, 401), "Missing or invalid API token");
  assert.equal(parseLlmRejection({ detail: "Missing or invalid API token" }), null);
});

test("empty / non-JSON body still carries the status text", () => {
  assert.equal(detailText(null, 404), "Request failed (404)");
  assert.equal(detailText({}, 500), "Request failed (500)");
  assert.equal(detailText("Not Found", 404), "Request failed (404)");
});

test("LlmRequestError is an ApiRequestError with status, field and reason", () => {
  const err = new LlmRequestError(422, "effort not supported", "llm.effort", "unsupported_value");
  assert.equal(err.status, 422);
  assert.equal(err.message, "effort not supported");
  assert.equal(err.field, "llm.effort");
  assert.equal(err.reason, "unsupported_value");
  assert.equal(err.name, "LlmRequestError");
});
