import { test } from "node:test";
import assert from "node:assert/strict";

import { sessionErrorText } from "../src/api/session/errorText.ts";

test("a string detail is shown verbatim", () => {
  assert.equal(sessionErrorText("Forbidden: needs full token", "Failed to load session"), "Forbidden: needs full token");
  assert.equal(sessionErrorText("Session already exists", "Failed to create session"), "Session already exists");
});

test("a 422 detail list is never rendered as [object Object]", () => {
  // FastAPI's validation error shape: detail is an array of objects.
  const detail = [{ loc: ["body", "name"], msg: "String should have at most 64 characters", type: "string_too_long" }];
  assert.equal(sessionErrorText(detail, "Failed to load session"), "Failed to load session");
  assert.equal(sessionErrorText(detail, "Failed to create session"), "Failed to create session");
});

test("missing, empty or non-string details fall back to the fixed sentence", () => {
  assert.equal(sessionErrorText(undefined, "Failed to load session"), "Failed to load session");
  assert.equal(sessionErrorText(null, "Failed to load session"), "Failed to load session");
  assert.equal(sessionErrorText("", "Failed to create session"), "Failed to create session");
  assert.equal(sessionErrorText({ msg: "nope" }, "Failed to create session"), "Failed to create session");
  assert.equal(sessionErrorText(422, "Failed to create session"), "Failed to create session");
});
