/**
 * Tests for the fixed failure lines (`sourceResult.ts`).
 *
 * A failed request never reaches the page as an exception text: it becomes a
 * fixed sentence that tells a person what happened ("not provided by this
 * server" is not the same as "no answer"), and never repeats server internals.
 *
 * Expected values come from the fixed wording, never from the implementation.
 * Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { failureDetail } from "../src/utils/sourceResult.ts";
import { ApiRequestError } from "../src/api/requestError.ts";

test("a 404 means the server does not provide that endpoint", () => {
  assert.equal(
    failureDetail(new ApiRequestError(404, "Not Found")),
    "Not provided by this server",
  );
});

test("a request that never got an answer is not a server error code", () => {
  assert.equal(failureDetail(new TypeError("network down")), "No answer from the API");
});

test("any other HTTP failure names only the status, never the server's text", () => {
  const error = new ApiRequestError(503, "no such table: flows at /home/someone/x.db");
  assert.deepEqual([failureDetail(error), failureDetail(error).includes("flows")], [
    "Request failed (HTTP 503)",
    false,
  ]);
});
