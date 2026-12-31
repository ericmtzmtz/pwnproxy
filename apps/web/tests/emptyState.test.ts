import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { interceptorEmptyText } from "../src/components/emptyStateModel.ts";

/**
 * The shared empty component (empty case only). Its one pure decision is what
 * the Interceptor's empty queue means; the rest is markup, checked below.
 */

test("the Interceptor empty state says whether interception is paused or waiting", () => {
  assert.equal(interceptorEmptyText(false), "Interception is paused. It is not watching traffic right now.");
  assert.equal(interceptorEmptyText(true), "Interception is on and waiting. Requests will appear here as they arrive.");
  // Distinct strings on purpose: "paused" and "waiting" are different truths.
  assert.notEqual(interceptorEmptyText(false), interceptorEmptyText(true));
});

test("the shared component lives once, renders the empty case only, and offers one next step", () => {
  const src = readFileSync(new URL("../src/components/EmptyState.tsx", import.meta.url), "utf8");
  // No illustrations and no nested cards: one border, one text block.
  assert.doesNotMatch(src, /<svg/);
  assert.doesNotMatch(src, /<img/);
  // Loading and error are gone: no state prop, no branches, no alert/loading roles.
  assert.doesNotMatch(src, /\bstate\b/);
  assert.doesNotMatch(src, /"loading"|"error"|\bdetail\b|children/);
  assert.doesNotMatch(src, /role="alert"|aria-busy/);
  // The next step is a real link or button (the link branch is checked first,
  // so the button branch carries no explicit kind test).
  assert.match(src, /kind === "link"/);
  assert.match(src, /<button type="button" onClick=\{action\.onClick\}/);
  assert.match(src, /<a href=\{action\.href\}/);
  // The hint is capped to a readable measure instead of spanning the page.
  assert.match(src, /max-w-prose/);
});
