/**
 * Tests for the map's method presentation (`components/cartographer/map/methodLabel.ts`).
 *
 * `UNKNOWN` is the method the JS slicer could not deduce: it is NOT a method
 * word, so the UI paints a discreet "Method unknown" and never a method chip
 * or an error look. The VALUE the server published stays `UNKNOWN`: filters,
 * selection keys and the request sent to Repeater still use it verbatim.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  METHOD_UNKNOWN,
  methodLabel,
  methodChipKind,
  methodUnknownHint,
} from "../src/components/cartographer/map/methodLabel.ts";

test("methodLabel: UNKNOWN (any case) and a missing value read as 'Method unknown'", () => {
  assert.equal(methodLabel("UNKNOWN"), "Method unknown");
  assert.equal(methodLabel("unknown"), "Method unknown");
  assert.equal(methodLabel(" Unknown "), "Method unknown");
  assert.equal(methodLabel(""), "Method unknown");
  assert.equal(methodLabel(null), "Method unknown");
  assert.equal(methodLabel(undefined), "Method unknown");
});

test("methodLabel: every real HTTP method keeps its own word", () => {
  assert.equal(methodLabel("GET"), "GET");
  assert.equal(methodLabel("POST"), "POST");
  assert.equal(methodLabel("delete"), "delete");
  assert.equal(methodLabel("PATCH"), "PATCH");
});

test("methodChipKind: only a real method gets a chip; unknown never does", () => {
  assert.equal(methodChipKind("GET"), "method");
  assert.equal(methodChipKind("POST"), "method");
  assert.equal(methodChipKind("UNKNOWN"), "unknown");
  assert.equal(methodChipKind("unknown"), "unknown");
  assert.equal(methodChipKind(null), "unknown");
  assert.equal(methodChipKind(undefined), "unknown");
});

test("methodUnknownHint: the legend sentence explains the value", () => {
  assert.equal(
    methodUnknownHint(),
    "Seen in the JavaScript, but no call or traffic said which method it uses.",
  );
});

test("METHOD_UNKNOWN: the wire value the server publishes, unchanged", () => {
  assert.equal(METHOD_UNKNOWN, "UNKNOWN");
});
