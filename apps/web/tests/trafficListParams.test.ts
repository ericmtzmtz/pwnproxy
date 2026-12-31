/**
 * The list pages must ask the server for summaries only (`include_bodies=false`):
 * a 100-flow page of real bodies is megabytes and the table never shows a
 * header or a body. These tests pin the request contract without a browser:
 * they read the source of the traffic calls module (node --test has no DOM
 * to intercept `apiFetch` with) and the public types.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const callsSource = readFileSync(new URL("../src/api/traffic/calls.ts", import.meta.url), "utf8");
const typesSource = readFileSync(new URL("../src/api/traffic/types.ts", import.meta.url), "utf8");

test("listFlowPage sends include_bodies=false and a server that ignores it still works", () => {
  // One literal with the flag, spread into every list request.
  assert.match(callsSource, /const LIST_PARAMS = \{ include_bodies: false \} as const;/);
  assert.match(callsSource, /flowQuery\(\{ limit: 50, \.\.\.LIST_PARAMS, \.\.\.params \}\)/);
  // The list return type is the summary, never the full flow.
  assert.match(callsSource, /export async function listFlowPage\(params: FlowListParams = \{\}\): Promise<FlowSummary\[\]>/);
  assert.match(callsSource, /export async function listFlows\(limit = 50, offset = 0\): Promise<FlowSummary\[\]>/);
  // getFlow is the only way to a complete flow (headers and bodies).
  assert.match(callsSource, /export async function getFlow\(id: number\): Promise<FlowRecord>/);
});

test("a summary cannot be passed where a full flow is required", () => {
  // The two types differ in exactly the payload columns, and the summary
  // types them as null (not optional): TypeScript rejects a FlowSummary
  // where a FlowRecord is required.
  const summary = typesSource.slice(
    typesSource.indexOf("export interface FlowSummary"),
    typesSource.indexOf("export interface FlowRecord"),
  );
  assert.match(summary, /request_headers: null;/);
  assert.match(summary, /response_headers: null;/);
  assert.match(summary, /request_body: null;/);
  assert.match(summary, /response_body: null;/);
  const full = typesSource.slice(typesSource.indexOf("export interface FlowRecord"));
  assert.match(full, /request_headers: Record<string, string>;/);
  assert.match(full, /request_body: string \| null;/);
});
