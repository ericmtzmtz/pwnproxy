/**
 * Findings per flow: the (method, url) matching rule, O(N + M) grouping and
 * the id+scanner dedupe. Expected values come from the rule, never from the
 * implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import type { Finding } from "../src/api/findings/types.ts";
import type { FlowRecord } from "../src/api/traffic/types.ts";
import {
  addFinding,
  findingKey,
  findingsByFlowId,
  findingsForFlow,
} from "../src/components/proxy/flowFindings.ts";

const flow = (id: number, method: string, url: string) =>
  ({ id, method, url }) as unknown as FlowRecord;

const finding = (id: number, scanner: string, method: string, url: string) =>
  ({ id, scanner, method, url }) as unknown as Finding;

test("key is method (case-insensitive) plus url, exact on the url", () => {
  assert.equal(findingKey({ method: "get", url: "https://a.test/x" }), findingKey({ method: "GET", url: "https://a.test/x" }));
  assert.notEqual(findingKey({ method: "GET", url: "https://a.test/x" }), findingKey({ method: "POST", url: "https://a.test/x" }));
  assert.notEqual(findingKey({ method: "GET", url: "https://a.test/x" }), findingKey({ method: "GET", url: "https://a.test/x?a=1" }));
});

test("findings are counted per matching flow, not per loaded row", () => {
  const flows = [
    flow(10, "GET", "https://a.test/one"),
    flow(8, "POST", "https://a.test/two"),
    flow(5, "GET", "https://a.test/one"),
  ];
  const findings = [
    finding(1, "sqli", "GET", "https://a.test/one"),
    finding(2, "xss", "GET", "https://a.test/one"),
    finding(3, "sqli", "POST", "https://a.test/two"),
    finding(4, "lfi", "GET", "https://a.test/other"),
  ];
  assert.deepEqual(findingsByFlowId(flows, findings), { 10: 2, 8: 1 });
});

test("the same logical finding (id + scanner) never counts twice", () => {
  const flows = [flow(10, "GET", "https://a.test/one")];
  const findings = [
    finding(1, "sqli", "GET", "https://a.test/one"),
    finding(1, "sqli", "GET", "https://a.test/one"),
    finding(1, "xss", "GET", "https://a.test/one"),
  ];
  assert.deepEqual(findingsByFlowId(flows, findings), { 10: 2 });
});

test("a repeat replaces the earlier copy and keeps newest first, capped", () => {
  const a = finding(1, "sqli", "GET", "https://a.test/one");
  const b = finding(2, "xss", "GET", "https://a.test/two");
  const upgraded = { ...a, severity: "critical" } as Finding;
  assert.deepEqual(addFinding([a, b], upgraded), [upgraded, b]);
  const c = finding(3, "lfi", "GET", "https://a.test/three");
  assert.deepEqual(addFinding([a, b], c), [c, a, b]);
  assert.deepEqual(addFinding([a, b], c, 2), [c, a]);
});

test("findingsForFlow lists one flow's findings without repeats", () => {
  const flowA = { method: "GET", url: "https://a.test/one" };
  const findings = [
    finding(1, "sqli", "GET", "https://a.test/one"),
    finding(1, "sqli", "GET", "https://a.test/one"),
    finding(2, "xss", "GET", "https://a.test/two"),
  ];
  assert.deepEqual(findingsForFlow(findings, flowA).map((f) => f.id), [1]);
});
