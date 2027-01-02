/**
 * Tests for `components/dashboard/findingSource.ts`: which agent reported a
 * PwnAgent finding (readable role name + the scanner name the model gave),
 * and `null` for anything that is not a PwnAgent finding.
 *
 * The values come from a language model: only a non-empty trimmed string of
 * at most 80 characters counts; a number, an object, an empty string or a
 * value of another type is treated as absent. "Unknown role" is never
 * returned.
 *
 * Expected values come from the contract (the `extra` keys a PwnAgent
 * specialist writes), never from running the implementation. Invented data.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { findingSource } from "../src/components/dashboard/findingSource.ts";
import type { Finding } from "../src/api/findings/types.ts";

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 1,
    scanner: "pwnagent",
    url: "https://example.test/search",
    method: "GET",
    param_name: "q",
    param_location: "query",
    severity: "high",
    confidence: "confirmed",
    payload: "' OR 1=1",
    evidence: "sql error",
    technique: "boolean-based",
    timestamp: "2027-01-01T00:00:00Z",
    ...overrides,
  };
}

test("agent with reported_by and reported_scanner gives both", () => {
  assert.deepEqual(
    findingSource(finding({ extra: { reported_by: "web-vulns", reported_scanner: "sqli-check" } })),
    { reportedBy: "Web vulns", reportedScanner: "sqli-check" },
  );
});

test("reported_by alone keeps reportedScanner null", () => {
  assert.deepEqual(findingSource(finding({ extra: { reported_by: "web-vulns" } })), {
    reportedBy: "Web vulns",
    reportedScanner: null,
  });
});

test("a snake_case role key is humanized", () => {
  assert.deepEqual(
    findingSource(finding({ extra: { reported_by: "chain_builder", reported_scanner: "c" } })),
    { reportedBy: "Chain builder", reportedScanner: "c" },
  );
});

test("a key that names an inherited object property is humanized as text, never a function", () => {
  assert.deepEqual(findingSource(finding({ extra: { reported_by: "constructor" } })), {
    reportedBy: "Constructor",
    reportedScanner: null,
  });
});

test("no extra, null extra or empty extra gives null", () => {
  assert.equal(findingSource(finding()), null);
  assert.equal(findingSource(finding({ extra: null })), null);
  assert.equal(findingSource(finding({ extra: {} })), null);
});

test("empty or whitespace-only strings are absent, never empty values", () => {
  assert.equal(findingSource(finding({ extra: { reported_by: "   " } })), null);
  assert.equal(findingSource(finding({ extra: { reported_by: "" } })), null);
  assert.deepEqual(findingSource(finding({ extra: { reported_by: "web-vulns", reported_scanner: "  " } })), {
    reportedBy: "Web vulns",
    reportedScanner: null,
  });
});

test("wrong types are absent: number or object", () => {
  assert.equal(findingSource(finding({ extra: { reported_by: 42 } })), null);
  assert.equal(findingSource(finding({ extra: { reported_by: { role: "web-vulns" } } })), null);
  assert.deepEqual(
    findingSource(finding({ extra: { reported_by: "web-vulns", reported_scanner: 7 } })),
    { reportedBy: "Web vulns", reportedScanner: null },
  );
  assert.deepEqual(
    findingSource(finding({ extra: { reported_by: "web-vulns", reported_scanner: ["sqli"] } })),
    { reportedBy: "Web vulns", reportedScanner: null },
  );
});

test("values are trimmed and bounded to 80 characters", () => {
  const long = "a".repeat(120);
  assert.deepEqual(
    findingSource(finding({ extra: { reported_by: "  web-vulns  ", reported_scanner: "  sqli-check  " } })),
    { reportedBy: "Web vulns", reportedScanner: "sqli-check" },
  );
  assert.deepEqual(
    findingSource(finding({ extra: { reported_by: "web-vulns", reported_scanner: long } })),
    { reportedBy: "Web vulns", reportedScanner: "a".repeat(80) },
  );
  // The role key is humanized (first letter capitalized); the scanner name is kept verbatim.
  assert.deepEqual(
    findingSource(finding({ extra: { reported_by: long } })),
    { reportedBy: `A${"a".repeat(79)}`, reportedScanner: null },
  );
});

test("a role key with a dash is humanized, never 'Unknown role'", () => {
  assert.deepEqual(findingSource(finding({ extra: { reported_by: "api-audit" } })), {
    reportedBy: "Api audit",
    reportedScanner: null,
  });
});

test("another scanner gives null even when its extra holds reported_by", () => {
  assert.equal(
    findingSource(finding({ scanner: "sqli", extra: { reported_by: "web-vulns", reported_scanner: "sqli-check" } })),
    null,
  );
  assert.equal(findingSource(finding({ scanner: "xss", extra: { reported_by: "web-vulns" } })), null);
});
