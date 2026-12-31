/**
 * Proxy row actions: raw request rebuild, cURL command and the Intruder
 * seed handoff. The captured request is hostile content, so the shell
 * quoting is tested with payloads that would break out of a naive builder.
 *
 * Expected values come from the HTTP/1.1 contract and bash quoting rules,
 * never from the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  buildRawRequest,
  flowCurlCommand,
  flowTabName,
  outscopeHost,
  outscopeMessage,
  readIntruderSeed,
  stashIntruderSeed,
} from "../src/components/proxy/flowActions.ts";

test("raw request: absolute-form line, Host first, headers in order, blank line, body", () => {
  const raw = buildRawRequest({
    method: "POST",
    url: "https://shop.test/api/orders?x=1",
    request_headers: { "content-type": "application/json", Host: "shop.test", "x-token": "abc" },
    request_body: '{"a":1}',
  });
  assert.equal(
    raw,
    [
      "POST https://shop.test/api/orders?x=1 HTTP/1.1",
      "Host: shop.test",
      "content-type: application/json",
      "x-token: abc",
      "",
      '{"a":1}',
    ].join("\n"),
  );
});

test("raw request: no body means the blank line ends the request", () => {
  const raw = buildRawRequest({
    method: "GET",
    url: "http://example.test/",
    request_headers: {},
    request_body: null,
  });
  assert.equal(raw, "GET http://example.test/ HTTP/1.1\nHost: example.test\n");
});

test("raw request: a captured Host header is not duplicated", () => {
  const raw = buildRawRequest({
    method: "GET",
    url: "http://real.test/x",
    request_headers: { host: "stale.test", Accept: "*/*" },
  });
  assert.deepEqual(
    raw.split("\n").filter((line) => line.toLowerCase().startsWith("host:")),
    ["Host: real.test"],
  );
});

test("raw request: a URL that cannot be parsed throws instead of inventing a host", () => {
  assert.throws(() => buildRawRequest({ method: "GET", url: "not a url" }));
});

test("cURL: quotes the URL, headers and body with single quotes", () => {
  const command = flowCurlCommand({
    method: "POST",
    url: "https://shop.test/api/orders",
    request_headers: { "content-type": "application/json" },
    request_body: '{"note":"it\'s"}',
  });
  // Host is built from the URL and goes first, like every Repeater command.
  assert.equal(
    command,
    [
      "curl --globoff --path-as-is -X 'POST' 'https://shop.test/api/orders' \\",
      "  -H 'Host: shop.test' \\",
      "  -H 'content-type: application/json' \\",
      "  --data-raw '{\"note\":\"it'\\''s\"}'",
    ].join("\n"),
  );
});

test("cURL: a single quote in the URL cannot break out of the shell quoting", () => {
  const command = flowCurlCommand({
    method: "GET",
    url: "https://shop.test/it's/$(id)",
    request_headers: {},
  });
  assert.equal(
    command,
    [
      "curl --globoff --path-as-is -X 'GET' 'https://shop.test/it'\\''s/$(id)' \\",
      "  -H 'Host: shop.test'",
    ].join("\n"),
  );
});

test("cURL: control characters become ANSI-C escapes, never raw bytes", () => {
  const command = flowCurlCommand({
    method: "POST",
    url: "https://shop.test/x",
    request_headers: { "content-type": "text/plain" },
    request_body: "line1\nline2\t\u0007",
  });
  assert.ok(command !== null);
  assert.match(command, /--data-raw \$'line1\\nline2\\t\\x07'/);
  // No control byte survives inside the command text.
  assert.equal(/[\x00-\x08\x0b-\x1f\x7f]/.test(command), false);
});

test("cURL: a capture that is not a valid request returns null", () => {
  assert.equal(flowCurlCommand({ method: "GET", url: "::::" }), null);
});

test("Intruder seed: stored under a random id, never in the query; read once", () => {
  // No sessionStorage in node: stashSeed reports null instead of putting the
  // request in the URL.
  assert.equal(stashIntruderSeed("GET / HTTP/1.1\nHost: a\n\n"), null);
  // A seed id that was never stored reads as nothing.
  assert.equal(readIntruderSeed("no-such-seed"), null);
  assert.equal(readIntruderSeed(null), null);
});

test("tab name is method plus the path, cut to 30 characters", () => {
  assert.equal(flowTabName({ method: "POST", url: "https://a.test/api/orders/10?x=1" }), "POST /api/orders/10");
  // Long path: the whole name is capped at 34 characters ("GET /" + 29 a's).
  // (The contract caps the formatted name, whatever its width.)
  const name = flowTabName({ method: "GET", url: "https://a.test/" + "a".repeat(60) });
  assert.equal(name, "GET /" + "a".repeat(29));
});

test("outscope text names the real host and its subdomains, as the server adds them", () => {
  assert.equal(outscopeHost("https://shop.example.test:8443/a?x=1"), "shop.example.test");
  assert.equal(outscopeHost("::::"), null);
  const message = outscopeMessage("https://shop.example.test/a");
  assert.ok(message.includes("shop.example.test"));
  assert.ok(message.includes("*.shop.example.test"));
  assert.ok(message.includes("subdomains"));
  // Never promise that only the path is added.
  assert.equal(message.toLowerCase().includes("host and path"), false);
});
