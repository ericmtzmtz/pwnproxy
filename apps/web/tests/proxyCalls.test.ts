/**
 * Proxy API calls (`api/proxy/calls.ts`): the auto-scan switch.
 *
 * The contract: `PUT /api/v1/proxy/auto-scan` with a JSON body
 * `{"enabled": boolean}` answers `200 {"enabled", "allowed",
 * "blocked_reason"}`, and `403`/`422`/`503` carry a `detail` sentence.
 * The transport is stubbed by replacing the module's `apiFetch` through
 * a resolver shim: the REAL calls module runs and only the network is
 * replaced, recording the method, the URL, the headers and the body it
 * was asked with.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { existsSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SRC_BASE = pathToFileURL(ROOT.replace(/\\/g, "/") + "/src/").href;

function withExtension(url: string): string {
  const path = fileURLToPath(url);
  if (!/\.[cm]?[jt]sx?$/.test(path) && existsSync(path + ".ts")) return url.replace(/\/$/, "") + ".ts";
  if (existsSync(path + "/index.ts")) return url.replace(/\/$/, "") + "/index.ts";
  return url;
}

function virtual(source: string): string {
  return "data:text/javascript," + encodeURIComponent(source);
}

interface Call {
  method: string;
  url: string;
  contentType: string | null;
  body: string | null;
}

/**
 * A stubbed transport: `apiFetch` records the call and answers the
 * queued response, so the test asserts both.
 */
const transport = {
  calls: [] as Call[],
  next: null as { status: number; body: unknown } | null,
};
(globalThis as Record<string, unknown>).__proxyCallsTransport = transport;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "@/core") {
      return next(
        virtual(
          "export const API_BASE = 'http://127.0.0.1:17171/api/v1'; export const API_HOST = '127.0.0.1:17171';",
        ),
        context,
      );
    }
    // `api/client.ts` would pull in `localStorage`; the calls module only needs
    // `apiFetch`, so the stub records the request and answers the queued reply.
    if (specifier === "@/api/client") {
      return next(
        virtual(
          [
            "export async function apiFetch(input, init = {}) {",
            "  const t = globalThis.__proxyCallsTransport;",
            "  const headers = new Headers(init.headers);",
            "  t.calls.push({",
            "    method: init.method ? String(init.method) : 'GET',",
            "    url: String(input),",
            "    contentType: headers.get('Content-Type'),",
            "    body: init.body === undefined ? null : String(init.body),",
            "  });",
            "  const answer = t.next ?? { status: 500, body: null };",
            "  return new Response(JSON.stringify(answer.body), {",
            "    status: answer.status,",
            "    headers: { 'Content-Type': 'application/json' },",
            "  });",
            "}",
            "export function getToken() { return 'test-token'; }",
          ].join("\n"),
        ),
        context,
      );
    }
    if (specifier.startsWith("@/")) {
      return next(withExtension(new URL(specifier.slice(2), SRC_BASE).href), context);
    }
    if (specifier.startsWith(".") && context.parentURL?.startsWith("file:")) {
      return next(withExtension(new URL(specifier, context.parentURL).href), context);
    }
    return next(specifier, context);
  },
});

const calls = await import(pathToFileURL(ROOT + "/src/api/proxy/calls.ts").href);

function queue(status: number, body: unknown) {
  transport.next = { status, body };
}

const SCOPE_BLOCKED =
  "Turn the session scope on and add at least one include rule.";

test("setAutoScan PUTs the JSON body to /proxy/auto-scan and returns the server's answer", async () => {
  transport.calls = [];
  const answer = { enabled: true, allowed: false, blocked_reason: SCOPE_BLOCKED };
  queue(200, answer);
  const result = await calls.setAutoScan(true);
  assert.deepEqual(result, answer);
  assert.deepEqual(transport.calls, [
    {
      method: "PUT",
      url: "http://127.0.0.1:17171/api/v1/proxy/auto-scan",
      contentType: "application/json",
      body: JSON.stringify({ enabled: true }),
    },
  ]);
});

test("setAutoScan sends false as the body it was asked for", async () => {
  transport.calls = [];
  queue(200, { enabled: false, allowed: false, blocked_reason: null });
  await calls.setAutoScan(false);
  assert.deepEqual(transport.calls, [
    {
      method: "PUT",
      url: "http://127.0.0.1:17171/api/v1/proxy/auto-scan",
      contentType: "application/json",
      body: JSON.stringify({ enabled: false }),
    },
  ]);
});

test("a 403 from setAutoScan is a ProxyActionError carrying the server's detail sentence", async () => {
  queue(403, { detail: "This token cannot change the auto-scan." });
  await assert.rejects(calls.setAutoScan(true), (err: unknown) => {
    assert.ok(err instanceof calls.ProxyActionError);
    assert.equal(err.status, 403);
    assert.equal(err.message, "This token cannot change the auto-scan.");
    return true;
  });
});

test("a 503 from setAutoScan with no detail falls back to the fixed sentence", async () => {
  queue(503, {});
  await assert.rejects(calls.setAutoScan(true), (err: unknown) => {
    assert.ok(err instanceof calls.ProxyActionError);
    assert.equal(err.status, 503);
    assert.equal(err.message, "Failed to change auto-scan");
    return true;
  });
});
