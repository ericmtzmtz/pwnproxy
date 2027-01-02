/**
 * Scope API calls (`api/scope/calls.ts`): saving the rules and the session
 * request headers.
 *
 * The contract: `PUT /api/v1/sessions/scope` with
 * `{"in_scope", "out_of_scope", "enabled"}`. `request_headers` is kept by the
 * server when the key is absent (a rule or toggle save must not touch the
 * headers) and cleared when `{}`. A bad header answers `422` with FastAPI's
 * list of validation errors; `detail` as a sentence keeps its wording.
 * The transport is stubbed by replacing the module's `apiFetch` through a
 * resolver shim: the REAL calls module runs and only the network is replaced.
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

const transport = {
  calls: [] as Call[],
  next: null as { status: number; body: unknown } | null,
};
(globalThis as Record<string, unknown>).__scopeCallsTransport = transport;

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
    if (specifier === "@/api/client") {
      return next(
        virtual(
          [
            "export async function apiFetch(input, init = {}) {",
            "  const t = globalThis.__scopeCallsTransport;",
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

const calls = await import(pathToFileURL(ROOT + "/src/api/scope/calls.ts").href);

function queue(status: number, body: unknown) {
  transport.next = { status, body };
}

/** A scope carrying stored headers: a save that was not asked to send them must drop them. */
const STORED_SCOPE = {
  in_scope: ["*.example.com"],
  out_of_scope: ["*.bad.com"],
  enabled: true,
  request_headers: { "X-Keep": "stored-value" },
  active_scan_allowed: true,
  active_scan_blocked_reason: null,
};

test("updateScope without the second argument omits request_headers from the body", async () => {
  transport.calls = [];
  queue(200, {});
  await calls.updateScope(STORED_SCOPE);
  assert.deepEqual(transport.calls, [
    {
      method: "PUT",
      url: "http://127.0.0.1:17171/api/v1/sessions/scope",
      contentType: "application/json",
      body: JSON.stringify({
        in_scope: ["*.example.com"],
        out_of_scope: ["*.bad.com"],
        enabled: true,
      }),
    },
  ]);
});

test("updateScope sends the headers it was given next to the three rule fields", async () => {
  transport.calls = [];
  queue(200, {});
  const headers = { "X-Bugcrowd-Username": "you@example.com", "X-Team": "alpha" };
  await calls.updateScope(STORED_SCOPE, headers);
  assert.deepEqual(transport.calls, [
    {
      method: "PUT",
      url: "http://127.0.0.1:17171/api/v1/sessions/scope",
      contentType: "application/json",
      body: JSON.stringify({
        in_scope: ["*.example.com"],
        out_of_scope: ["*.bad.com"],
        enabled: true,
        request_headers: headers,
      }),
    },
  ]);
});

test("updateScope sends {} as {} to clear the stored headers", async () => {
  transport.calls = [];
  queue(200, {});
  await calls.updateScope(STORED_SCOPE, {});
  assert.deepEqual(transport.calls, [
    {
      method: "PUT",
      url: "http://127.0.0.1:17171/api/v1/sessions/scope",
      contentType: "application/json",
      body: JSON.stringify({
        in_scope: ["*.example.com"],
        out_of_scope: ["*.bad.com"],
        enabled: true,
        request_headers: {},
      }),
    },
  ]);
});

test("a 422 with FastAPI's list of errors is raised as the clean union of its messages", async () => {
  queue(422, {
    detail: [
      { msg: "Value error, invalid request header name: 'x y'", type: "value_error" },
      { msg: "Value error, invalid request header value: 'a\\nb'", type: "value_error" },
    ],
  });
  await assert.rejects(calls.updateScope(STORED_SCOPE, { "x y": "a\nb" }), (err: unknown) => {
    assert.ok(err instanceof Error);
    assert.equal(
      err.message,
      "invalid request header name: 'x y'; invalid request header value: 'a\\nb'",
    );
    return true;
  });
});

test("a 422 with a sentence keeps its wording verbatim", async () => {
  queue(422, { detail: "Invalid request header name: 'x y'" });
  await assert.rejects(calls.updateScope(STORED_SCOPE, { "x y": "v" }), (err: unknown) => {
    assert.ok(err instanceof Error);
    assert.equal(err.message, "Invalid request header name: 'x y'");
    return true;
  });
});
