/**
 * Cartographer one-click actions: the request built for Repeater / Scanner
 * (`buildEndpointRequest` in `components/cartographer/cartographerActions.ts`).
 *
 * `UNKNOWN` is not a method word: the outgoing request never carries it or
 * the "Method unknown" label. It is inferred from the observed body keys -
 * POST when the endpoint has body keys, GET when it has none - and a real
 * method is sent as-is.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { existsSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

// `cartographerActions.ts` imports through the `@/` alias and reaches a
// client module (`api/repeater/calls` -> `@/core`) that reads
// `import.meta.env.PUBLIC_API_BASE`; neither exists in plain node. The
// resolver below maps `@/` to `src/` (adding the `.ts` extension) and swaps
// only those two client-only leaves for inert shims, so the module under
// test is the REAL source.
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

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "astro:transitions/client") {
      return next(virtual("export async function navigate() {}"), context);
    }
    if (specifier === "@/core" || specifier.endsWith("/core")) {
      return next(
        virtual(
          "export const API_BASE = 'http://127.0.0.1:17171/api/v1'; export const API_HOST = '127.0.0.1:17171';",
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

const { buildEndpointRequest } = await import(
  pathToFileURL(ROOT + "/src/components/cartographer/cartographerActions.ts").href
);

/** A concrete, targetable endpoint row with the fields the builder reads. */
function endpoint(overrides: Record<string, unknown> = {}) {
  return {
    kind: "shadow",
    method: "UNKNOWN",
    host: "example-shop.test",
    path_template: "/api/unknown-me",
    operation_key: "UNKNOWN /api/unknown-me",
    source_asset: "app.js",
    risk: "low",
    body_keys: [],
    query_keys: [],
    required_gates: [],
    sink_tags: [],
    observed_statuses: [],
    hit_count: 0,
    slice_snippet: "",
    semantic_notes: "",
    can_target: true,
    ...overrides,
  };
}

test("buildEndpointRequest: an UNKNOWN method with no body keys goes out as GET", () => {
  assert.deepEqual(buildEndpointRequest(endpoint()), {
    method: "GET",
    url: "https://example-shop.test/api/unknown-me",
    headers: {},
    body: null,
    tabName: "GET /api/unknown-me",
  });
});

test("buildEndpointRequest: an UNKNOWN method with body keys goes out as POST with a JSON body", () => {
  assert.deepEqual(
    buildEndpointRequest(endpoint({ body_keys: ["email", "role"], path_template: "/api/unknown-write" })),
    {
      method: "POST",
      url: "https://example-shop.test/api/unknown-write",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "test", role: "test" }, null, 2),
      tabName: "POST /api/unknown-write",
    },
  );
});

test("buildEndpointRequest: neither the raw UNKNOWN nor the 'Method unknown' label is ever sent", () => {
  // The path says "unknown" on purpose (it is the route's own name), so the
  // method is checked on its own fields: the request line and the tab name
  // are both "METHOD /path", and the method must be a real HTTP method word.
  for (const entry of [endpoint(), endpoint({ body_keys: ["email"] })]) {
    const req = buildEndpointRequest(entry);
    assert.equal(["GET", "POST"].includes(req.method), true, `unexpected method: ${req.method}`);
    assert.equal(req.tabName.split(" ")[0], req.method);
    assert.equal(/^Method unknown/.test(req.tabName), false);
    assert.equal(JSON.stringify(req).includes("Method unknown"), false);
    assert.equal(JSON.stringify(req.headers).includes("UNKNOWN"), false);
    assert.equal(req.body === null || !req.body.includes("UNKNOWN"), true);
  }
});

test("buildEndpointRequest: a real method is sent as-is, upper-cased", () => {
  assert.equal(buildEndpointRequest(endpoint({ method: "post", body_keys: [] })).method, "POST");
  assert.equal(buildEndpointRequest(endpoint({ method: "delete" })).method, "DELETE");
});
