/**
 * Same-page view traversals: a history move that stays inside the Proxy view
 * must not reach the ClientRouter (it would swap the page and remount the
 * island), so an inline guard registered before the router swallows it.
 * These tests pin the rule and check the inline copy in Base.astro stays in
 * sync with VIEW_QUERY_KEYS.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  guardTableDrift,
  isSameViewTraversal,
  isViewPath,
  VIEW_QUERY_KEYS,
  viewKeysFor,
} from "../src/navigation/sameView.ts";

function u(search: string, pathname = "/proxy"): URL {
  return new URL(`http://x.test${pathname}${search}`);
}

test("only the proxy path is a view path, with or without a trailing slash", () => {
  assert.equal(isViewPath("/proxy"), true);
  assert.equal(isViewPath("/proxy/"), true);
  assert.equal(isViewPath("/scanners"), false);
  assert.equal(isViewPath("/"), false);
  assert.deepEqual(
    [...viewKeysFor("/proxy")!].sort(),
    ["flow", "host", "method", "q", "status", "status_class"],
  );
  assert.equal(viewKeysFor("/scanners"), undefined);
});

test("a traversal where only owned keys differ stays in the same view", () => {
  const keys = viewKeysFor("/proxy");
  // Opening a flow and going back: only `flow` changed.
  assert.equal(isSameViewTraversal(u("?status_class=4"), u("?status_class=4&flow=12"), keys), true);
  assert.equal(isSameViewTraversal(u("?flow=12"), u(""), keys), true);
  // Changing a filter is also the page's own view.
  assert.equal(isSameViewTraversal(u("?q=items"), u("?method=POST&q=items"), keys), true);
  // Key order and the trailing slash do not matter.
  assert.equal(isSameViewTraversal(u("?q=items&status_class=4"), u("?status_class=4&q=items"), keys), true);
  assert.equal(isSameViewTraversal(u("?flow=12", "/proxy/"), u("", "/proxy"), keys), true);
});

test("another pathname, another page, or a foreign key is not the same view", () => {
  const keys = viewKeysFor("/proxy");
  assert.equal(isSameViewTraversal(u("?flow=12", "/proxy"), u("?flow=12", "/scanners"), keys), false);
  // A key the proxy does not own (another page's parameter) is a real navigation.
  assert.equal(isSameViewTraversal(u("?q=items&seed=abc"), u("?q=items&seed=def"), keys), false);
  // A non-view page never matches, even with only its own keys changing.
  assert.equal(isSameViewTraversal(u("?view=activity", "/agents"), u("?view=workspace", "/agents"), undefined), false);
});

test("the inline guard table in Base.astro matches VIEW_QUERY_KEYS", () => {
  const html = readFileSync(new URL("../src/layouts/Base.astro", import.meta.url), "utf8");
  const match = /var VIEW_KEYS = \{([^}]*)\};/.exec(html);
  assert.ok(match, "Base.astro must keep the inline VIEW_KEYS table");
  const rows: Record<string, string> = {};
  for (const pair of match[1]!.matchAll(/"([^"]+)"\s*:\s*"([^"]*)"/g)) {
    rows[pair[1]!] = pair[2]!;
  }
  assert.deepEqual(guardTableDrift(rows), []);
  assert.deepEqual(Object.keys(rows), Object.keys(VIEW_QUERY_KEYS));
});
