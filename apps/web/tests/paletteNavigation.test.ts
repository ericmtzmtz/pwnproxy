import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  SAME_VIEW_EVENT,
  decidePaletteNavigation,
  paletteNavigationPlan,
} from "../src/navigation/paletteNavigation.ts";
import { VIEW_QUERY_KEYS, isSameViewTraversal } from "../src/navigation/sameView.ts";

const HERE = "http://127.0.0.1:17200";

test("SAME_VIEW_EVENT is the event the inline guard and ProxyPage already use", () => {
  assert.equal(SAME_VIEW_EVENT, "pwnproxy:sameview-popstate");
  const base = readFileSync(new URL("../src/layouts/Base.astro", import.meta.url), "utf8");
  assert.match(base, /window\.dispatchEvent\(new Event\("pwnproxy:sameview-popstate"\)\)/);
  const proxy = readFileSync(new URL("../src/components/proxy/ProxyPage.tsx", import.meta.url), "utf8");
  assert.match(proxy, /addEventListener\("pwnproxy:sameview-popstate"/);
});

test("same view on /proxy: history replaces the entry keeping the router state, then the same-view event", () => {
  const plan = paletteNavigationPlan(`${HERE}/proxy?q=old&flow=7`, `${HERE}/proxy?flow=42`);
  assert.deepEqual(plan, [
    { kind: "history", mode: "push", href: "/proxy?flow=42" },
    { kind: "event", name: "pwnproxy:sameview-popstate" },
  ]);
  // Already on bare /proxy (no query) counts as the same view too.
  assert.deepEqual(paletteNavigationPlan(`${HERE}/proxy`, `${HERE}/proxy?q=login`), [
    { kind: "history", mode: "push", href: "/proxy?q=login" },
    { kind: "event", name: "pwnproxy:sameview-popstate" },
  ]);
  // Trailing slash on the pathname is the same section (static hosts serve both).
  assert.deepEqual(paletteNavigationPlan(`${HERE}/proxy/?q=a`, `${HERE}/proxy?flow=3`), [
    { kind: "history", mode: "push", href: "/proxy?flow=3" },
    { kind: "event", name: "pwnproxy:sameview-popstate" },
  ]);
});

test("other section: one router navigation, no history tampering", () => {
  assert.deepEqual(paletteNavigationPlan(`${HERE}/scanners`, `${HERE}/proxy?q=login`), [
    { kind: "navigate", href: "/proxy?q=login" },
  ]);
  assert.deepEqual(paletteNavigationPlan(`${HERE}/`, `${HERE}/proxy?flow=42`), [
    { kind: "navigate", href: "/proxy?flow=42" },
  ]);
  // A goto to another section is always a router navigation.
  assert.deepEqual(paletteNavigationPlan(`${HERE}/proxy?q=a`, `${HERE}/scanners`), [
    { kind: "navigate", href: "/scanners" },
  ]);
  assert.deepEqual(paletteNavigationPlan(`${HERE}/`, `${HERE}/agents/roles`), [
    { kind: "navigate", href: "/agents/roles" },
  ]);
});

test("a target that is not owned by a view page never takes the history shortcut", () => {
  // /agents keeps its own view in ?view=... and is not a VIEW_QUERY_KEYS page:
  // even the same pathname goes through the router (it pushes its own state).
  assert.deepEqual(paletteNavigationPlan(`${HERE}/agents?view=runs`, `${HERE}/agents?view=activity`), [
    { kind: "navigate", href: "/agents?view=activity" },
  ]);
  assert.equal(VIEW_QUERY_KEYS["/agents"], undefined);
});

test("choosing the exact URL already shown does nothing (no duplicate history entry)", () => {
  assert.deepEqual(paletteNavigationPlan(`${HERE}/proxy?q=login`, `${HERE}/proxy?q=login`), []);
  assert.deepEqual(paletteNavigationPlan(`${HERE}/scanners`, `${HERE}/scanners`), []);
  assert.deepEqual(paletteNavigationPlan(`${HERE}/`, `${HERE}/`), []);
  // Same flow twice: the second choice is a no-op too.
  assert.deepEqual(paletteNavigationPlan(`${HERE}/proxy?flow=42`, `${HERE}/proxy?flow=42`), []);
});

test("the event is only announced for a traversal that sameView.ts accepts", () => {
  const from = new URL(`${HERE}/proxy?q=old&flow=7`);
  const to = new URL(`${HERE}/proxy?flow=42`);
  assert.equal(isSameViewTraversal(from, to, VIEW_QUERY_KEYS["/proxy"]), true);
  assert.equal(decidePaletteNavigation(`${HERE}/proxy?q=old&flow=7`, `${HERE}/proxy?flow=42`), "same-view");
  assert.equal(decidePaletteNavigation(`${HERE}/scanners`, `${HERE}/proxy?q=x`), "navigate");
  assert.equal(decidePaletteNavigation(`${HERE}/proxy?q=x`, `${HERE}/proxy?q=x`), "none");
});

test("same pathname but a different non-owned key is not a same-view edit", () => {
  // /proxy with an unrelated key changing (not ours) must go through the router.
  assert.equal(decidePaletteNavigation(`${HERE}/proxy?q=a&other=1`, `${HERE}/proxy?q=a&other=2`), "navigate");
});
