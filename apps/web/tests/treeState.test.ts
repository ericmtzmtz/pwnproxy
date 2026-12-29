/**
 * Tests for the pure node-map state (`treeState.ts`).
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 * Inventive data only (acme.example hosts, made-up ids).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  MAX_TREE_PAGE_LIMIT,
  ROOT_KEY,
  activateReloadNeeded,
  appendPage,
  applyLevel,
  buildCrumbs,
  canOpenNode,
  chainNext,
  chainStart,
  closeNode,
  crumbDisplayLabel,
  crumbsForTrail,
  emptyTreeState,
  groupRouteCards,
  isAbortError,
  llmLabelText,
  markPending,
  nearestVisibleAncestor,
  navigateTree,
  openNode,
  ownRouteFirst,
  pendingRequests,
  pruneMissing,
  refreshTargets,
  routeCardKey,
  routeRowMatches,
  rowsForRouteCard,
  routeCrumbs,
  routeSelectionKey,
  selectNode,
  selectRoute,
  treeItemAria,
} from "../src/components/cartographer/map/treeState.ts";
import type {
  CartographerTreeState,
  RouteSelection,
  VisibleTreeItem,
} from "../src/components/cartographer/map/treeState.ts";
import type {
  CartographerTreeConnections,
  CartographerTreeEndpoint,
  CartographerTreeLevel,
  CartographerTreeNode,
} from "../src/api/cartographer/types.ts";

/* ---------- fixtures (invented data) ---------- */

function node(
  id: string,
  level: string,
  label: string,
  overrides: Partial<CartographerTreeNode> = {},
): CartographerTreeNode {
  return {
    id,
    level,
    label,
    category: "in_scope",
    host: "",
    path_prefix: "",
    endpoint_count: 1,
    not_found_only_count: 0,
    kind_counts: {},
    risk_counts: {},
    expandable: true,
    discard: null,
    ...overrides,
  };
}

function endpoint(overrides: Partial<CartographerTreeEndpoint> = {}): CartographerTreeEndpoint {
  return {
    kind: "observed",
    risk: "low",
    category: "in_scope",
    evidence: "confirmed",
    in_js: true,
    access_varies: false,
    method: "GET",
    host: "api.acme.example",
    path_template: "/api/v1/orders",
    operation_key: "op-1",
    observed_statuses: [200],
    hit_count: 3,
    can_target: true,
    source_asset: "app.js",
    candidate_hosts: [],
    discarded: false,
    discard: null,
    node: null,
    ...overrides,
  };
}

function connections(): CartographerTreeConnections {
  return {
    source_assets: [],
    entities: [],
    shared_id_keys: [],
    totals: { source_assets: 0, entities: 0, shared_id_keys: 0 },
  };
}

function level(overrides: Partial<CartographerTreeLevel> = {}): CartographerTreeLevel {
  return {
    has_run: true,
    run_id: "run-1",
    category_counts: null,
    kind_counts: null,
    node: null,
    children: [],
    total_children: 0,
    endpoints: [],
    total_endpoints: 0,
    connections: connections(),
    discarded_count: null,
    discarded_new_count: null,
    ...overrides,
  };
}

/** Root level with the given group children. */
function rootLevel(children: CartographerTreeNode[]): CartographerTreeLevel {
  return level({ children, total_children: children.length });
}

/** State with the standard fixture tree loaded:
 *  root > g1 ("In scope") > h1 ("api.acme.example") > b1 ("/api/v1"), b2 ("/orders"). */
function loadedState(): CartographerTreeState {
  let s = emptyTreeState();
  s = applyLevel(s, ROOT_KEY, rootLevel([node("g1", "category", "In scope", { endpoint_count: 10 })]));
  s = applyLevel(
    s,
    "g1",
    level({ node: node("g1", "category", "In scope"), children: [node("h1", "host", "api.acme.example")], total_children: 1 }),
  );
  s = applyLevel(
    s,
    "h1",
    level({
      node: node("h1", "host", "api.acme.example"),
      children: [node("b1", "path", "/api/v1"), node("b2", "path", "/orders")],
      total_children: 2,
    }),
  );
  return s;
}

function snapshot(state: CartographerTreeState): CartographerTreeState {
  return structuredClone(state);
}

/* ---------- applyLevel ---------- */

test("applyLevel stores the root, builds parent links and clears pending", () => {
  let s = emptyTreeState();
  s = markPending(s, ROOT_KEY);
  const before = snapshot(s);
  const root = rootLevel([node("g1", "category", "In scope"), node("g2", "category", "Related")]);
  const next = applyLevel(s, ROOT_KEY, root);
  assert.equal(next.root, root);
  assert.equal(next.pending.has(ROOT_KEY), false);
  assert.equal(next.parents.get("g1"), ROOT_KEY);
  assert.equal(next.parents.get("g2"), ROOT_KEY);
  // The previous state is untouched.
  assert.deepStrictEqual(s, before);
  assert.equal(s.root, null);
  assert.equal(s.pending.has(ROOT_KEY), true);
});

test("applyLevel stores a node level under its id", () => {
  const s = loadedState();
  const before = snapshot(s);
  const b1Level = level({
    node: node("b1", "path", "/api/v1"),
    children: [],
    total_children: 0,
    endpoints: [endpoint()],
    total_endpoints: 1,
  });
  const next = applyLevel(s, "b1", b1Level);
  assert.equal(next.levels.get("b1"), b1Level);
  assert.equal(next.levels.get("h1"), s.levels.get("h1"));
  assert.deepStrictEqual(s, before);
});

/* ---------- open / close / select / pending ---------- */

test("openNode and closeNode are idempotent and never mutate", () => {
  const s = loadedState();
  const before = snapshot(s);
  const opened = openNode(s, "b1");
  assert.ok(opened.opened.has("b1"));
  assert.equal(s.opened.has("b1"), false);
  assert.deepStrictEqual(s, before);
  // Opening twice returns the same state.
  assert.equal(openNode(opened, "b1"), opened);
  const closed = closeNode(opened, "b1");
  assert.equal(closed.opened.has("b1"), false);
  assert.equal(closeNode(closed, "b1"), closed);
  assert.ok(opened.opened.has("b1"));
});

test("closeNode drops the id from pending", () => {
  let s = loadedState();
  s = markPending(s, "b1");
  s = openNode(s, "b1");
  const closed = closeNode(s, "b1");
  assert.equal(closed.pending.has("b1"), false);
});

test("selectNode sets selection and focus together", () => {
  const s = selectNode(loadedState(), "b1");
  assert.equal(s.selectedId, "b1");
  assert.equal(s.focusedId, "b1");
  // Node selection clears any route-card selection (mutually exclusive).
  const withRoute = selectRoute(loadedState(), {
    ownerId: "b1",
    cardKey: routeCardKey("api.acme.example", "/api/v1/orders"),
    method: "GET",
  });
  assert.equal(withRoute.selectedId, null);
  assert.equal(withRoute.selectedRoute?.ownerId, "b1");
  assert.equal(
    withRoute.focusedId,
    routeSelectionKey("b1", routeCardKey("api.acme.example", "/api/v1/orders")),
  );
  const cleared = selectNode(withRoute, "g1");
  assert.equal(cleared.selectedRoute, null);
  assert.equal(cleared.selectedId, "g1");
});

test("pendingRequests lists the root first, then opened ids without level", () => {
  let s = emptyTreeState();
  assert.deepEqual(pendingRequests(s), [ROOT_KEY]);
  s = applyLevel(s, ROOT_KEY, rootLevel([node("g1", "category", "In scope", { endpoint_count: 4 })]));
  assert.deepEqual(pendingRequests(s), []);
  s = openNode(s, "g1");
  assert.deepEqual(pendingRequests(s), ["g1"]);
  s = markPending(s, "g1");
  assert.deepEqual(pendingRequests(s), []);
  s = applyLevel(s, "g1", level({ node: node("g1", "category", "In scope") }));
  assert.deepEqual(pendingRequests(s), []);
});

/* ---------- appendPage ---------- */

test("appendPage appends children and rows without duplicating", () => {
  let s = emptyTreeState();
  const page1 = level({
    node: node("h1", "host", "api.acme.example"),
    children: [node("b1", "path", "/api/v1"), node("b2", "path", "/orders")],
    total_children: 4,
    endpoints: [endpoint({ operation_key: "op-1" }), endpoint({ operation_key: "op-2", method: "POST" })],
    total_endpoints: 4,
  });
  s = applyLevel(s, "h1", page1);
  const before = snapshot(s);
  // Overlapping page: b2 repeats, b3/b4 are new; one row repeats.
  const page2 = level({
    node: node("h1", "host", "api.acme.example"),
    children: [node("b2", "path", "/orders"), node("b3", "path", "/health")],
    total_children: 4,
    endpoints: [endpoint({ operation_key: "op-2", method: "POST" }), endpoint({ operation_key: "op-3", method: "DELETE" })],
    total_endpoints: 4,
  });
  const next = appendPage(s, "h1", page2);
  const stored = next.levels.get("h1");
  assert.ok(stored);
  assert.deepEqual(stored.children.map((c) => c.id), ["b1", "b2", "b3"]);
  assert.equal(stored.total_children, 4);
  assert.deepEqual(stored.endpoints.map((e) => e.operation_key), ["op-1", "op-2", "op-3"]);
  assert.equal(stored.total_endpoints, 4);
  // The previous state is untouched.
  assert.deepStrictEqual(s, before);
  assert.equal(s.levels.get("h1"), page1);
});

test("appendPage on an unknown node changes nothing", () => {
  const s = loadedState();
  const before = snapshot(s);
  const next = appendPage(s, "nope", level());
  assert.equal(next, s);
  assert.deepStrictEqual(s, before);
});

/* ---------- initial chain opening ---------- */

test("chainStart picks the first group with rows", () => {
  const root = rootLevel([
    node("g0", "category", "Third party", { endpoint_count: 0 }),
    node("g1", "category", "In scope", { endpoint_count: 5 }),
    node("g2", "category", "Related", { endpoint_count: 3 }),
  ]);
  assert.deepEqual(chainStart(root), { opened: ["g1"], pending: "g1" });
  const empty = rootLevel([node("g0", "category", "Noise", { endpoint_count: 0 })]);
  assert.deepEqual(chainStart(empty), { opened: [], pending: null });
});

test("chainNext continues only with a single child and no own routes", () => {
  // Own routes stop the chain.
  assert.deepEqual(
    chainNext(level({ total_children: 1, children: [node("x", "path", "/x")], total_endpoints: 2 })),
    { opened: [], pending: null },
  );
  // Several children stop the chain.
  assert.deepEqual(
    chainNext(level({ total_children: 2, children: [node("x", "host", "a"), node("y", "host", "b")], total_endpoints: 0 })),
    { opened: [], pending: null },
  );
  // No children stop the chain.
  assert.deepEqual(chainNext(level({ total_children: 0, total_endpoints: 0 })), { opened: [], pending: null });
  // Single child, no own routes: continue.
  assert.deepEqual(
    chainNext(level({ total_children: 1, children: [node("h1", "host", "api.acme.example")], total_endpoints: 0 })),
    { opened: ["h1"], pending: "h1" },
  );
});

test("the chain opens group > host > branch and stops at the routes", () => {
  let s = emptyTreeState();
  const root = rootLevel([node("g1", "category", "In scope", { endpoint_count: 8 })]);
  s = applyLevel(s, ROOT_KEY, root);
  let step = chainStart(root);
  assert.deepEqual(step, { opened: ["g1"], pending: "g1" });
  s = openNode(s, "g1");
  s = applyLevel(
    s,
    "g1",
    level({ node: node("g1", "category", "In scope"), children: [node("h1", "host", "api.acme.example")], total_children: 1, total_endpoints: 0 }),
  );
  step = chainNext(s.levels.get("g1") as CartographerTreeLevel);
  assert.deepEqual(step, { opened: ["h1"], pending: "h1" });
  s = openNode(s, "h1");
  s = applyLevel(
    s,
    "h1",
    level({ node: node("h1", "host", "api.acme.example"), children: [node("p1", "path", "/api/v1")], total_children: 1, total_endpoints: 0 }),
  );
  step = chainNext(s.levels.get("h1") as CartographerTreeLevel);
  assert.deepEqual(step, { opened: ["p1"], pending: "p1" });
  s = openNode(s, "p1");
  s = applyLevel(
    s,
    "p1",
    level({ node: node("p1", "path", "/api/v1"), children: [], total_children: 0, endpoints: [endpoint()], total_endpoints: 3 }),
  );
  // The branch owns routes: the chain stops here.
  step = chainNext(s.levels.get("p1") as CartographerTreeLevel);
  assert.deepEqual(step, { opened: [], pending: null });
  assert.deepEqual([...s.opened].sort(), ["g1", "h1", "p1"]);
});

/* ---------- refresh: keep what is open, close what is gone ---------- */

test("refreshTargets asks for the root and every opened node with its row counts", () => {
  let s = loadedState();
  s = openNode(s, "b1");
  s = openNode(s, "b2");
  assert.deepEqual(refreshTargets(s), [
    { id: ROOT_KEY, children: 1, endpoints: 0, pages: 1 },
    { id: "b1", children: 0, endpoints: 0, pages: 1 },
    { id: "b2", children: 0, endpoints: 0, pages: 1 },
  ]);
});

test("refreshTargets reports the pages needed to keep multi-page nodes", () => {
  const many = Array.from({ length: 1500 }, (_, i) => node(`c-${i}`, "path", `/p-${i}`));
  const manyRows = Array.from({ length: 2500 }, (_, i) => endpoint({ operation_key: `op-${i}` }));
  let s = emptyTreeState();
  s = applyLevel(s, ROOT_KEY, rootLevel([node("h1", "host", "api.acme.example")]));
  s = applyLevel(
    s,
    "h1",
    level({ children: many, total_children: 1500, endpoints: manyRows, total_endpoints: 2500 }),
  );
  s = openNode(s, "h1");
  assert.equal(MAX_TREE_PAGE_LIMIT, 1000);
  // The server paginates children and endpoint rows with the same limit
  // (max 1000): 2500 rows need three pages of 1000/1000/500.
  assert.deepEqual(refreshTargets(s), [
    { id: ROOT_KEY, children: 1, endpoints: 0, pages: 1 },
    { id: "h1", children: 1500, endpoints: 2500, pages: 3 },
  ]);
});

test("pruneMissing closes a branch that vanished from a fully loaded parent", () => {
  let s = loadedState();
  s = openNode(s, "h1");
  s = openNode(s, "b1");
  s = openNode(s, "b2");
  s = applyLevel(s, "b2", level({ node: node("b2", "path", "/orders"), children: [], total_children: 0 }));
  s = applyLevel(
    s,
    "h1",
    level({
      node: node("h1", "host", "api.acme.example"),
      children: [node("b1", "path", "/api/v1")],
      total_children: 1,
    }),
  );
  const before = snapshot(s);
  const pruned = pruneMissing(s);
  assert.equal(pruned.opened.has("b1"), true);
  assert.equal(pruned.opened.has("b2"), false);
  // The gone branch's level is dropped; the fresh mother's survives.
  assert.equal(pruned.levels.has("b2"), false);
  assert.equal(pruned.levels.has("h1"), true);
  // The previous state is untouched.
  assert.deepStrictEqual(s, before);
});

test("pruneMissing keeps a node whose parent is only partially loaded", () => {
  let s = loadedState();
  s = openNode(s, "h1");
  s = openNode(s, "b2");
  // The host loaded page 1 only (b1), but it has 5 children in total: the
  // absence of b2 on the loaded page proves nothing.
  s = applyLevel(
    s,
    "h1",
    level({
      node: node("h1", "host", "api.acme.example"),
      children: [node("b1", "path", "/api/v1")],
      total_children: 5,
    }),
  );
  const pruned = pruneMissing(s);
  assert.equal(pruned.opened.has("b2"), true);
});

test("pruneMissing closes the whole subtree below a vanished node", () => {
  let s = emptyTreeState();
  s = applyLevel(s, ROOT_KEY, rootLevel([node("g1", "category", "In scope", { endpoint_count: 6 })]));
  s = applyLevel(s, "g1", level({ children: [node("h1", "host", "api.acme.example")], total_children: 1 }));
  s = applyLevel(s, "h1", level({ children: [node("b1", "path", "/api/v1")], total_children: 1 }));
  s = applyLevel(s, "b1", level({ children: [node("r-node", "path", "/api/v1/orders")], total_children: 1 }));
  s = openNode(s, "b1");
  s = openNode(s, "r-node");
  // Refresh: the group vanished (fully loaded root without it).
  s = applyLevel(s, ROOT_KEY, rootLevel([]));
  const pruned = pruneMissing(s);
  assert.deepEqual([...pruned.opened], []);
  assert.equal(pruned.levels.has("b1"), false);
  assert.equal(pruned.levels.has("r-node"), false);
});

test("the selection falls back to the mother when it disappears", () => {
  let s = loadedState();
  s = openNode(s, "h1");
  s = openNode(s, "b2");
  s = selectNode(s, "b2");
  s = applyLevel(
    s,
    "h1",
    level({
      node: node("h1", "host", "api.acme.example"),
      children: [node("b1", "path", "/api/v1")],
      total_children: 1,
    }),
  );
  const pruned = pruneMissing(s);
  // b2 is gone: the selection moves to its mother (the host, still visible).
  assert.equal(pruned.selectedId, "h1");
  assert.equal(pruned.focusedId, "h1");
});

test("the selection climbs until a surviving ancestor (null when none)", () => {
  let s = emptyTreeState();
  s = applyLevel(s, ROOT_KEY, rootLevel([node("g1", "category", "In scope", { endpoint_count: 6 })]));
  s = applyLevel(s, "g1", level({ children: [node("h1", "host", "api.acme.example")], total_children: 1 }));
  s = applyLevel(s, "h1", level({ children: [node("b1", "path", "/api/v1")], total_children: 1 }));
  s = openNode(s, "b1");
  s = selectNode(s, "b1");
  // Both the host and the group vanish: nothing survives, selection is null.
  s = applyLevel(s, ROOT_KEY, rootLevel([]));
  const pruned = pruneMissing(s);
  assert.equal(pruned.selectedId, null);
  assert.equal(pruned.focusedId, null);
});

test("a surviving selection is kept as it is", () => {
  let s = loadedState();
  s = openNode(s, "b1");
  s = selectNode(s, "b1");
  s = applyLevel(s, "b1", level({ node: node("b1", "path", "/api/v1"), children: [], total_children: 0 }));
  const pruned = pruneMissing(s);
  assert.equal(pruned.selectedId, "b1");
});

test("a refresh drops the stale levels of nodes it did not re-request", () => {
  // x was fetched before the refresh and is closed now; its
  // level must not survive the refresh (reopening refetches).
  let s = emptyTreeState();
  s = applyLevel(s, ROOT_KEY, rootLevel([node("g", "category", "In scope")]));
  s = applyLevel(s, "g", level({ children: [node("x", "path", "/{id}")] }));
  s = applyLevel(s, "x", level({ children: [node("y", "path", "/{id}")] }));
  s = openNode(s, "g");
  // Refresh: the root and g (the opened node) are re-requested; x is closed.
  s = applyLevel(s, ROOT_KEY, rootLevel([node("g", "category", "In scope")]));
  s = applyLevel(s, "g", level({ children: [node("x", "path", "/{id}")] }));
  const pruned = pruneMissing(s);
  assert.equal(pruned.levels.has("x"), false);
  assert.equal(pruned.levels.has("g"), true);
  // Reopening x refetches instead of showing the stale level.
  assert.deepEqual(pendingRequests(openNode(pruned, "x")), ["x"]);
});

test("the walk keeps climbing past a partial parent that is itself gone", () => {
  // k's parent p is partially loaded (proves nothing about
  // k), but p's mother g is fully loaded and no longer lists p: p is gone,
  // so k goes with it.
  let q = applyLevel(emptyTreeState(), ROOT_KEY, rootLevel([node("g", "category", "In scope")]));
  q = applyLevel(q, "g", level({ children: [node("p", "host", "api.acme.example")] }));
  q = applyLevel(q, "p", level({ children: [node("k", "path", "/api/v1")], total_children: 100 }));
  q = openNode(openNode(openNode(q, "g"), "p"), "k");
  // Refresh: p comes back with a different single child, still partial.
  q = applyLevel(q, "p", level({ children: [node("z", "path", "/health")], total_children: 100 }));
  // g's refresh drops p entirely (fully loaded, no children).
  q = applyLevel(q, "g", level({ children: [] }));
  const pruned = pruneMissing(q);
  assert.deepEqual([...pruned.opened], ["g"]);
  assert.equal(pruned.levels.has("p"), false);
  assert.equal(pruned.levels.has("k"), false);
});

/* ---------- route-card selection ---------- */

function routeSelection(method: string | null): RouteSelection {
  return {
    ownerId: "b1",
    cardKey: routeCardKey("api.acme.example", "/api/v1/orders"),
    method,
  };
}

/** State with the card's owner (b1) open and owning two rows of the card. */
function routeFixture(): CartographerTreeState {
  let s = emptyTreeState();
  s = applyLevel(s, ROOT_KEY, rootLevel([node("g1", "category", "In scope")]));
  s = applyLevel(s, "g1", level({ children: [node("h1", "host", "api.acme.example")], total_children: 1 }));
  s = applyLevel(
    s,
    "h1",
    level({
      children: [node("b1", "path", "/api/v1")],
      total_children: 1,
      endpoints: [
        endpoint({ method: "GET", operation_key: "op-get" }),
        endpoint({ method: "POST", operation_key: "op-post" }),
      ],
      total_endpoints: 2,
    }),
  );
  s = openNode(s, "b1");
  return s;
}

test("route keys are unique in the whole map", () => {
  const card = routeCardKey("api.acme.example", "/api/v1/orders");
  assert.equal(card, "api.acme.example\u0000/api/v1/orders");
  // Two owners may hold a card with the same host and path; the owner is
  // what tells them apart.
  assert.notEqual(routeSelectionKey("b1", card), routeSelectionKey("b2", card));
});

test("a route selection falls to its mother when the card is gone", () => {
  let s = routeFixture();
  s = selectRoute(s, routeSelection("GET"));
  assert.equal(s.selectedId, null);
  assert.equal(
    s.focusedId,
    routeSelectionKey("b1", routeCardKey("api.acme.example", "/api/v1/orders")),
  );
  // Refresh: b1 comes back fully loaded without the card's rows.
  s = applyLevel(
    s,
    "b1",
    level({ node: node("b1", "path", "/api/v1"), children: [], total_children: 0, endpoints: [], total_endpoints: 0 }),
  );
  const pruned = pruneMissing(s);
  assert.equal(pruned.selectedRoute, null);
  // The selection moves to the card's mother (the owner).
  assert.equal(pruned.selectedId, "b1");
  assert.equal(pruned.focusedId, "b1");
});

test("a gone method keeps the card selected", () => {
  let s = routeFixture();
  s = selectRoute(s, routeSelection("POST"));
  // The POST row disappears; the GET row stays.
  s = applyLevel(
    s,
    "b1",
    level({
      node: node("b1", "path", "/api/v1"),
      children: [],
      total_children: 0,
      endpoints: [endpoint({ method: "GET", operation_key: "op-get" })],
      total_endpoints: 1,
    }),
  );
  const pruned = pruneMissing(s);
  assert.deepEqual(pruned.selectedRoute, { ...routeSelection(null), operationKey: null });
  assert.equal(pruned.selectedId, null);
});

test("a route on an unloaded page is not treated as gone", () => {
  let s = routeFixture();
  s = selectRoute(s, routeSelection("GET"));
  // b1 reloaded with only the first page of its rows: the card may sit on
  // the page that was not requested.
  s = applyLevel(
    s,
    "b1",
    level({
      node: node("b1", "path", "/api/v1"),
      children: [],
      total_children: 0,
      endpoints: [endpoint({ method: "PUT", operation_key: "op-put" })],
      total_endpoints: 9,
    }),
  );
  const pruned = pruneMissing(s);
  assert.deepEqual(pruned.selectedRoute, routeSelection("GET"));
});

test("a route whose owner was closed keeps its selection", () => {
  let s = routeFixture();
  s = closeNode(s, "b1");
  s = selectRoute(s, routeSelection("GET"));
  // The refresh purged b1's level (it is closed): nothing proves the card
  // gone, so the selection stays.
  const pruned = pruneMissing(s);
  assert.deepEqual(pruned.selectedRoute, routeSelection("GET"));
});

test("a route whose owner is gone climbs to a surviving ancestor", () => {
  let s = routeFixture();
  s = openNode(s, "h1");
  s = selectRoute(s, routeSelection("GET"));
  // h1's refresh drops b1 entirely (fully loaded, no children).
  s = applyLevel(
    s,
    "h1",
    level({ node: node("h1", "host", "api.acme.example"), children: [], total_children: 0 }),
  );
  const pruned = pruneMissing(s);
  assert.equal(pruned.selectedRoute, null);
  // b1 is gone: the selection moves up to its mother h1.
  assert.equal(pruned.selectedId, "h1");
  assert.equal(pruned.focusedId, "h1");
});

test("routeCrumbs ends at the route card", () => {
  const s = routeFixture();
  assert.deepEqual(routeCrumbs(s, routeSelection("GET")), [
    { id: "g1", label: "In scope" },
    { id: "h1", label: "api.acme.example" },
    { id: "b1", label: "/api/v1" },
    {
      id: routeSelectionKey("b1", routeCardKey("api.acme.example", "/api/v1/orders")),
      label: "/api/v1/orders",
    },
  ]);
});

/* ---------- keyboard navigation ---------- */

const NAV_ITEMS: VisibleTreeItem[] = [
  { id: "s", depth: 0, parentId: null, expandable: true, isOpen: true },
  { id: "g", depth: 1, parentId: "s", expandable: true, isOpen: true },
  { id: "h", depth: 2, parentId: "g", expandable: true, isOpen: false },
  { id: "r", depth: 2, parentId: "g", expandable: false, isOpen: false },
];

test("arrows move through the visible order and clamp at the ends", () => {
  assert.deepEqual(navigateTree(NAV_ITEMS, "s", "ArrowDown"), { focusId: "g", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "g", "ArrowDown"), { focusId: "h", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "r", "ArrowDown"), { focusId: "r", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "s", "ArrowUp"), { focusId: "s", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "g", "ArrowUp"), { focusId: "s", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "r", "Home"), { focusId: "s", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "s", "End"), { focusId: "r", action: "none" });
});

test("ArrowRight opens a closed expandable node, then enters the first child", () => {
  assert.deepEqual(navigateTree(NAV_ITEMS, "h", "ArrowRight"), { focusId: "h", action: "open" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "g", "ArrowRight"), { focusId: "h", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "r", "ArrowRight"), { focusId: "r", action: "none" });
});

test("ArrowLeft closes an open node, then jumps to the parent", () => {
  assert.deepEqual(navigateTree(NAV_ITEMS, "g", "ArrowLeft"), { focusId: "g", action: "close" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "h", "ArrowLeft"), { focusId: "g", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "r", "ArrowLeft"), { focusId: "g", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "s", "ArrowLeft"), { focusId: "s", action: "close" });
});

test("Enter selects, Space toggles, unknown keys do nothing", () => {
  assert.deepEqual(navigateTree(NAV_ITEMS, "r", "Enter"), { focusId: "r", action: "select" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "h", " "), { focusId: "h", action: "open" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "g", " "), { focusId: "g", action: "close" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "r", " "), { focusId: "r", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "r", "KeyQ"), { focusId: "r", action: "none" });
});

test("an unknown focus starts at the first item; an empty tree has no focus", () => {
  assert.deepEqual(navigateTree(NAV_ITEMS, null, "ArrowDown"), { focusId: "g", action: "none" });
  assert.deepEqual(navigateTree(NAV_ITEMS, "ghost", "Enter"), { focusId: "s", action: "select" });
  assert.deepEqual(navigateTree([], "s", "ArrowDown"), { focusId: null, action: "none" });
});

/* ---------- aria ---------- */

test("treeItemAria carries level, setsize, posinset and the expandable state", () => {
  assert.deepEqual(
    treeItemAria({ depth: 2, setSize: 3, posInSet: 2, expandable: true, isOpen: false, selected: false }),
    {
      role: "treeitem",
      "aria-level": 3,
      "aria-setsize": 3,
      "aria-posinset": 2,
      "aria-expanded": "false",
      "aria-selected": "false",
    },
  );
  const leaf = treeItemAria({ depth: 4, setSize: 1, posInSet: 1, expandable: false, isOpen: false, selected: true });
  assert.equal(leaf["aria-level"], 5);
  assert.equal("aria-expanded" in leaf, false);
  assert.equal(leaf["aria-selected"], "true");
});

/* ---------- breadcrumbs ---------- */

test("buildCrumbs walks the parent chain with the loaded labels", () => {
  const s = loadedState();
  assert.deepEqual(buildCrumbs(s, "b2"), [
    { id: "g1", label: "In scope" },
    { id: "h1", label: "api.acme.example" },
    { id: "b2", label: "/orders" },
  ]);
  assert.deepEqual(buildCrumbs(s, "nope"), []);
});

test("buildCrumbs keeps distinct nodes that share a label (id-only dedupe)", () => {
  let s = emptyTreeState();
  s = applyLevel(s, ROOT_KEY, rootLevel([node("g1", "category", "In scope")]));
  s = applyLevel(s, "g1", level({ children: [node("b1", "path", "/api/v1")], total_children: 1 }));
  // The branch's own route repeats the branch label but is a distinct node:
  // both crumbs stay (only repeated ids are dropped).
  s = applyLevel(
    s,
    "b1",
    level({ children: [node("own", "path", "/api/v1")], total_children: 1 }),
  );
  assert.deepEqual(buildCrumbs(s, "own"), [
    { id: "g1", label: "In scope" },
    { id: "b1", label: "/api/v1" },
    { id: "own", label: "/api/v1" },
  ]);
  // A repeated id in the chain is still dropped.
  assert.deepEqual(crumbsForTrail(s, ["g1", "b1", "b1", "own"]), [
    { id: "g1", label: "In scope" },
    { id: "b1", label: "/api/v1" },
    { id: "own", label: "/api/v1" },
  ]);
});

test("crumbsForTrail labels the trail ids and tolerates null", () => {
  const s = loadedState();
  assert.deepEqual(crumbsForTrail(s, ["g1", "h1", "b1"]), [
    { id: "g1", label: "In scope" },
    { id: "h1", label: "api.acme.example" },
    { id: "b1", label: "/api/v1" },
  ]);
  assert.deepEqual(crumbsForTrail(s, null), []);
  assert.deepEqual(crumbsForTrail(s, []), []);
  // Unknown ids are skipped, the rest survive.
  assert.deepEqual(crumbsForTrail(s, ["g1", "ghost"]), [{ id: "g1", label: "In scope" }]);
});

/* ---------- route cards ---------- */

test("groupRouteCards puts the methods of one route together", () => {
  const rows = [
    endpoint({ method: "GET", operation_key: "op-get", path_template: "/api/v1/orders" }),
    endpoint({ method: "POST", operation_key: "op-post", path_template: "/api/v1/orders" }),
    endpoint({ method: "GET", operation_key: "op-health", path_template: "/health" }),
    endpoint({ method: "DELETE", operation_key: "op-del", host: "admin.acme.example", path_template: "/api/v1/orders" }),
  ];
  const cards = groupRouteCards(rows);
  assert.equal(cards.length, 3);
  assert.equal(cards[0].pathTemplate, "/api/v1/orders");
  assert.equal(cards[0].host, "api.acme.example");
  assert.deepEqual(cards[0].entries.map((e) => e.method), ["GET", "POST"]);
  assert.equal(cards[1].pathTemplate, "/health");
  assert.equal(cards[2].host, "admin.acme.example");
  // Server order kept for the single-method card.
  assert.equal(cards[1].entries.length, 1);
});

test("groupRouteCards never invents a tested flag", () => {
  const row = endpoint(); // no `tested` key at all
  assert.equal("tested" in row, false);
  const cards = groupRouteCards([row]);
  assert.equal(cards[0].entries[0].tested, undefined);
  assert.equal("tested" in cards[0].entries[0], false);
});

test("the tested signal is the accumulated record, kept as-is (null and absent stay)", () => {
  // A tested row carries the accumulated record: tools in
  // scan/repeater/intruder order, count, last_status and last_at.
  const tested = { tools: ["scan", "repeater"], count: 3, last_status: 200, last_at: "2026-12-28T00:00:00Z" };
  const rows = [
    endpoint({ operation_key: "op-a", tested }),
    endpoint({ operation_key: "op-b", tested: null }),
    endpoint({ operation_key: "op-c" }), // never tested: the key stays absent
  ];
  const cards = groupRouteCards(rows);
  assert.deepEqual(cards[0].entries[0].tested, tested);
  assert.equal(cards[0].entries[1].tested, null);
  assert.equal("tested" in cards[0].entries[2], false);
  // No fake 0 or false anywhere: the record is only what the server sent.
  const info = cards[0].entries[0].tested;
  assert.ok(info !== null && info !== undefined);
  assert.equal(info.count, 3);
  assert.equal(info.last_status, 200);
});

test("ownRouteFirst puts the branch's own route first, stably", () => {
  const cards = groupRouteCards([
    endpoint({ path_template: "/other" }),
    endpoint({ path_template: "/api/v1" }),
    endpoint({ path_template: "/z" }),
  ]);
  const ordered = ownRouteFirst(cards, "/api/v1");
  assert.deepEqual(ordered.map((c) => c.pathTemplate), ["/api/v1", "/other", "/z"]);
  // Empty prefix: unchanged order, new array.
  const same = ownRouteFirst(cards, "");
  assert.deepEqual(same.map((c) => c.pathTemplate), ["/other", "/api/v1", "/z"]);
  assert.notEqual(same, cards);
});

/* ---------- connection targets ---------- */

test("nearestVisibleAncestor walks the trail from the deepest end", () => {
  const visible = new Set(["g1", "b1"]);
  const isVisible = (id: string): boolean => visible.has(id);
  assert.equal(nearestVisibleAncestor(null, isVisible), null);
  assert.equal(nearestVisibleAncestor(undefined, isVisible), null);
  assert.equal(nearestVisibleAncestor([], isVisible), null);
  // The target itself is visible: no lifting.
  assert.equal(nearestVisibleAncestor(["g1", "h1", "b1"], isVisible), "b1");
  // The target sits inside a closed branch: the nearest visible ancestor.
  assert.equal(nearestVisibleAncestor(["g1", "h1", "b2"], isVisible), "g1");
  // Nothing visible on the trail.
  assert.equal(nearestVisibleAncestor(["x", "y"], isVisible), null);
});

/* ---------- immutability of every mutator ---------- */

test("no state function mutates the state it receives", () => {
  let s = loadedState();
  s = openNode(s, "b1");
  s = selectNode(s, "b2");
  s = markPending(s, "b1");
  const before = snapshot(s);
  const b1Level = level({ node: node("b1", "path", "/api/v1"), endpoints: [endpoint()], total_endpoints: 1 });
  const page = level({ children: [node("more", "path", "/more")], total_children: 9, endpoints: [endpoint({ operation_key: "op-9" })], total_endpoints: 9 });

  applyLevel(s, "b1", b1Level);
  appendPage(s, "b1", page);
  openNode(s, "h1");
  closeNode(s, "b2");
  selectNode(s, "g1");
  selectRoute(s, { ownerId: "b1", cardKey: routeCardKey("api.acme.example", "/x"), method: "GET" });
  markPending(s, "h1");
  pruneMissing(s);
  refreshTargets(s);
  pendingRequests(s);
  chainStart(s.root as CartographerTreeLevel);
  chainNext(b1Level);
  buildCrumbs(s, "b1");
  crumbsForTrail(s, ["g1", "h1"]);
  routeCrumbs(s, { ownerId: "b1", cardKey: routeCardKey("api.acme.example", "/x"), method: null });
  navigateTree([], "x", "ArrowDown");
  groupRouteCards([endpoint()]);
  ownRouteFirst(groupRouteCards([endpoint()]), "/api/v1");
  nearestVisibleAncestor(["g1"], () => true);
  treeItemAria({ depth: 0, setSize: 1, posInSet: 1, expandable: false, isOpen: false, selected: false });

  assert.deepStrictEqual(s, before);
});

/* ---------- one route, several rows with the same method ---------- */

test("routeRowMatches tells same-method rows apart by operation key", () => {
  const selection: RouteSelection = {
    ownerId: "b1",
    cardKey: routeCardKey("api.acme.example", "/graphql"),
    method: "POST",
    operationKey: "GetUser",
  };
  assert.equal(
    routeRowMatches(selection, endpoint({ method: "POST", operation_key: "GetUser", path_template: "/graphql" })),
    true,
  );
  assert.equal(
    routeRowMatches(selection, endpoint({ method: "POST", operation_key: "DeleteUser", path_template: "/graphql" })),
    false,
  );
  // A legacy selection without an operation key still matches on the method.
  const legacy: RouteSelection = { ownerId: "b1", cardKey: selection.cardKey, method: "POST" };
  assert.equal(
    routeRowMatches(legacy, endpoint({ method: "POST", operation_key: "DeleteUser", path_template: "/graphql" })),
    true,
  );
  // A whole-card selection chooses no single row.
  assert.equal(
    routeRowMatches({ ...selection, method: null, operationKey: null }, endpoint({ method: "POST", operation_key: "GetUser", path_template: "/graphql" })),
    false,
  );
});

test("pruneMissing drops only the chosen operation row, keeping the card", () => {
  let s = routeFixture();
  // Two POST rows on one card, told apart only by operation key.
  s = applyLevel(
    s,
    "b1",
    level({
      node: node("b1", "path", "/api/v1"),
      children: [],
      total_children: 0,
      endpoints: [
        endpoint({ method: "POST", operation_key: "GetUser", path_template: "/api/v1/orders" }),
        endpoint({ method: "POST", operation_key: "DeleteUser", path_template: "/api/v1/orders" }),
      ],
      total_endpoints: 2,
    }),
  );
  s = selectRoute(s, {
    ownerId: "b1",
    cardKey: routeCardKey("api.acme.example", "/api/v1/orders"),
    method: "POST",
    operationKey: "GetUser",
  });
  // Refresh: the GetUser row is gone, DeleteUser stays.
  s = applyLevel(
    s,
    "b1",
    level({
      node: node("b1", "path", "/api/v1"),
      children: [],
      total_children: 0,
      endpoints: [endpoint({ method: "POST", operation_key: "DeleteUser", path_template: "/api/v1/orders" })],
      total_endpoints: 1,
    }),
  );
  const pruned = pruneMissing(s);
  assert.deepEqual(pruned.selectedRoute, {
    ownerId: "b1",
    cardKey: routeCardKey("api.acme.example", "/api/v1/orders"),
    method: null,
    operationKey: null,
  });
});

/* ---------- route panel rows, leaf opening, focus ---------- */

test("rowsForRouteCard keeps only the chosen route's rows of the owner", () => {
  const ownerRows = [
    endpoint({ method: "GET", path_template: "/a", operation_key: "op-a" }),
    endpoint({ method: "GET", path_template: "/b", operation_key: "op-b-get" }),
    endpoint({ method: "POST", path_template: "/b", operation_key: "op-b-post" }),
  ];
  const picked = rowsForRouteCard(ownerRows, routeCardKey("api.acme.example", "/b"));
  assert.deepEqual(
    picked.map((row) => `${row.method} ${row.operation_key}`),
    ["GET op-b-get", "POST op-b-post"],
  );
  assert.deepEqual(rowsForRouteCard(ownerRows, routeCardKey("api.acme.example", "/missing")), []);
});

test("canOpenNode opens a leaf branch that owns routes, by keyboard too", () => {
  const leaf = node("b1", "path", "/api/v1/orders", { expandable: false, endpoint_count: 2 });
  const leafLevel = level({ node: leaf, endpoints: [endpoint(), endpoint()], total_endpoints: 2 });
  assert.equal(canOpenNode(leaf, leafLevel), true);
  // Even before its level loads, its published count says it owns routes.
  assert.equal(canOpenNode(leaf, null), true);
  assert.equal(canOpenNode(node("x", "path", "/empty", { expandable: false, endpoint_count: 0 }), null), false);
  assert.equal(canOpenNode(node("y", "host", "api.acme.example", { expandable: true, endpoint_count: 0 }), null), true);
  const items: VisibleTreeItem[] = [
    { id: "s", depth: 0, parentId: null, expandable: true, isOpen: true },
    { id: "b1", depth: 1, parentId: "s", expandable: canOpenNode(leaf, leafLevel), isOpen: false },
  ];
  assert.deepEqual(navigateTree(items, "b1", "ArrowRight"), { focusId: "b1", action: "open" });
  assert.deepEqual(navigateTree(items, "b1", " "), { focusId: "b1", action: "open" });
});

test("selectRoute leaves the keyboard focus on the route card", () => {
  const s = selectRoute(loadedState(), {
    ownerId: "b1",
    cardKey: routeCardKey("api.acme.example", "/api/v1/orders"),
    method: "GET",
  });
  assert.equal(
    s.focusedId,
    routeSelectionKey("b1", routeCardKey("api.acme.example", "/api/v1/orders")),
  );
});

test("closing the branch that holds the selection moves it to that branch", () => {
  let s = routeFixture();
  s = selectRoute(s, routeSelection("GET"));
  const closed = closeNode(s, "b1");
  assert.equal(closed.selectedRoute, null);
  assert.equal(closed.selectedId, "b1");
  assert.equal(closed.focusedId, "b1");
  // Same for a selected descendant node: closing its ancestor selects the ancestor.
  let s2 = openNode(routeFixture(), "h1");
  s2 = selectNode(s2, "b1");
  const closed2 = closeNode(s2, "h1");
  assert.equal(closed2.selectedId, "h1");
  // Closing an unrelated branch leaves the selection alone.
  const other = closeNode(openNode(s, "other"), "other");
  assert.deepEqual(other.selectedRoute, routeSelection("GET"));
});
/* ---------- breadcrumb words, activation reload, aborts ---------- */

const categoryWords = (key: string): string =>
  ({ in_scope: "In scope", related: "Related" })[key] ?? key;

test("crumbDisplayLabel writes category nodes in words, keeps other labels", () => {
  const crumb = { id: "n1", label: "in_scope" };
  // A category node carries its raw key as label: the crumb gets the words.
  assert.equal(
    crumbDisplayLabel(crumb, { level: "category", category: "in_scope", label: "in_scope" }, categoryWords),
    "In scope",
  );
  // Without a `category` field the raw label is the key.
  assert.equal(
    crumbDisplayLabel(crumb, { level: "category", label: "related" }, categoryWords),
    "Related",
  );
  // Host and branch labels stay exactly as the server sent them.
  assert.equal(
    crumbDisplayLabel({ id: "n2", label: "api.acme.example" }, { level: "host", label: "api.acme.example" }, categoryWords),
    "api.acme.example",
  );
  assert.equal(
    crumbDisplayLabel({ id: "n3", label: "/api/v1" }, { level: "path", label: "/api/v1" }, categoryWords),
    "/api/v1",
  );
  // An unknown node (a route-card crumb): the crumb label stays.
  assert.equal(crumbDisplayLabel({ id: "r", label: "/orders" }, undefined, categoryWords), "/orders");
});

test("llmLabelText returns the trimmed llm_label only when the server sent one", () => {
  // Nodes without a label yet (the normal case until an LLM run) paint
  // exactly as before — no line at all.
  assert.equal(llmLabelText({ llm_label: null }), null);
  assert.equal(llmLabelText({}), null);
  assert.equal(llmLabelText({ llm_label: "" }), null);
  assert.equal(llmLabelText({ llm_label: "   " }), null);
  // A present label is painted under the syntactic label, trimmed.
  assert.equal(llmLabelText({ llm_label: "admin panel" }), "admin panel");
  assert.equal(llmLabelText({ llm_label: "  payments  " }), "payments");
});

test("activateReloadNeeded reloads on moved filters, pending refresh or an interruption", () => {
  const no = { pendingKey: null, loadedKey: "A", refreshPending: false, interrupted: false };
  assert.equal(activateReloadNeeded(no), false);
  // Filter changed while hidden (even back to the loaded key after A-B-A,
  // when something was cut mid-flight along the way).
  assert.equal(activateReloadNeeded({ ...no, pendingKey: "B" }), true);
  assert.equal(activateReloadNeeded({ ...no, pendingKey: "A", interrupted: true }), true);
  // An event refresh that arrived while hidden.
  assert.equal(activateReloadNeeded({ ...no, refreshPending: true }), true);
  // Nothing pending, nothing interrupted, same key: stay put.
  assert.equal(activateReloadNeeded({ ...no, pendingKey: "A" }), false);
  // Never loaded anything: a pending key always loads.
  assert.equal(activateReloadNeeded({ pendingKey: "A", loadedKey: null, refreshPending: false, interrupted: false }), true);
});

test("isAbortError recognises abort rejections only", () => {
  assert.equal(isAbortError(new DOMException("This operation was aborted", "AbortError")), true);
  assert.equal(isAbortError(new Error("The operation was aborted.")), false);
  assert.equal(isAbortError(new Error("boom")), false);
  assert.equal(isAbortError(null), false);
  assert.equal(isAbortError("AbortError"), false);
});
