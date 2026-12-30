import { test } from "node:test";
import assert from "node:assert/strict";
import {
  activeFilterChips,
  activeFilterCount,
  appliedFromDrafts,
  clearFilterPatch,
  draftsFromApplied,
  emptyFilterDrafts,
} from "../src/components/cartographer/cartographerFilters.ts";
import {
  CHROME_INSETS,
  PANEL_WIDTH,
  fitTransform,
  nextSearchActive,
  searchLoadedNodes,
  visibleMapWidth,
} from "../src/components/cartographer/map/overlayState.ts";

const base = { includeHidden: false, includeDiscarded: false };

test("activeFilterChips: empty applied set gives no chips", () => {
  assert.deepEqual(activeFilterChips(base), []);
  assert.equal(activeFilterCount(base), 0);
});

test("activeFilterChips: every applied field becomes one chip, in order", () => {
  const chips = activeFilterChips({
    ...base, risk: "high", host: "api.acme.example", kind: "shadow",
    category: "in_scope", tested: false, includeHidden: true, includeDiscarded: true,
  });
  assert.deepEqual(chips, [
    { key: "risk", label: "Risk", value: "high" },
    { key: "host", label: "Host", value: "api.acme.example" },
    { key: "kind", label: "Kind", value: "shadow" },
    { key: "category", label: "Category", value: "In scope" },
    { key: "tested", label: "Tested", value: "not tested yet" },
    { key: "includeHidden", label: "Show hidden", value: "on" },
    { key: "includeDiscarded", label: "Show discarded", value: "on" },
  ]);
  assert.equal(activeFilterCount({ ...base, risk: "low", tested: true }), 2);
});

test("activeFilterChips: tested true reads 'tested', undefined adds nothing", () => {
  assert.deepEqual(activeFilterChips({ ...base, tested: true }), [
    { key: "tested", label: "Tested", value: "tested" },
  ]);
  assert.deepEqual(activeFilterChips({ ...base, tested: undefined }), []);
});

test("clearFilterPatch: removes exactly the named filter", () => {
  assert.deepEqual(clearFilterPatch("risk"), { risk: undefined });
  assert.deepEqual(clearFilterPatch("host"), { host: undefined });
  assert.deepEqual(clearFilterPatch("kind"), { kind: undefined });
  assert.deepEqual(clearFilterPatch("category"), { category: undefined });
  assert.deepEqual(clearFilterPatch("tested"), { tested: undefined });
  assert.deepEqual(clearFilterPatch("includeHidden"), { includeHidden: false });
  assert.deepEqual(clearFilterPatch("includeDiscarded"), { includeDiscarded: false });
});

test("draftsFromApplied: empty applied set gives every control off", () => {
  assert.deepEqual(draftsFromApplied(base), {
    risk: "",
    host: "",
    tested: "",
    category: "",
    includeHidden: false,
    includeDiscarded: false,
  });
  assert.deepEqual(emptyFilterDrafts(), draftsFromApplied(base));
});

test("draftsFromApplied: tested keeps its three states", () => {
  // undefined = off -> "" (the «Tested or not» option), never "false".
  assert.equal(draftsFromApplied({ ...base, tested: undefined }).tested, "");
  assert.equal(draftsFromApplied({ ...base, tested: false }).tested, "false");
  assert.equal(draftsFromApplied({ ...base, tested: true }).tested, "true");
});

test("draftsFromApplied: copies every applied filter, switches included", () => {
  assert.deepEqual(
    draftsFromApplied({
      risk: "high",
      host: "api.acme.example",
      kind: "shadow",
      category: "in_scope",
      tested: false,
      includeHidden: true,
      includeDiscarded: true,
    }),
    {
      risk: "high",
      host: "api.acme.example",
      tested: "false",
      category: "in_scope",
      includeHidden: true,
      includeDiscarded: true,
    },
  );
});

test("appliedFromDrafts: Apply commits the drafts back to the applied shape", () => {
  assert.deepEqual(
    appliedFromDrafts({
      risk: " high ",
      host: "api.acme.example ",
      tested: "false",
      category: " static ",
      includeHidden: true,
      includeDiscarded: false,
    }),
    {
      risk: "high",
      host: "api.acme.example",
      category: "static",
      tested: false,
      includeHidden: true,
      includeDiscarded: false,
    },
  );
  // Empty draft fields are OFF (undefined), never empty strings; tested
  // "false" stays a real filter value while "" is off.
  assert.deepEqual(
    appliedFromDrafts({ risk: "", host: "  ", tested: "", category: "", includeHidden: false, includeDiscarded: true }),
    {
      risk: undefined,
      host: undefined,
      category: undefined,
      tested: undefined,
      includeHidden: false,
      includeDiscarded: true,
    },
  );
  assert.equal(appliedFromDrafts({ ...emptyFilterDrafts(), tested: "true" }).tested, true);
});

test("draftsFromApplied and appliedFromDrafts round-trip every filter set", () => {
  const applied = {
    risk: "medium",
    host: "checkout.acme.example",
    category: "related",
    tested: true,
    includeHidden: false,
    includeDiscarded: true,
  };
  assert.deepEqual(appliedFromDrafts(draftsFromApplied(applied)), applied);
});

test("clearFilterPatch: removing the kind chip clears the applied kind (bar returns to All)", () => {
  const applied = { ...base, risk: "high", kind: "shadow" };
  const cleared = { ...applied, ...clearFilterPatch("kind") };
  assert.deepEqual(cleared, { ...base, risk: "high", kind: undefined });
  // No kind chip for an applied set without one, and no kind in the drafts.
  assert.deepEqual(activeFilterChips(cleared), [{ key: "risk", label: "Risk", value: "high" }]);
  assert.equal(draftsFromApplied(cleared).risk, "high");
  assert.equal(appliedFromDrafts(draftsFromApplied(cleared)).kind, undefined);
});

test("fitTransform: fits at 100% inside the chrome insets, centered there", () => {
  const fit = fitTransform(1000, 700, 600, 400, { minZoom: 0.8, maxZoom: 1 });
  assert.deepEqual(fit, {
    zoom: 1,
    // avail = 1000-16-16 = 968 wide, 700-48-48 = 604 tall; tree 600x400
    x: CHROME_INSETS.left + (968 - 600) / 2,
    y: CHROME_INSETS.top + (604 - 400) / 2,
  });
});

test("fitTransform: opening zoom never drops below 80%, Fit clamp still applies", () => {
  // 4000x4000 inside 800x600 would be 0.19: opening stays at 0.8.
  assert.equal(fitTransform(800, 600, 4000, 4000, { minZoom: 0.8, maxZoom: 1 }).zoom, 0.8);
  // Fit itself may zoom out to 0.4 and in to 1.25.
  assert.equal(fitTransform(800, 600, 4000, 4000, { minZoom: 0.4, maxZoom: 1.25 }).zoom, 0.4);
  assert.equal(fitTransform(2000, 2000, 400, 400, { minZoom: 0.4, maxZoom: 1.25 }).zoom, 1.25);
});

test("fitTransform: open panel shrinks the available width and re-centers left of it", () => {
  const closed = fitTransform(1200, 800, 900, 300, { minZoom: 0.8, maxZoom: 1 });
  const open = fitTransform(1200, 800, 900, 300, { minZoom: 0.8, maxZoom: 1, panelOpen: true });
  assert.equal(closed.zoom, 1);
  // available width closed 1168 -> fits at 1; open 1168-340 = 828 -> 828/900 = 0.92.
  assert.deepEqual(open, { zoom: 0.92, x: CHROME_INSETS.left, y: CHROME_INSETS.top + (704 - 300 * 0.92) / 2 });
  const roomy = fitTransform(1600, 800, 800, 300, { minZoom: 0.8, maxZoom: 1, panelOpen: true });
  assert.deepEqual(roomy, {
    zoom: 1,
    x: CHROME_INSETS.left + (1600 - 32 - PANEL_WIDTH - 800) / 2,
    y: CHROME_INSETS.top + (800 - 96 - 300) / 2,
  });
});

test("visibleMapWidth: the overlay panel reserves its width for the tree", () => {
  assert.equal(visibleMapWidth(1200, false), 1200);
  assert.equal(visibleMapWidth(1200, true), 1200 - PANEL_WIDTH);
  assert.equal(visibleMapWidth(300, true), 120);
  assert.equal(visibleMapWidth(0, true), 0);
});

const nodes = [
  { id: "a", label: "api.acme.example", kind: "host", isRoute: false },
  { id: "b", label: "/users", kind: "route", isRoute: true },
  { id: "c", label: "/api/admin", kind: "route", isRoute: true },
];

test("searchLoadedNodes: case-insensitive substring, empty query matches nothing", () => {
  assert.deepEqual(searchLoadedNodes(nodes, "API"), [nodes[0], nodes[2]]);
  assert.deepEqual(searchLoadedNodes(nodes, ""), []);
  assert.deepEqual(searchLoadedNodes(nodes, "   "), []);
  assert.deepEqual(searchLoadedNodes(nodes, "zzz"), []);
});

test("searchLoadedNodes: caps results at the limit, in load order", () => {
  assert.deepEqual(searchLoadedNodes(nodes, "/", 1), [nodes[1]]);
  assert.deepEqual(searchLoadedNodes(nodes, "/"), [nodes[1], nodes[2]]);
});

test("nextSearchActive: starts at the first (down) or last (up) option, wraps both ways", () => {
  assert.equal(nextSearchActive(-1, 3, 1), 0);
  assert.equal(nextSearchActive(-1, 3, -1), 2);
  assert.equal(nextSearchActive(0, 3, 1), 1);
  assert.equal(nextSearchActive(2, 3, 1), 0);
  assert.equal(nextSearchActive(0, 3, -1), 2);
  assert.equal(nextSearchActive(5, 3, 1), 0);
  assert.equal(nextSearchActive(5, 3, -1), 2);
  assert.equal(nextSearchActive(-1, 0, 1), -1);
  assert.equal(nextSearchActive(0, 0, -1), -1);
});
