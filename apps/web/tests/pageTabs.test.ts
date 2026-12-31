/**
 * Tests for the pure tab helpers of the cartographer page (`pageTabs.ts`):
 * the filter signature of the loaded table data and the badge counts, which
 * stay `undefined` whenever the data on screen is not the answer to the
 * applied filters (never a fake zero from another filter or no load yet).
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  filtersSignature,
  publishedEndpointTotal,
  sectionBodyVisible,
  tabCounts,
} from "../src/components/cartographer/pageTabs.ts";
import type { CartographerMapResponse } from "../src/api/cartographer/types.ts";

/* ---------- fixtures (invented data) ---------- */

function mapResponse(overrides: Partial<CartographerMapResponse> = {}): CartographerMapResponse {
  return {
    has_run: true,
    run_id: "run-1",
    summary: null,
    endpoints: [],
    ghost_fields: [],
    chunks: [],
    websockets: [],
    boundaries: [],
    kind_counts: null,
    ...overrides,
  };
}

/* ---------- filtersSignature ---------- */

test("filtersSignature changes with every applied field", () => {
  const base = { includeHidden: false, includeDiscarded: false };
  const plain = filtersSignature(base);
  assert.notEqual(filtersSignature({ ...base, risk: "high" }), plain);
  assert.notEqual(filtersSignature({ ...base, host: "api.acme.example" }), plain);
  assert.notEqual(filtersSignature({ ...base, kind: "shadow" }), plain);
  assert.notEqual(filtersSignature({ ...base, category: "static" }), plain);
  assert.notEqual(filtersSignature({ ...base, includeHidden: true }), plain);
  assert.notEqual(filtersSignature({ ...base, includeDiscarded: true }), plain);
  // Same values -> same signature. The page normalizes an empty draft to
  // `undefined` before applying, so "" and undefined are one filter set.
  assert.equal(filtersSignature({ ...base }), filtersSignature({ ...base, risk: undefined }));
  assert.equal(filtersSignature({ ...base, risk: "" }), filtersSignature({ ...base, risk: undefined }));
  assert.equal(filtersSignature({ ...base, category: "" }), filtersSignature({ ...base, category: undefined }));
});

test("filtersSignature separates the tested filter's three states", () => {
  const base = { includeHidden: false, includeDiscarded: false };
  const off = filtersSignature(base);
  // Off vs "not tested yet" must never collapse: false IS a filter, and a
  // falsy-check would erase exactly that state.
  assert.notEqual(filtersSignature({ ...base, tested: false }), off);
  assert.notEqual(filtersSignature({ ...base, tested: true }), off);
  assert.notEqual(filtersSignature({ ...base, tested: true }), filtersSignature({ ...base, tested: false }));
});

/* ---------- publishedEndpointTotal ---------- */

test("publishedEndpointTotal sums kind_counts without a kind filter", () => {
  const map = mapResponse({ kind_counts: { shadow: 3, blocked: 1, observed: 78 } });
  assert.equal(publishedEndpointTotal(map, ""), 82);
});

test("publishedEndpointTotal returns the selected kind's own counter", () => {
  const map = mapResponse({ kind_counts: { shadow: 3, blocked: 1, observed: 78 } });
  assert.equal(publishedEndpointTotal(map, "blocked"), 1);
  // A kind the server did not publish: unknown, never a 0.
  assert.equal(publishedEndpointTotal(map, "ghost"), null);
});

test("publishedEndpointTotal is null without counts (older server)", () => {
  assert.equal(publishedEndpointTotal(mapResponse(), ""), null);
  assert.equal(publishedEndpointTotal(mapResponse({ kind_counts: null }), ""), null);
});

/* ---------- tabCounts ---------- */

const EMPTY_COUNTS = {
  map: undefined,
  boundaries: undefined,
  ghost_fields: undefined,
  endpoints: undefined,
  websockets: undefined,
  chunks: undefined,
};

test("tabCounts shows no number before any table data was loaded", () => {
  assert.deepEqual(tabCounts(null, false, ""), EMPTY_COUNTS);
  // Even a stale flag alone is not enough: without a map there is nothing.
  assert.deepEqual(tabCounts(null, true, ""), EMPTY_COUNTS);
});

test("tabCounts hides every badge while the loaded map answers old filters", () => {
  const map = mapResponse({
    boundaries: [{ boundary_type: "x", source_asset: "", offset: 0, callback_name: "", callback_resolved_hops: 0, war_exposed: false, checks_origin: false, forwards_to_ipc: false, nullable_strict_equality_risk: false, risk: "low", slice_snippet: "", semantic_notes: "" }],
    kind_counts: { shadow: 3, blocked: 1, observed: 78 },
    endpoints: [{} as CartographerMapResponse["endpoints"][number]],
  });
  // Data present but not current: no badge may present it as the answer.
  assert.deepEqual(tabCounts(map, false, ""), EMPTY_COUNTS);
});

test("tabCounts shows the server-backed numbers of a current map, zeros included", () => {
  const map = mapResponse({
    kind_counts: { shadow: 3, blocked: 1, observed: 78 },
    endpoints: new Array(5).fill({}) as CartographerMapResponse["endpoints"],
  });
  assert.deepEqual(tabCounts(map, true, ""), {
    map: undefined,
    boundaries: 0,
    ghost_fields: 0,
    endpoints: 82,
    websockets: 0,
    chunks: 0,
  });
});

test("tabCounts falls back to the loaded row count when the server publishes none", () => {
  const map = mapResponse({
    endpoints: new Array(4).fill({}) as CartographerMapResponse["endpoints"],
  });
  assert.deepEqual(tabCounts(map, true, ""), {
    ...EMPTY_COUNTS,
    boundaries: 0,
    ghost_fields: 0,
    endpoints: 4,
    websockets: 0,
    chunks: 0,
  });
});

test("tabCounts uses the kind the loaded map was asked with", () => {
  const map = mapResponse({
    kind_counts: { shadow: 3, blocked: 1, observed: 78 },
    endpoints: new Array(2).fill({}) as CartographerMapResponse["endpoints"],
  });
  assert.equal(tabCounts(map, true, "shadow").endpoints, 3);
  // A kind whose counter is missing falls back to the loaded row count.
  assert.equal(tabCounts(map, true, "missing-kind").endpoints, 2);
});
/* ---------- sectionBodyVisible ---------- */

test("with no run recorded, a non-Map tab renders only the empty state (no table body)", () => {
  const noRun = mapResponse({ has_run: false, run_id: null });
  // Every section tab hides its notices, sub-filters and own empty message so
  // they cannot contradict the empty state shown above them.
  for (const tab of ["boundaries", "ghost_fields", "endpoints", "websockets", "chunks"] as const) {
    assert.equal(sectionBodyVisible(tab, noRun), false, tab);
  }
  // The Map tab is never this helper's concern.
  assert.equal(sectionBodyVisible("map", noRun), false);
});

test("with a run recorded, every section tab renders its table body as before", () => {
  const withRun = mapResponse({ has_run: true });
  for (const tab of ["boundaries", "ghost_fields", "endpoints", "websockets", "chunks"] as const) {
    assert.equal(sectionBodyVisible(tab, withRun), true, tab);
  }
  assert.equal(sectionBodyVisible("map", withRun), false);
});

test("before the map loads (null) the body renders; the tab decides, not this helper", () => {
  // map === null: nothing loaded yet (loading or failed): the section body is
  // not hidden by this rule.
  assert.equal(sectionBodyVisible("endpoints", null), true);
  assert.equal(sectionBodyVisible("map", null), false);
});
