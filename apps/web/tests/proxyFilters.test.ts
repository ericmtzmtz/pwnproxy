/**
 * Proxy filters: query-string <-> filter set, the server query built from
 * them, and the rule the live feed uses to keep only matching flows.
 *
 * Expected values come from the contract in the task (filter names `q`,
 * `method`, `status_class`, `status`, `host`; the server's `status_code`),
 * never from the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  EMPTY_FILTERS,
  applyFilterPatch,
  filtersEqual,
  flowMatchesFilters,
  flowQueryParams,
  hasActiveFilters,
  readProxyFilters,
  statusClassLabel,
  writeProxyFilters,
} from "../src/components/proxy/proxyFilters.ts";

test("an empty query reads as no filters", () => {
  assert.deepEqual(readProxyFilters(""), EMPTY_FILTERS);
  assert.deepEqual(readProxyFilters("?"), EMPTY_FILTERS);
  assert.equal(hasActiveFilters(EMPTY_FILTERS), false);
});

test("read: every filter from the query, invalid values dropped", () => {
  assert.deepEqual(
    readProxyFilters("?q=orders&method=post&status_class=4&status=401&host=api.example"),
    { q: "orders", method: "POST", statusClass: 4, host: "api.example", status: 401 },
  );
  // A band outside 2..5, a method that is not letters, a status below 100
  // and an unknown key: dropped, never thrown.
  assert.deepEqual(
    readProxyFilters("?status_class=9&method=p0st&status=99&nope=1"),
    EMPTY_FILTERS,
  );
});

test("write: fixed key order, empty filters give an empty string", () => {
  assert.equal(writeProxyFilters(EMPTY_FILTERS), "");
  assert.equal(
    writeProxyFilters({ q: "orders", method: "POST", statusClass: 4, host: "api.example", status: 401 }),
    "?q=orders&method=POST&status_class=4&status=401&host=api.example",
  );
});

test("write then read round-trips every filter", () => {
  const filters = readProxyFilters("?q=%2Fapi%2F+orders&method=PATCH&status_class=5&host=shop.test");
  assert.deepEqual(filters, {
    q: "/api/ orders",
    method: "PATCH",
    statusClass: 5,
    host: "shop.test",
    status: null,
  });
  assert.deepEqual(readProxyFilters(writeProxyFilters(filters)), filters);
});

test("server query: only the active filters, named as the API expects", () => {
  assert.deepEqual(flowQueryParams(EMPTY_FILTERS), {});
  assert.deepEqual(
    flowQueryParams({ q: "orders", method: "post", statusClass: 3, status: null, host: "api.example" }),
    { q: "orders", method: "POST", status_class: 3, host: "api.example" },
  );
  // An exact status goes to status_code, never to the band.
  assert.deepEqual(
    flowQueryParams({ q: "", method: "", statusClass: null, status: 404, host: "" }),
    { status_code: 404 },
  );
});

test("any active filter is enough to show Clear", () => {
  for (const patch of [
    { q: "x" },
    { method: "GET" },
    { statusClass: 2 as const },
    { status: 200 },
    { host: "a.test" },
  ]) {
    assert.equal(hasActiveFilters({ ...EMPTY_FILTERS, ...patch }), true, JSON.stringify(patch));
  }
});

test("live feed: q matches host, path or query case-insensitively", () => {
  const flow = { method: "GET", url: "https://api.example.test/Orders/10?state=open", status_code: 200 };
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, q: "ORDERS" }), true);
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, q: "api.example" }), true);
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, q: "state=open" }), true);
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, q: "cart" }), false);
});

test("live feed: host matches the hostname only, not the path", () => {
  const flow = { method: "GET", url: "https://example.test/api.example/docs", status_code: 200 };
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, host: "example.test" }), true);
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, host: "api.example" }), false);
});

test("live feed: method exact, status exact, band by hundreds digit", () => {
  const flow = { method: "POST", url: "https://a.test/x", status_code: 401 };
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, method: "post" }), true);
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, method: "GET" }), false);
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, status: 401 }), true);
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, statusClass: 4 }), true);
  assert.equal(flowMatchesFilters(flow, { ...EMPTY_FILTERS, statusClass: 2 }), false);
  // A flow with no status never matches a status filter.
  const noStatus = { method: "GET", url: "https://a.test/x", status_code: null };
  assert.equal(flowMatchesFilters(noStatus, { ...EMPTY_FILTERS, status: 200 }), false);
  assert.equal(flowMatchesFilters(noStatus, { ...EMPTY_FILTERS, statusClass: 2 }), false);
});

test("live feed: all active filters must hold together", () => {
  const flow = { method: "POST", url: "https://shop.test/api/orders", status_code: 403 };
  const filters = { q: "orders", method: "POST", statusClass: 4 as const, status: null, host: "shop.test" };
  assert.equal(flowMatchesFilters(flow, filters), true);
  assert.equal(flowMatchesFilters(flow, { ...filters, q: "cart" }), false);
});

test("band label is the hundreds digit plus xx", () => {
  assert.deepEqual(
    [statusClassLabel(2), statusClassLabel(3), statusClassLabel(4), statusClassLabel(5)],
    ["2xx", "3xx", "4xx", "5xx"],
  );
});

test("equal filters: same values mean the same view, any field differs means not", () => {
  const base = { q: "orders", method: "POST", statusClass: 4 as const, host: "shop.test", status: null };
  // A fresh object with the same values (popstate) is equal.
  assert.equal(filtersEqual(base, { ...base }), true);
  assert.equal(filtersEqual(EMPTY_FILTERS, { ...EMPTY_FILTERS }), true);
  // One field different is not equal.
  assert.equal(filtersEqual(base, { ...base, q: "cart" }), false);
  assert.equal(filtersEqual(base, { ...base, method: "GET" }), false);
  assert.equal(filtersEqual(base, { ...base, statusClass: 2 }), false);
  assert.equal(filtersEqual(base, { ...base, host: "api.shop.test" }), false);
  assert.equal(filtersEqual(base, { ...base, status: 404 }), false);
});

test("a filter patch folds in typed search text the debounce has not committed yet", () => {
  const current = { ...EMPTY_FILTERS };
  // Typed "  items " and clicked the 4xx chip before the debounce fired.
  assert.deepEqual(applyFilterPatch(current, { statusClass: 4 }, "  items "), {
    q: "items",
    method: "",
    statusClass: 4,
    host: "",
    status: null,
  });
  // A patch that sets `q` itself (Clear) wins over the pending text.
  assert.deepEqual(applyFilterPatch({ ...current, q: "items", statusClass: 4 }, { q: "" }, "items"), {
    q: "",
    method: "",
    statusClass: 4,
    host: "",
    status: null,
  });
  // No pending text: the patch alone decides.
  assert.deepEqual(applyFilterPatch(current, { method: "GET" }, ""), { ...current, method: "GET" });
});
