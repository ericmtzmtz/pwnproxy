/**
 * Tests for the pure tested-signal text module (`testedText.ts`). The numbers
 * and fields come from the server contract (the tested signal in the API);
 * the WORDINGS are decided by this module, and every expectation here is the
 * exact full text it must paint. The formatter is a MARKER (`#` prefix): any
 * printed number that skips `format` shows up raw and breaks these
 * expectations.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  emptyHostText,
  emptyTestedText,
  goneText,
  sessionLine,
  testedBadgeText,
  testedDetailText,
  testedLine,
  testedNotes,
} from "../src/components/cartographer/testedText.ts";

const fmt = (value: number): string => "#" + value;
const date = (_ts: string): string => "THE DATE";

/* ---------- testedLine ---------- */

test("testedLine without a filter: route count lead, tested tail, overall percent", () => {
  // 11 of 71 = 15.49% -> rounds to 15.
  assert.deepEqual(testedLine({ endpoint_count: 71, tested_count: 11 }, undefined, fmt), {
    lead: "#71 routes",
    tail: "#11 tested",
    percent: 15,
  });
  // Singular with exactly one route.
  assert.equal(testedLine({ endpoint_count: 1, tested_count: 0 }, undefined, fmt).lead, "#1 route");
});

test("testedLine with tested=false: untested lead, tested tail, whole-world percent", () => {
  // Percent divides by (not-tested + tested) = 71: same 15 as above.
  assert.deepEqual(testedLine({ endpoint_count: 60, tested_count: 11 }, false, fmt), {
    lead: "#60 not tested",
    tail: "#11 tested",
    percent: 15,
  });
});

test("testedLine with tested=true: the visible rows ARE the tested ones", () => {
  assert.deepEqual(testedLine({ endpoint_count: 11, tested_count: 11 }, true, fmt), {
    lead: "#11 tested",
    tail: null,
    percent: null,
  });
});

test("testedLine never fakes a zero: missing or null tested_count drops the tested part", () => {
  for (const filter of [undefined, false, true] as const) {
    // Absent field (older server)...
    const absent = testedLine({ endpoint_count: 71 }, filter, fmt);
    assert.deepEqual(absent, { lead: "#71 routes", tail: null, percent: null });
    // ...and an explicit null behave the same, never a 0 tail.
    const nulld = testedLine({ endpoint_count: 71, tested_count: null }, filter, fmt);
    assert.deepEqual(nulld, { lead: "#71 routes", tail: null, percent: null });
  }
});

test("testedLine percent obeys its boundaries", () => {
  // 1 of 1000 is 0.1%: rounded it would be 0, but something IS tested.
  assert.equal(testedLine({ endpoint_count: 1000, tested_count: 1 }, undefined, fmt).percent, 1);
  // 999 of 1000 rounds to 100, but something is missing: never a full bar.
  assert.equal(testedLine({ endpoint_count: 1000, tested_count: 999 }, undefined, fmt).percent, 99);
  // Nothing tested is an honest 0.
  assert.equal(testedLine({ endpoint_count: 5, tested_count: 0 }, undefined, fmt).percent, 0);
  // Divisor zero: no percent at all.
  assert.equal(testedLine({ endpoint_count: 0, tested_count: 0 }, undefined, fmt).percent, null);
});

/* ---------- sessionLine ---------- */

test("sessionLine without a filter: visible routes lead plus the tested tail", () => {
  assert.deepEqual(sessionLine(71, 11, undefined, fmt), {
    lead: "#71 visible routes",
    tail: "#11 tested",
  });
  assert.deepEqual(sessionLine(1, 1, undefined, fmt), {
    lead: "#1 visible route",
    tail: "#1 tested",
  });
});

test("sessionLine with tested=false: what still lacks a probe, plus the tally", () => {
  assert.deepEqual(sessionLine(60, 11, false, fmt), {
    lead: "#60 routes not tested yet",
    tail: "#11 tested",
  });
  assert.deepEqual(sessionLine(1, 11, false, fmt), {
    lead: "#1 route not tested yet",
    tail: "#11 tested",
  });
});

test("sessionLine with tested=true: only the tested routes exist now, no tail", () => {
  assert.deepEqual(sessionLine(11, 11, true, fmt), {
    lead: "#11 tested routes",
    tail: null,
  });
  assert.deepEqual(sessionLine(1, 1, true, fmt), {
    lead: "#1 tested route",
    tail: null,
  });
});

test("sessionLine without data speaks of plain visible routes under ANY filter", () => {
  // A null/absent testedCount means an older server that ignored the filter
  // too: what is on screen is every visible route; never mention testing.
  for (const filter of [undefined, false, true] as const) {
    assert.deepEqual(sessionLine(71, null, filter, fmt), {
      lead: "#71 visible routes",
      tail: null,
    });
    assert.deepEqual(sessionLine(71, undefined, filter, fmt), {
      lead: "#71 visible routes",
      tail: null,
    });
    assert.deepEqual(sessionLine(1, null, filter, fmt), {
      lead: "#1 visible route",
      tail: null,
    });
  }
});

/* ---------- testedBadgeText / testedDetailText ---------- */

test("testedBadgeText is the published count, never the word sends", () => {
  const info = { tools: ["scan", "repeater"], count: 7, last_status: 500, last_at: "2026-12-28T06:12:03Z" };
  const text = testedBadgeText(info, fmt);
  assert.equal(text, "Tested × #7");
  assert.ok(!text.toLowerCase().includes("sends"));
  assert.equal(testedBadgeText(null, fmt), null);
  assert.equal(testedBadgeText(undefined, fmt), null);
});

test("testedDetailText keeps tools, last status and date; each missing piece drops out", () => {
  assert.equal(
    testedDetailText({ tools: ["scan", "repeater"], count: 7, last_status: 500, last_at: "x" }, date),
    "scan, repeater · last 500 · THE DATE",
  );
  // No tools.
  assert.equal(
    testedDetailText({ tools: [], count: 3, last_status: 200, last_at: "x" }, date),
    "last 200 · THE DATE",
  );
  // Status 0 (or absent) says nothing: omitted.
  assert.equal(
    testedDetailText({ tools: ["scan"], count: 3, last_status: 0, last_at: "x" }, date),
    "scan · THE DATE",
  );
  // No date: omitted.
  assert.equal(
    testedDetailText({ tools: ["scan"], count: 3, last_status: 500, last_at: "" }, date),
    "scan · last 500",
  );
  // Nothing left: no detail at all.
  assert.equal(
    testedDetailText({ tools: [], count: 0, last_status: 0, last_at: "" }, date),
    null,
  );
  assert.equal(testedDetailText(null, date), null);
});

/* ---------- goneText ---------- */

test("goneText names the filter whose contract drops those rows, quoting its wording", () => {
  assert.equal(goneText("branch", undefined), "That branch is no longer in the view.");
  assert.equal(
    goneText("branch", false),
    "That branch is no longer in the view. “Not tested yet” hides the branches where every route is already tested.",
  );
  assert.equal(
    goneText("branch", true),
    "That branch is no longer in the view. “Tested” hides the branches where no route has been tested yet.",
  );
});

test("goneText does the same for a single route", () => {
  assert.equal(goneText("route", undefined), "This route is no longer in the view.");
  assert.equal(
    goneText("route", false),
    "This route is no longer in the view. “Not tested yet” hides the routes that are already tested.",
  );
  assert.equal(
    goneText("route", true),
    "This route is no longer in the view. “Tested” hides the routes that have not been tested yet.",
  );
});

/* ---------- emptyTestedText ---------- */

test("emptyTestedText explains an emptiness ONLY the tested filter caused", () => {
  // Not-tested filter alone AND at least one tested route exists somewhere.
  assert.equal(
    emptyTestedText({ tested: false, onlyFilter: true, testedCount: 11 }),
    "Every visible route has already been tested.",
  );
  // With 0 (or unknown) tested routes the plain sentence stays: there really are none.
  assert.equal(emptyTestedText({ tested: false, onlyFilter: true, testedCount: 0 }), null);
  assert.equal(emptyTestedText({ tested: false, onlyFilter: true, testedCount: null }), null);
  // Another filter on top: not the tested filter's doing alone.
  assert.equal(emptyTestedText({ tested: false, onlyFilter: false, testedCount: 11 }), null);
  // Tested filter alone: nothing was ever probed.
  assert.equal(emptyTestedText({ tested: true, onlyFilter: true }), "No visible route has been tested yet.");
  assert.equal(emptyTestedText({ tested: true, onlyFilter: false }), null);
  // No filter: nothing to explain.
  assert.equal(emptyTestedText({ tested: undefined, onlyFilter: true, testedCount: 11 }), null);
});

/* ---------- emptyHostText ---------- */

test("emptyHostText names the host filter and the exact-match rule; no filter, no sentence", () => {
  assert.equal(emptyHostText(undefined), null);
  assert.equal(emptyHostText(null), null);
  assert.equal(emptyHostText(""), null);
  assert.equal(
    emptyHostText("example.com"),
    "No endpoints match the host filter “example.com”. The host filter matches a full host exactly — a partial host matches nothing.",
  );
});

/* ---------- testedNotes ---------- */

test("testedNotes speaks of the recording window only under a filter", () => {
  assert.deepEqual(
    testedNotes({ tested: false, testedSince: "2026-12-01T00:00:00Z", truncated: null }, date),
    ["Tests are recorded since THE DATE, so anything sent before that is not marked."],
  );
  assert.deepEqual(testedNotes({ tested: false, testedSince: "2026-12-01T00:00:00Z", truncated: true }, date), [
    "Tests are recorded since THE DATE, so anything sent before that is not marked.",
    "Some tests could not be recorded, so a route without the mark may have been tested.",
  ]);
  // No filter: the window says nothing (every route competes anyway).
  assert.deepEqual(testedNotes({ tested: undefined, testedSince: "2026-12-01T00:00:00Z", truncated: null }, date), []);
});

test("testedNotes warns about a truncated tally with or without a filter", () => {
  assert.deepEqual(testedNotes({ tested: true, testedSince: null, truncated: true }, date), [
    "Some tests could not be recorded, so a route without the mark may have been tested.",
  ]);
  assert.deepEqual(testedNotes({ tested: undefined, testedSince: null, truncated: true }, date), [
    "Some tests could not be recorded, so a route without the mark may have been tested.",
  ]);
  assert.deepEqual(testedNotes({ tested: false, testedSince: null, truncated: null }, date), []);
  // A truncated flag that is merely absent (older server) warns nothing.
  assert.deepEqual(testedNotes({ tested: false, testedSince: null }, date), []);
});
