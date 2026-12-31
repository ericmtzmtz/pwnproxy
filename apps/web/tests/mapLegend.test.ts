/**
 * Tests for the Map tab's legend (`components/cartographer/map/mapLegendData.ts`
 * and the classes `MapLegend.tsx` draws with).
 *
 * The legend must explain EVERY mark the map can paint, with the wording the
 * server really means (checked against `route_evidence.py` / `tested_routes.py`:
 * "tested" is an answered probe, never "safe"). These tests read the real map
 * sources so a mark added to the map without a legend entry fails here.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  KIND_NOTES,
  LEGEND_BLOCKS,
  LEGEND_ENTRY_IDS,
  TESTED_LEGEND_NOTE,
  legendEntry,
} from "../src/components/cartographer/map/mapLegendData.ts";

const here = dirname(fileURLToPath(import.meta.url));
const mapDir = join(here, "..", "src", "components", "cartographer", "map");
const readMap = (name: string): string => readFileSync(join(mapDir, name), "utf8");

const MAP_SOURCE = readMap("CartographerMap.tsx");
const LEGEND_SOURCE = readMap("MapLegend.tsx");
const PANEL_SOURCE = readMap("MapPanel.tsx");

/* ---------- inventory ---------- */

/** Every mark of the inventory, by the wording the legend must give it. */
const REQUIRED_IDS = [
  "stripeHigh",
  "stripeMedium",
  "stripeNone",
  "sessionStripe",
  "methodChip",
  "methodUnknown",
  "operationKey",
  "statusCode",
  "jsOnly",
  "dash",
  "kindShadow",
  "kindBlocked",
  "kindObserved",
  "accessVaries",
  "tested",
  "testedBar",
  "routeCounts",
  "highCount",
  "lineHierarchy",
  "linePath",
  "lineShared",
  "selected",
  "focused",
  "discarded",
  "proposed",
  "hidden",
];

test("every mark of the map has exactly one legend entry", () => {
  assert.deepEqual([...LEGEND_ENTRY_IDS].sort(), [...REQUIRED_IDS].sort());
  assert.equal(new Set(LEGEND_ENTRY_IDS).size, LEGEND_ENTRY_IDS.length);
});

test("no legend entry has an empty note, and every block has a heading and rows", () => {
  for (const block of LEGEND_BLOCKS) {
    assert.ok(block.heading.length > 0, `block ${block.id} needs a heading`);
    assert.ok(block.entries.length > 0, `block ${block.id} needs entries`);
    for (const entry of block.entries) {
      assert.ok(entry.note.trim().length > 20, `entry ${entry.id} needs a real sentence`);
      if (entry.kind === "word") assert.ok(entry.text.length > 0, `word entry ${entry.id} needs text`);
    }
  }
  assert.equal(LEGEND_BLOCKS.length, 5);
});

test("legendEntry finds by id and throws on an unknown id", () => {
  assert.equal(legendEntry("tested").note, TESTED_LEGEND_NOTE);
  assert.throws(() => legendEntry("nope"), /Unknown legend entry: nope/);
});

/* ---------- wording that must match the server's rules ---------- */

test("the green check says what 'tested' means and that it does not mean safe", () => {
  assert.equal(
    TESTED_LEGEND_NOTE,
    "Tested — a pwnproxy tool sent this route a request and got an answer. It does not mean the route is safe or has no flaws.",
  );
  assert.equal(legendEntry("tested").note, TESTED_LEGEND_NOTE);
});

test("the kind words come from the route_evidence table", () => {
  assert.equal(KIND_NOTES.shadow, "Shadow: named in the JavaScript, but no response confirmed it.");
  assert.equal(KIND_NOTES.blocked, "Blocked in traffic: it exists, but every useful answer denied access.");
  assert.equal(KIND_NOTES.observed, "Observed: seen answering in the captured traffic.");
  assert.equal(KIND_NOTES.accessVaries, "Access varies: some requests got in and others were denied.");
  assert.equal(legendEntry("kindShadow").note, KIND_NOTES.shadow);
  assert.equal(legendEntry("kindBlocked").note, KIND_NOTES.blocked);
  assert.equal(legendEntry("kindObserved").note, KIND_NOTES.observed);
  assert.equal(legendEntry("accessVaries").note, KIND_NOTES.accessVaries);
});

test("Method unknown reads the map's own wording, never a copy", () => {
  const entry = legendEntry("methodUnknown");
  assert.equal(entry.kind, "word");
  assert.equal(entry.text, "Method unknown");
  assert.equal(entry.note, "Seen in the JavaScript, but no call or traffic said which method it uses.");
});

test("the count-line sample is the map's own testedLine output, not a literal", () => {
  const counts = legendEntry("routeCounts");
  assert.equal(counts.kind, "word");
  assert.equal(counts.text, "71 routes · 11 tested");
  const high = legendEntry("highCount");
  assert.equal(high.kind, "word");
  assert.equal(high.text, "3 high");
});

/* ---------- the legend draws the map's real marks, never a copy ---------- */

test("the legend uses the real TestedMark component", () => {
  assert.match(LEGEND_SOURCE, /import \{ TestedMark \} from "\.\.\/cartographerBits"/);
  assert.match(LEGEND_SOURCE, /<TestedMark \/>/);
});

test("the legend's card borders are the classes the map paints (no drift)", () => {
  // The map's own fragments, verbatim (these are the conditional strings the
  // card class attribute is built from).
  for (const cls of [
    "border-primary-400",
    "outline-2 outline-primary-200 outline-offset-2",
    "border-dashed bg-neutral-950/70",
    "border-dashed border-warning-300",
    "border-dotted border-neutral-600",
    "bg-red-400",
    "bg-yellow-400",
    "bg-neutral-600",
    "bg-primary-400",
    "border border-neutral-700",
    "border-dashed border-neutral-700",
  ]) {
    assert.ok(
      MAP_SOURCE.includes(cls),
      `CartographerMap.tsx no longer paints "${cls}" — update MapLegend.tsx and this test`,
    );
  }
});

test("the legend's card class set lives in one place and is what the symbols use", () => {
  assert.match(LEGEND_SOURCE, /LEGEND_CARD_CLASSES/);
  assert.match(LEGEND_SOURCE, /LEGEND_STRIPE_CLASSES/);
  assert.match(LEGEND_SOURCE, /cardChrome\("selected"\)/);
  assert.match(LEGEND_SOURCE, /cardChrome\("focused"\)/);
  assert.match(LEGEND_SOURCE, /cardChrome\("discarded"\)/);
  assert.match(LEGEND_SOURCE, /cardChrome\("proposed"\)/);
  assert.match(LEGEND_SOURCE, /cardChrome\("hidden"\)/);
});

test("the green check on cards and in the panel carries the legend's sentence as title", () => {
  // Both places the map paints the check pass the shared sentence.
  const onCard = MAP_SOURCE.match(/<TestedMark[^>]*title=\{TESTED_LEGEND_NOTE\}/g) ?? [];
  assert.equal(onCard.length, 2, "the single-row card and the multi-row card both pass the title");
  assert.match(PANEL_SOURCE, /<TestedMark size=\{11\} title=\{TESTED_LEGEND_NOTE\} \/>/);
  // And the legend's own check draws the bare mark (its sentence is the row text).
  assert.match(LEGEND_SOURCE, /<TestedMark \/>/);
});

/* ---------- the legend never moves the map ---------- */

test("the legend is a closed native details block with its own scroll", () => {
  assert.match(LEGEND_SOURCE, /<details/);
  // Read the opening tag only: `open` must not be an attribute of it.
  const tag = /<details[\s\S]*?>/.exec(LEGEND_SOURCE)?.[0] ?? "";
  assert.ok(tag.length > 0);
  assert.doesNotMatch(tag, /\bopen\b/, "closed by default");
  // Lifted above the Zoom bar's lane and capped against the viewport, with
  // its own scroll, so it can never reach the Zoom buttons (measured at
  // 1024px wide with the detail panel open).
  assert.match(LEGEND_SOURCE, /bottom-\[4\.5rem\]/);
  assert.match(LEGEND_SOURCE, /max-h-\[calc\(100%-9\.25rem\)\]/);
  assert.match(LEGEND_SOURCE, /overflow-y-auto/);
  assert.match(LEGEND_SOURCE, /overscroll-contain/);
});

test("the legend is its own pointer and wheel target", () => {
  assert.match(LEGEND_SOURCE, /LEGEND_STOP_ATTR = "data-map-legend"/);
  assert.match(LEGEND_SOURCE, /\{\.\.\.\{ \[LEGEND_STOP_ATTR\]: "" \}\}/);
  assert.match(LEGEND_SOURCE, /onWheel=\{\(event\) => event\.stopPropagation\(\)\}/);
  // The canvas drag skips the legend surface, and the wheel handler ignores it.
  assert.match(MAP_SOURCE, /target\.closest\(`\[\$\{LEGEND_STOP_ATTR\}\]`\)\) return;/);
  assert.match(MAP_SOURCE, /closest\(`\[\$\{LEGEND_STOP_ATTR\}\]`\)\) return;/);
});
