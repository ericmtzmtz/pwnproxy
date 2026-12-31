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
      if (entry.kind === "mark") assert.ok(entry.name.trim().length > 0, `mark entry ${entry.id} needs a name`);
    }
  }
  assert.equal(LEGEND_BLOCKS.length, 5);
});

test("every row has a sample and a note; every note starts on one fixed x", () => {
  // Every row is drawn by the same two-column grid: the sample cell has one
  // fixed width (never sized to its content) and the note always starts after
  // it, so all notes share the same left edge.
  const rowTag = /<li class="([^"]+)">/.exec(LEGEND_SOURCE)?.[0] ?? "";
  assert.ok(rowTag.length > 0);
  assert.match(rowTag, /grid-cols-\[6rem_minmax\(0,1fr\)\]/);
  // Every row renders both cells: the sample and the note.
  assert.match(LEGEND_SOURCE, /data-legend-sample/);
  assert.match(LEGEND_SOURCE, /data-legend-note/);
  // The sample cell is never sized to its content (`w-auto`/`w-full` on the
  // cell would let a long word push the note to another x): its class is one
  // literal width, the same one the row's grid reserves.
  assert.match(LEGEND_SOURCE, /export const LEGEND_SAMPLE_COLUMN = "w-24"/);
  assert.match(LEGEND_SOURCE, /grid-cols-\[6rem_minmax\(0,1fr\)\]/);
});

test("no row starts by repeating the name its own sample already shows", () => {
  for (const block of LEGEND_BLOCKS) {
    for (const entry of block.entries) {
      if (entry.kind === "word") {
        const sample = entry.text.trim().toLowerCase();
        assert.ok(sample.length > 0, `word entry ${entry.id} needs a sample`);
        assert.ok(
          !entry.note.trim().toLowerCase().startsWith(sample),
          `entry ${entry.id} repeats its sample "${entry.text}" in the note: "${entry.note}"`,
        );
      } else {
        const name = entry.name.trim().toLowerCase();
        assert.ok(
          !entry.note.trim().toLowerCase().startsWith(name),
          `entry ${entry.id} repeats its name "${entry.name}" in the note: "${entry.note}"`,
        );
      }
    }
  }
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
  // The sample is the word the map prints on the card, so the note is only
  // the explanation — never the name again.
  assert.equal(KIND_NOTES.shadow, "Named in the JavaScript, but no response confirmed it.");
  assert.equal(KIND_NOTES.blocked, "It exists, but every useful answer denied access.");
  assert.equal(KIND_NOTES.observed, "Seen answering in the captured traffic.");
  assert.equal(KIND_NOTES.accessVaries, "Some requests got in and others were denied.");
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
  // The card prints «71 routes · 11 tested»; the sample cell is fixed width,
  // so the sample is the lead (the part that names it) and the note carries
  // the tested half — the full line is still proven by the title and the note.
  const counts = legendEntry("routeCounts");
  assert.equal(counts.kind, "word");
  assert.equal(counts.text, "71 routes");
  assert.equal(counts.title, "71 routes · 11 tested");
  assert.match(counts.note, /71 routes/);
  assert.match(counts.note, /11 tested/);
  const high = legendEntry("highCount");
  assert.equal(high.kind, "word");
  assert.equal(high.text, "3 high");
});

test("the kind word of a blocked route is the name the map prints, short enough for the cell", () => {
  const entry = legendEntry("kindBlocked");
  assert.equal(entry.kind, "word");
  // The map's label is «Blocked in traffic» (cartographerLabels.ts); the
  // fixed sample cell cannot hold it, so the sample is the short name and the
  // title keeps the full label.
  assert.equal(entry.text, "Blocked");
  assert.equal(entry.title, "Blocked in traffic");
});

/* ---------- the legend draws the map's real marks, never a copy ---------- */

test("the legend uses the real TestedMark component", () => {
  assert.match(LEGEND_SOURCE, /import \{ TestedMark \} from "\.\.\/cartographerBits"/);
  assert.match(LEGEND_SOURCE, /<TestedMark size=\{12\} \/>/);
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
  assert.match(LEGEND_SOURCE, /<TestedMark size=\{12\} \/>/);
});

test("the legend's own bar is a PARTIAL fill over a visible track (the map's bar)", () => {
  // The map paints a neutral track with a primary fill sized by the share
  // (`style={{ width: ... }}`). The legend keeps that shape but with a fixed
  // partial width, so the sample can never be mistaken for a full bar and the
  // fill is visible on both themes (track and fill are two distinct colours).
  assert.match(MAP_SOURCE, /<span class="block h-full rounded bg-primary-400" style=\{\{ width: `\$\{line\.percent\}%` \}\} \/>/);
  assert.match(LEGEND_SOURCE, /rounded bg-neutral-700/);
  assert.match(LEGEND_SOURCE, /h-full w-\[38%\] rounded bg-primary-400/);
});

test("the legend panel and its header are opaque so the map never bleeds through", () => {
  // The panel's class: the JSX `class="..."` that carries the panel's own
  // `overflow-y-auto` (unique to it; the header has its own class).
  const detailsClass = /class="([^"]*overflow-y-auto[^"]*)"/.exec(LEGEND_SOURCE)?.[1] ?? "";
  assert.ok(detailsClass.length > 0);
  assert.doesNotMatch(detailsClass, /bg-neutral-950\/\d+/, "the panel must be opaque, not translucent");
  assert.match(detailsClass, /bg-neutral-950/);
  // The header paints its own opaque background, has a bottom border and sits
  // above the scrolled body so the title never collides with what passes under.
  const summaryClass = /<summary class=\{`([^`]+)`\}/.exec(LEGEND_SOURCE)?.[1] ?? "";
  assert.match(summaryClass, /sticky top-0/);
  assert.match(summaryClass, /bg-neutral-950/);
  assert.doesNotMatch(summaryClass, /bg-neutral-950\/\d+/);
  assert.match(summaryClass, /border-b border-neutral-800/);
  // Sections are separated by more space than the rows inside them.
  assert.match(LEGEND_SOURCE, /class="space-y-5 px-2\.5/);
  assert.match(LEGEND_SOURCE, /<ul class="space-y-1">/);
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
