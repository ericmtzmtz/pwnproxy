/**
 * The Map tab's legend, as pure data: which marks the map can paint, the
 * short sentence that explains each one, and the blocks they are grouped
 * into. The drawing lives in `MapLegend.tsx` and reuses the same components
 * and classes the map itself paints with (the real `TestedMark`, the real
 * chip border, the real card border), so a mark can never drift from its
 * explanation.
 *
 * Every word here comes from the server's own rules, never from a guess:
 * - "tested" is an answered probe (any HTTP status) recorded by the scanner
 *   replayer, the Repeater engine or the Intruder engine
 *   (`pwnproxy/shared/tested_routes.py`, `route_tests.py`); it says nothing
 *   about whether the route is safe or vulnerable.
 * - the kinds come from `pwnproxy/services/cartographer/route_evidence.py`:
 *   `shadow` (named in the JavaScript and no response confirmed it), `blocked`
 *   (a 401/403 was seen and nothing below 400) and `observed` (everything
 *   else: a response that did not deny access).
 * - `access_varies` is the same table: an observed route that sometimes
 *   answers 401/403 and sometimes succeeds.
 *
 * Pure module: type-only imports, testable under `node --test`.
 */

import { formatCount } from "../cartographerLabels.ts";
import { testedLine } from "../testedText.ts";
import { methodLabel, methodUnknownHint } from "./methodLabel.ts";

/** One legend entry: an id, the mark it draws (a word the map prints too, or
 *  a named mark the renderer turns into the real symbol/class of the map) and
 *  the one plain sentence that explains it. */
export type LegendEntry =
  | { id: string; kind: "word"; text: string; title?: string; note: string }
  | { id: string; kind: "mark"; mark: LegendMark; note: string };

/** Blocks of the legend, in reading order. */
export interface LegendBlock {
  id: "cardColor" | "route" | "tested" | "lines" | "review";
  heading: string;
  entries: readonly LegendEntry[];
}

export type LegendMark =
  | "stripeHigh"
  | "stripeMedium"
  | "stripeNone"
  | "sessionStripe"
  | "methodChip"
  | "operationKey"
  | "statusCode"
  | "jsOnly"
  | "dash"
  | "tested"
  | "testedBar"
  | "selected"
  | "focused"
  | "lineHierarchy"
  | "linePath"
  | "lineShared"
  | "discarded"
  | "proposed"
  | "hidden";

/** The sentence that explains the green check, also the `title` of the
 *  check on cards and in the detail panel. */
export const TESTED_LEGEND_NOTE =
  "Tested — a pwnproxy tool sent this route a request and got an answer. It does not mean the route is safe or has no flaws.";

/** The kinds, worded from the server's `route_kind` table. */
export const KIND_NOTES = {
  shadow: "Shadow: named in the JavaScript, but no response confirmed it.",
  blocked: "Blocked in traffic: it exists, but every useful answer denied access.",
  observed: "Observed: seen answering in the captured traffic.",
  accessVaries: "Access varies: some requests got in and others were denied.",
} as const;

/** A worked count line, computed with the map's own rule so the legend
 *  never disagrees with the card it explains (`testedLine`, no filter). */
const SAMPLE = testedLine({ endpoint_count: 71, tested_count: 11 }, undefined, formatCount);

export const LEGEND_BLOCKS: readonly LegendBlock[] = [
  {
    id: "cardColor",
    heading: "Card color",
    entries: [
      {
        id: "stripeHigh",
        kind: "mark",
        mark: "stripeHigh",
        note: "Red left stripe: at least one route inside is high risk.",
      },
      {
        id: "stripeMedium",
        kind: "mark",
        mark: "stripeMedium",
        note: "Yellow left stripe: the highest risk inside is medium.",
      },
      {
        id: "stripeNone",
        kind: "mark",
        mark: "stripeNone",
        note: "Grey left stripe: nothing inside is high or medium risk.",
      },
      {
        id: "sessionStripe",
        kind: "mark",
        mark: "sessionStripe",
        note: "Blue stripe: the session card, the top of the map.",
      },
      {
        id: "tested",
        kind: "mark",
        mark: "tested",
        note: TESTED_LEGEND_NOTE,
      },
    ],
  },
  {
    id: "route",
    heading: "Route card",
    entries: [
      {
        id: "methodChip",
        kind: "mark",
        mark: "methodChip",
        note: "Method chip: the HTTP method of the call.",
      },
      {
        id: "methodUnknown",
        kind: "word",
        text: methodLabel("UNKNOWN"),
        title: methodUnknownHint(),
        note: methodUnknownHint(),
      },
      {
        id: "operationKey",
        kind: "mark",
        mark: "operationKey",
        note: "Operation name: the call's name next to the method (a GraphQL or RPC operation).",
      },
      {
        id: "statusCode",
        kind: "mark",
        mark: "statusCode",
        note: "Codes the captured traffic saw for this route (200, 401, 302…).",
      },
      {
        id: "jsOnly",
        kind: "mark",
        mark: "jsOnly",
        note: "JS only: the JavaScript names it, but the captured traffic never answered it.",
      },
      {
        id: "dash",
        kind: "mark",
        mark: "dash",
        note: "Dash: no answer in the traffic and no JavaScript mention.",
      },
      {
        id: "kindShadow",
        kind: "word",
        text: "Shadow",
        title: KIND_NOTES.shadow,
        note: KIND_NOTES.shadow,
      },
      {
        id: "kindBlocked",
        kind: "word",
        text: "Blocked in traffic",
        title: KIND_NOTES.blocked,
        note: KIND_NOTES.blocked,
      },
      {
        id: "kindObserved",
        kind: "word",
        text: "Observed",
        title: KIND_NOTES.observed,
        note: KIND_NOTES.observed,
      },
      {
        id: "accessVaries",
        kind: "word",
        text: "Access varies",
        title: KIND_NOTES.accessVaries,
        note: KIND_NOTES.accessVaries,
      },
    ],
  },
  {
    id: "tested",
    heading: "Progress and tested",
    entries: [
      {
        id: "testedBar",
        kind: "mark",
        mark: "testedBar",
        note: "Thin bar under a card: the share of its routes that are tested. No bar when there is nothing to divide.",
      },
      {
        id: "routeCounts",
        kind: "word",
        text: `${SAMPLE.lead} · ${SAMPLE.tail ?? ""}`,
        note: "The count line: routes on this card under the current filters, and how many of them are tested.",
      },
      {
        id: "highCount",
        kind: "word",
        text: `${formatCount(3)} high`,
        note: "How many routes on the card are high risk.",
      },
    ],
  },
  {
    id: "lines",
    heading: "Lines",
    entries: [
      {
        id: "lineHierarchy",
        kind: "mark",
        mark: "lineHierarchy",
        note: "Grey line: parent holds child.",
      },
      {
        id: "linePath",
        kind: "mark",
        mark: "linePath",
        note: "Blue line: the path to the selected card.",
      },
      {
        id: "lineShared",
        kind: "mark",
        mark: "lineShared",
        note: "Dashed blue line: shares an identifier with the card the chip names.",
      },
    ],
  },
  {
    id: "review",
    heading: "Review and discard",
    entries: [
      {
        id: "selected",
        kind: "mark",
        mark: "selected",
        note: "Blue border: the selected card. Enter opens its details.",
      },
      {
        id: "focused",
        kind: "mark",
        mark: "focused",
        note: "Blue outline around a card: the keyboard focus is on it.",
      },
      {
        id: "discarded",
        kind: "mark",
        mark: "discarded",
        note: "Dashed grey border and darker fill: discarded, hidden from the view.",
      },
      {
        id: "proposed",
        kind: "mark",
        mark: "proposed",
        note: "Amber dashed border: a discarding proposal waits for review — nothing is hidden yet.",
      },
      {
        id: "hidden",
        kind: "mark",
        mark: "hidden",
        note: "Dotted card: paths the filters hide; Show brings them back.",
      },
    ],
  },
];

/** Ids of every entry, in reading order (used by the tests). */
export const LEGEND_ENTRY_IDS: readonly string[] = LEGEND_BLOCKS.flatMap((block) =>
  block.entries.map((entry) => entry.id),
);

/** The entry for one id; throws when the id is missing so a reader or a test
 *  can never get an empty explanation. */
export function legendEntry(id: string): LegendEntry {
  for (const block of LEGEND_BLOCKS) {
    for (const entry of block.entries) {
      if (entry.id === id) return entry;
    }
  }
  throw new Error(`Unknown legend entry: ${id}`);
}

/** Every sentence of the legend joined (one block per block's entries). */
export function allLegendNotes(): string[] {
  return LEGEND_BLOCKS.flatMap((block) => block.entries.map((entry) => entry.note));
}
