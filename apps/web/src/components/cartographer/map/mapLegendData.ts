/**
 * The Map tab's legend, as pure data: which marks the map can paint, the
 * short sentence that explains each one, and the blocks they are grouped
 * into. The drawing lives in `MapLegend.tsx` and reuses the same components
 * and classes the map itself paints with (the real `TestedMark`, the real
 * chip border, the real card border), so a mark can never drift from its
 * explanation.
 *
 * One concept is named ONCE. Each entry carries exactly one of:
 * - `kind: "word"` — the sample IS the name the map prints (`Shadow`,
 *   `Blocked in traffic`, `71 routes · 11 tested`): the note is only the
 *   explanation and must not repeat the sample.
 * - `kind: "mark"` — the sample is a graphic (a stripe, a line, a bar, the
 *   check, the dash, a bordered card): a short bold `name` plus the note.
 * Both share two columns of fixed width in `MapLegend.tsx`, so every note
 * starts at the same x and a long sample can never widen its own row.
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
 *  the plain sentence that explains it. `name` is the short bold label a
 *  graphic sample needs; a word sample carries its own name as `text`. */
export type LegendEntry =
  | { id: string; kind: "word"; text: string; title?: string; note: string }
  | { id: string; kind: "mark"; mark: LegendMark; name: string; note: string };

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

/** The kinds, worded from the server's `route_kind` table. Each names its own
 *  sample once: the sample is the word the map prints on the card. */
export const KIND_NOTES = {
  shadow: "Named in the JavaScript, but no response confirmed it.",
  blocked: "It exists, but every useful answer denied access.",
  observed: "Seen answering in the captured traffic.",
  accessVaries: "Some requests got in and others were denied.",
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
        name: "Red stripe",
        note: "At least one route inside is high risk.",
      },
      {
        id: "stripeMedium",
        kind: "mark",
        mark: "stripeMedium",
        name: "Yellow stripe",
        note: "The highest risk inside is medium.",
      },
      {
        id: "stripeNone",
        kind: "mark",
        mark: "stripeNone",
        name: "Grey stripe",
        note: "Nothing inside is high or medium risk.",
      },
      {
        id: "sessionStripe",
        kind: "mark",
        mark: "sessionStripe",
        name: "Blue stripe",
        note: "The session card, the top of the map.",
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
        name: "Method chip",
        note: "The HTTP method of the call.",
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
        name: "Operation name",
        note: "The call's name next to the method (a GraphQL or RPC operation).",
      },
      {
        id: "statusCode",
        kind: "mark",
        mark: "statusCode",
        name: "Status codes",
        note: "What the captured traffic saw for this route (200, 401, 302…).",
      },
      {
        id: "jsOnly",
        kind: "word",
        text: "JS only",
        title: "Seen in the JavaScript, but the captured traffic never answered it.",
        note: "The JavaScript names it, but the captured traffic never answered it.",
      },
      {
        id: "dash",
        kind: "word",
        text: "—",
        title: "No answer in the traffic and no JavaScript mention.",
        note: "No answer in the traffic and no JavaScript mention.",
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
        text: "Blocked",
        title: "Blocked in traffic",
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
        id: "tested",
        kind: "mark",
        mark: "tested",
        name: "Green check",
        /* The name is the graphic's own; the sentence is the shared one (and
           the `title` of the check on cards). */
        note: TESTED_LEGEND_NOTE,
      },
      {
        id: "testedBar",
        kind: "mark",
        mark: "testedBar",
        name: "Tested bar",
        note: "The share of the card's routes that are tested. No bar when there is nothing to divide.",
      },
      {
        id: "routeCounts",
        kind: "word",
        /* The card prints «71 routes · 11 tested», too wide for the fixed
           sample cell: the sample is the lead alone and the note says what
           follows it. */
        text: SAMPLE.lead,
        title: `${SAMPLE.lead} · ${SAMPLE.tail ?? ""}`,
        note: `The count line: ${SAMPLE.lead} on this card under the current filters, then ${SAMPLE.tail ?? ""}.`,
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
        name: "Grey line",
        note: "A parent card holds the child below.",
      },
      {
        id: "linePath",
        kind: "mark",
        mark: "linePath",
        name: "Blue line",
        note: "The path to the selected card.",
      },
      {
        id: "lineShared",
        kind: "mark",
        mark: "lineShared",
        name: "Dashed line",
        note: "Shares an identifier with the card the chip names.",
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
        name: "Selected",
        note: "Blue border. Enter opens its details.",
      },
      {
        id: "focused",
        kind: "mark",
        mark: "focused",
        name: "Focused",
        note: "Blue outline around the card: the keyboard focus is on it.",
      },
      {
        id: "discarded",
        kind: "mark",
        mark: "discarded",
        name: "Discarded",
        note: "Dashed grey border and darker fill: hidden from the view.",
      },
      {
        id: "proposed",
        kind: "mark",
        mark: "proposed",
        name: "Proposal",
        note: "Amber dashed border: a discarding proposal waits for review — nothing is hidden yet.",
      },
      {
        id: "hidden",
        kind: "mark",
        mark: "hidden",
        name: "Hidden",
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
