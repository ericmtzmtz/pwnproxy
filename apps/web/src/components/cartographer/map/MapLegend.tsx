/**
 * The Map tab's legend: the floating panel at the bottom-left of the canvas.
 * Closed by default (a native `<details>`, so the keyboard toggle and the
 * focus ring are the browser's own); its body has its own scroll and is its
 * own pointer target, so neither the wheel nor a drag inside the legend
 * moves or zooms the map underneath (the canvas drag handler skips anything
 * inside `[data-map-legend]`).
 *
 * Layout: two FIXED columns, the same in every section — the sample cell
 * (`w-24`, left-aligned, centred on the first line of the note) and the
 * note. Every row is its own grid so a long sample can never widen a row
 * and every note starts at the same x on every row. A sample that would be
 * wider than the cell is drawn shorter instead (see `LEGEND_BLOCKS`), never
 * by letting the column grow.
 *
 * The header is opaque and sticky so the scrolling body passes UNDER it and
 * never shows through or collides with the panel title, and the panel itself
 * is opaque so the canvas behind never bleeds into the text.
 *
 * Every mark is drawn with the SAME component or classes the map paints with —
 * the real `TestedMark`, the real method-chip border, the real card border —
 * never a copy that could drift.
 *
 * The wording lives in `mapLegendData.ts` (pure, covered by the node tests);
 * this file only draws it.
 */
import { TestedMark } from "../cartographerBits";
import { LEGEND_BLOCKS, TESTED_LEGEND_NOTE, type LegendEntry, type LegendMark } from "./mapLegendData";

/** The legend's own pointer target: the canvas drag loop skips it. */
export const LEGEND_STOP_ATTR = "data-map-legend";

/** Re-exported so cards, the detail panel and the legend share one sentence. */
export { TESTED_LEGEND_NOTE };

const SUMMARY_CLS =
  "cursor-pointer rounded-md px-2.5 py-1.5 text-xs font-medium text-neutral-200 focus-visible:outline-2 focus-visible:outline-primary-200";

/** Width of the sample column, one value for every section and every row. It
 *  is the same 6rem the row grid reserves as its first column, wide enough
 *  for the longest word sample the map prints ("Blocked in traffic"). */
export const LEGEND_SAMPLE_COLUMN = "w-24";

/** The note column's class (the second column of every row). */
const NOTE_CLS = "min-w-0 flex-1 text-neutral-300";

/** The map's own stripe colors and card borders, by mark. Keeping them here
 *  in one place is what makes the legend a true sample of the map: change the
 *  map's card border and this file changes with it (the tests check that
 *  these exact classes still appear in `CartographerMap.tsx`). */
export const LEGEND_CARD_CLASSES = {
  selected: "rounded-md border border-primary-400 bg-neutral-900",
  focused: "rounded-md border border-neutral-800 bg-neutral-900 outline-2 outline-primary-200 outline-offset-2",
  discarded: "rounded-md border border-dashed border-neutral-800 bg-neutral-950/70",
  proposed: "rounded-md border border-dashed border-warning-300 bg-neutral-900",
  hidden: "rounded-md border border-dotted border-neutral-600 bg-transparent",
} as const;

export const LEGEND_STRIPE_CLASSES: Record<"high" | "medium" | "none" | "session", string> = {
  high: "bg-red-400",
  medium: "bg-yellow-400",
  none: "bg-neutral-600",
  session: "bg-primary-400",
};

function cardChrome(kind: keyof typeof LEGEND_CARD_CLASSES): string {
  return LEGEND_CARD_CLASSES[kind];
}

/** One mark of the map, drawn with the map's own classes and sized to the
 *  fixed sample cell (the widest sample is a 6-char mono word). */
function LegendSymbol({ entry }: { entry: LegendEntry }) {
  if (entry.kind === "word") {
    return (
      <span class="block truncate font-mono text-[10px] text-neutral-200" title={entry.title}>
        {entry.text}
      </span>
    );
  }
  const mark: LegendMark = entry.mark;
  switch (mark) {
    case "stripeHigh":
      return <span aria-hidden="true" class={`h-3.5 w-1 flex-none rounded-sm ${LEGEND_STRIPE_CLASSES.high}`} />;
    case "stripeMedium":
      return <span aria-hidden="true" class={`h-3.5 w-1 flex-none rounded-sm ${LEGEND_STRIPE_CLASSES.medium}`} />;
    case "stripeNone":
      return <span aria-hidden="true" class={`h-3.5 w-1 flex-none rounded-sm ${LEGEND_STRIPE_CLASSES.none}`} />;
    case "sessionStripe":
      return <span aria-hidden="true" class={`h-3.5 w-1 flex-none rounded-sm ${LEGEND_STRIPE_CLASSES.session}`} />;
    case "methodChip":
      return (
        <span aria-hidden="true" class="flex-none rounded border border-neutral-700 px-1 font-mono text-[10px] text-neutral-100">
          GET
        </span>
      );
    case "operationKey":
      return <span aria-hidden="true" class="block truncate font-mono text-[10px] text-neutral-300">orders()</span>;
    case "statusCode":
      return <span aria-hidden="true" class="block truncate font-mono text-[10px] text-neutral-300">200 401</span>;
    case "jsOnly":
      return <span aria-hidden="true" class="block truncate font-mono text-[10px] text-neutral-300">JS only</span>;
    case "dash":
      return <span aria-hidden="true" class="flex-none font-mono text-[10px] text-neutral-400">—</span>;
    case "tested":
      return (
        <span aria-hidden="true" class="inline-flex flex-none items-center">
          <TestedMark size={12} />
          <span class="sr-only">tested</span>
        </span>
      );
    case "testedBar":
      /* The map's own bar: a neutral track with a primary fill whose width is
         the share — never a full-width fake, so the legend shows a PARTIAL
         fill exactly like a card does (`line.percent` in CartographerMap). */
      return (
        <span aria-hidden="true" class="block w-full">
          <span class="block h-0.5 rounded bg-neutral-700">
            <span class="block h-full w-[38%] rounded bg-primary-400" />
          </span>
        </span>
      );
    case "selected":
      return <span aria-hidden="true" class={`flex-none px-1.5 py-0.5 text-[10px] text-neutral-100 ${cardChrome("selected")}`}>Card</span>;
    case "focused":
      return <span aria-hidden="true" class={`flex-none px-1.5 py-0.5 text-[10px] text-neutral-100 ${cardChrome("focused")}`}>Card</span>;
    case "discarded":
      return <span aria-hidden="true" class={`flex-none px-1.5 py-0.5 text-[10px] text-neutral-100 ${cardChrome("discarded")}`}>Card</span>;
    case "proposed":
      return <span aria-hidden="true" class={`flex-none px-1.5 py-0.5 text-[10px] text-neutral-100 ${cardChrome("proposed")}`}>Card</span>;
    case "hidden":
      return <span aria-hidden="true" class={`flex-none px-1.5 py-0.5 text-[10px] text-neutral-200 ${cardChrome("hidden")}`}>N hidden</span>;
    case "lineHierarchy":
      return <span aria-hidden="true" class="block h-0 w-5 flex-none border-t border-neutral-600" />;
    case "linePath":
      return <span aria-hidden="true" class="block h-0 w-5 flex-none border-t-2 border-primary-400" />;
    case "lineShared":
      return <span aria-hidden="true" class="block h-0 w-5 flex-none border-t border-dashed border-info-300" />;
  }
}

/** The sample cell: one fixed column, never grown by its content, the sample
 *  left-aligned inside it and centred on the note's first line. */
function LegendSample({ entry }: { entry: LegendEntry }) {
  return (
    <span class={`flex min-h-[16px] items-center self-start ${LEGEND_SAMPLE_COLUMN}`} data-legend-sample>
      <LegendSymbol entry={entry} />
    </span>
  );
}

/** One row: the same two fixed columns in every section. A word sample IS the
 *  name, so its note is only the explanation; a graphic sample gets the short
 *  bold name in front of its note. */
function LegendRow({ entry }: { entry: LegendEntry }) {
  return (
    <li class="grid grid-cols-[6rem_minmax(0,1fr)] gap-x-2">
      <LegendSample entry={entry} />
      <span class={NOTE_CLS} data-legend-note>
        {entry.kind === "mark" && <strong class="font-semibold text-neutral-100">{entry.name}</strong>}
        {entry.kind === "mark" && " "}
        {entry.note}
      </span>
    </li>
  );
}

export function MapLegend() {
  return (
    <details
      {...{ [LEGEND_STOP_ATTR]: "" }}
      /* The legend itself is the scroll box: the details is capped to its
         positioned parent (the map viewport) and scrolls inside, with the
         summary sticky above the content. `bottom-[4.5rem]` lifts the panel
         above the Zoom bar (44px tall at bottom-3 = 56px, plus a 16px gap) so
         the two can never overlap — measured at 1024px wide with the detail
         panel open, where the old box sat on top of the Zoom buttons. `max-h`
         subtracts that lift, the top search lane (~44px) and the top offset so
         the open box stops below the search field too. `details` is not a
         flex container for its content (the content sits in a shadow slot),
         so a percentage max-height on the inner div would not resolve; on the
         details it resolves against the viewport div it is absolutely
         positioned in. */
      class="absolute bottom-[4.5rem] left-3 z-20 max-h-[calc(100%-9.25rem)] w-80 max-w-[calc(100%-1.5rem)] overflow-y-auto overscroll-contain rounded-md border border-neutral-800 bg-neutral-950"
      onWheel={(event) => event.stopPropagation()}
    >
      {/* The header is opaque (its own background, not the panel's alpha) with
          a bottom border: the scrolling body passes under it and is never read
          through it or collides with the title. */}
      <summary class={`sticky top-0 z-10 border-b border-neutral-800 bg-neutral-950 ${SUMMARY_CLS}`}>Legend</summary>
      {/* `data-map-legend` plus `overscroll-contain`: the wheel scrolls this
          box and the canvas never sees it; the canvas drag skips any
          pointerdown inside it. */}
      <div
        {...{ [LEGEND_STOP_ATTR]: "" }}
        class="space-y-5 px-2.5 pb-3 pt-2 text-[11px] leading-snug"
      >
        {LEGEND_BLOCKS.map((block) => (
          <section key={block.id} aria-labelledby={`legend-${block.id}`}>
            <h3
              id={`legend-${block.id}`}
              class="mb-1.5 text-[10px] font-semibold uppercase tracking-wide text-neutral-400"
            >
              {block.heading}
            </h3>
            <ul class="space-y-1">
              {block.entries.map((entry) => (
                <LegendRow key={entry.id} entry={entry} />
              ))}
            </ul>
          </section>
        ))}
      </div>
    </details>
  );
}
