/**
 * Pure helpers behind the cartographer page tabs: the filter signature of the
 * data currently on screen and the badge counts of the section tabs. A badge
 * is shown only when the loaded table map answers THE APPLIED filters; with
 * no load yet, or data from another filter, every badge stays `undefined`
 * (which `MapFilterBar` paints as no number — never a fake zero).
 */
import type { CartographerMapResponse } from "../../api/cartographer/types";

/** The applied-filter shape both the page and the signature use. */
export interface AppliedFiltersShape {
  risk?: string;
  host?: string;
  kind?: string;
  /** Endpoint category filter (server `category=`); undefined = off. */
  category?: string;
  /** Probe-record filter: undefined = off, false = "not tested yet", true = "tested". */
  tested?: boolean;
  includeHidden: boolean;
  includeDiscarded: boolean;
}

/** Stable signature of one filter set: two equal signatures mean the same
 *  request would come back. */
export function filtersSignature(filters: AppliedFiltersShape): string {
  return [
    filters.risk ?? "",
    filters.host ?? "",
    filters.kind ?? "",
    filters.category ?? "",
    // Three states, three signatures: "" (off) vs "false" vs "true". A
    // falsy-check here would collapse off and "not tested yet" into one.
    filters.tested === undefined ? "" : String(filters.tested),
    String(filters.includeHidden),
    String(filters.includeDiscarded),
  ].join("|");
}

/**
 * The published total of the endpoint section: the sum of `kind_counts` (the
 * same request without `kind`, before pagination), or the selected kind's own
 * counter while a kind filter is on. `null` when the response carries no
 * counts (older server): the client never guesses a total from loaded rows.
 */
export function publishedEndpointTotal(
  map: Pick<CartographerMapResponse, "kind_counts"> | null,
  kind: string,
): number | null {
  const counts = map?.kind_counts;
  if (!counts || typeof counts !== "object") return null;
  if (kind) {
    const value = counts[kind];
    return typeof value === "number" ? value : null;
  }
  const values = Object.values(counts).filter((entry): entry is number => typeof entry === "number");
  return values.length > 0 ? values.reduce((sum, value) => sum + value, 0) : null;
}

/** The six section keys of the page, in display order. */
export type CartographerTabKey =
  | "map"
  | "boundaries"
  | "ghost_fields"
  | "endpoints"
  | "websockets"
  | "chunks";

/**
 * Whether a non-Map section tab renders its table body (notices, sub-filters,
 * rows or their own "nothing here" message) alongside the map.
 *
 * With NO run recorded (`map.has_run === false`) the empty state already
 * explains everything: the section's sub-filters and its own message would
 * contradict it, so only the empty state shows on any non-Map tab. With a run
 * — or before the map has loaded / after it failed — the body renders as
 * always. The Map tab is not this function's business: it keeps its own body.
 */
export function sectionBodyVisible(
  tab: CartographerTabKey,
  map: CartographerMapResponse | null,
): boolean {
  if (tab === "map") return false;
  if (map === null) return true;
  return map.has_run !== false;
}

/** Badge counts per tab: `undefined` = show no number. */
export type TabCounts = Record<CartographerTabKey, number | undefined>;

/**
 * The badge counts of the section tabs. Without a loaded map, or with one
 * that answers OTHER filters (`current` false), every badge is `undefined`.
 * With current data the server-backed numbers travel as they are — a real
 * 0 included; the endpoint badge falls back to the loaded row count when
 * the server publishes no totals. The Map tab itself never carries a number.
 */
export function tabCounts(
  map: CartographerMapResponse | null,
  current: boolean,
  kind: string,
): TabCounts {
  if (!map || !current) {
    return {
      map: undefined,
      boundaries: undefined,
      ghost_fields: undefined,
      endpoints: undefined,
      websockets: undefined,
      chunks: undefined,
    };
  }
  const total = publishedEndpointTotal(map, kind);
  return {
    map: undefined,
    boundaries: map.boundaries.length,
    ghost_fields: map.ghost_fields.length,
    endpoints: total ?? map.endpoints.length,
    websockets: map.websockets.length,
    chunks: map.chunks.length,
  };
}