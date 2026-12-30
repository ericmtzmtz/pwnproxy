/**
 * Pure helpers for the cartographer page header: which applied filters
 * show as removable chips, how many there are, and the Filters popover
 * drafts built from the applied set. The draft state itself lives in the
 * page; the APPLIED shape is the only source of truth it is seeded from.
 */
import type { AppliedFiltersShape } from "./pageTabs";

// Display words for the category chip (kept here, not imported from
// cartographerBits.tsx, so this module stays loadable by plain Node tests).
const CATEGORY_WORDS: Record<string, string> = {
  in_scope: "In scope", related: "Related", unknown: "Unknown",
  third_party: "Third party", static: "Static asset", noise: "Noise",
  out_of_scope: "Out of scope", unconfirmed: "Unconfirmed",
};

export type FilterChipKey = "risk" | "host" | "kind" | "category" | "tested" | "includeHidden" | "includeDiscarded";

export interface FilterChip {
  key: FilterChipKey;
  label: string;
  value: string;
}

export function activeFilterChips(applied: AppliedFiltersShape): FilterChip[] {
  const chips: FilterChip[] = [];
  if (applied.risk) chips.push({ key: "risk", label: "Risk", value: applied.risk });
  if (applied.host) chips.push({ key: "host", label: "Host", value: applied.host });
  if (applied.kind) chips.push({ key: "kind", label: "Kind", value: applied.kind });
  if (applied.category) chips.push({ key: "category", label: "Category", value: CATEGORY_WORDS[applied.category] ?? applied.category });
  if (applied.tested === true) chips.push({ key: "tested", label: "Tested", value: "tested" });
  if (applied.tested === false) chips.push({ key: "tested", label: "Tested", value: "not tested yet" });
  if (applied.includeHidden) chips.push({ key: "includeHidden", label: "Show hidden", value: "on" });
  if (applied.includeDiscarded) chips.push({ key: "includeDiscarded", label: "Show discarded", value: "on" });
  return chips;
}

export function activeFilterCount(applied: AppliedFiltersShape): number {
  return activeFilterChips(applied).length;
}

/** The patch that removes one chip from the applied filters. */
export function clearFilterPatch(key: FilterChipKey): Partial<AppliedFiltersShape> {
  switch (key) {
    case "risk":
      return { risk: undefined };
    case "host":
      return { host: undefined };
    case "kind":
      return { kind: undefined };
    case "category":
      return { category: undefined };
    case "tested":
      return { tested: undefined };
    case "includeHidden":
      return { includeHidden: false };
    case "includeDiscarded":
      return { includeDiscarded: false };
  }
}

/**
 * The Filters popover form as it is held while open: every control is a
 * string or a boolean. `tested` keeps its three states (`""` off,
 * `"false"` not tested yet, `"true"` tested) — the shape a `<select>` and
 * the filter signature need, never a collapsed two-state boolean.
 */
export interface FilterDrafts {
  risk: string;
  host: string;
  tested: string;
  category: string;
  includeHidden: boolean;
  includeDiscarded: boolean;
}

/**
 * The draft of every Filters control, built from the APPLIED filters. The
 * applied set is the only source of truth: opening the popover always shows
 * what is in force, so a chip removed while it was closed (or a draft that
 * was typed and never applied) can never come back on Apply.
 */
export function draftsFromApplied(applied: AppliedFiltersShape): FilterDrafts {
  return {
    risk: applied.risk ?? "",
    host: applied.host ?? "",
    tested: applied.tested === undefined ? "" : applied.tested ? "true" : "false",
    category: applied.category ?? "",
    includeHidden: applied.includeHidden,
    includeDiscarded: applied.includeDiscarded,
  };
}

/** The patch the Apply button commits from the drafts. */
export function appliedFromDrafts(drafts: FilterDrafts): Partial<AppliedFiltersShape> {
  return {
    risk: drafts.risk.trim() || undefined,
    host: drafts.host.trim() || undefined,
    category: drafts.category.trim() || undefined,
    // `""` is off; anything else is a filter value — `"false"` included, so
    // the check is against the empty string, never truthiness.
    tested: drafts.tested === "" ? undefined : drafts.tested === "true",
    includeHidden: drafts.includeHidden,
    includeDiscarded: drafts.includeDiscarded,
  };
}

/** Every control off: the drafts of a page with no applied filters. */
export function emptyFilterDrafts(): FilterDrafts {
  return draftsFromApplied({ includeHidden: false, includeDiscarded: false });
}
