/**
 * Pure model of the role's tool permissions (contract
 * `openspec/changes/pwnagent-framework-gaps/contracts/tools-catalog-api.md`":
 * `GET /api/v1/pwnagent/tools` is the catalog; `PUT /api/v1/agents/{key}/tools`
 * saves `{tool, mode}[]` and leaves everything else untouched).
 *
 * The Web copies NO text of the catalog: every label, group, effect and mode
 * comes from the answer. A tool with no stored row is `default_mode`. A tool
 * stored on the role that is no longer in the catalog is shown apart and is
 * never sent on save (the server would reject the whole request with 422).
 *
 * Every function here is pure and dependency-free so `node --test` can run it
 * (no `.tsx`, no styles).
 */

import type {
  PwnToolEffectOption,
  PwnToolModeOption,
  PwnToolsCatalog,
} from "../../api/agents/types.ts";

export type { PwnToolEffectOption, PwnToolModeOption, PwnToolsCatalog };

/** One row the panel paints: catalog tools only, in catalog order per group. */
export interface CatalogToolRow {
  name: string;
  label: string;
  description: string;
  effectId: string;
  /** Label to paint for the effect: the catalog label, or the raw id when unknown. */
  effectLabel: string;
  /** `true` for the effect id `request` (contacts the target): gets the warning tone. */
  effectWarns: boolean;
  /** Position (index) of the tool in the catalog's `tools` array. */
  order: number;
}

export interface ToolGroupView {
  id: string;
  label: string;
  rows: CatalogToolRow[];
}

export interface UnavailableToolRow {
  name: string;
  /** Mode stored on the role (shown read-only; cannot be changed). */
  mode: string;
}

/**
 * The resolved catalog plus the saved role's grants merged into it.
 * `saved` is the role's stored map (`tool -> mode`), as answered by
 * `GET /api/v1/agents/{key}`.
 */
export interface ToolPermissionsView {
  defaultMode: string;
  modeOptions: PwnToolModeOption[];
  groups: ToolGroupView[];
  /** Stored grants whose tool is not in the catalog (name + mode), catalog order not applicable. */
  unavailable: UnavailableToolRow[];
  /** Every configurable catalog tool name, in catalog order. */
  configurableNames: string[];
}

/** Merge catalog + the role's stored grants into what the panel paints. */
export function buildToolView(
  catalog: PwnToolsCatalog,
  saved: Record<string, string>,
): ToolPermissionsView {
  const groups: ToolGroupView[] = [];
  const groupIndex = new Map<string, ToolGroupView>();
  const groupOrder: string[] = [];
  for (const g of catalog.groups) {
    if (groupIndex.has(g.id)) continue;
    const view: ToolGroupView = { id: g.id, label: g.label, rows: [] };
    groupIndex.set(g.id, view);
    groupOrder.push(g.id);
    groups.push(view);
  }
  const effectById = new Map<string, PwnToolEffectOption>();
  for (const e of catalog.effects) {
    if (!effectById.has(e.id)) effectById.set(e.id, e);
  }
  const knownTools = new Set<string>();
  const configurableNames: string[] = [];
  catalog.tools.forEach((tool, order) => {
    knownTools.add(tool.name);
    if (tool.configurable !== true) return;
    configurableNames.push(tool.name);
    const effect = effectById.get(tool.effect);
    const row: CatalogToolRow = {
      name: tool.name,
      label: tool.label,
      description: tool.description,
      effectId: tool.effect,
      effectLabel: effect ? effect.label : tool.effect,
      effectWarns: tool.effect === "request",
      order,
    };
    let group = groupIndex.get(tool.group);
    if (!group) {
      // Group id the catalog did not declare: still paint it, under its id.
      group = { id: tool.group, label: tool.group, rows: [] };
      groupIndex.set(tool.group, group);
      groupOrder.push(tool.group);
      groups.push(group);
    }
    group.rows.push(row);
  });
  // Catalog order for groups (already pushed in catalog order); rows keep catalog order.
  groups.sort((a, b) => groupOrder.indexOf(a.id) - groupOrder.indexOf(b.id));
  // Contract §1: a group with no tools does not appear. A group whose only
  // tools are `configurable: false` has no row to paint either.
  const painted = groups.filter((g) => g.rows.length > 0);
  const unavailable: UnavailableToolRow[] = [];
  for (const [name, mode] of Object.entries(saved)) {
    if (!knownTools.has(name)) {
      unavailable.push({ name, mode });
    }
  }
  return {
    defaultMode: catalog.default_mode,
    modeOptions: catalog.modes,
    groups: painted,
    unavailable,
    configurableNames,
  };
}

/**
 * Effective mode of a catalog tool given the draft (what the panel shows now,
 * before saving). No entry in the draft means `defaultMode`.
 */
export function modeOf(
  view: ToolPermissionsView,
  draft: Record<string, string>,
  name: string,
): string {
  const m = draft[name];
  return m === undefined ? view.defaultMode : m;
}

/**
 * Whether a catalog tool is "enabled" for the filter: its mode differs from
 * `default_mode` (i.e. it would send a row on save, `ask` or `allow`).
 */
export function isEnabledMode(view: ToolPermissionsView, mode: string): boolean {
  return mode !== view.defaultMode;
}

/** Filter by `label`, `description` and `name` (case-insensitive); empty query keeps all. */
export function matchesToolQuery(row: CatalogToolRow, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (q === "") return true;
  return (
    row.label.toLowerCase().includes(q) ||
    row.description.toLowerCase().includes(q) ||
    row.name.toLowerCase().includes(q)
  );
}

/**
 * Visible groups after the search query and the "enabled only" filter, plus a
 * count of how many visible (on-screen) tools are in each mode.
 *
 * The summary counts the tools currently on screen — after search + filter —
 * using the DRAFT (unsaved) modes, as the panel paints them.
 *
 * `enabledOnly` keeps a row when it is enabled in `draft` OR on the saved side:
 * the saved grants are read from `filterDraft` (defaults to `draft`). With the
 * caller passing the SAVED map as `filterDraft`, a row switched off stays on
 * screen until the change is saved, and a row switched on without saving is
 * shown too (instead of vanishing under the filter the moment it is marked).
 *
 * Every group carries `onCount`/`total` (how many of its visible rows are
 * enabled), so a collapsed group still says whether something is active.
 */
export interface VisibleToolGroup {
  id: string;
  label: string;
  rows: CatalogToolRow[];
  /** Visible rows of this group NOT in `default_mode` (in the draft). */
  onCount: number;
  /** Number of visible rows of this group. */
  total: number;
}

export interface VisibleToolGroups {
  groups: VisibleToolGroup[];
  totalVisible: number;
  /** Count of visible tools per mode id, for every mode the catalog declares, in order. */
  countsByMode: Array<{ id: string; label: string; count: number }>;
}

export function visibleGroups(
  view: ToolPermissionsView,
  draft: Record<string, string>,
  query: string,
  enabledOnly: boolean,
  filterDraft?: Record<string, string>,
): VisibleToolGroups {
  const out: VisibleToolGroup[] = [];
  const filterSource = filterDraft ?? draft;
  let total = 0;
  const counts = new Map<string, number>();
  for (const m of view.modeOptions) counts.set(m.id, 0);
  for (const g of view.groups) {
    const rows = g.rows.filter((row) => {
      if (!matchesToolQuery(row, query)) return false;
      if (enabledOnly) {
        // Active in the draft (what is painted now) OR on the saved side: a row
        // switched off stays until saved, and one switched on without saving
        // does not vanish under the filter.
        const inDraft = isEnabledMode(view, modeOf(view, draft, row.name));
        const inSaved = isEnabledMode(view, modeOf(view, filterSource, row.name));
        if (!inDraft && !inSaved) return false;
      }
      return true;
    });
    if (rows.length === 0) continue;
    let onCount = 0;
    for (const row of rows) {
      const mode = modeOf(view, draft, row.name);
      counts.set(mode, (counts.get(mode) ?? 0) + 1);
      if (isEnabledMode(view, mode)) onCount += 1;
    }
    out.push({ id: g.id, label: g.label, rows, onCount, total: rows.length });
    total += rows.length;
  }
  return {
    groups: out,
    totalVisible: total,
    countsByMode: view.modeOptions.map((m) => ({
      id: m.id,
      label: m.label,
      count: counts.get(m.id) ?? 0,
    })),
  };
}

/**
 * Unavailable grants ("No longer available") after the search query: they have
 * only a `name`, so the query is matched against it. The "enabled only" filter
 * does not apply (they cannot be activated or deactivated here).
 */
export function visibleUnavailable(
  view: ToolPermissionsView,
  query: string,
): UnavailableToolRow[] {
  const q = query.trim().toLowerCase();
  if (q === "") return view.unavailable;
  return view.unavailable.filter((tool) => tool.name.toLowerCase().includes(q));
}

/** Mode label for a mode id, from the catalog's `modes`; unknown ids paint the raw id. */
export function modeLabel(view: ToolPermissionsView, mode: string): string {
  const found = view.modeOptions.find((m) => m.id === mode);
  return found ? found.label : mode;
}

export interface ToolGrantChange {
  tool: string;
  mode: string;
}

/**
 * What to send to `PUT /api/v1/agents/{key}/tools`: ONLY the catalog tools
 * whose draft mode differs from what is saved. A tool removed from the role
 * (back to `default_mode`) is sent as `deny` (the default mode), because the
 * route upserts and `deny` is equivalent to not having the tool. Tools in the
 * draft that are not in the catalog are never sent (the server rejects the
 * whole request with 422).
 */
export function changesToSave(
  view: ToolPermissionsView,
  saved: Record<string, string>,
  draft: Record<string, string>,
): ToolGrantChange[] {
  const changes: ToolGrantChange[] = [];
  for (const name of view.configurableNames) {
    const savedMode = saved[name] === undefined ? view.defaultMode : saved[name];
    const draftMode = modeOf(view, draft, name);
    if (savedMode === draftMode) continue;
    changes.push({ tool: name, mode: draftMode });
  }
  return changes;
}

/** True when there is anything to save (draft differs from saved in at least one catalog tool). */
export function hasChanges(
  view: ToolPermissionsView,
  saved: Record<string, string>,
  draft: Record<string, string>,
): boolean {
  return changesToSave(view, saved, draft).length > 0;
}

/**
 * Apply one mode choice to the draft: setting a tool back to the catalog's
 * `default_mode` deletes the entry from the draft (no row stored = default).
 * Returns a new draft.
 */
export function setDraftMode(
  view: ToolPermissionsView,
  draft: Record<string, string>,
  name: string,
  mode: string,
): Record<string, string> {
  const next = { ...draft };
  if (mode === view.defaultMode) {
    delete next[name];
  } else {
    next[name] = mode;
  }
  return next;
}

/**
 * Draft rebuilt from a saved map: only catalog tools are kept; rows outside
 * the catalog are dropped from the draft (they are shown read-only apart).
 */
export function draftFromSaved(
  view: ToolPermissionsView,
  saved: Record<string, string>,
): Record<string, string> {
  const draft: Record<string, string> = {};
  for (const name of view.configurableNames) {
    const m = saved[name];
    if (m !== undefined && m !== view.defaultMode) draft[name] = m;
  }
  return draft;
}

/**
 * Groups open by default: those with at least one tool NOT in `default_mode`
 * in the given map (something activated). The panel calls this ONCE with the
 * SAVED grants when it loads (that is its starting layout): the opening must
 * not follow the draft, or switching the last active tool to Off would fold
 * the group under the pointer. Only the person or the search changes it after.
 */
export function defaultOpenGroupIds(
  view: ToolPermissionsView,
  draft: Record<string, string>,
): string[] {
  const open: string[] = [];
  for (const g of view.groups) {
    if (g.rows.some((row) => isEnabledMode(view, modeOf(view, draft, row.name)))) {
      open.push(g.id);
    }
  }
  return open;
}

/**
 * Whatever the person has already chosen (draft) is kept when a new saved map
 * arrives from ANOTHER save path (the role form, a skill save → `GET /agents/{key}`
 * answers with `tools`): the draft is rebased over the new saved map. A tool
 * whose draft mode equals the OLD saved mode was never touched and takes the
 * new saved mode; a tool the person changed keeps the person's choice. Rows
 * that left the catalog are dropped (they cannot be edited here).
 */
export function rebaseDraft(
  view: ToolPermissionsView,
  oldSaved: Record<string, string>,
  newSaved: Record<string, string>,
  draft: Record<string, string>,
): Record<string, string> {
  const next = draftFromSaved(view, newSaved);
  for (const name of view.configurableNames) {
    const draftMode = modeOf(view, draft, name);
    const oldMode = oldSaved[name] === undefined ? view.defaultMode : oldSaved[name];
    if (draftMode !== oldMode) {
      // The person changed this tool: keep the choice.
      if (draftMode === view.defaultMode) delete next[name];
      else next[name] = draftMode;
    }
  }
  return next;
}

/**
 * Result of a `PUT /agents/{key}/tools` answer that came back after the person
 * moved on. `apply` is true only when the answer belongs to the role still
 * open AND nothing moved since the request left: the base (`saved`) and the
 * draft are the same ones the save was issued for. A late answer must never
 * overwrite a newer draft nor land on another role's `tools`.
 */
export interface SavedAnswerDecision {
  apply: boolean;
  /** New draft to set when `apply`: the saved grants, with no pending choices. */
  draft: Record<string, string>;
}

/**
 * Decide what a save answer does to the panel state. `savedFor` and `draftFor`
 * are the base and the draft the request was issued for; `currentSaved` and
 * `currentDraft` are what the panel holds NOW. Returns `apply: false` (and an
 * empty draft) when the answer must be dropped: another role took over
 * (`answeredKey !== openKey`), the panel moved to a different base meanwhile
 * (a role/skill save reloaded it), or the person changed the draft since the
 * request left.
 */
export function acceptSavedAnswer(
  view: ToolPermissionsView,
  answeredKey: string,
  openKey: string,
  answered: Record<string, string>,
  savedFor: Record<string, string>,
  draftFor: Record<string, string>,
  currentSaved: Record<string, string>,
  currentDraft: Record<string, string>,
): SavedAnswerDecision {
  if (answeredKey !== openKey) return { apply: false, draft: {} };
  if (!sameGrants(currentSaved, savedFor)) return { apply: false, draft: {} };
  if (!sameGrants(draftFor, currentDraft)) return { apply: false, draft: {} };
  return { apply: true, draft: draftFromSaved(view, answered) };
}

/** Shallow map equality on the entries both sides declare. */
export function sameGrants(
  a: Record<string, string>,
  b: Record<string, string>,
): boolean {
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysB) {
    if (a[k] !== b[k]) return false;
  }
  return true;
}
