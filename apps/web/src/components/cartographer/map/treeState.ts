/**
 * Pure, immutable state for the cartographer node map ("Map" tab): what is
 * open by id, the fetched levels, the selection (nodes and route cards),
 * keyboard navigation and the helpers the map needs. No DOM, no network:
 * every function returns a new state and never mutates the one it receives.
 *
 * Node ids are opaque: they are stored and compared, never built or parsed.
 * The `tested` signal is an object or null on the rows, and
 * `tested_count` / `tested_since` / `tested_truncated` ride the envelopes:
 * they stay optional and are never defaulted to a fake 0 or false. The
 * connection `trail`s arrive with the same envelope.
 */

import type {
  CartographerTreeEndpoint,
  CartographerTreeLevel,
  CartographerTreeNode,
} from "../../../api/cartographer/types.ts";

/** Key of the root level (the session card has no opaque node id). */
export const ROOT_KEY = "";

/** A selected route card. The card is unique in the whole map by its owner
 *  node plus the card key (host + path template); its mother is the owner
 *  node. The selection includes the chosen row: when that row disappears
 *  but the card stays, the method (and operation key) drop to null and the
 *  card remains selected. One route may carry several rows with the same
 *  method and different operation keys (for example GraphQL operations on
 *  one endpoint), so a row is identified by method plus operation key;
 *  `operationKey` is optional only for selections built before it existed. */
export interface RouteSelection {
  /** Owner node id — the card's mother. */
  ownerId: string;
  /** Route card key, as built by `routeCardKey`. */
  cardKey: string;
  /** The chosen method, or null when the whole card is selected. */
  method: string | null;
  /** The chosen row's operation key, or null/absent when the whole card is
   *  selected (or the selection predates operation keys). */
  operationKey?: string | null;
}

/** True when an endpoint row is the row a route selection chose. A selection
 *  with a method but no operation key matches on the method alone (the
 *  legacy shape); a selection carrying an operation key (even an empty
 *  string) requires both to match, so two same-method rows that differ only
 *  by operation key never collapse into one another. */
export function routeRowMatches(
  selection: RouteSelection,
  row: CartographerTreeEndpoint,
): boolean {
  if (row.host + "\u0000" + row.path_template !== selection.cardKey) return false;
  if (selection.method === null) return false;
  if (row.method !== selection.method) return false;
  if (selection.operationKey === undefined || selection.operationKey === null) return true;
  return row.operation_key === selection.operationKey;
}

/** The rows of one route card out of an owner's whole row list, matched by
 *  card key (host + path template). A complete-rows read returns every row
 *  of the owner branch, so the route panel must narrow it to the chosen
 *  card before painting or acting on any row. */
export function rowsForRouteCard<R extends { host: string; path_template: string }>(
  rows: readonly R[],
  cardKey: string,
): R[] {
  return rows.filter((row) => `${row.host}\u0000${row.path_template}` === cardKey);
}

/** Whether a node can be opened to reveal what it holds: it has child
 *  nodes (`expandable`) or it owns endpoint rows. A leaf branch
 *  (`expandable: false`) still opens to show its route cards. This is the
 *  single rule behind the mouse toggle, the keyboard and `aria-expanded`. */
export function canOpenNode(
  node: CartographerTreeNode | null | undefined,
  level?: CartographerTreeLevel | null,
): boolean {
  if (!node) return false;
  if (node.expandable) return true;
  if ((node.endpoint_count ?? 0) > 0) return true;
  if (level) {
    return (
      level.total_endpoints > 0 ||
      level.endpoints.length > 0 ||
      level.total_children > 0 ||
      level.children.length > 0
    );
  }
  return false;
}

/** The map state: the root level, every fetched level by node id, what is
 *  open, what is being requested, the selection and the parent links built
 *  from the applied levels. */
export interface CartographerTreeState {
  /** Root level (requested without a node id); null before the first load. */
  root: CartographerTreeLevel | null;
  /** Fetched levels keyed by the requested node id. */
  levels: ReadonlyMap<string, CartographerTreeLevel>;
  /** Opened node ids. */
  opened: ReadonlySet<string>;
  /** Node ids with a level request in flight. */
  pending: ReadonlySet<string>;
  selectedId: string | null;
  /** Route-card selection; null unless a route card is selected (mutually
   *  exclusive with `selectedId`). */
  selectedRoute: RouteSelection | null;
  focusedId: string | null;
  /** child id -> parent key (ROOT_KEY for the root's children). */
  parents: ReadonlyMap<string, string>;
}

/** A fresh, empty state. */
export function emptyTreeState(): CartographerTreeState {
  return {
    root: null,
    levels: new Map(),
    opened: new Set(),
    pending: new Set(),
    selectedId: null,
    selectedRoute: null,
    focusedId: null,
    parents: new Map(),
  };
}

/** Key of a route card within one owner's endpoint list: host plus path
 *  template. Same shape as `RouteCard.key` from `groupRouteCards`. */
export function routeCardKey(host: string, pathTemplate: string): string {
  return `${host}\u0000${pathTemplate}`;
}

/** Key of a route card unique in the whole map: the owner node plus the
 *  card. Two branches may own a card with the same host and path; the owner
 *  is what tells them apart. */
export function routeSelectionKey(ownerId: string, cardKey: string): string {
  return `${ownerId}\u0000${cardKey}`;
}

/** Apply one `/tree` level response: `nodeId` is the requested node id
 *  (ROOT_KEY for the root). Replaces the stored level, refreshes the parent
 *  links of its children and clears the id from `pending`. */
export function applyLevel(
  state: CartographerTreeState,
  nodeId: string,
  level: CartographerTreeLevel,
): CartographerTreeState {
  const levels = new Map(state.levels);
  if (nodeId !== ROOT_KEY) levels.set(nodeId, level);
  const parents = new Map(state.parents);
  for (const child of level.children) parents.set(child.id, nodeId);
  const pending = new Set(state.pending);
  pending.delete(nodeId);
  return {
    ...state,
    root: nodeId === ROOT_KEY ? level : state.root,
    levels,
    parents,
    pending,
  };
}

/** Mark a level request as in flight (avoids a second request for it). */
export function markPending(state: CartographerTreeState, nodeId: string): CartographerTreeState {
  if (state.pending.has(nodeId)) return state;
  const pending = new Set(state.pending);
  pending.add(nodeId);
  return { ...state, pending };
}

/** Opened ids whose level is not stored and not in flight: what to request
 *  now (the root first, when it was never loaded). */
export function pendingRequests(state: CartographerTreeState): string[] {
  const out: string[] = [];
  if (state.root === null) out.push(ROOT_KEY);
  for (const id of state.opened) {
    if (!state.levels.has(id) && !state.pending.has(id)) out.push(id);
  }
  return out;
}

/** Open a node id (idempotent). */
export function openNode(state: CartographerTreeState, nodeId: string): CartographerTreeState {
  if (state.opened.has(nodeId)) return state;
  const opened = new Set(state.opened);
  opened.add(nodeId);
  return { ...state, opened };
}

/** Close a node id (idempotent). The fetched level is kept, so reopening
 *  does not refetch it. When the selection (or the focus) sits inside the
 *  branch being closed, it moves to the branch being closed, so nothing
 *  points at a hidden card. */
export function closeNode(state: CartographerTreeState, nodeId: string): CartographerTreeState {
  if (!state.opened.has(nodeId)) return state;
  const opened = new Set(state.opened);
  opened.delete(nodeId);
  const pending = new Set(state.pending);
  pending.delete(nodeId);

  const inside = (id: string | null): boolean => {
    let cur: string | undefined = id ?? undefined;
    const seen = new Set<string>();
    while (cur !== undefined && cur !== ROOT_KEY) {
      if (cur === nodeId) return true;
      if (seen.has(cur)) return false;
      seen.add(cur);
      cur = state.parents.get(cur);
    }
    return false;
  };

  let selectedId = state.selectedId;
  let selectedRoute = state.selectedRoute;
  let focusedId = state.focusedId;
  if (selectedRoute !== null && inside(selectedRoute.ownerId)) {
    selectedRoute = null;
    selectedId = nodeId;
  } else if (selectedId !== null && selectedId !== nodeId && inside(selectedId)) {
    selectedId = nodeId;
  }
  if (focusedId !== null) {
    const focusOwner = focusedId.includes("\u0000") ? focusedId.split("\u0000")[0] : focusedId;
    if (inside(focusOwner)) focusedId = nodeId;
  }
  return { ...state, opened, pending, selectedId, selectedRoute, focusedId };
}

/** A branch left the tree (discarded or revoked elsewhere) and whatever sat
 *  inside it must not stay selected. The selection and the keyboard focus
 *  fall to the nearest surviving ancestor of the removed branch (its mother);
 *  when the chain ends at the root's level, to `topLevelId` (the session
 *  card key the caller renders above the groups). Every id inside the
 *  removed branch — the branch itself and all its descendants reachable
 *  through the parent links — is closed and dropped from the pending set, so
 *  nothing of it stays painted or in flight. An unrelated selection does not
 *  move; an unknown focus owner (no parent link, or a cycle) proves nothing
 *  and keeps its place. Never mutates the state it receives. */
export function selectionAfterBranchRemoval(
  state: CartographerTreeState,
  removedId: string,
  topLevelId: string | null,
): CartographerTreeState {
  // Everything inside the removed branch: the branch plus every descendant.
  const inside = new Set<string>([removedId]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const [childId, parentId] of state.parents) {
      if (inside.has(parentId) && !inside.has(childId)) {
        inside.add(childId);
        grew = true;
      }
    }
  }

  const opened = new Set<string>();
  for (const id of state.opened) if (!inside.has(id)) opened.add(id);
  const pending = new Set<string>();
  for (const id of state.pending) if (!inside.has(id)) pending.add(id);

  // Nearest surviving ancestor: the removed branch's own parent takes over.
  // The chain ending at the root's level hands the selection to the
  // top-level card; no link or a cycle proves nothing and leaves the
  // selection where it was.
  const mother: string | undefined = state.parents.get(removedId);
  let target: string | null;
  if (mother === ROOT_KEY) {
    target = topLevelId;
  } else if (mother !== undefined && !inside.has(mother)) {
    target = mother;
  } else {
    target = state.selectedId;
  }

  // Route-card selection: a card whose owner went with the branch drops;
  // otherwise it stays.
  let selectedRoute = state.selectedRoute;
  let selectedId = state.selectedId;
  if (selectedRoute !== null && inside.has(selectedRoute.ownerId)) {
    selectedRoute = null;
    selectedId = target;
  } else if (selectedId !== null && inside.has(selectedId)) {
    selectedId = target;
  }

  // Focus: a plain focus inside the branch follows; a route-card focus
  // follows only through its owner.
  let focusedId = state.focusedId;
  if (focusedId !== null) {
    const owner = focusedId.includes("\u0000")
      ? focusedId.slice(0, focusedId.indexOf("\u0000"))
      : focusedId;
    if (inside.has(owner)) focusedId = target;
  }

  return { ...state, opened, pending, selectedId, selectedRoute, focusedId };
}

/** Select a node: the selection and the keyboard focus land on it. Clears
 *  any route-card selection (the two are mutually exclusive). */
export function selectNode(
  state: CartographerTreeState,
  nodeId: string | null,
): CartographerTreeState {
  return { ...state, selectedId: nodeId, selectedRoute: null, focusedId: nodeId };
}

/** Select a route card: the card (plus its chosen method) is the selection
 *  and the keyboard focus lands on the card itself, so choosing a route
 *  with the keyboard does not jump back to the mother branch. */
export function selectRoute(
  state: CartographerTreeState,
  selection: RouteSelection,
): CartographerTreeState {
  return {
    ...state,
    selectedId: null,
    selectedRoute: selection,
    focusedId: routeSelectionKey(selection.ownerId, selection.cardKey),
  };
}

/** The server caps one `/tree` page at 1000 rows (`limit` is
 *  `Query(default=100, ge=1, le=1000)`); a refresh re-requests at most this
 *  many rows per page. */
export const MAX_TREE_PAGE_LIMIT = 1000;

/** One node to (re)request on refresh, with the rows needed to keep what
 *  was on screen. */
export interface RefreshTarget {
  /** Node id to request (ROOT_KEY for the root). */
  id: string;
  /** Children rows that were on screen (the stored, possibly multi-page,
   *  level). */
  children: number;
  /** Endpoint rows that were on screen. */
  endpoints: number;
  /** Pages of MAX_TREE_PAGE_LIMIT rows to request (offsets 0, limit,
   *  2*limit, ...). The server paginates children and endpoint rows with
   *  the same limit/offset, so one pass of `pages` requests brings back
   *  both lists. Apply the first page with `applyLevel` (it replaces the
   *  level) and the rest with `appendPage`, or a node whose rows spanned
   *  two pages would lose the branches that were open on its second page. */
  pages: number;
}

/** Ids to (re)request on refresh: the root plus every opened node, each
 *  with the row counts needed to restore exactly what was visible. */
export function refreshTargets(state: CartographerTreeState): RefreshTarget[] {
  const target = (id: string, level: CartographerTreeLevel | null): RefreshTarget => {
    const children = level?.children.length ?? 0;
    const endpoints = level?.endpoints.length ?? 0;
    const pages = Math.max(
      1,
      Math.ceil(children / MAX_TREE_PAGE_LIMIT),
      Math.ceil(endpoints / MAX_TREE_PAGE_LIMIT),
    );
    return { id, children, endpoints, pages };
  };
  const targets: RefreshTarget[] = [target(ROOT_KEY, state.root)];
  for (const id of state.opened) {
    targets.push(target(id, state.levels.get(id) ?? null));
  }
  return targets;
}

/** After the refresh levels are applied, close what no longer exists and
 *  drop what is stale:
 *
 *  - Only the freshly requested levels survive (the root and the levels of
 *    the opened nodes — exactly what `refreshTargets` re-requests). Every
 *    other stored level (closed nodes, nodes never opened) is dropped, so
 *    reopening refetches instead of showing pre-refresh or pre-discard
 *    data.
 *  - An opened id survives only when it and every ancestor up to the root
 *    still appear as a child of a freshly requested level. A parent whose
 *    children are only partially loaded proves nothing (the child may sit on
 *    an unloaded page), and a stale or missing mother proves nothing either,
 *    so the walk keeps climbing: the mother itself may be the one that is
 *    gone. A node with no parent link at all is kept (inconclusive).
 *  - The selection and the focus fall back to the nearest surviving
 *    ancestor (the mother). A route-card selection resolves against the
 *    owner's rows: a card gone from a fully loaded owner drops the
 *    selection to the owner (the card's mother); a chosen method gone from
 *    a fully loaded owner while the card survives keeps the card (method
 *    null); an owner whose rows are partially loaded (or whose level was
 *    dropped) proves nothing and keeps the selection. */
export function pruneMissing(state: CartographerTreeState): CartographerTreeState {
  // Only the freshly requested levels survive the refresh.
  const levels = new Map<string, CartographerTreeLevel>();
  for (const id of state.opened) {
    const level = state.levels.get(id);
    if (level !== undefined) levels.set(id, level);
  }

  // Every child id the surviving levels list.
  const existing = new Set<string>();
  const collect = (level: CartographerTreeLevel | null): void => {
    if (level === null) return;
    for (const child of level.children) existing.add(child.id);
  };
  collect(state.root);
  for (const level of levels.values()) collect(level);

  const levelOf = (parentKey: string | undefined): CartographerTreeLevel | undefined => {
    if (parentKey === undefined) return undefined;
    if (parentKey === ROOT_KEY) return state.root ?? undefined;
    return levels.get(parentKey);
  };

  /** True when the id is definitely gone: the walk climbs the whole chain
   *  and some ancestor is absent from a fully loaded *fresh* parent's
   *  children list (the node itself included). A partial parent proves
   *  nothing on its own (the child may sit on an unloaded page), and a stale
   *  or missing mother proves nothing either — in both cases the walk keeps
   *  climbing, because the mother itself may be the one that is gone. No
   *  parent link at all: inconclusive (kept). */
  const gone = (id: string): boolean => {
    let cur: string | undefined = id;
    const seen = new Set<string>();
    while (cur !== undefined && cur !== ROOT_KEY) {
      if (seen.has(cur)) return false;
      seen.add(cur);
      if (!existing.has(cur)) {
        const parentKey = state.parents.get(cur);
        if (parentKey === undefined) return false;
        const parentLevel = levelOf(parentKey);
        if (
          parentLevel !== undefined &&
          parentLevel.children.length >= parentLevel.total_children
        ) {
          return true;
        }
        // Partial, stale or missing mother: inconclusive here; keep climbing
        // (the mother may be gone, which would take this node with it).
      }
      cur = state.parents.get(cur);
    }
    return false;
  };

  const opened = new Set<string>();
  for (const id of state.opened) {
    if (!gone(id)) opened.add(id);
  }
  const pending = new Set<string>();
  for (const id of state.pending) {
    if (opened.has(id)) pending.add(id);
  }

  // Route-card selection against the owner's rows.
  let selectedRoute = state.selectedRoute;
  let routeFellBack = false;
  if (selectedRoute !== null) {
    if (gone(selectedRoute.ownerId)) {
      selectedRoute = null;
      routeFellBack = true;
    } else {
      const ownerLevel = levelOf(selectedRoute.ownerId);
      if (ownerLevel !== undefined) {
        const cardKey = selectedRoute.cardKey;
        const cardRows = ownerLevel.endpoints.filter(
          (row) => routeCardKey(row.host, row.path_template) === cardKey,
        );
        const complete = ownerLevel.endpoints.length >= ownerLevel.total_endpoints;
        if (complete && cardRows.length === 0) {
          // The card is gone from a fully loaded owner: the selection
          // moves to its mother (the owner).
          selectedRoute = null;
          routeFellBack = true;
        } else if (
          complete &&
          selectedRoute !== null &&
          selectedRoute.method !== null &&
          !cardRows.some((row) => routeRowMatches(selectedRoute as RouteSelection, row))
        ) {
          // The chosen row is gone from a fully loaded owner but the card
          // survives: the card stays selected, without the chosen row.
          selectedRoute = { ...selectedRoute, method: null, operationKey: null };
        }
      }
      // Owner level dropped (closed) or rows partial: nothing proven, the
      // selection stays.
    }
  }

  const fallback = (id: string | null): string | null => {
    let cur: string | undefined = id ?? undefined;
    const seen = new Set<string>();
    while (cur !== undefined && cur !== ROOT_KEY) {
      if (seen.has(cur)) return null;
      seen.add(cur);
      if (!gone(cur)) return cur;
      cur = state.parents.get(cur);
    }
    return null;
  };

  const selectedId = routeFellBack
    ? fallback(state.selectedRoute?.ownerId ?? null)
    : fallback(state.selectedId);

  // The levels of the nodes that did not survive are dropped too: a node
  // that comes back refetches instead of showing stale data.
  const finalLevels = new Map<string, CartographerTreeLevel>();
  for (const [id, level] of levels) {
    if (opened.has(id)) finalLevels.set(id, level);
  }

  // Focus: a route-card focus (the selection key shape) stays on the card
  // while the card survives in the fresh owner level and falls back to the
  // owner (or above) only when the card is gone.
  let focusedId: string | null;
  const rawFocus = state.focusedId;
  if (rawFocus !== null && rawFocus.includes("\u0000")) {
    const sep = rawFocus.indexOf("\u0000");
    const ownerId = rawFocus.slice(0, sep);
    const cardKey = rawFocus.slice(sep + 1);
    const ownerLevel = levelOf(ownerId);
    const cardAlive =
      ownerLevel !== undefined &&
      ownerLevel.endpoints.some((row) => routeCardKey(row.host, row.path_template) === cardKey);
    focusedId = cardAlive && !gone(ownerId) ? rawFocus : fallback(ownerId);
  } else {
    focusedId = routeFellBack ? selectedId : fallback(state.focusedId);
  }

  return {
    ...state,
    opened,
    pending,
    levels: finalLevels,
    selectedRoute,
    selectedId,
    focusedId,
  };
}

/** Signature of an endpoint row for pagination dedup (the rows have no id). */
function endpointKey(row: CartographerTreeEndpoint): string {
  return [row.kind, row.method, row.host, row.path_template, row.operation_key].join("\u0000");
}

/** Append one more page of a node's children and endpoint rows (the server
 *  paginates both with `limit`/`offset`). Children are deduped by id and
 *  rows by their server signature, so overlapping pages never duplicate; the
 *  totals come from the page response. Unknown node: the state is returned
 *  unchanged. */
export function appendPage(
  state: CartographerTreeState,
  nodeId: string,
  page: CartographerTreeLevel,
): CartographerTreeState {
  const stored = nodeId === ROOT_KEY ? state.root : state.levels.get(nodeId);
  if (stored === undefined || stored === null) return state;
  const childIds = new Set(stored.children.map((child) => child.id));
  const children = [...stored.children];
  for (const child of page.children) {
    if (!childIds.has(child.id)) {
      childIds.add(child.id);
      children.push(child);
    }
  }
  const rowKeys = new Set(stored.endpoints.map(endpointKey));
  const endpoints = [...stored.endpoints];
  for (const row of page.endpoints) {
    const key = endpointKey(row);
    if (!rowKeys.has(key)) {
      rowKeys.add(key);
      endpoints.push(row);
    }
  }
  const merged: CartographerTreeLevel = {
    ...stored,
    children,
    endpoints,
    total_children: page.total_children,
    total_endpoints: page.total_endpoints,
  };
  if (nodeId === ROOT_KEY) return { ...state, root: merged };
  const levels = new Map(state.levels);
  levels.set(nodeId, merged);
  return { ...state, levels };
}

/** One step of the initial chain opening. */
export interface ChainStep {
  /** Node ids to mark opened, in order. */
  opened: string[];
  /** The node whose level must be requested next, or null when the chain
   *  stops here. */
  pending: string | null;
}

/** First step of the initial chain: the first group with rows. */
export function chainStart(rootLevel: CartographerTreeLevel): ChainStep {
  for (const child of rootLevel.children) {
    if (child.endpoint_count > 0) {
      return { opened: [child.id], pending: child.id };
    }
  }
  return { opened: [], pending: null };
}

/** Continue the chain after a level arrives: while the node has exactly one
 *  child and no own routes, open that child and request its level; anything
 *  else (own routes, zero or several children) stops the chain. */
export function chainNext(level: CartographerTreeLevel): ChainStep {
  if (level.total_endpoints > 0) return { opened: [], pending: null };
  if (level.total_children !== 1 || level.children.length !== 1) {
    return { opened: [], pending: null };
  }
  const child = level.children[0];
  return { opened: [child.id], pending: child.id };
}

/** One visible card for keyboard navigation (the layout order). */
export interface VisibleTreeItem {
  id: string;
  /** 0-based depth (the session card is 0). */
  depth: number;
  parentId: string | null;
  /** The node can expand (it has children to open). */
  expandable: boolean;
  /** The node is open (its children are visible). */
  isOpen: boolean;
}

/** What a key press does beyond moving the focus. */
export type TreeNavAction = "none" | "open" | "close" | "select";

export interface TreeNavResult {
  focusId: string | null;
  action: TreeNavAction;
}

/** Tree keyboard navigation over the visible items in document order:
 *  arrows move, ArrowRight opens a closed expandable node (then moves to the
 *  first child), ArrowLeft closes an open node (then moves to the parent),
 *  Enter selects, Space toggles, Home/End jump to the ends. An unknown focus
 *  starts at the first visible item. */
export function navigateTree(
  items: readonly VisibleTreeItem[],
  focusedId: string | null,
  key: string,
): TreeNavResult {
  if (items.length === 0) return { focusId: null, action: "none" };
  let idx = items.findIndex((item) => item.id === focusedId);
  if (idx < 0) idx = 0;
  const current = items[idx];
  switch (key) {
    case "ArrowDown":
      return { focusId: items[Math.min(idx + 1, items.length - 1)].id, action: "none" };
    case "ArrowUp":
      return { focusId: items[Math.max(idx - 1, 0)].id, action: "none" };
    case "Home":
      return { focusId: items[0].id, action: "none" };
    case "End":
      return { focusId: items[items.length - 1].id, action: "none" };
    case "ArrowRight": {
      if (!current.expandable) return { focusId: current.id, action: "none" };
      if (!current.isOpen) return { focusId: current.id, action: "open" };
      const firstKid = items.find((item) => item.parentId === current.id);
      return { focusId: firstKid !== undefined ? firstKid.id : current.id, action: "none" };
    }
    case "ArrowLeft": {
      if (current.expandable && current.isOpen) {
        return { focusId: current.id, action: "close" };
      }
      if (current.parentId !== null) {
        return { focusId: current.parentId, action: "none" };
      }
      return { focusId: current.id, action: "none" };
    }
    case "Enter":
      return { focusId: current.id, action: "select" };
    case " ":
      if (current.expandable) {
        return { focusId: current.id, action: current.isOpen ? "close" : "open" };
      }
      return { focusId: current.id, action: "none" };
    default:
      return { focusId: current.id, action: "none" };
  }
}

/** The `role="treeitem"` attributes of one visible card. */
export interface TreeItemAria {
  role: "treeitem";
  "aria-level": number;
  "aria-setsize": number;
  "aria-posinset": number;
  "aria-expanded"?: "true" | "false";
  "aria-selected"?: "true" | "false";
}

export function treeItemAria(input: {
  depth: number;
  setSize: number;
  posInSet: number;
  expandable: boolean;
  isOpen: boolean;
  selected: boolean;
}): TreeItemAria {
  const aria: TreeItemAria = {
    role: "treeitem",
    "aria-level": input.depth + 1,
    "aria-setsize": input.setSize,
    "aria-posinset": input.posInSet,
    "aria-selected": input.selected ? "true" : "false",
  };
  if (input.expandable) {
    aria["aria-expanded"] = input.isOpen ? "true" : "false";
  }
  return aria;
}

/** One breadcrumb entry. */
export interface Crumb {
  id: string;
  label: string;
}

/** Labels of every node carried by the applied levels. */
function labelIndex(state: CartographerTreeState): Map<string, string> {
  const labels = new Map<string, string>();
  const collect = (level: CartographerTreeLevel | null): void => {
    if (level === null) return;
    for (const child of level.children) labels.set(child.id, child.label);
    if (level.node !== null) labels.set(level.node.id, level.node.label);
  };
  collect(state.root);
  for (const level of state.levels.values()) collect(level);
  return labels;
}

/** Drop a crumb whose id repeats the previous one's (a trail should not
 *  repeat ids). Distinct nodes that happen to share a label both stay —
 *  `/{id}` nested under `/{id}` are two different branches, not a repeat. */
function dedupeCrumbs(chain: readonly string[], labels: ReadonlyMap<string, string>): Crumb[] {
  const crumbs: Crumb[] = [];
  for (const nodeId of chain) {
    const label = labels.get(nodeId);
    if (label === undefined) continue;
    const last = crumbs.length > 0 ? crumbs[crumbs.length - 1] : null;
    if (last !== null && last.id === nodeId) continue;
    crumbs.push({ id: nodeId, label });
  }
  return crumbs;
}

/** Breadcrumb chain from the first group down to `id`, following the parent
 *  links of the applied levels; ids whose label is not loaded yet are
 *  skipped. The session card is not included (the tab prepends it with the
 *  session name). A route card is not a server node: use `routeCrumbs`. */
export function buildCrumbs(state: CartographerTreeState, id: string): Crumb[] {
  const chain: string[] = [];
  let cur: string | undefined = id;
  const seen = new Set<string>();
  while (cur !== undefined && cur !== ROOT_KEY && !seen.has(cur)) {
    seen.add(cur);
    chain.unshift(cur);
    cur = state.parents.get(cur);
  }
  if (chain.length === 0 || chain[chain.length - 1] !== id) return [];
  return dedupeCrumbs(chain, labelIndex(state));
}

/** Breadcrumbs from a server `trail` (the ids from the group down to a
 *  node): the labels of the loaded ones, deduped by id. Null/empty trail:
 *  none. */
export function crumbsForTrail(
  state: CartographerTreeState,
  trail: readonly string[] | null | undefined,
): Crumb[] {
  if (trail === null || trail === undefined || trail.length === 0) return [];
  return dedupeCrumbs(trail, labelIndex(state));
}

/** Breadcrumbs ending at a route card: the owner node's chain plus one
 *  crumb for the card itself (its unique map key as the id, the path
 *  template as the label). */
export function routeCrumbs(
  state: CartographerTreeState,
  selection: RouteSelection,
): Crumb[] {
  const parts = selection.cardKey.split("\u0000");
  const pathTemplate = parts.length > 1 ? parts[1] : selection.cardKey;
  return [
    ...buildCrumbs(state, selection.ownerId),
    {
      id: routeSelectionKey(selection.ownerId, selection.cardKey),
      label: pathTemplate,
    },
  ];
}

/** One route card: the rows of one route with its methods together. */
export interface RouteCard {
  /** Stable key within one node's endpoint list. */
  key: string;
  host: string;
  pathTemplate: string;
  /** One entry per method row, in server order; every published field is
   *  kept as-is (`tested` stays optional, never defaulted). */
  entries: CartographerTreeEndpoint[];
}

/** Group endpoint rows into one card per route: the rows sharing host and
 *  path template, methods together, server order kept. */
export function groupRouteCards(
  endpoints: readonly CartographerTreeEndpoint[],
): RouteCard[] {
  const cards: RouteCard[] = [];
  const index = new Map<string, RouteCard>();
  for (const row of endpoints) {
    const key = `${row.host}\u0000${row.path_template}`;
    let card = index.get(key);
    if (card === undefined) {
      card = { key, host: row.host, pathTemplate: row.path_template, entries: [] };
      index.set(key, card);
      cards.push(card);
    }
    card.entries.push(row);
  }
  return cards;
}

/** The branch's own route (the card whose path equals the branch prefix)
 *  goes first among its daughters; the rest keep the server order. */
export function ownRouteFirst(
  cards: readonly RouteCard[],
  branchPathPrefix: string,
): RouteCard[] {
  if (branchPathPrefix === "") return [...cards];
  const own = cards.filter((card) => card.pathTemplate === branchPathPrefix);
  const rest = cards.filter((card) => card.pathTemplate !== branchPathPrefix);
  return [...own, ...rest];
}

/** The session card's "visible routes": the sum of the root children's own
 *  `endpoint_count` — exactly what the tree draws under them. Never
 *  `category_counts`: that tally includes discarded routes the view hides
 *  (it counts 8 where the cards show 5). */
export function sumRootChildRoutes(children: ReadonlyArray<{ endpoint_count: number }>): number {
  return children.reduce((sum, child) => sum + child.endpoint_count, 0);
}

/** The deepest node of `trail` that is visible, or null when the trail is
 *  null/empty or nothing on it is visible. A connection line aims at this
 *  when its target sits inside a closed branch. */
export function nearestVisibleAncestor(
  trail: readonly string[] | null | undefined,
  isVisible: (id: string) => boolean,
): string | null {
  if (trail === null || trail === undefined) return null;
  for (let i = trail.length - 1; i >= 0; i -= 1) {
    const id = trail[i];
    if (isVisible(id)) return id;
  }
  return null;
}

/** True when `err` is the rejection of an aborted fetch. An abort is never
 *  an error worth showing: it means a newer request took over. */
export function isAbortError(err: unknown): boolean {
  if (err === null || typeof err !== "object") return false;
  return (err as { name?: unknown }).name === "AbortError";
}

/** Whether returning to the visible map must reload once: filters moved
 *  while hidden, an event refresh arrived, or something was cut mid-flight
 *  (`interrupted`) — including an A→B→A trip whose keys land back on the
 *  loaded ones but left a load half-done. */
export function activateReloadNeeded(input: {
  /** Filter key recorded while hidden; null when none changed. */
  pendingKey: string | null;
  /** Filter key the loaded data answers. */
  loadedKey: string | null;
  /** An event refresh arrived while hidden. */
  refreshPending: boolean;
  /** A request was aborted before finishing. */
  interrupted: boolean;
}): boolean {
  if (input.interrupted || input.refreshPending) return true;
  return input.pendingKey !== null && input.pendingKey !== input.loadedKey;
}

/** Display label of one breadcrumb: a category node carries its raw category
 *  key as server label (`in_scope`), so the crumb gets the readable words;
 *  every other label (hosts, branches, route cards, an unknown node) stays
 *  exactly as it came. `categoryWords` is the shared label table. */
export function crumbDisplayLabel(
  crumb: Crumb,
  node: { level?: string; category?: string; label: string } | undefined,
  categoryWords: (key: string) => string,
): string {
  if (!node || node.level !== "category") return crumb.label;
  return categoryWords(node.category || node.label);
}

/** The LLM label line of one branch card: the trimmed ``llm_label`` the
 *  server sent, or ``null`` when the branch has none yet (the normal case
 *  until an LLM run labels it — the card then paints exactly as before). */
export function llmLabelText(node: { llm_label?: string | null }): string | null {
  const label = node.llm_label?.trim();
  return label ? label : null;
}