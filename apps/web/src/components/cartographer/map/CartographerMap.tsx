/**
 * The "Map" tab of the cartographer page: the endpoint tree drawn as HTML
 * cards over one SVG (elbow edges, highlighted path, dashed connections).
 * State lives in the pure helpers (`treeState.ts`, `treeLayout.ts`); this
 * component only fetches levels, measures real card heights, pans/zooms and
 * paints. Server text is always rendered as text, never as HTML.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import type { JSX } from "preact";
import {
  CartographerTreeError,
  getCartographerTree,
  getCartographerTreeFull,
} from "@/api/cartographer/calls";
import type {
  CartographerTreeEndpoint,
  CartographerTreeEndpointFull,
  CartographerTreeFullLevel,
  CartographerTreeLevel,
  CartographerTreeNode,
  CartographerTreeParams,
} from "@/api/cartographer/types";
import { listSessions } from "@/api/session/calls";
import { categoryLabel, summarizeHiddenCategories } from "../cartographerBits";
import { formatCount, humanize } from "../cartographerLabels";
import { BranchPanel, RoutePanel } from "./MapPanel";
import type { OpenTrailRequest } from "./MapPanel";
import {
  ROOT_KEY,
  activateReloadNeeded,
  appendPage,
  applyLevel,
  buildCrumbs,
  canOpenNode,
  chainNext,
  chainStart,
  closeNode,
  crumbDisplayLabel,
  emptyTreeState,
  groupRouteCards,
  isAbortError,
  markPending,
  navigateTree,
  nearestVisibleAncestor,
  openNode,
  ownRouteFirst,
  pruneMissing,
  refreshTargets,
  routeCardKey,
  routeCrumbs,
  routeRowMatches,
  routeSelectionKey,
  selectNode,
  selectRoute,
  treeItemAria,
} from "./treeState";
import type { CartographerTreeState, RouteCard, RouteSelection, VisibleTreeItem } from "./treeState";
import { ensureVisibleOffset, layoutTree } from "./treeLayout";
import type { LayoutConnection, LayoutNode, MapNodeKind, TreeLayout } from "./treeLayout";

export interface CartographerMapFilters {
  risk?: string;
  host?: string;
  kind?: string;
  includeHidden: boolean;
  includeDiscarded: boolean;
}

export interface CartographerMapProps {
  filters: CartographerMapFilters;
  /** Incremented by the page on run-completed / discards-changed events. */
  refreshSignal: number;
  /** False while another tab is shown: the map then requests nothing and
   *  applies pending filters/refreshes once when it becomes visible again. */
  active: boolean;
  onToggleHidden: (next: boolean) => void;
  onToggleDiscarded: (next: boolean) => void;
}

const SESSION_ID = "__session";
const HIDDEN_ID = "__hidden";
const PAGE_SIZE = 50;
const MIN_ZOOM = 0.4;
const MAX_ZOOM = 1.25;

interface FullEntry {
  rows: CartographerTreeEndpointFull[] | null;
  loading: boolean;
  error: string;
}

interface MoreMeta {
  ownerId: string;
  what: "children" | "endpoints";
  left: number;
}

interface BuiltMeta {
  payloadById: Map<string, CartographerTreeNode>;
  routeByLayoutId: Map<string, { ownerId: string; card: RouteCard }>;
  moreByLayoutId: Map<string, MoreMeta>;
}

function clampZoom(value: number): number {
  return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, value));
}

function kindForLevel(level: string): MapNodeKind {
  if (level === "category") return "group";
  if (level === "host") return "host";
  return "branch";
}

function childKindForOwnerLevel(level: string): MapNodeKind {
  if (level === "category") return "host";
  return "branch";
}

function stripeClass(node: CartographerTreeNode | undefined): string {
  const risk = node?.risk_counts ?? {};
  if ((risk.high ?? 0) > 0) return "bg-red-400";
  if ((risk.medium ?? 0) > 0) return "bg-yellow-400";
  return "bg-neutral-600";
}

/** A branch label relative to its mother (ids and labels stay opaque beyond this). */
function relativeLabel(payload: CartographerTreeNode, parentPrefix: string): string {
  if (parentPrefix && payload.label.startsWith(parentPrefix)) {
    const rest = payload.label.slice(parentPrefix.length);
    return rest === "" ? payload.label : rest;
  }
  return payload.label;
}

function displayNodeName(payload: CartographerTreeNode, parentPrefix: string): string {
  if (payload.level === "category") return categoryLabel(payload.category || payload.label);
  return relativeLabel(payload, parentPrefix);
}

function displayRoutePath(
  card: RouteCard,
  owner: CartographerTreeNode | undefined,
  ownerParentPrefix: string,
): string {
  if (!owner) return card.pathTemplate;
  if (card.pathTemplate === owner.path_prefix && owner.path_prefix !== "") {
    return relativeLabel(owner, ownerParentPrefix);
  }
  if (owner.path_prefix && card.pathTemplate.startsWith(owner.path_prefix)) {
    return card.pathTemplate.slice(owner.path_prefix.length) || card.pathTemplate;
  }
  return card.pathTemplate;
}

function estimateRouteHeight(card: RouteCard): number {
  return card.entries.length <= 1 ? 40 : 62;
}

function treeParams(filters: CartographerMapFilters, extra: Partial<CartographerTreeParams>): CartographerTreeParams {
  return {
    risk: filters.risk || undefined,
    host: filters.host || undefined,
    kind: filters.kind || undefined,
    includeHidden: filters.includeHidden,
    includeDiscarded: filters.includeDiscarded,
    ...extra,
  };
}

export function CartographerMap({ filters, refreshSignal, active, onToggleHidden, onToggleDiscarded }: CartographerMapProps) {
  const [tree, setTree] = useState<CartographerTreeState>(() => emptyTreeState());
  const [errors, setErrors] = useState<ReadonlyMap<string, string>>(new Map());
  const [heights, setHeights] = useState<ReadonlyMap<string, number>>(new Map());
  const [fullByOwner, setFullByOwner] = useState<ReadonlyMap<string, FullEntry>>(new Map());
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 24, y: 16 });
  const [viewportSize, setViewportSize] = useState({ width: 0, height: 0 });
  const [rootLoading, setRootLoading] = useState(true);
  const [notice, setNotice] = useState("");
  const [sessionName, setSessionName] = useState("Session");
  const [dragging, setDragging] = useState(false);

  const treeRef = useRef(tree);
  const filtersRef = useRef(filters);
  filtersRef.current = filters;
  const seqRef = useRef(0);
  const refreshSeqRef = useRef(0);
  // Tree/full requests on the wire right now (however they were started):
  // a controller cut while this is above zero left something half-done.
  const netInFlightRef = useRef(0);
  const controllerRef = useRef<AbortController | null>(null);
  const inFlightRef = useRef(new Map<string, Promise<CartographerTreeLevel | null>>());
  const initializedRef = useRef(false);
  const heightsRef = useRef<ReadonlyMap<string, number>>(new Map());
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const dragRef = useRef<{ x: number; y: number; moved: number } | null>(null);
  const ensureKeyRef = useRef("");
  const skipEnsureRef = useRef(false);
  const refreshTimerRef = useRef<number | null>(null);
  const firstSignalRef = useRef(true);
  const zoomRef = useRef(zoom);
  zoomRef.current = zoom;
  const panRef = useRef(pan);
  panRef.current = pan;
  const activeRef = useRef(active);
  activeRef.current = active;
  const prevActiveRef = useRef(active);
  const refreshPendingRef = useRef(false);
  // A request was aborted before finishing (a filter change while hidden):
  // returning to the map must reload once even when the filters land back on
  // the loaded key (an A→B→A trip).
  const interruptedRef = useRef(false);
  const pendingFiltersKeyRef = useRef<string | null>(null);
  const loadedFiltersKeyRef = useRef<string | null>(null);
  const initialPromiseRef = useRef<{ gen: number; promise: Promise<void> } | null>(null);

  const filtersKey = `${filters.risk ?? ""}|${filters.host ?? ""}|${filters.kind ?? ""}|${filters.includeHidden}|${filters.includeDiscarded}`;

  const updateTree = useCallback((fn: (state: CartographerTreeState) => CartographerTreeState) => {
    const next = fn(treeRef.current);
    treeRef.current = next;
    setTree(next);
    return next;
  }, []);

  const setErrorFor = useCallback((nodeId: string, message: string) => {
    setErrors((prev) => {
      const next = new Map(prev);
      if (message) next.set(nodeId, message);
      else next.delete(nodeId);
      return next;
    });
  }, []);

  const levelOf = useCallback((key: string): CartographerTreeLevel | null => {
    const state = treeRef.current;
    if (key === ROOT_KEY) return state.root;
    return state.levels.get(key) ?? null;
  }, []);

  /** A failed level request: a gone node (404) closes and yields the
   *  selection to its mother; anything else stays on its card for a retry.
   *  An abort is never an error: a newer request took this one over. */
  const handleLevelError = useCallback(
    (nodeId: string, err: unknown, gen: number) => {
      if (gen !== seqRef.current) return;
      if (isAbortError(err)) return;
      const status = err instanceof CartographerTreeError ? err.status : 0;
      if (status === 404 && nodeId !== ROOT_KEY) {
        const parent = treeRef.current.parents.get(nodeId) ?? SESSION_ID;
        updateTree((state) => {
          let next = closeNode(state, nodeId);
          if (next.selectedId === nodeId) next = selectNode(next, parent === ROOT_KEY ? SESSION_ID : parent);
          if (next.selectedRoute?.ownerId === nodeId) {
            next = selectNode(next, parent === ROOT_KEY ? SESSION_ID : parent);
          }
          return next;
        });
        setErrorFor(nodeId, "");
        setNotice("That branch is no longer in the view.");
        return;
      }
      const message = err instanceof Error && err.message ? err.message : "Failed to load this branch";
      setErrorFor(nodeId, message);
    },
    [setErrorFor, updateTree],
  );

  const fetchPage = useCallback(
    async (
      nodeId: string,
      offset: number,
      limit: number,
      gen: number,
    ): Promise<CartographerTreeLevel | null> => {
      const params = treeParams(filtersRef.current, {
        node: nodeId === ROOT_KEY ? undefined : nodeId,
        limit,
        offset,
      });
      netInFlightRef.current += 1;
      try {
        const res = await getCartographerTree(params, controllerRef.current?.signal);
        if (gen !== seqRef.current) return null;
        return res;
      } finally {
        netInFlightRef.current -= 1;
      }
    },
    [],
  );

  const ensureLevel = useCallback(
    async (nodeId: string, gen: number): Promise<CartographerTreeLevel | null> => {
      const stored = levelOf(nodeId);
      if (stored) return stored;
      const key = `${gen}:${nodeId}`;
      const existing = inFlightRef.current.get(key);
      if (existing) return existing;
      updateTree((state) => markPending(state, nodeId));
      const promise = (async (): Promise<CartographerTreeLevel | null> => {
        try {
          const res = await fetchPage(nodeId, 0, PAGE_SIZE, gen);
          if (!res || gen !== seqRef.current) return null;
          updateTree((state) => applyLevel(state, nodeId, res));
          setErrorFor(nodeId, "");
          return res;
        } catch (err) {
          if (gen === seqRef.current) {
            handleLevelError(nodeId, err, gen);
            updateTree((state) => {
              const pending = new Set(state.pending);
              pending.delete(nodeId);
              return { ...state, pending };
            });
          }
          return null;
        } finally {
          inFlightRef.current.delete(key);
        }
      })();
      inFlightRef.current.set(key, promise);
      return promise;
    },
    [fetchPage, handleLevelError, levelOf, setErrorFor, updateTree],
  );

  const fetchNextPage = useCallback(
    async (ownerId: string, gen: number): Promise<boolean> => {
      const stored = levelOf(ownerId);
      if (!stored) return false;
      const offset = stored.children.length;
      try {
        const res = await fetchPage(ownerId, offset, PAGE_SIZE, gen);
        if (!res || gen !== seqRef.current) return false;
        updateTree((state) => appendPage(state, ownerId, res));
        setErrorFor(ownerId, "");
        return true;
      } catch (err) {
        handleLevelError(ownerId, err, gen);
        return false;
      }
    },
    [fetchPage, handleLevelError, levelOf, setErrorFor, updateTree],
  );

  /** Re-request only the root and the opened nodes (all pages), then prune
   *  what no longer exists. Open state, selection and pan survive. */
  const refetchOpened = useCallback(
    async (gen: number) => {
      const mine = ++refreshSeqRef.current;
      const targets = refreshTargets(treeRef.current);
      for (const target of targets) {
        for (let page = 0; page < target.pages; page += 1) {
          if (gen !== seqRef.current || mine !== refreshSeqRef.current) return;
          try {
            const params = treeParams(filtersRef.current, {
              node: target.id === ROOT_KEY ? undefined : target.id,
              limit: 1000,
              offset: page * 1000,
            });
            netInFlightRef.current += 1;
            let res: CartographerTreeLevel;
            try {
              res = await getCartographerTree(params, controllerRef.current?.signal);
            } finally {
              netInFlightRef.current -= 1;
            }
            if (gen !== seqRef.current || mine !== refreshSeqRef.current) return;
            if (page === 0) updateTree((state) => applyLevel(state, target.id, res));
            else updateTree((state) => appendPage(state, target.id, res));
            setErrorFor(target.id, "");
          } catch (err) {
            if (gen !== seqRef.current || mine !== refreshSeqRef.current) return;
            handleLevelError(target.id, err, gen);
            break;
          }
        }
      }
      if (gen !== seqRef.current || mine !== refreshSeqRef.current) return;
      updateTree((state) => pruneMissing(state));
      setFullByOwner(new Map());
    },
    [handleLevelError, setErrorFor, updateTree],
  );

  /** Open the initial chain over the root already in state and select where
   *  it stops (or the first group with rows, else the session card). */
  const openInitialChain = useCallback(
    async (gen: number) => {
      const root = treeRef.current.root;
      if (!root) return;
      let step = chainStart(root);
      let lastChainId: string | null = null;
      while (step.pending) {
        const pendingId = step.pending;
        lastChainId = pendingId;
        updateTree((state) => openNode(state, pendingId));
        const level = await ensureLevel(pendingId, gen);
        if (!level || gen !== seqRef.current) return;
        if (!treeRef.current.opened.has(pendingId)) break;
        step = chainNext(level);
      }
      if (gen !== seqRef.current) return;
      const firstGroup = root.children.find((child) => child.endpoint_count > 0);
      const target = lastChainId ?? firstGroup?.id ?? null;
      updateTree((state) => selectNode(state, target ?? SESSION_ID));
    },
    [ensureLevel, updateTree],
  );

  /** The full initial load: root from scratch, then the initial chain. Used
   *  on first paint, by the root Retry, and by an event refresh that finds
   *  no root yet. Concurrent calls for one generation share one run. */
  const loadInitial = useCallback(
    (gen: number): Promise<void> => {
      const running = initialPromiseRef.current;
      if (running && running.gen === gen) return running.promise;
      const promise = (async () => {
        setRootLoading(true);
        updateTree(() => emptyTreeState());
        setFullByOwner(new Map());
        setErrorFor(ROOT_KEY, "");
        try {
          const root = await fetchPage(ROOT_KEY, 0, PAGE_SIZE, gen);
          if (!root || gen !== seqRef.current) return;
          updateTree((state) => applyLevel(state, ROOT_KEY, root));
          setErrorFor(ROOT_KEY, "");
          initializedRef.current = true;
          await openInitialChain(gen);
        } catch (err) {
          if (gen === seqRef.current) handleLevelError(ROOT_KEY, err, gen);
        } finally {
          if (gen === seqRef.current) setRootLoading(false);
        }
      })();
      initialPromiseRef.current = { gen, promise };
      void promise.finally(() => {
        if (initialPromiseRef.current?.promise === promise) initialPromiseRef.current = null;
      });
      return promise;
    },
    [fetchPage, handleLevelError, openInitialChain, setErrorFor, updateTree],
  );

  /** One event refresh: retry the initial load when there is no root, or
   *  re-request the open nodes — opening the initial chain when the first
   *  run lands over a root that said it had none. */
  const refreshNow = useCallback(
    async (gen: number) => {
      if (gen !== seqRef.current) return;
      if (!initializedRef.current || !treeRef.current.root) {
        initializedRef.current = false;
        await loadInitial(gen);
        return;
      }
      const wasNoRun = !treeRef.current.root.has_run;
      await refetchOpened(gen);
      if (wasNoRun && treeRef.current.root?.has_run && gen === seqRef.current) {
        await openInitialChain(gen);
      }
    },
    [loadInitial, openInitialChain, refetchOpened],
  );

  /* First load (and every filter change): the first load opens the initial
   * chain; later filter changes re-request only what is open. A generation
   * counter discards late answers from a superseded filter set. While the
   * map is hidden (another tab), a filter change only records the pending
   * key: nothing is requested until the map becomes visible again. */
  useEffect(() => {
    if (!activeRef.current) {
      pendingFiltersKeyRef.current = filtersKey;
      return;
    }
    controllerRef.current?.abort();
    // A fresh full load follows in this same pass: nothing is left cut.
    interruptedRef.current = false;
    const controller = new AbortController();
    controllerRef.current = controller;
    const gen = ++seqRef.current;
    ensureKeyRef.current = "";
    setNotice("");
    loadedFiltersKeyRef.current = filtersKey;
    pendingFiltersKeyRef.current = null;
    if (initializedRef.current) {
      setRootLoading(false);
      void refetchOpened(gen);
      return () => {
        // Cutting a load mid-flight marks it: returning to the map reloads.
        if (netInFlightRef.current > 0) interruptedRef.current = true;
        controller.abort();
      };
    }
    void loadInitial(gen);
    return () => {
      if (netInFlightRef.current > 0) interruptedRef.current = true;
      controller.abort();
    };
    // filtersKey is the trigger; the values themselves are read from the ref.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filtersKey, loadInitial, refetchOpened]);

  /* Becoming visible again: apply the filters changed (or the event refresh
   * that arrived) while hidden, or reload when something was cut mid-flight
   * (an A→B→A trip lands back on the loaded key), exactly once. */
  useEffect(() => {
    const becameActive = active && !prevActiveRef.current;
    prevActiveRef.current = active;
    if (!becameActive) return;
    const pendingKey = pendingFiltersKeyRef.current;
    if (
      !activateReloadNeeded({
        pendingKey,
        loadedKey: loadedFiltersKeyRef.current,
        refreshPending: refreshPendingRef.current,
        interrupted: interruptedRef.current,
      })
    ) {
      return;
    }
    pendingFiltersKeyRef.current = null;
    refreshPendingRef.current = false;
    interruptedRef.current = false;
    if (pendingKey !== null) loadedFiltersKeyRef.current = pendingKey;
    controllerRef.current?.abort();
    controllerRef.current = new AbortController();
    const gen = ++seqRef.current;
    void refreshNow(gen);
  }, [active, refreshNow]);

  /* Event refresh, grouped: several signals inside 500 ms become one pass.
   * While hidden the pass is deferred to the activation effect above. */
  useEffect(() => {
    if (firstSignalRef.current) {
      firstSignalRef.current = false;
      return;
    }
    if (refreshTimerRef.current !== null) window.clearTimeout(refreshTimerRef.current);
    refreshTimerRef.current = window.setTimeout(() => {
      refreshTimerRef.current = null;
      if (!activeRef.current) {
        refreshPendingRef.current = true;
        return;
      }
      void refreshNow(seqRef.current);
    }, 500);
    return () => {
      if (refreshTimerRef.current !== null) window.clearTimeout(refreshTimerRef.current);
    };
  }, [refreshSignal, refreshNow]);

  /* Session name for the session card (falls back to "Session"). */
  useEffect(() => {
    let alive = true;
    listSessions()
      .then((sessions) => {
        if (!alive) return;
        const active = sessions.find((session) => session.active);
        if (active?.name) setSessionName(active.name);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  /* Viewport size for pan/zoom math. */
  useEffect(() => {
    const el = viewportRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      setViewportSize({ width: el.clientWidth, height: el.clientHeight });
    });
    observer.observe(el);
    setViewportSize({ width: el.clientWidth, height: el.clientHeight });
    return () => observer.disconnect();
  }, []);

  const loadFull = useCallback(
    async (ownerId: string) => {
      const gen = seqRef.current;
      setFullByOwner((prev) => {
        const next = new Map(prev);
        next.set(ownerId, { rows: null, loading: true, error: "" });
        return next;
      });
      try {
        const rows: CartographerTreeEndpointFull[] = [];
        let offset = 0;
        let total = Number.POSITIVE_INFINITY;
        while (rows.length < total) {
          const params = treeParams(filtersRef.current, {
            node: ownerId,
            limit: 1000,
            offset,
          });
          netInFlightRef.current += 1;
          let res: CartographerTreeFullLevel;
          try {
            res = await getCartographerTreeFull(params, controllerRef.current?.signal);
          } finally {
            netInFlightRef.current -= 1;
          }
          if (gen !== seqRef.current) return;
          rows.push(...res.endpoints);
          total = res.total_endpoints;
          if (res.endpoints.length === 0) break;
          offset += res.endpoints.length;
        }
        if (gen !== seqRef.current) return;
        setFullByOwner((prev) => {
          const next = new Map(prev);
          next.set(ownerId, { rows, loading: false, error: "" });
          return next;
        });
      } catch (err) {
        if (gen !== seqRef.current) return;
        if (isAbortError(err)) {
          // Cut mid-flight: drop the half entry; the reload on return fills it.
          setFullByOwner((prev) => {
            const next = new Map(prev);
            next.delete(ownerId);
            return next;
          });
          return;
        }
        const message =
          err instanceof CartographerTreeError && err.status === 404
            ? "That branch is no longer in the view."
            : err instanceof Error && err.message
              ? err.message
              : "Failed to load the route details";
        setFullByOwner((prev) => {
          const next = new Map(prev);
          next.set(ownerId, { rows: null, loading: false, error: message });
          return next;
        });
      }
    },
    [],
  );

  useEffect(() => {
    const selection = tree.selectedRoute;
    if (!selection) return;
    if (!fullByOwner.has(selection.ownerId)) void loadFull(selection.ownerId);
  }, [tree.selectedRoute, fullByOwner, loadFull]);

  /* ---------- layout ---------- */

  const hiddenSummary = useMemo(() => summarizeHiddenCategories(tree.root?.category_counts), [tree.root]);

  const built = useMemo((): { rootNode: LayoutNode; meta: BuiltMeta } => {
    const payloadById = new Map<string, CartographerTreeNode>();
    const routeByLayoutId = new Map<string, { ownerId: string; card: RouteCard }>();
    const moreByLayoutId = new Map<string, MoreMeta>();
    const collect = (level: CartographerTreeLevel | null) => {
      if (!level) return;
      if (level.node) payloadById.set(level.node.id, level.node);
      for (const child of level.children) payloadById.set(child.id, child);
    };
    collect(tree.root);
    for (const level of tree.levels.values()) collect(level);

    const heightOf = (id: string, fallback: number): number => heights.get(id) ?? fallback;

    const buildForNode = (payload: CartographerTreeNode): LayoutNode => {
      const kids: LayoutNode[] = [];
      if (tree.opened.has(payload.id)) {
        const level = tree.levels.get(payload.id) ?? null;
        if (level) {
          const cards = ownRouteFirst(groupRouteCards(level.endpoints), payload.path_prefix);
          for (const card of cards) {
            const id = routeSelectionKey(payload.id, card.key);
            routeByLayoutId.set(id, { ownerId: payload.id, card });
            kids.push({ id, kind: "route", height: heightOf(id, estimateRouteHeight(card)), children: [] });
          }
          for (const child of level.children) kids.push(buildForNode(child));
          if (level.endpoints.length < level.total_endpoints) {
            const id = `__more_ep:${payload.id}`;
            moreByLayoutId.set(id, {
              ownerId: payload.id,
              what: "endpoints",
              left: level.total_endpoints - level.endpoints.length,
            });
            kids.push({ id, kind: "route", height: heightOf(id, 36), children: [] });
          }
          if (level.children.length < level.total_children) {
            const id = `__more_ch:${payload.id}`;
            moreByLayoutId.set(id, {
              ownerId: payload.id,
              what: "children",
              left: level.total_children - level.children.length,
            });
            kids.push({ id, kind: childKindForOwnerLevel(payload.level), height: heightOf(id, 36), children: [] });
          }
        }
      }
      return {
        id: payload.id,
        kind: kindForLevel(payload.level),
        height: heightOf(payload.id, 62),
        children: kids,
        connections: [],
      };
    };

    const sessionKids: LayoutNode[] = [];
    if (tree.root) {
      for (const child of tree.root.children) sessionKids.push(buildForNode(child));
      if (hiddenSummary && hiddenSummary.total > 0 && !filters.includeHidden) {
        sessionKids.push({ id: HIDDEN_ID, kind: "group", height: heightOf(HIDDEN_ID, 58), children: [] });
      }
      if (tree.root.children.length < tree.root.total_children) {
        const id = `__more_ch:${ROOT_KEY}`;
        moreByLayoutId.set(id, {
          ownerId: ROOT_KEY,
          what: "children",
          left: tree.root.total_children - tree.root.children.length,
        });
        sessionKids.push({ id, kind: "group", height: heightOf(id, 36), children: [] });
      }
    }

    // Connections of the selected node, resolved to the nearest visible
    // ancestor so a target inside a closed branch still gets its line.
    const selectedId = tree.selectedId;
    const rootNode: LayoutNode = {
      id: SESSION_ID,
      kind: "session",
      height: heightOf(SESSION_ID, 62),
      children: sessionKids,
      connections: [],
    };
    if (selectedId && selectedId !== SESSION_ID) {
      const visible = new Set<string>();
      const walk = (node: LayoutNode) => {
        visible.add(node.id);
        for (const kid of node.children ?? []) walk(kid);
      };
      walk(rootNode);
      const connections: LayoutConnection[] = [];
      const level = tree.levels.get(selectedId) ?? null;
      const seenLines = new Set<string>();
      const pushLine = (trail: readonly string[] | null | undefined, label: string) => {
        const target = nearestVisibleAncestor(trail, (id) => visible.has(id));
        if (!target || target === selectedId) return;
        const key = `${target}:${label}`;
        if (seenLines.has(key)) return;
        seenLines.add(key);
        connections.push({ targetId: target, label });
      };
      if (level) {
        for (const group of level.connections.shared_id_keys) {
          for (const outside of group.outside) pushLine(outside.trail, group.key);
        }
        for (const entity of level.connections.entities) {
          const writeTrail = entity.write.trail ?? [];
          const readTrail = entity.read.trail ?? [];
          const writeLast = writeTrail[writeTrail.length - 1];
          const readLast = readTrail[readTrail.length - 1];
          if (writeLast === selectedId) pushLine(entity.read.trail, entity.field_key);
          else if (readLast === selectedId) pushLine(entity.write.trail, entity.field_key);
        }
      }
      const attach = (node: LayoutNode): boolean => {
        if (node.id === selectedId) {
          node.connections = connections;
          return true;
        }
        for (const kid of node.children ?? []) if (attach(kid)) return true;
        return false;
      };
      attach(rootNode);
    }

    return { rootNode, meta: { payloadById, routeByLayoutId, moreByLayoutId } };
  }, [tree, heights, hiddenSummary, filters.includeHidden]);

  const selectedForLayout = tree.selectedId ?? tree.selectedRoute?.ownerId ?? null;
  const layout: TreeLayout = useMemo(
    () => layoutTree(built.rootNode, selectedForLayout === SESSION_ID ? SESSION_ID : selectedForLayout),
    [built, selectedForLayout],
  );

  /* Measure real card heights and feed them back into the layout (once per
   * change; identical measurements never retrigger a pass). */
  useEffect(() => {
    const root = viewportRef.current;
    if (!root) return;
    const measured = new Map(heightsRef.current);
    let changed = false;
    for (const el of Array.from(root.querySelectorAll<HTMLElement>("[data-map-card]"))) {
      const id = el.dataset.mapCard;
      if (!id) continue;
      const h = el.offsetHeight;
      if (h > 0 && Math.abs((measured.get(id) ?? -1) - h) > 0.5) {
        measured.set(id, h);
        changed = true;
      }
    }
    if (changed) {
      heightsRef.current = measured;
      setHeights(measured);
    }
  });

  /* Keep the focused/selected card fully visible (16 px margin), the least
   * pan that does it. Runs only when the target or the zoom changes. */
  useEffect(() => {
    if (skipEnsureRef.current) {
      skipEnsureRef.current = false;
      return;
    }
    const target = tree.selectedRoute
      ? routeSelectionKey(tree.selectedRoute.ownerId, tree.selectedRoute.cardKey)
      : (tree.selectedId ?? tree.focusedId);
    if (!target) return;
    const key = `${target}|${zoom}|${filtersKey}`;
    if (ensureKeyRef.current === key) return;
    if (!layout.byId.has(target)) return;
    ensureKeyRef.current = key;
    const vp = viewportRef.current;
    if (!vp || vp.clientWidth === 0) return;
    const size = { width: vp.clientWidth, height: vp.clientHeight };
    setPan((prev) => ensureVisibleOffset(layout, target, size, prev, { zoom, margin: 16 }));
  }, [tree.selectedId, tree.selectedRoute, tree.focusedId, layout, zoom, filtersKey]);

  /* ---------- actions ---------- */

  const retryLevel = useCallback(
    (nodeId: string) => {
      setErrorFor(nodeId, "");
      const stored = levelOf(nodeId);
      if (!stored) void ensureLevel(nodeId, seqRef.current);
      else void refetchOpened(seqRef.current);
    },
    [ensureLevel, levelOf, refetchOpened, setErrorFor],
  );

  const toggleNode = useCallback(
    (id: string, payload: CartographerTreeNode | undefined) => {
      setNotice("");
      if (id === SESSION_ID) {
        updateTree((state) => selectNode(state, SESSION_ID));
        return;
      }
      // A card that can neither show children nor own routes only selects.
      if (!canOpenNode(payload ?? null, levelOf(id))) {
        updateTree((state) => selectNode(state, id));
        return;
      }
      // Every openable struct card toggles: a leaf branch (`expandable:
      // false`, no child nodes) still opens to reveal its own route cards.
      const isOpen = treeRef.current.opened.has(id);
      updateTree((state) => {
        let next = selectNode(state, id);
        next = isOpen ? closeNode(next, id) : openNode(next, id);
        return next;
      });
      if (!isOpen) void ensureLevel(id, seqRef.current);
      else if (!levelOf(id)) void ensureLevel(id, seqRef.current);
    },
    [ensureLevel, levelOf, updateTree],
  );

  const pickRoute = useCallback(
    (selection: RouteSelection) => {
      setNotice("");
      updateTree((state) => selectRoute(state, selection));
    },
    [updateTree],
  );

  const showMore = useCallback(
    async (meta: MoreMeta) => {
      const gen = seqRef.current;
      if (meta.what === "children") {
        await fetchNextPage(meta.ownerId, gen);
        return;
      }
      // Endpoints share the level's limit/offset with the children page, so
      // the next 50 rows arrive on the page at the loaded endpoint offset.
      const stored = levelOf(meta.ownerId);
      if (!stored) return;
      try {
        const res = await fetchPage(meta.ownerId, stored.endpoints.length, PAGE_SIZE, gen);
        if (!res || gen !== seqRef.current) return;
        updateTree((state) => appendPage(state, meta.ownerId, res));
        setErrorFor(meta.ownerId, "");
      } catch (err) {
        handleLevelError(meta.ownerId, err, gen);
      }
    },
    [fetchNextPage, fetchPage, handleLevelError, levelOf, setErrorFor, updateTree],
  );

  /** Open a whole trail, paging mothers until the child shows up. A trail
   *  whose last id is a single-row branch (visible only as a row's `node` on
   *  the previous level) ends by selecting that route, not by erroring. */
  const openTrail = useCallback(
    async (request: OpenTrailRequest) => {
      const gen = seqRef.current;
      const trail = (request.trail ?? []).filter(Boolean);
      if (trail.length === 0) return;
      setNotice("");
      try {
        let parentKey: string = ROOT_KEY;
        let deepestFoundAsChild = true;
        for (const id of trail) {
          const parentLevel = parentKey === ROOT_KEY ? await ensureLevel(ROOT_KEY, gen) : await ensureLevel(parentKey, gen);
          if (!parentLevel || gen !== seqRef.current) return;
          let level = levelOf(parentKey);
          let guard = 0;
          while (
            level &&
            !level.children.some((child) => child.id === id) &&
            level.children.length < level.total_children &&
            guard < 40
          ) {
            guard += 1;
            const ok = await fetchNextPage(parentKey, gen);
            if (!ok || gen !== seqRef.current) return;
            level = levelOf(parentKey);
          }
          const found = level?.children.some((child) => child.id === id) ?? false;
          if (!found) {
            deepestFoundAsChild = false;
            break;
          }
          updateTree((state) => openNode(state, id));
          parentKey = id;
        }
        if (gen !== seqRef.current) return;
        if (!deepestFoundAsChild) {
          // The target lives as a row on the last successfully opened mother
          // (`parentKey`, the root when none opened). Search that mother's
          // rows — by node first, then by host + path, paging further when
          // the loaded rows do not carry it — from the live levels, never
          // from a rendered snapshot.
          const motherId = parentKey;
          const wantedId = trail[trail.length - 1];
          const findRow = async (
            matches: (row: CartographerTreeEndpoint) => boolean,
          ): Promise<CartographerTreeEndpoint | null> => {
            let lvl = levelOf(motherId);
            let found = lvl?.endpoints.find(matches) ?? null;
            let guard = 0;
            while (
              !found &&
              lvl &&
              lvl.endpoints.length < lvl.total_endpoints &&
              guard < 40
            ) {
              guard += 1;
              const res = await fetchPage(motherId, lvl.endpoints.length, PAGE_SIZE, gen);
              if (!res || gen !== seqRef.current) return null;
              updateTree((state) => appendPage(state, motherId, res));
              lvl = levelOf(motherId);
              found = lvl?.endpoints.find(matches) ?? null;
            }
            return found;
          };
          let row = await findRow((entry) => entry.node === wantedId);
          if (!row && gen === seqRef.current) {
            row = await findRow(
              (entry) => entry.host === request.host && entry.path_template === request.pathTemplate,
            );
          }
          if (gen !== seqRef.current) return;
          if (row && motherId !== ROOT_KEY) {
            updateTree((state) => selectRoute(state, {
              ownerId: motherId,
              cardKey: routeCardKey(row.host, row.path_template),
              method: row.method || null,
              operationKey: row.operation_key ?? "",
            }));
            return;
          }
          if (row) {
            setNotice("That route is not inside an opened branch in this view.");
            return;
          }
          setNotice("That branch is no longer in the view.");
          return;
        }
        const deepest = trail[trail.length - 1];
        const deepestLevel = await ensureLevel(deepest, gen);
        if (gen !== seqRef.current) return;
        if (!deepestLevel) {
          setNotice("That branch is no longer in the view.");
          return;
        }
        updateTree((state) => openNode(state, deepest));
        const cards = groupRouteCards(deepestLevel.endpoints);
        const card = cards.find((entry) => entry.host === request.host && entry.pathTemplate === request.pathTemplate);
        if (card && card.entries.length > 0) {
          const entry = card.entries[0];
          updateTree((state) => selectRoute(state, {
            ownerId: deepest,
            cardKey: card.key,
            method: entry.method || null,
            operationKey: entry.operation_key ?? "",
          }));
        } else {
          updateTree((state) => selectNode(state, deepest));
        }
      } catch (err) {
        // An abort is not "gone": a newer request took this trail over.
        if (gen === seqRef.current && !isAbortError(err)) setNotice("That branch is no longer in the view.");
      }
    },
    [ensureLevel, fetchNextPage, fetchPage, levelOf, updateTree],
  );

  /* ---------- keyboard ---------- */

  const visibleItems = useMemo<VisibleTreeItem[]>(() => {
    const items: VisibleTreeItem[] = [];
    for (const placed of layout.nodes) {
      if (placed.id === HIDDEN_ID || placed.id.startsWith("__more_")) continue;
      if (placed.kind === "session") {
        items.push({
          id: placed.id,
          depth: placed.depth,
          parentId: null,
          expandable: (tree.root?.total_children ?? 0) > 0,
          isOpen: true,
        });
        continue;
      }
      if (placed.kind === "route") {
        items.push({ id: placed.id, depth: placed.depth, parentId: placed.parentId, expandable: false, isOpen: false });
        continue;
      }
      const payload = built.meta.payloadById.get(placed.id);
      items.push({
        id: placed.id,
        depth: placed.depth,
        parentId: placed.parentId,
        expandable: canOpenNode(payload ?? null, tree.levels.get(placed.id) ?? null),
        isOpen: tree.opened.has(placed.id),
      });
    }
    return items;
  }, [layout, tree.root, tree.opened, tree.levels, built.meta.payloadById]);

  function onTreeKeyDown(event: KeyboardEvent) {
    const target = event.target as HTMLElement;
    if (target.closest("button")) return;
    const keys = ["ArrowDown", "ArrowUp", "ArrowLeft", "ArrowRight", "Home", "End", "Enter", " "];
    if (!keys.includes(event.key)) return;
    const result = navigateTree(visibleItems, treeRef.current.focusedId, event.key);
    if (result.focusId === null) return;
    event.preventDefault();
    const focusId = result.focusId;
    updateTree((state) => ({ ...state, focusedId: focusId }));
    if (result.action === "open") {
      if (focusId !== SESSION_ID && !built.meta.routeByLayoutId.has(focusId)) {
        updateTree((state) => openNode(state, focusId));
        void ensureLevel(focusId, seqRef.current);
      }
      return;
    }
    if (result.action === "close") {
      updateTree((state) => closeNode(state, focusId));
      return;
    }
    if (result.action === "select") {
      const route = built.meta.routeByLayoutId.get(focusId);
      if (route) {
        const entry = route.card.entries[0];
        pickRoute({
          ownerId: route.ownerId,
          cardKey: route.card.key,
          method: route.card.entries.length === 1 && entry ? entry.method || null : null,
          operationKey: route.card.entries.length === 1 && entry ? entry.operation_key ?? "" : null,
        });
        return;
      }
      updateTree((state) => selectNode(state, focusId));
      if (focusId !== SESSION_ID && !levelOf(focusId)) void ensureLevel(focusId, seqRef.current);
    }
  }

  /* ---------- pan & zoom ---------- */

  function zoomAround(nextZoomRaw: number, centerX: number, centerY: number) {
    const next = clampZoom(nextZoomRaw);
    setZoom((prev) => {
      if (next === prev) return prev;
      const worldX = (centerX - pan.x) / prev;
      const worldY = (centerY - pan.y) / prev;
      setPan({ x: centerX - worldX * next, y: centerY - worldY * next });
      return next;
    });
  }

  function stepZoom(factor: number) {
    const vp = viewportRef.current;
    zoomAround(zoom * factor, (vp?.clientWidth ?? 0) / 2, (vp?.clientHeight ?? 0) / 2);
  }

  function fitView() {
    const vp = viewportRef.current;
    if (!vp || layout.width === 0 || layout.height === 0) return;
    const next = clampZoom(Math.min(vp.clientWidth / layout.width, vp.clientHeight / layout.height));
    const nextPan = {
      x: Math.max(16, (vp.clientWidth - layout.width * next) / 2),
      y: Math.max(16, (vp.clientHeight - layout.height * next) / 2),
    };
    // Only a Fit that actually moves anything may skip the next ensure;
    // a no-op Fit must not leave the flag set for a later, unrelated pass.
    if (next === zoom && nextPan.x === pan.x && nextPan.y === pan.y) return;
    skipEnsureRef.current = true;
    ensureKeyRef.current = "";
    setZoom(next);
    setPan(nextPan);
  }

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const onWheel = (event: WheelEvent) => {
      if (event.ctrlKey || event.metaKey) {
        event.preventDefault();
        const rect = el.getBoundingClientRect();
        const factor = event.deltaY < 0 ? 1.1 : 1 / 1.1;
        const next = clampZoom(zoomRef.current * factor);
        const worldX = (event.clientX - rect.left - panRef.current.x) / zoomRef.current;
        const worldY = (event.clientY - rect.top - panRef.current.y) / zoomRef.current;
        zoomRef.current = next;
        setZoom(next);
        setPan({
          x: event.clientX - rect.left - worldX * next,
          y: event.clientY - rect.top - worldY * next,
        });
        return;
      }
      event.preventDefault();
      const scale = event.deltaMode === 1 ? 16 : 1;
      setPan((prev) => ({ x: prev.x - event.deltaX * scale, y: prev.y - event.deltaY * scale }));
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, []);

  function onPointerDown(event: PointerEvent) {
    const target = event.target as HTMLElement;
    if (target.closest("[data-map-card]") || target.closest("button")) return;
    (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId);
    dragRef.current = { x: event.clientX, y: event.clientY, moved: 0 };
    setDragging(true);
  }

  function onPointerMove(event: PointerEvent) {
    const drag = dragRef.current;
    if (!drag) return;
    const dx = event.clientX - drag.x;
    const dy = event.clientY - drag.y;
    drag.x = event.clientX;
    drag.y = event.clientY;
    drag.moved += Math.abs(dx) + Math.abs(dy);
    setPan((prev) => ({ x: prev.x + dx, y: prev.y + dy }));
  }

  function endDrag() {
    dragRef.current = null;
    setDragging(false);
  }

  /* ---------- crumbs ---------- */

  const crumbs = useMemo(() => {
    let chain: ReturnType<typeof buildCrumbs>;
    if (tree.selectedRoute) chain = routeCrumbs(tree, tree.selectedRoute);
    else {
      const id = tree.selectedId ?? tree.focusedId;
      if (!id || id === SESSION_ID) return [];
      chain = buildCrumbs(tree, id);
    }
    // Category nodes carry their raw category key as server label: the crumb
    // shows the readable words, like the card does. Route-card crumbs and
    // host/branch labels travel unchanged.
    return chain.map((crumb) => ({
      ...crumb,
      label: crumbDisplayLabel(crumb, built.meta.payloadById.get(crumb.id), categoryLabel),
    }));
  }, [tree, built]);

  function onCrumbClick(id: string) {
    if (tree.selectedRoute && id === routeSelectionKey(tree.selectedRoute.ownerId, tree.selectedRoute.cardKey)) {
      pickRoute(tree.selectedRoute);
      return;
    }
    updateTree((state) => selectNode(state, id));
    if (!levelOf(id)) void ensureLevel(id, seqRef.current);
  }

  /* ---------- panel data ---------- */

  const selectedPayload =
    tree.selectedId && tree.selectedId !== SESSION_ID ? built.meta.payloadById.get(tree.selectedId) : undefined;
  const selectedLevel = tree.selectedId ? levelOf(tree.selectedId) : null;
  const selectedRouteMeta = tree.selectedRoute
    ? built.meta.routeByLayoutId.get(routeSelectionKey(tree.selectedRoute.ownerId, tree.selectedRoute.cardKey))
    : undefined;
  const routeFull = tree.selectedRoute ? fullByOwner.get(tree.selectedRoute.ownerId) : undefined;
  const rootError = errors.get(ROOT_KEY) ?? "";
  const rootDiscardedCount = tree.root?.discarded_count ?? null;
  const visibleEmpty =
    !!tree.root &&
    tree.root.has_run &&
    tree.root.total_children === 0 &&
    !rootLoading &&
    (!hiddenSummary || hiddenSummary.total === 0);

  const highlighted = new Set(layout.highlighted);
  const focusedIndex = tree.focusedId
    ? layout.nodes.findIndex((node) => node.id === tree.focusedId)
    : -1;

  function renderStructCard(
    placed: TreeLayout["nodes"][number],
    payload: CartographerTreeNode,
    cardId: string,
  ): JSX.Element {
    const parentKey = tree.parents.get(payload.id);
    const parentPayload =
      parentKey === ROOT_KEY || parentKey === undefined ? undefined : built.meta.payloadById.get(parentKey);
    const parentPrefix = parentPayload?.path_prefix ?? "";
    const name = displayNodeName(payload, parentPrefix);
    const open = tree.opened.has(payload.id);
    const expandable = canOpenNode(payload, tree.levels.get(payload.id) ?? null);
    const selected = tree.selectedId === payload.id;
    const focused = tree.focusedId === payload.id;
    const aria = treeItemAria({
      depth: placed.depth,
      setSize: placed.setSize,
      posInSet: placed.posInSet,
      expandable,
      isOpen: open,
      selected,
    });
    const errorText = errors.get(payload.id) ?? "";
    const discard = payload.discard;
    const isDiscarded = discard?.status === "active";
    const isProposal = discard?.status === "proposed";
    return (
      <div
        key={placed.id}
        id={cardId}
        data-map-card={placed.id}
        {...aria}
        onClick={() => {
          if (dragRef.current && dragRef.current.moved > 4) return;
          toggleNode(payload.id, payload);
        }}
        class={`absolute cursor-pointer select-none rounded-md border bg-neutral-900 px-2.5 py-2 pl-3.5 ${
          selected ? "border-primary-400" : "border-neutral-800 hover:border-neutral-600"
        } ${focused ? "outline-2 outline-primary-200 outline-offset-2" : ""} ${
          isDiscarded ? "border-dashed opacity-60" : ""
        } ${isProposal ? "border-dashed border-warning-300" : ""}`}
        style={{ left: `${placed.x}px`, top: `${placed.y}px`, width: `${placed.width}px` }}
      >
        <span class={`absolute bottom-0 left-0 top-0 w-1 rounded-l-md ${stripeClass(payload)}`} aria-hidden="true" />
        <span class="flex items-center gap-1.5">
          <span class="min-w-0 flex-1 truncate text-[12px] font-semibold text-neutral-100" title={payload.level === "category" ? name : payload.label}>
            {isDiscarded ? `Discarded: ${name}` : name}
          </span>
          {expandable && (
            <svg
              aria-hidden="true"
              viewBox="0 0 16 16"
              width="12"
              height="12"
              class={`flex-none text-neutral-300 transition-transform ${open ? "rotate-90" : ""}`}
            >
              <path d="M6 3l5 5-5 5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
          )}
        </span>
        <span class="mt-0.5 block text-[11px] leading-snug text-neutral-300">
          {formatCount(payload.endpoint_count)} {payload.endpoint_count === 1 ? "route" : "routes"}
          {(payload.risk_counts?.high ?? 0) > 0 && (
            <>
              {" · "}
              <span class="text-red-300">{formatCount(payload.risk_counts.high)} high</span>
            </>
          )}
          {typeof payload.tested_count === "number" && (
            <> · {formatCount(payload.tested_count)} tested</>
          )}
        </span>
        {typeof payload.tested_count === "number" && payload.endpoint_count > 0 && (
          <span class="mt-1.5 block h-0.5 rounded bg-neutral-800" aria-hidden="true">
            <span
              class="block h-full rounded bg-primary-400"
              style={{ width: `${Math.min(100, Math.round((payload.tested_count / payload.endpoint_count) * 100))}%` }}
            />
          </span>
        )}
        {isProposal && (
          <span class="mt-1 block truncate text-[11px] text-warning-300" title={`Proposed discard: ${humanize(discard?.reason ?? "")}`}>
            Proposed discard
          </span>
        )}
        {errorText && (
          <span class="mt-1 block text-[11px] leading-snug text-red-300" role="alert">
            {errorText}{" "}
            <button
              type="button"
              tabIndex={-1}
              class="font-semibold underline underline-offset-2 hover:text-red-200 focus-visible:outline-2 focus-visible:outline-primary-200"
              onClick={(event) => {
                event.stopPropagation();
                retryLevel(payload.id);
              }}
            >
              Retry
            </button>
          </span>
        )}
        <span data-discard-slot aria-hidden="true" />
      </div>
    );
  }

  function renderRouteCard(placed: TreeLayout["nodes"][number], cardId: string): JSX.Element {
    const meta = built.meta.routeByLayoutId.get(placed.id);
    if (!meta) return <span key={placed.id} />;
    const { ownerId, card } = meta;
    const owner = built.meta.payloadById.get(ownerId);
    const ownerParentKey = tree.parents.get(ownerId);
    const ownerParent =
      ownerParentKey === ROOT_KEY || ownerParentKey === undefined
        ? undefined
        : built.meta.payloadById.get(ownerParentKey);
    const pathText = displayRoutePath(card, owner, ownerParent?.path_prefix ?? "");
    const selected = tree.selectedRoute !== null && routeSelectionKey(ownerId, card.key) === routeSelectionKey(tree.selectedRoute.ownerId, tree.selectedRoute.cardKey);
    const focused = tree.focusedId === placed.id;
    const aria = treeItemAria({
      depth: placed.depth,
      setSize: placed.setSize,
      posInSet: placed.posInSet,
      expandable: false,
      isOpen: false,
      selected,
    });
    const single = card.entries.length === 1 ? card.entries[0] : null;
    return (
      <div
        key={placed.id}
        id={cardId}
        data-map-card={placed.id}
        {...aria}
        onClick={(event) => {
          if (dragRef.current && dragRef.current.moved > 4) return;
          const chip = (event.target as HTMLElement).closest<HTMLElement>("[data-row-method]");
          if (chip) {
            pickRoute({
              ownerId,
              cardKey: card.key,
              method: chip.dataset.rowMethod || null,
              operationKey: chip.dataset.rowOperation ?? "",
            });
            return;
          }
          pickRoute({
            ownerId,
            cardKey: card.key,
            method: single ? single.method || null : null,
            operationKey: single ? single.operation_key ?? "" : null,
          });
        }}
        class={`absolute cursor-pointer select-none rounded-md border bg-neutral-900 px-2.5 py-1.5 ${
          selected ? "border-primary-400" : "border-neutral-800 hover:border-neutral-600"
        } ${focused ? "outline-2 outline-primary-200 outline-offset-2" : ""}`}
        style={{ left: `${placed.x}px`, top: `${placed.y}px`, width: `${placed.width}px` }}
      >
        <span class="flex items-center gap-1.5">
          <span class="min-w-0 flex-1 truncate font-mono text-[11px] text-neutral-100" title={card.pathTemplate}>
            {pathText}
          </span>
        </span>
        {single ? (
          <span class="mt-0.5 flex items-center gap-1.5">
            <span class="rounded border border-neutral-700 px-1 font-mono text-[10px] text-neutral-100">{single.method || "—"}</span>
            <span class="truncate font-mono text-[10px] text-neutral-300">
              {single.operation_key ? `${single.operation_key} · ` : ""}
              {single.observed_statuses.length > 0
                ? single.observed_statuses.join(" ")
                : single.kind === "shadow"
                  ? "JS only"
                  : "—"}
            </span>
            {"tested" in single && single.tested ? (
              <svg aria-hidden="true" viewBox="0 0 14 14" width="11" height="11" class="flex-none text-success-300">
                <path d="M2.5 7.5 L5.5 10.5 L11.5 3.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
            ) : null}
          </span>
        ) : (
          <span class="mt-1 flex flex-wrap gap-x-1 gap-y-0.5">
            {card.entries.map((entry, index) => {
              const rowSelected =
                tree.selectedRoute !== null &&
                routeRowMatches(tree.selectedRoute, entry);
              return (
                <span
                  key={`${entry.method}:${entry.operation_key}:${index}`}
                  data-row-method={entry.method}
                  data-row-operation={entry.operation_key}
                  title={`${entry.method} ${entry.observed_statuses.join(" ") || (entry.kind === "shadow" ? "JS only" : "")}`}
                  class={`inline-flex cursor-pointer items-center gap-1 rounded px-1 py-0.5 font-mono text-[10px] ${
                    rowSelected ? "border border-primary-400 text-neutral-100" : "border border-transparent text-neutral-300 hover:border-neutral-600"
                  }`}
                >
                  <span class="rounded border border-neutral-700 px-1 text-neutral-100">{entry.method || "—"}</span>
                  <span>
                    {entry.operation_key ? `${entry.operation_key} ` : ""}
                    {entry.observed_statuses.length > 0 ? entry.observed_statuses.join(" ") : entry.kind === "shadow" ? "JS only" : "—"}
                  </span>
                  {"tested" in entry && entry.tested ? (
                    <svg aria-hidden="true" viewBox="0 0 14 14" width="10" height="10" class="text-success-300">
                      <path d="M2.5 7.5 L5.5 10.5 L11.5 3.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
                    </svg>
                  ) : null}
                </span>
              );
            })}
          </span>
        )}
      </div>
    );
  }

  function renderSessionCard(placed: TreeLayout["nodes"][number], cardId: string): JSX.Element {
    const selected = tree.selectedId === SESSION_ID;
    const focused = tree.focusedId === SESSION_ID;
    const aria = treeItemAria({
      depth: placed.depth,
      setSize: placed.setSize,
      posInSet: placed.posInSet,
      expandable: (tree.root?.total_children ?? 0) > 0,
      isOpen: true,
      selected,
    });
    const counts = tree.root?.category_counts ?? {};
    const numberAt = (key: string): number => (typeof counts[key] === "number" ? (counts[key] as number) : 0);
    const visibleRoutes = filters.includeHidden
      ? Object.values(counts).reduce<number>((sum, value) => sum + (typeof value === "number" ? value : 0), 0)
      : numberAt("in_scope") + numberAt("related") + numberAt("unknown");
    return (
      <div
        key={placed.id}
        id={cardId}
        data-map-card={placed.id}
        {...aria}
        onClick={() => {
          if (dragRef.current && dragRef.current.moved > 4) return;
          updateTree((state) => selectNode(state, SESSION_ID));
        }}
        class={`absolute cursor-pointer select-none rounded-md border bg-neutral-900 px-2.5 py-2 pl-3.5 ${
          selected ? "border-primary-400" : "border-neutral-800"
        } ${focused ? "outline-2 outline-primary-200 outline-offset-2" : ""}`}
        style={{ left: `${placed.x}px`, top: `${placed.y}px`, width: `${placed.width}px` }}
      >
        <span class="absolute bottom-0 left-0 top-0 w-1 rounded-l-md bg-primary-400" aria-hidden="true" />
        <span class="block truncate text-[12px] font-semibold text-neutral-100" title={sessionName}>
          {sessionName}
        </span>
        {tree.root?.has_run && (
          <span class="mt-0.5 block text-[11px] leading-snug text-neutral-300">
            {formatCount(visibleRoutes)} visible {visibleRoutes === 1 ? "route" : "routes"}
            {typeof tree.root.tested_count === "number" && <> · {formatCount(tree.root.tested_count)} tested</>}
          </span>
        )}
      </div>
    );
  }

  function renderMoreCard(placed: TreeLayout["nodes"][number]): JSX.Element {
    const meta = built.meta.moreByLayoutId.get(placed.id);
    if (!meta) return <span key={placed.id} />;
    const shown = Math.min(PAGE_SIZE, meta.left);
    const after = meta.left - shown;
    const label = after > 0 ? `Show ${shown} more (${formatCount(after)} left)` : `Show ${shown} more`;
    return (
      <button
        key={placed.id}
        type="button"
        data-map-card={placed.id}
        aria-label={label}
        onClick={() => void showMore(meta)}
        class="absolute flex cursor-pointer items-center justify-center rounded-md border border-dashed border-neutral-700 bg-transparent px-2 py-2 text-[11px] text-neutral-300 hover:border-neutral-500 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-primary-200"
        style={{ left: `${placed.x}px`, top: `${placed.y}px`, width: `${placed.width}px` }}
      >
        {label}
      </button>
    );
  }

  function renderHiddenCard(placed: TreeLayout["nodes"][number]): JSX.Element {
    if (!hiddenSummary) return <span key={placed.id} />;
    return (
      <div
        key={placed.id}
        data-map-card={placed.id}
        class="absolute rounded-md border border-dotted border-neutral-600 bg-transparent px-2.5 py-2 pl-3.5 opacity-80"
        style={{ left: `${placed.x}px`, top: `${placed.y}px`, width: `${placed.width}px` }}
      >
        <span class="flex items-center gap-2">
          <span class="min-w-0 flex-1 truncate text-[12px] text-neutral-200" title="Paths filtered out of the map">
            {formatCount(hiddenSummary.total)} hidden
          </span>
          <button
            type="button"
            class="flex-none rounded border border-neutral-700 bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-200 hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200"
            onClick={() => onToggleHidden(true)}
          >
            Show
          </button>
        </span>
        <span class="mt-0.5 block text-[11px] leading-snug text-neutral-300">
          {hiddenSummary.parts.map((part) => `${part.label} ${formatCount(part.count)}`).join(" · ")}
        </span>
      </div>
    );
  }

  const showPanel = (selectedPayload !== undefined && tree.selectedId !== SESSION_ID) || tree.selectedRoute !== null;

  return (
    <div class="rounded-lg border border-neutral-700 bg-neutral-900">
      <div class="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-neutral-800 px-3 py-2 text-xs text-neutral-400">
        <label class="flex cursor-pointer items-center gap-1.5 whitespace-nowrap text-neutral-300">
          <input
            id="map-show-hidden"
            name="map-show-hidden"
            type="checkbox"
            class="h-3.5 w-3.5 cursor-pointer accent-primary-500"
            checked={filters.includeHidden}
            onChange={(event) => onToggleHidden((event.target as HTMLInputElement).checked)}
          />
          Show hidden categories
        </label>
        {typeof rootDiscardedCount === "number" && (
          <label class="flex cursor-pointer items-center gap-1.5 whitespace-nowrap text-neutral-300">
            <input
              id="map-show-discarded"
              name="map-show-discarded"
              type="checkbox"
              class="h-3.5 w-3.5 cursor-pointer accent-primary-500"
              checked={filters.includeDiscarded}
              onChange={(event) => onToggleDiscarded((event.target as HTMLInputElement).checked)}
            />
            Show discarded ({formatCount(rootDiscardedCount)} hidden)
          </label>
        )}
        {notice && (
          <span role="status" class="text-neutral-300">
            {notice}
          </span>
        )}
        <div class="ml-auto flex items-center gap-1" role="group" aria-label="Zoom">
          <button
            type="button"
            class="h-6 w-6 rounded border border-neutral-700 bg-neutral-800 text-sm leading-none text-neutral-200 hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200 disabled:opacity-50"
            aria-label="Zoom out"
            disabled={zoom <= MIN_ZOOM}
            onClick={() => stepZoom(1 / 1.25)}
          >
            −
          </button>
          <span class="w-11 text-center font-mono text-[11px] text-neutral-300" aria-live="polite">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            class="h-6 w-6 rounded border border-neutral-700 bg-neutral-800 text-sm leading-none text-neutral-200 hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200 disabled:opacity-50"
            aria-label="Zoom in"
            disabled={zoom >= MAX_ZOOM}
            onClick={() => stepZoom(1.25)}
          >
            +
          </button>
          <button
            type="button"
            class="ml-1 h-6 rounded border border-neutral-700 bg-neutral-800 px-2 text-[11px] text-neutral-200 hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200"
            onClick={fitView}
          >
            Fit
          </button>
        </div>
      </div>

      <nav aria-label="Breadcrumb" class="flex h-8 items-center gap-0.5 overflow-hidden whitespace-nowrap border-b border-neutral-800 bg-neutral-900 px-3">
        <button
          type="button"
          class={`rounded px-1.5 py-0.5 text-xs hover:bg-neutral-800 ${
            tree.selectedId === SESSION_ID && !tree.selectedRoute ? "font-semibold text-neutral-50" : "text-neutral-300"
          } focus-visible:outline-2 focus-visible:outline-primary-200`}
          aria-current={tree.selectedId === SESSION_ID && !tree.selectedRoute ? "page" : undefined}
          onClick={() => updateTree((state) => selectNode(state, SESSION_ID))}
        >
          {sessionName}
        </button>
        {crumbs.map((crumb, index) => (
          <span key={crumb.id} class="flex items-center gap-0.5">
            <span aria-hidden="true" class="text-xs text-neutral-500">
              ›
            </span>
            <button
              type="button"
              class={`max-w-[220px] truncate rounded px-1.5 py-0.5 font-mono text-xs hover:bg-neutral-800 ${
                index === crumbs.length - 1 ? "font-semibold text-neutral-50" : "text-neutral-300"
              } focus-visible:outline-2 focus-visible:outline-primary-200`}
              aria-current={index === crumbs.length - 1 ? "page" : undefined}
              title={crumb.label}
              onClick={() => onCrumbClick(crumb.id)}
            >
              {crumb.label}
            </button>
          </span>
        ))}
      </nav>

      <div class="flex min-h-0">
        <div
          ref={viewportRef}
          class={`relative h-[560px] min-w-0 flex-1 overflow-hidden bg-neutral-950 ${dragging ? "cursor-grabbing" : "cursor-grab"}`}
          style={{ touchAction: "none" }}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={endDrag}
          onPointerCancel={endDrag}
          aria-label="Route map canvas. Drag to pan, Control plus wheel to zoom."
        >
          {rootLoading && !tree.root && (
            <p class="absolute left-4 top-4 text-xs text-neutral-400" role="status">
              Loading map…
            </p>
          )}
          {!rootLoading && rootError && !tree.root && (
            <div class="absolute left-4 top-4 rounded-md border border-red-800 bg-red-900/20 px-3 py-2 text-xs text-red-300" role="alert">
              <p>{rootError}</p>
              <button
                type="button"
                class="mt-1.5 rounded border border-red-700 px-2 py-1 text-[11px] font-semibold hover:bg-red-900/40 focus-visible:outline-2 focus-visible:outline-primary-200"
                onClick={() => {
                  initializedRef.current = false;
                  setErrorFor(ROOT_KEY, "");
                  const gen = ++seqRef.current;
                  void loadInitial(gen);
                }}
              >
                Retry
              </button>
            </div>
          )}
          {tree.root && !tree.root.has_run && (
            <p class="absolute left-4 top-4 max-w-sm rounded-md border border-neutral-700 bg-neutral-900 px-3 py-2 text-xs text-neutral-300" role="status">
              No cartographer runs yet. Run the cartographer to see the route map.
            </p>
          )}
          {visibleEmpty && (
            <p class="absolute left-4 top-4 max-w-sm rounded-md border border-neutral-700 bg-neutral-900 px-3 py-2 text-xs text-neutral-300" role="status">
              No routes match the current filters.
            </p>
          )}
          <div
            class="absolute left-0 top-0"
            style={{
              width: `${layout.width}px`,
              height: `${layout.height}px`,
              transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
              transformOrigin: "0 0",
            }}
          >
            <svg
              aria-hidden="true"
              focusable="false"
              width={layout.width}
              height={layout.height}
              viewBox={`0 0 ${layout.width} ${layout.height}`}
              class="pointer-events-none absolute left-0 top-0 overflow-visible"
            >
              {layout.edges.map((edge) => (
                <path
                  key={`${edge.parentId}->${edge.childId}`}
                  d={edge.path}
                  fill="none"
                  stroke={highlighted.has(edge.childId) ? "var(--color-primary-400, #38bdf8)" : "var(--color-neutral-600, #525252)"}
                  stroke-width="1.5"
                />
              ))}
              {layout.connections.map((line) => (
                <g key={line.key}>
                  <path d={line.path} fill="none" stroke="var(--color-info-300, #7dd3fc)" stroke-width="1.5" stroke-dasharray="5 4" />
                  <rect
                    x={line.chip.x - line.chip.width / 2}
                    y={line.chip.y - line.chip.height / 2}
                    width={line.chip.width}
                    height={line.chip.height}
                    rx="4"
                    fill="var(--color-neutral-900, #171717)"
                    stroke="var(--color-info-300, #7dd3fc)"
                  />
                  <text
                    x={line.chip.x}
                    y={line.chip.y + 3.5}
                    text-anchor="middle"
                    font-size="9"
                    font-family="ui-monospace, monospace"
                    fill="var(--color-info-300, #7dd3fc)"
                  >
                    {line.label}
                  </text>
                </g>
              ))}
            </svg>
            <div
              role="tree"
              aria-label={`Route tree for session ${sessionName}`}
              aria-activedescendant={focusedIndex >= 0 ? `map-card-${focusedIndex}` : undefined}
              tabIndex={0}
              onKeyDown={onTreeKeyDown}
              class="absolute inset-0 outline-none focus-visible:outline-2 focus-visible:outline-primary-200"
            >
              {layout.nodes.map((placed, index) => {
                // The treeitem itself carries the id aria-activedescendant
                // names (index-based: node and card keys contain separators
                // that are awkward as ids).
                const cardId = `map-card-${index}`;
                if (placed.id === SESSION_ID) return renderSessionCard(placed, cardId);
                if (placed.id === HIDDEN_ID) return renderHiddenCard(placed);
                if (placed.id.startsWith("__more_")) return renderMoreCard(placed);
                if (placed.kind === "route") return renderRouteCard(placed, cardId);
                const payload = built.meta.payloadById.get(placed.id);
                return payload ? (
                  renderStructCard(placed, payload, cardId)
                ) : (
                  <span key={placed.id} data-map-card={placed.id} />
                );
              })}
            </div>
          </div>
        </div>

        {showPanel && (
          <aside
            aria-label={tree.selectedRoute ? "Route details" : "Branch details"}
            class="max-h-[560px] w-[340px] max-w-[44vw] flex-none overflow-y-auto border-l border-neutral-800 bg-neutral-900 px-4 py-3"
          >
            <div class="mb-2 flex justify-end">
              <button
                type="button"
                aria-label="Close details"
                class="rounded border border-transparent px-1.5 py-0.5 text-neutral-300 hover:border-neutral-700 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-primary-200"
                onClick={() => updateTree((state) => selectNode(state, SESSION_ID))}
              >
                ✕
              </button>
            </div>
            {tree.selectedRoute && selectedRouteMeta ? (
              <RoutePanel
                selection={tree.selectedRoute}
                compactRows={selectedRouteMeta.card.entries}
                fullRows={routeFull?.rows ?? null}
                fullLoading={routeFull?.loading ?? false}
                fullError={routeFull?.error ?? ""}
                onRetryFull={() => void loadFull(tree.selectedRoute!.ownerId)}
                onPickRow={pickRoute}
              />
            ) : tree.selectedRoute ? (
              <p class="text-xs text-neutral-500">This route is no longer in the view.</p>
            ) : selectedPayload ? (
              <BranchPanel
                node={selectedPayload}
                level={selectedLevel}
                onOpenTrail={(request) => void openTrail(request)}
              />
            ) : null}
          </aside>
        )}
      </div>
    </div>
  );
}
