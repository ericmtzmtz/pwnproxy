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
  CartographerDiscardError,
  CartographerTreeError,
  createCartographerDiscard,
  decideCartographerDiscard,
  getCartographerDiscards,
  getCartographerTree,
  getCartographerTreeFull,
  revokeCartographerDiscard,
} from "@/api/cartographer/calls";
import type {
  CartographerDiscardItem,
  CartographerDiscardReason,
  CartographerTestedInfo,
  CartographerTreeDiscard,
  CartographerTreeEndpoint,
  CartographerTreeEndpointFull,
  CartographerTreeFullLevel,
  CartographerTreeLevel,
  CartographerTreeNode,
  CartographerTreeParams,
} from "@/api/cartographer/types";
import { listSessions } from "@/api/session/calls";
import { categoryLabel, summarizeHiddenCategories, TestedMark } from "../cartographerBits";
import { formatCount } from "../cartographerLabels";
import { emptyHostText, emptyTestedText, goneText, sessionLine, testedBadgeText, testedLine, testedNotes } from "../testedText";
import { filtersSignature } from "../pageTabs";
import type { AppliedFiltersShape } from "../pageTabs";
import { formatTimestamp } from "../../../utils/formatTimestamp";
import { BranchPanel, RoutePanel } from "./MapPanel";
import type { OpenTrailRequest } from "./MapPanel";
import { DiscardCardTrigger, DiscardControls } from "./discardControls";
import type { DiscardApi } from "./discardControls";
import {
  cardCarryingDiscard,
  discardAnswersHere,
  discardNoticeText,
  focusAfterAction,
  nodeDiscardTarget,
  routeDiscardTarget,
  sessionGuardVerdict,
} from "./discardState";
import type { DiscardActionPlace } from "./discardState";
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
  llmLabelText,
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
  selectionAfterBranchRemoval,
  sumRootChildRoutes,
  treeItemAria,
} from "./treeState";
import type { CartographerTreeState, RouteCard, RouteSelection, VisibleTreeItem } from "./treeState";
import { ensureVisibleOffset, layoutTree } from "./treeLayout";
import { CHROME_INSETS, MAX_INITIAL_ZOOM, MIN_INITIAL_ZOOM, fitTransform, nextSearchActive, searchLoadedNodes, visibleMapWidth } from "./overlayState";
import type { LoadedNode } from "./overlayState";
import { methodChipKind, methodLabel, methodUnknownHint } from "./methodLabel";
import type { LayoutConnection, LayoutNode, MapNodeKind, TreeLayout } from "./treeLayout";

/** The page's applied-filter shape: the map requests every level with these
 *  (including `tested`, which travels as its three states). */
export type CartographerMapFilters = AppliedFiltersShape;

export interface CartographerMapProps {
  filters: CartographerMapFilters;
  /** Incremented by the page on run-completed / discards-changed events. */
  refreshSignal: number;
  /** False while another tab is shown: the map then requests nothing and
   *  applies pending filters/refreshes once when it becomes visible again. */
  active: boolean;
  onToggleHidden: (next: boolean) => void;
  /** The root's published `discarded_count` — routes hidden by active
   *  discards under the loaded filters — or `null` when the server gave
   *  none. The page's Filters popover shows it beside «Show discarded»,
   *  never a fake zero. */
  onDiscardedCount?: (count: number | null) => void;
  /** A discard mutation this page started succeeded, with the item the
   *  server returned: the page registers its echo (id + status, consumed
   *  once), marks the tables stale (they reload once when opened again) and
   *  re-reads the proposals count. */
  onDiscardMutated?: (answer: { id: number; status: string }) => void;
  /** True while a discard mutation is in flight: the page buffers bus events
   *  and decides them when the answer lands. */
  onDiscardBusy?: (busy: boolean) => void;
  /** Bumped by the page when a bus event names ANOTHER session: any pending
   *  Undo of this page is cleared (its routes are not this view's to undo). */
  foreignSessionSeq?: number;
  /** "Show next proposal" from the pending-proposals banner: open the trail
   *  of this node, select it and reveal it. Bumped `seq` per jump; a null
   *  `nodeId` means the proposal names no branch today. `discardId` rides
   *  along so a jump can still find the covered card or row when compression
   *  folded the requested node away as a card. */
  jumpRequest?: { seq: number; nodeId: string | null; discardId: number } | null;
  /** The Map tab's no-run notice: opens the page's Run panel (it never starts
   *  a run from here). Absent while a run is already in flight. */
  onRun?: () => void;
}

const SESSION_ID = "__session";
const HIDDEN_ID = "__hidden";
const PAGE_SIZE = 50;
const MIN_ZOOM = 0.4;
const MAX_ZOOM = 1.25;

/** Chrome shared by the empty-canvas notice boxes: each box takes the pointer
 *  itself (the wrapper around them is `pointer-events-none`, so canvas drags
 *  pass through everywhere else), and `max-w-full` keeps a box inside a narrow
 *  (~400 px) canvas — the wrapper's padding is its margin. */
const canvasNoticeBox = "pointer-events-auto max-w-full rounded-md border px-3 py-2 text-xs";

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
    category: filters.category || undefined,
    // Three states: undefined never travels, false IS the main filter value.
    tested: filters.tested,
    includeHidden: filters.includeHidden,
    includeDiscarded: filters.includeDiscarded,
    ...extra,
  };
}

export function CartographerMap({ filters, refreshSignal, active, onToggleHidden, onDiscardedCount, onDiscardMutated, onDiscardBusy, foreignSessionSeq = 0, jumpRequest, onRun }: CartographerMapProps) {
  const [tree, setTree] = useState<CartographerTreeState>(() => emptyTreeState());
  const [errors, setErrors] = useState<ReadonlyMap<string, string>>(new Map());
  const [heights, setHeights] = useState<ReadonlyMap<string, number>>(new Map());
  const [fullByOwner, setFullByOwner] = useState<ReadonlyMap<string, FullEntry>>(new Map());
  const [zoom, setZoom] = useState(1);
  // The pan before the opening fit lands: the same CHROME_INSETS as every
  // other automatic placement, so the cards that stream in while the chain
  // loads never sit under the floating crumbs and search.
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: CHROME_INSETS.left, y: CHROME_INSETS.top });
  const [viewportSize, setViewportSize] = useState({ width: 0, height: 0 });
  const [rootLoading, setRootLoading] = useState(true);
  const [notice, setNotice] = useState("");
  // The ONE discard notice at a time: each action result REPLACES the
  // previous. `undoId` set = an undoable discard landing (the button revokes
  // it); null = a plain message («Proposal rejected.», the undone sentence,
  // a whole-branch warning, the server's text of a stale-view 404/409).
  // Map notices (filters, jumps, the goneText «no longer in the view» notice)
  // live in `notice` and stay separate.
  const [actionNotice, setActionNotice] = useState<{ text: string; undoId: number | null } | null>(null);
  // The session name this page loaded; `null` = never loaded (the guard's
  // not-loaded signal — the word «Session» is display-only, never state).
  const [sessionName, setSessionName] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchOpen, setSearchOpen] = useState(false);
  // Highlighted option of the search listbox (`-1` = none): the input keeps
  // the focus and names the option through aria-activedescendant.
  const [searchActive, setSearchActive] = useState(-1);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [fullscreenFallback, setFullscreenFallback] = useState(false);
  // Once the reader pans, zooms or hits Fit, the opening framing stops re-running.
  const viewTouchedRef = useRef(false);
  // Discard surface: the server-published reasons and every item by id (the
  // tree annotations carry no permission flags — those come from here).
  const [discardsData, setDiscardsData] = useState<{
    reasons: CartographerDiscardReason[];
    byId: Map<number, CartographerDiscardItem>;
  }>({ reasons: [], byId: new Map() });
  // One discard mutation at a time: its key while in flight, the verbatim
  // server error of the last failed one (keyed so only that action shows it).
  const [discardBusyKey, setDiscardBusyKey] = useState<string | null>(null);
  const discardBusyRef = useRef(false);
  // The last failed action's verbatim error, keyed to the action that failed
  // AND tagged with where it was launched from (`place`): the text shows on
  // every surface holding the key, but only that place announces it
  // (role="alert") — one error, one announcement. `fromReasonsRead` marks the
  // errors that came from READING the discard reasons: those stop being true
  // the moment ANY read succeeds — whoever caused it — and are cleared there.
  // Action errors (400/500, the session guard) carry no mark and stay until
  // their next action replaces them.
  const [discardError, setDiscardError] = useState<{
    key: string;
    message: string;
    place: DiscardActionPlace;
    fromReasonsRead: boolean;
  } | null>(null);
  // Delete on a focused card opens its reason menu: the tree bumps the
  // counter of the matching card.
  const [menuRequest, setMenuRequest] = useState<{ id: string; seq: number } | null>(null);
  const treeBoxRef = useRef<HTMLDivElement | null>(null);
  // The whole map container: a jump scrolls it into view (block: "nearest"),
  // so «Show next proposal» never leaves the reader above the canvas.
  const mapRootRef = useRef<HTMLDivElement | null>(null);
  // The session name this page loaded: mutations re-check it at action time.
  const sessionNameRef = useRef(sessionName);
  sessionNameRef.current = sessionName;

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

  // One signature for one filter set (shared with the page): the map reloads
  // whenever ANY applied field changes — including `tested`, whose three
  // states must never collapse into two.
  const filtersKey = filtersSignature(filters);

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
        setNotice(goneText("branch", filtersRef.current.tested));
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

  /* Session name for the session card (display falls back to "Session"). A
   * failed read leaves `null`: the mutation guard then refuses, never acts
   * on an unverified session. */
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
            ? goneText("branch", filtersRef.current.tested)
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

  /* Opening framing, once the initial chain finished loading: the tree at
   * 100% when it fits, never below 80%. The detail panel is an overlay, so
   * the fit keeps the tree out from under it. A reader pan, zoom or Fit
   * before this lands wins (viewTouchedRef). */
  const openingFitDoneRef = useRef(false);
  useEffect(() => {
    if (openingFitDoneRef.current || viewTouchedRef.current) return;
    if (rootLoading || !tree.root || layout.width === 0 || viewportSize.width === 0) return;
    openingFitDoneRef.current = true;
    const panelOpen = (tree.selectedId !== null && tree.selectedId !== SESSION_ID) || tree.selectedRoute !== null;
    const next = fitTransform(viewportSize.width, viewportSize.height, layout.width, layout.height, {
      panelOpen,
      minZoom: MIN_INITIAL_ZOOM,
      maxZoom: MAX_INITIAL_ZOOM,
    });
    setZoom(next.zoom);
    setPan({ x: next.x, y: next.y });
  }, [rootLoading, tree.root, tree.selectedId, tree.selectedRoute, layout, viewportSize]);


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

  /* Keep the focused/selected card fully visible, the least pan that does
   * it. The room reserved is the SAME `CHROME_INSETS` the opening fit and
   * Fit use: a symmetric 16 px margin here would pull the first row back
   * under the floating crumbs and search (the chrome lives in the top band).
   * Manual drag, wheel and zoom stay free. Runs when the target, the zoom or
   * the target's daughter count changes: opening a branch selects it before
   * its level arrives, so without the daughter count this never re-runs once
   * the daughters land — and the newly opened branch's daughters (one column
   * to the right) stayed off-screen until the user panned by hand. */
  useEffect(() => {
    if (skipEnsureRef.current) {
      skipEnsureRef.current = false;
      return;
    }
    const target = tree.selectedRoute
      ? routeSelectionKey(tree.selectedRoute.ownerId, tree.selectedRoute.cardKey)
      : (tree.selectedId ?? tree.focusedId);
    if (!target) return;
    if (!layout.byId.has(target)) return;
    const kidCount = layout.nodes.reduce((n, node) => (node.parentId === target ? n + 1 : n), 0);
    const key = `${target}|${zoom}|${filtersKey}|${kidCount}`;
    if (ensureKeyRef.current === key) return;
    ensureKeyRef.current = key;
    const vp = viewportRef.current;
    if (!vp || vp.clientWidth === 0) return;
    const panelOpen = (tree.selectedId !== null && tree.selectedId !== SESSION_ID) || tree.selectedRoute !== null;
    const size = { width: visibleMapWidth(vp.clientWidth, panelOpen), height: vp.clientHeight };
    setPan((prev) => ensureVisibleOffset(layout, target, size, prev, { zoom, insets: CHROME_INSETS }));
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
   *  the previous level) ends by selecting that route, not by erroring. A JUMP
   *  may also carry `discardId`: compression can fold the requested node away
   *  as a card, but the server annotates every covered card and row with the
   *  discard's id — when the id is not among the children, the search finds
   *  the CHILD or ROW carrying that discard instead of giving up. */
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
          // The target lives on the last successfully opened mother
          // (`parentKey`, the root when none opened), or — a jump carrying a
          // `discardId` — in whatever the server annotated with that discard:
          // a CHILD card first (compression folded the requested node into a
          // covering card), then the mother's rows. Search those from the live
          // levels, never from a rendered snapshot: rows by their `node` id
          // first, then by the carried discard, then (panel connections ONLY —
          // a jump brings empty host/pathTemplate) by host + path, paging
          // further when the loaded pages do not carry it.
          const motherId = parentKey;
          const wantedId = trail[trail.length - 1];
          const discardId = request.discardId ?? null;
          if (discardId !== null) {
            const motherLevel = levelOf(motherId);
            const carrier = motherLevel !== null ? cardCarryingDiscard(motherLevel, discardId) : null;
            if (carrier !== null && carrier.kind === "branch") {
              // The covered card stands in for the trail's end: open it and
              // select it exactly like the deepest child of a full trail.
              const carrierId = carrier.id;
              const carrierLevel = await ensureLevel(carrierId, gen);
              if (gen !== seqRef.current) return;
              if (!carrierLevel) {
                setNotice(goneText("branch", filtersRef.current.tested));
                return;
              }
              updateTree((state) => openNode(state, carrierId));
              const cards = groupRouteCards(carrierLevel.endpoints);
              const card = cards.find((entry) => entry.host === request.host && entry.pathTemplate === request.pathTemplate);
              if (card && card.entries.length > 0) {
                const entry = card.entries[0];
                updateTree((state) => selectRoute(state, {
                  ownerId: carrierId,
                  cardKey: card.key,
                  method: entry.method || null,
                  operationKey: entry.operation_key ?? "",
                }));
              } else {
                updateTree((state) => selectNode(state, carrierId));
              }
              return;
            }
          }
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
          if (!row && gen === seqRef.current && discardId !== null) {
            row = await findRow((entry) => entry.discard !== null && entry.discard.id === discardId);
          }
          if (!row && gen === seqRef.current && (request.host !== "" || request.pathTemplate !== "")) {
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
          setNotice(goneText("branch", filtersRef.current.tested));
          return;
        }
        const deepest = trail[trail.length - 1];
        const deepestLevel = await ensureLevel(deepest, gen);
        if (gen !== seqRef.current) return;
        if (!deepestLevel) {
          setNotice(goneText("branch", filtersRef.current.tested));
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
        if (gen === seqRef.current && !isAbortError(err)) setNotice(goneText("branch", filtersRef.current.tested));
      }
    },
    [ensureLevel, fetchNextPage, fetchPage, levelOf, updateTree],
  );

  /* ---------- discard actions ---------- */

  /** All discards of the session in one read: the published reasons and
   *  every item by id (the tree annotations carry no permission flags —
   *  those come from here). Paged at the server cap; a failed read keeps
   *  what is already painted and the buttons stay hidden rather than guess
   *  permissions. Last write wins: an answer that lands after a newer read
   *  started is dropped instead of overwriting it. Never requested while the
   *  map is hidden — becoming visible again reads once.
   *
   *  Resolves `null` when the list is fine OR this read was superseded by a
   *  newer one (never an error to report); otherwise the failure message —
   *  verbatim — so a caller whose button depends on the reasons (or on a
   *  Retry) can say WHY nothing happened. A SUCCESS also drops a previously
   *  reported reasons-read failure, no matter who triggered this read. */
  const discardsLoadSeqRef = useRef(0);
  const loadDiscards = useCallback(async (): Promise<string | null> => {
    if (!activeRef.current) return null;
    const seq = ++discardsLoadSeqRef.current;
    try {
      const items: CartographerDiscardItem[] = [];
      let offset = 0;
      let total = Number.POSITIVE_INFINITY;
      let reasons: CartographerDiscardReason[] = [];
      let guard = 0;
      while (items.length < total && guard < 20) {
        guard += 1;
        const res = await getCartographerDiscards({ limit: 1000, offset });
        if (res.reasons) reasons = res.reasons;
        items.push(...res.items);
        total = res.total;
        if (res.items.length === 0) break;
        offset += res.items.length;
      }
      if (seq !== discardsLoadSeqRef.current) return null; // a newer read won
      setDiscardsData({ reasons, byId: new Map(items.map((item) => [item.id, item])) });
      // A reasons-read failure stops being true HERE: any successful read —
      // a second press, Delete, the root Retry, an event refresh — clears it
      // (functional update: no dependency on the current value). Only the
      // MARKED error goes; action errors (400/500, the session guard) stay
      // where they are until their next action replaces them.
      setDiscardError((current) => (current !== null && current.fromReasonsRead ? null : current));
      return null;
    } catch (err) {
      // Keep what is painted; never invent permissions. A read a newer one
      // superseded is not a failure either.
      if (seq !== discardsLoadSeqRef.current) return null;
      return err instanceof Error && err.message ? err.message : "The discard list could not be read";
    }
  }, []);

  useEffect(() => {
    void loadDiscards();
  }, [loadDiscards]);

  /* Becoming visible again reads once (the mount or a hidden-period skip
   * left the list unread). */
  const prevActiveForDiscardsRef = useRef(active);
  useEffect(() => {
    const wasHidden = !prevActiveForDiscardsRef.current;
    prevActiveForDiscardsRef.current = active;
    if (active && wasHidden) void loadDiscards();
  }, [active, loadDiscards]);

  /* A bus event naming ANOTHER session: a pending Undo of this page is
   * cleared — those routes are not this view's to undo, and the guard would
   * refuse the action anyway. Plain notices stay. */
  const seenForeignSessionRef = useRef(foreignSessionSeq);
  useEffect(() => {
    if (foreignSessionSeq === seenForeignSessionRef.current) return;
    seenForeignSessionRef.current = foreignSessionSeq;
    setActionNotice((prev) => (prev !== null && prev.undoId !== null ? null : prev));
  }, [foreignSessionSeq]);

  /* An event refresh re-reads the discard list too (a proposal confirmed or
   *  revoked elsewhere changes the buttons). */
  const lastDiscardSignalRef = useRef(refreshSignal);
  useEffect(() => {
    if (refreshSignal === lastDiscardSignalRef.current) return;
    lastDiscardSignalRef.current = refreshSignal;
    void loadDiscards();
  }, [refreshSignal, loadDiscards]);

  /** The session guard of every mutation, and it FAILS CLOSED: a failed
   *  session list, a page whose session name never loaded or a server
   *  reporting no active session all refuse with a plain sentence instead of
   *  acting blind (the pure verdict lives in `discardState`). */
  const assertSameSession = useCallback(async (): Promise<string | null> => {
    let listFailed = false;
    let activeSessionName: string | null = null;
    try {
      const sessions = await listSessions();
      const current = sessions.find((session) => session.active);
      activeSessionName = current?.name ?? null;
    } catch {
      listFailed = true;
    }
    const verdict = sessionGuardVerdict({
      loadedSessionName: sessionNameRef.current,
      activeSessionName,
      listFailed,
    });
    return verdict.allow ? null : verdict.message;
  }, []);

  /** Run one discard mutation: a single request in flight (buttons refuse
   *  presses but stay enabled — a `disabled` button would drop the focus onto
   *  BODY mid-action), the session guard first, the card untouched until the
   *  server answers, the verbatim error keyed to the action AND tagged with
   *  the place it came from (`place`: card / panel / the bar notice's Undo),
   *  and on success the returned item rides to the page (its echo is
   *  registered there by id + status — never a time window) plus a local
   *  refresh (levels + discard list). While it runs the page buffers bus
   *  events. The map's plain gone-view notice (goneText and friends) is
   *  cleared at the start: it belongs to whatever ran before, never to this
   *  result.
   *
   *  A stale-view answer (404/409) is different: the map was stale, so the
   *  server's literal text goes to THE discard notice (it survives the live
   *  refresh because it is page state, not a card that may repaint) and the
   *  list + open levels are re-read right away — AWAITED, so the card is not
   *  repainted over a stale list while the action still counts as running.
   *  Every other failure (403, 400, 422, 500, network, the session guard)
   *  stays on the card/panel in its own line below the counts, never
   *  floating.
   *
   *  Focus: where it lands once the action ends is the pure `focusAfterAction`
   *  verdict (lost focus or a card press still holding it → the tree, never
   *  BODY, never a canvas scroll); it is evaluated when the finally runs AND
   *  once the repaint lands, because the pressed button may leave the
   *  document later than either. */
  const runDiscardAction = useCallback(
    async (
      key: string,
      mutate: () => Promise<{ id: number; status: string } | void>,
      goneCheckId: string | null,
      place: DiscardActionPlace,
    ): Promise<boolean> => {
      if (discardBusyRef.current) return false;
      const origin = document.activeElement;
      discardBusyRef.current = true;
      setDiscardBusyKey(key);
      setDiscardError(null);
      setNotice("");
      onDiscardBusy?.(true);
      try {
        const guard = await assertSameSession();
        if (guard !== null) {
          setDiscardError({ key, message: guard, place, fromReasonsRead: false });
          return false;
        }
        const answer = await mutate();
        if (answer !== undefined && answer !== null) onDiscardMutated?.(answer);
        await loadDiscards();
        await refetchOpened(seqRef.current);
        // Safety net: when the acted-on branch left the tree, the selection
        // and the focus fall to its mother. `pruneMissing` (inside the
        // refresh) usually got there first; this covers a node whose level
        // was never opened.
        if (goneCheckId !== null) {
          const state = treeRef.current;
          const stillThere =
            state.root?.children.some((child) => child.id === goneCheckId) ||
            state.levels.has(goneCheckId) ||
            state.parents.has(goneCheckId);
          if (!stillThere) {
            updateTree((current) => selectionAfterBranchRemoval(current, goneCheckId, SESSION_ID));
          }
        }
        return true;
      } catch (err) {
        const message = err instanceof Error && err.message ? err.message : "The discard request failed";
        if (err instanceof CartographerDiscardError && (err.status === 404 || err.status === 409)) {
          setActionNotice({ text: message, undoId: null });
          // The view was stale: re-read so the notice lands over fresh data,
          // and WAIT for both reads — the action stays in flight until the
          // repaint they cause has fresh numbers behind it.
          await loadDiscards();
          await refetchOpened(seqRef.current);
          return false;
        }
        setDiscardError({ key, message, place, fromReasonsRead: false });
        return false;
      } finally {
        discardBusyRef.current = false;
        setDiscardBusyKey(null);
        onDiscardBusy?.(false);
        // The pressed button may leave the document LATER than this frame:
        // the repaint that replaces the notice (or the recorded block) commits
        // after the finally runs. Check now AND once the paint lands, so the
        // focus never ends on BODY.
        const restore = (): void => {
          const active = document.activeElement;
          const verdict = focusAfterAction({
            place,
            focusLost: active === null || active === document.body,
            focusOnOrigin: origin !== null && active === origin,
          });
          if (verdict === "tree") {
            treeBoxRef.current?.focus({ preventScroll: true });
          }
        };
        restore();
        requestAnimationFrame(() => requestAnimationFrame(restore));
      }
    },
    [assertSameSession, loadDiscards, refetchOpened, updateTree, onDiscardMutated, onDiscardBusy],
  );

  /** The control API of one card or panel: its target, the tree annotation,
   *  the cross-referenced server item (permissions come only from its
   *  flags), the published reasons, the busy flags (ANY mutation in flight —
   *  every button refuses presses but stays enabled; OWN running reveals this
   *  trigger), the errors of THIS control's actions (create on the target,
   *  decide/revoke on the item) and WHERE they were launched from (`place`):
   *  the text shows everywhere holding the key, only the launching place
   *  announces it (role="alert"). */
  const makeDiscardApi = useCallback(
    (targetNodeId: string | null, annotation: CartographerTreeDiscard | null, place: DiscardActionPlace): DiscardApi => {
      const item = annotation ? discardsData.byId.get(annotation.id) : undefined;
      const keys = [
        ...(targetNodeId !== null ? [`create:${targetNodeId}`] : []),
        ...(annotation !== null ? [`decide:${annotation.id}`, `revoke:${annotation.id}`] : []),
      ];
      let error = "";
      for (const key of keys) {
        if (discardError !== null && discardError.key === key) {
          error = discardError.message;
          break;
        }
      }
      return {
        targetNodeId,
        annotation,
        item,
        reasons: discardsData.reasons,
        busy: discardBusyKey !== null,
        busyOwn: discardBusyKey !== null && keys.includes(discardBusyKey),
        error,
        errorAlert: discardError !== null && discardError.place === place,
        onMenuClosed: () => {
          // The menu closed: hand the keyboard focus back to the tree,
          // without scrolling the canvas.
          treeBoxRef.current?.focus({ preventScroll: true });
        },
        onReasonsNeeded: async (): Promise<boolean> => {
          // The published reasons never arrived (the first read may have
          // failed): re-read before opening the menu. A failure rides in
          // THIS control's error line, verbatim behind the plain sentence —
          // marked as a reasons-read failure so the NEXT successful read
          // (whoever triggers it) clears the line instead of leaving it
          // painted over a menu that opened fine.
          const failure = await loadDiscards();
          if (failure === null) return true;
          if (targetNodeId !== null) {
            setDiscardError({
              key: `create:${targetNodeId}`,
              message: `Could not read the discard reasons: ${failure}`,
              place,
              fromReasonsRead: true,
            });
          }
          return false;
        },
        onDiscard: (reasonKey, detail) => {
          if (targetNodeId === null) return;
          const body = detail
            ? { node: targetNodeId, reason: reasonKey, detail }
            : { node: targetNodeId, reason: reasonKey };
          void runDiscardAction(
            `create:${targetNodeId}`,
            async () => {
              const created = await createCartographerDiscard(body);
              // The notice reads what the server CREATED: a full token gets
              // an active row («Discarded N routes»…), an agent token a
              // proposal («Discard proposed…» — nothing hid yet). It is THE
              // notice: a previous one is replaced by it.
              setActionNotice({
                text: discardNoticeText({
                  status: created.status,
                  endpointCount: created.endpoint_count,
                  sharedCount: created.shared_count,
                  reasonLabel: created.reason_label,
                }),
                undoId: created.id,
              });
              return { id: created.id, status: created.status };
            },
            targetNodeId,
            place,
          );
        },
        onDecide: (decision) => {
          if (!item) return;
          void runDiscardAction(`decide:${item.id}`, async () => {
            const decided = await decideCartographerDiscard(item.id, decision);
            if (decision === "confirm") {
              // Confirming IS the discard landing: the same notice as a
              // direct discard, built from what the decision returned.
              setActionNotice({
                text: discardNoticeText({
                  status: decided.status,
                  endpointCount: decided.endpoint_count,
                  sharedCount: decided.shared_count,
                  reasonLabel: decided.reason_label,
                }),
                undoId: decided.id,
              });
            } else {
              setActionNotice({ text: "Proposal rejected.", undoId: null });
            }
            return { id: decided.id, status: decided.status };
          }, null, place);
        },
        onRevoke: () => {
          if (!item) return;
          void runDiscardAction(`revoke:${item.id}`, async () => {
            const revoked = await revokeCartographerDiscard(item.id);
            setActionNotice({ text: "Discard undone — the routes are visible again.", undoId: null });
            return { id: revoked.id, status: revoked.status };
          }, null, place);
        },
      };
    },
    [discardsData, discardError, discardBusyKey, runDiscardAction, loadDiscards],
  );

  /* ---------- who answers for a discard: chain helpers ---------- */

  /** The annotations carried by the cards ABOVE `nodeId` (nearest first):
   *  a discard is answered by the HIGHEST card in its chain carrying that
   *  id, so a card inherits whenever one of these carries the same id. A
   *  route's chain starts at its mother — the opened node listing it. */
  function motherAnnotations(nodeId: string): Array<CartographerTreeDiscard | null> {
    const chain: Array<CartographerTreeDiscard | null> = [];
    let key: string | undefined = tree.parents.get(nodeId);
    while (key !== undefined && key !== ROOT_KEY && chain.length < 64) {
      chain.push(built.meta.payloadById.get(key)?.discard ?? null);
      key = tree.parents.get(key);
    }
    return chain;
  }

  /** The HIGHEST (closest to the root) payload from `startId` upward whose
   *  annotation carries `id` — the card that answers for it — or null. */
  function topCarrier(startId: string, id: number): CartographerTreeNode | null {
    let found: CartographerTreeNode | null = null;
    let key: string | undefined = startId;
    while (key !== undefined && key !== ROOT_KEY) {
      const payload = built.meta.payloadById.get(key);
      if (payload !== undefined && payload.discard !== null && payload.discard.id === id) found = payload;
      key = tree.parents.get(key);
    }
    return found;
  }

  /** A payload's displayed name (relative to its mother), as its own card
   *  writes it. */
  function displayNameFor(payload: CartographerTreeNode): string {
    const parentKey = tree.parents.get(payload.id);
    const parentPayload =
      parentKey !== undefined && parentKey !== ROOT_KEY ? built.meta.payloadById.get(parentKey) : undefined;
    return displayNodeName(payload, parentPayload?.path_prefix ?? "");
  }

  /** The coverage sentence of a panel whose card inherits: the covering
   *  ITEM's own numbers (`endpoint_count`), never a client count. Null when
   *  the list has not caught up (then no buttons paint anyway). */
  function coverageNoteFor(annotation: CartographerTreeDiscard): string | null {
    const item = discardsData.byId.get(annotation.id);
    if (!item) return null;
    const name = item.path_prefix !== "" ? item.path_prefix : item.host;
    const kindWord = annotation.status === "proposed" ? "proposal" : "discard";
    const count = formatCount(item.endpoint_count);
    return `This ${kindWord} covers ${name} and everything under it: ${count} ${
      item.endpoint_count === 1 ? "route" : "routes"
    }.`;
  }

  /* "Show next proposal": open the trail the server publishes for the
   * proposal's node, select it and reveal it — by the discard's id when
   * compression folded the requested node away as a card. A 404 means the
   * filters hide it (or it is gone): say so instead of opening nothing.
   * HOWEVER the jump ends (opened, selected, or a notice), the page scrolls
   * the map itself into view — the reader never stays above the canvas. The
   * focus stays on the banner button: nothing here moves it. */
  const lastJumpSeqRef = useRef(0);
  useEffect(() => {
    const req = jumpRequest;
    if (!req || req.seq === lastJumpSeqRef.current) return;
    lastJumpSeqRef.current = req.seq;
    const revealMap = (): void => {
      mapRootRef.current?.scrollIntoView({ block: "nearest" });
    };
    if (req.nodeId === null) {
      setNotice("That proposal names no branch in the current view.");
      revealMap();
      return;
    }
    const nodeId = req.nodeId;
    void (async () => {
      try {
        // The map filters ride along: a proposal hidden by one answers 404
        // here exactly like it does in the tables below.
        const level = await getCartographerTree(treeParams(filtersRef.current, { node: nodeId }));
        const trail = level.trail && level.trail.length > 0 ? level.trail : [nodeId];
        await openTrail({ trail, host: "", pathTemplate: "", discardId: req.discardId });
      } catch (err) {
        if (isAbortError(err)) return;
        if (err instanceof CartographerTreeError && err.status === 404) {
          setNotice("That proposal is hidden by the current filters or is no longer in the view.");
        } else {
          setNotice("Could not open that proposal.");
        }
      } finally {
        revealMap();
      }
    })();
  }, [jumpRequest, openTrail]);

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
    // Delete on a focused card opens its reason menu (the control's own
    // keyboard then takes over: arrows move, Enter chooses, Esc restores).
    // Without published reasons the list is re-read first (the first read
    // may have failed): a failed re-read leaves its message on that card's
    // control line instead of opening nothing.
    if (event.key === "Delete") {
      const focusId = treeRef.current.focusedId;
      if (!focusId || focusId === SESSION_ID) return;
      const payload = built.meta.payloadById.get(focusId);
      let discardNodeId: string | null = null;
      if (payload !== undefined) {
        const cardTarget = nodeDiscardTarget(payload);
        if (cardTarget === null) return;
        discardNodeId = cardTarget.nodeId;
      } else {
        const routeMeta = built.meta.routeByLayoutId.get(focusId);
        if (!routeMeta) return;
        // Every row of the card owned by the opened node: discarding it
        // would take the WHOLE branch. The card stays silent and says why.
        const cardTarget = routeDiscardTarget(routeMeta.card.entries, routeMeta.ownerId);
        if (cardTarget === null || cardTarget.scope === "wholeBranch") {
          event.preventDefault();
          setActionNotice({
            text: "This route hides with its whole branch; discard the branch from its card or the details panel.",
            undoId: null,
          });
          return;
        }
        discardNodeId = cardTarget.nodeId;
      }
      event.preventDefault();
      const bump = (): void => setMenuRequest((prev) => ({ id: focusId, seq: (prev?.seq ?? 0) + 1 }));
      if (discardsData.reasons.length > 0) {
        bump();
        return;
      }
      void (async () => {
        const ok = await makeDiscardApi(discardNodeId, null, "card").onReasonsNeeded();
        if (ok) bump();
      })();
      return;
    }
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
    viewTouchedRef.current = true;
    const vp = viewportRef.current;
    zoomAround(zoom * factor, (vp?.clientWidth ?? 0) / 2, (vp?.clientHeight ?? 0) / 2);
  }

  function fitView() {
    const vp = viewportRef.current;
    if (!vp || layout.width === 0 || layout.height === 0) return;
    viewTouchedRef.current = true;
    const panelOpen =
      (tree.selectedId !== null && tree.selectedId !== SESSION_ID) || tree.selectedRoute !== null;
    const next = fitTransform(vp.clientWidth, vp.clientHeight, layout.width, layout.height, {
      panelOpen,
      minZoom: MIN_ZOOM,
      maxZoom: MAX_ZOOM,
    });
    const nextPan = { x: next.x, y: next.y };
    // Only a Fit that actually moves anything may skip the next ensure;
    // a no-op Fit must not leave the flag set for a later, unrelated pass.
    if (next.zoom === zoom && nextPan.x === pan.x && nextPan.y === pan.y) return;
    skipEnsureRef.current = true;
    ensureKeyRef.current = "";
    setZoom(next.zoom);
    setPan(nextPan);
  }

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      // The wheel zooms around the pointer; drag pans.
      if (event.deltaY === 0) return;
      viewTouchedRef.current = true;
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
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, []);

  function onPointerDown(event: PointerEvent) {
    const target = event.target as HTMLElement;
    if (target.closest("[data-map-card]") || target.closest("button")) return;
    (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId);
    viewTouchedRef.current = true;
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
  // The discard the details panel offers for the selected route: the branch
  // its rows name (`row`) or — when every row belongs to the opened node —
  // the WHOLE opened branch, offered by name and count instead of a silent
  // card button.
  const selectedRouteTarget =
    tree.selectedRoute && selectedRouteMeta
      ? routeDiscardTarget(selectedRouteMeta.card.entries, tree.selectedRoute.ownerId)
      : null;
  const selectedRouteAnnotation =
    tree.selectedRoute && selectedRouteMeta
      ? selectedRouteMeta.card.entries.find((entry) => entry.discard !== null)?.discard ?? null
      : null;
  const selectedRouteOwner = tree.selectedRoute
    ? built.meta.payloadById.get(tree.selectedRoute.ownerId) ?? undefined
    : undefined;
  // The branch's own name as its card shows it (relative to its mother).
  const selectedRouteWholeBranchLabel = (() => {
    if (!tree.selectedRoute) return "";
    if (!selectedRouteOwner) return selectedRouteMeta?.card.pathTemplate ?? "";
    const parentKey = tree.parents.get(tree.selectedRoute.ownerId);
    const parentPayload =
      parentKey !== undefined && parentKey !== ROOT_KEY ? built.meta.payloadById.get(parentKey) : undefined;
    return displayNodeName(selectedRouteOwner, parentPayload?.path_prefix ?? "");
  })();
  const rootError = errors.get(ROOT_KEY) ?? "";
  /* What the details panel offers for the selection, resolved through the
   * same rule as the cards: when a HIGHER card answers for the discard (its
   * opened branch carries the same id), the panel says whose proposal
   * covers it — the covering ITEM's own numbers — and the block acts on
   * that item instead of offering another discard. */
  let routeCoverageNote: string | null = null;
  let routePanelApi: DiscardApi | null = null;
  let routeWholeBranchOffer: { label: string; routeCount: number; api: DiscardApi } | null = null;
  if (tree.selectedRoute && selectedRouteMeta) {
    if (selectedRouteAnnotation !== null) {
      const ownerAnn = selectedRouteOwner?.discard ?? null;
      const ownership = discardAnswersHere(selectedRouteAnnotation, [ownerAnn, ...motherAnnotations(tree.selectedRoute.ownerId)]);
      if (ownership.answers && selectedRouteTarget !== null && selectedRouteTarget.scope === "row") {
        routePanelApi = makeDiscardApi(selectedRouteTarget.nodeId, selectedRouteAnnotation, "panel");
      } else {
        routeCoverageNote = coverageNoteFor(selectedRouteAnnotation);
        routePanelApi = makeDiscardApi(null, selectedRouteAnnotation, "panel");
      }
    } else if (selectedRouteTarget !== null && selectedRouteTarget.scope === "wholeBranch") {
      routeWholeBranchOffer = {
        label: selectedRouteWholeBranchLabel,
        routeCount: selectedRouteOwner?.endpoint_count ?? selectedRouteMeta.card.entries.length,
        api: makeDiscardApi(selectedRouteTarget.nodeId, null, "panel"),
      };
    } else if (selectedRouteTarget !== null && selectedRouteTarget.scope === "row") {
      routePanelApi = makeDiscardApi(selectedRouteTarget.nodeId, null, "panel");
    }
  }
  let branchCoverageNote: string | null = null;
  let branchPanelApi: DiscardApi | null = null;
  if (selectedPayload !== undefined) {
    const target = nodeDiscardTarget(selectedPayload);
    const ann = selectedPayload.discard;
    const nodeId = target?.nodeId ?? null;
    if (ann !== null) {
      const ownership = discardAnswersHere(ann, motherAnnotations(selectedPayload.id));
      if (ownership.answers) {
        branchPanelApi = makeDiscardApi(nodeId, ann, "panel");
      } else {
        branchCoverageNote = coverageNoteFor(ann);
        branchPanelApi = makeDiscardApi(null, ann, "panel");
      }
    } else {
      branchPanelApi = makeDiscardApi(nodeId, null, "panel");
    }
  }
  const rootDiscardedCount = tree.root?.discarded_count ?? null;
  // The server-published count of routes hidden by active discards (for the
  // loaded filters) — or null when it published none — travels up to the
  // page's Filters popover, where the «Show discarded» switch lives.
  const onDiscardedCountRef = useRef(onDiscardedCount);
  onDiscardedCountRef.current = onDiscardedCount;
  useEffect(() => {
    onDiscardedCountRef.current?.(rootDiscardedCount);
  }, [rootDiscardedCount]);
  /* A run with no children and nothing loading is an empty view. What it says
   * depends on WHY: when the tested filter alone explains it (no
   * risk/host/kind on top) its sentence is painted EVEN WITH hidden routes —
   * that is the answer to «where did everything go». The plain sentence keeps
   * the old rule: only when nothing is hidden either. */
  const noChildrenNoRun =
    !!tree.root && tree.root.has_run && tree.root.total_children === 0 && !rootLoading;
  const onlyTestedFilter = !filters.risk && !filters.host && !filters.kind && !filters.category;
  // A host filter matches one full host exactly: naming that rule beats the
  // plain sentence when a partial host emptied the view.
  const hostEmptyNotice = noChildrenNoRun ? emptyHostText(filters.host) : null;
  const testedEmptyNotice = noChildrenNoRun
    ? emptyTestedText({
        tested: filters.tested,
        onlyFilter: onlyTestedFilter,
        testedCount: tree.root?.tested_count ?? null,
      })
    : null;
  const plainEmptyNotice =
    noChildrenNoRun &&
    testedEmptyNotice === null &&
    hostEmptyNotice === null &&
    (!hiddenSummary || hiddenSummary.total === 0);
  // Caveats about the recording window / truncated tally, from the root
  // envelope only when there is something to caveat.
  const rootTestedNotes = tree.root
    ? testedNotes(
        { tested: filters.tested, testedSince: tree.root.tested_since, truncated: tree.root.tested_truncated },
        formatTimestamp,
      )
    : [];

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
    // The LLM name of the branch, painted under the syntactic label when the
    // server sent one; absent (the normal case) the card is unchanged.
    const llmText = llmLabelText(payload);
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
    // The count line the server's numbers allow under THIS filter: a missing
    // `tested_count` (older server) drops the tested part, never fakes a zero.
    const line = testedLine(
      { endpoint_count: payload.endpoint_count, tested_count: payload.tested_count },
      filters.tested,
      formatCount,
    );
    const discard = payload.discard;
    const isDiscarded = discard?.status === "active";
    const isProposal = discard?.status === "proposed";
    const discardTarget = nodeDiscardTarget(payload);
    /* Who answers for this card's discard: the buttons belong to the
     * HIGHEST card in its chain carrying the id; a lower one inherits and
     * says whose proposal covers it. The discard's `node` is never compared
     * (compression can make it nonexistent as a card). */
    const ownership = discardAnswersHere(discard, motherAnnotations(payload.id));
    const inheritFrom =
      !ownership.answers && ownership.coveredById !== null
        ? (() => {
            const carrier = topCarrier(payload.id, ownership.coveredById);
            return carrier !== null ? displayNameFor(carrier) : null;
          })()
        : null;
    /* The treeitem is named by its own texts (name, counts, status line),
     * NEVER by the buttons: each span carries an id and the three are
     * listed in aria-labelledby. Closed rows paint no status line. */
    const showsStatusLine = discard !== null && (discard.status === "proposed" || discard.status === "active");
    const labelledBy = [
      `${cardId}-t`,
      ...(llmText !== null ? [`${cardId}-llm`] : []),
      `${cardId}-c`,
      ...(showsStatusLine ? [`${cardId}-s`] : []),
    ].join(" ");
    return (
      <div
        key={placed.id}
        id={cardId}
        data-map-card={placed.id}
        {...aria}
        aria-labelledby={labelledBy}
        onClick={() => {
          if (dragRef.current && dragRef.current.moved > 4) return;
          toggleNode(payload.id, payload);
        }}
        class={`group absolute cursor-pointer select-none rounded-md border bg-neutral-900 px-2.5 py-2 pl-3.5 ${
          selected ? "border-primary-400" : "border-neutral-800 hover:border-neutral-600"
        } ${focused ? "outline-2 outline-primary-200 outline-offset-2" : ""} ${
          // Discarded branches dim by surface (dashed border, darker fill),
          // never by text opacity: their Undo button keeps its contrast.
          isDiscarded ? "border-dashed bg-neutral-950/70" : ""
        } ${isProposal ? "border-dashed border-warning-300" : ""}`}
        style={{ left: `${placed.x}px`, top: `${placed.y}px`, width: `${placed.width}px` }}
      >
        <span class={`absolute bottom-0 left-0 top-0 w-1 rounded-l-md ${stripeClass(payload)}`} aria-hidden="true" />
        {/* Fixed-height title row: the idle trigger lives BETWEEN the name
            and the chevron (like the mockup) and showing it never grows the
            card. It rests display:none — out of layout and out of the
            accessibility tree. */}
        <span class="flex h-[18px] items-center gap-1.5">
          <span
            id={`${cardId}-t`}
            class="min-w-0 flex-1 truncate text-[12px] font-semibold text-neutral-100"
            title={payload.level === "category" ? name : payload.label}
          >
            {isDiscarded ? `Discarded: ${name}` : name}
          </span>
          {discardTarget !== null && discard === null && (
            <DiscardCardTrigger
              api={makeDiscardApi(discardTarget.nodeId, null, "card")}
              label={name}
              forceVisible={selected}
              keyboardFocused={focused}
              openSeq={menuRequest?.id === placed.id ? menuRequest.seq : 0}
            />
          )}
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
        {llmText !== null && (
          <span
            id={`${cardId}-llm`}
            class="mt-0.5 block truncate text-[11px] italic leading-snug text-neutral-400"
            title={llmText}
          >
            {llmText}
          </span>
        )}
        <span id={`${cardId}-c`} class="mt-0.5 block text-[11px] leading-snug text-neutral-300">
          {/* The lead may wrap; each piece («N high», «N tested») stays whole
              on one line so a number never parts from its word. */}
          {line.lead}
          {(payload.risk_counts?.high ?? 0) > 0 && (
            <>
              {" · "}
              <span class="whitespace-nowrap text-red-300">{formatCount(payload.risk_counts.high)} high</span>
            </>
          )}
          {line.tail !== null && (
            <>
              {" · "}
              <span class="whitespace-nowrap">{line.tail}</span>
            </>
          )}
        </span>
        {/* Null percent (no data, divisor zero, or the filter shows only the
            tested): no bar at all — never a fake full/empty one. */}
        {line.percent !== null && (
          <span class="mt-1.5 block h-0.5 rounded bg-neutral-800" aria-hidden="true">
            <span class="block h-full rounded bg-primary-400" style={{ width: `${line.percent}%` }} />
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
        {discardTarget !== null && (
          <DiscardControls
            compact
            label={name}
            inheritFrom={inheritFrom}
            statusId={showsStatusLine ? `${cardId}-s` : undefined}
            api={makeDiscardApi(discardTarget.nodeId, discard, "card")}
          />
        )}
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
    /* Tested wording for the card titles (the field may be absent on an older
     * server): the published badge text plus the tool names, never "sends". */
    function testedTitleSuffix(tested: CartographerTestedInfo | null | undefined): string {
      const badge = testedBadgeText(tested, formatCount);
      if (badge === null) return "";
      const tools = tested !== null && tested !== undefined && tested.tools.length > 0 ? ` (${tested.tools.join(", ")})` : "";
      return `${badge}${tools}`;
    }
    const cardTitleText = (() => {
      const suffix = single !== null ? testedTitleSuffix(single.tested) : "";
      return suffix ? `${card.pathTemplate} · ${suffix}` : card.pathTemplate;
    })();
    const routeTarget = routeDiscardTarget(card.entries, ownerId);
    const routeAnnotation = card.entries.find((entry) => entry.discard !== null)?.discard ?? null;
    // A card whose rows are ALL owned by the opened node would silently
    // discard the WHOLE branch (daughters included): it gets no button —
    // the details panel offers it, named and counted.
    const cornerTrigger = routeAnnotation === null && routeTarget !== null && routeTarget.scope === "row";
    /* Who answers for this card's discard: the route's chain starts at its
     * mother — the opened node listing it. Inheriting cards dim like the
     * branches do (surface, never text opacity) and say whose proposal
     * covers them. The discard's `node` is never compared: compression can
     * make it nonexistent as a card — only the id matters. */
    const routeOwnership = discardAnswersHere(routeAnnotation, [owner?.discard ?? null, ...motherAnnotations(ownerId)]);
    const routeInheritFrom =
      !routeOwnership.answers && routeOwnership.coveredById !== null
        ? (() => {
            const carrier = topCarrier(ownerId, routeOwnership.coveredById);
            return carrier !== null ? displayNameFor(carrier) : null;
          })()
        : null;
    const routeDimmed = routeAnnotation !== null && routeAnnotation.status === "active";
    // A PROPOSED route dims in amber like proposed branches do (the same
    // dashed warning border): nothing hid yet, but the proposal is on it.
    const routeIsProposal = routeAnnotation !== null && routeAnnotation.status === "proposed";
    const routeShowsStatusLine =
      routeAnnotation !== null && (routeAnnotation.status === "proposed" || routeAnnotation.status === "active");
    const routeLabelledBy = [
      `${cardId}-t`,
      `${cardId}-c`,
      ...(routeShowsStatusLine ? [`${cardId}-s`] : []),
    ].join(" ");
    return (
      <div
        key={placed.id}
        id={cardId}
        data-map-card={placed.id}
        {...aria}
        aria-labelledby={routeLabelledBy}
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
        class={`group absolute cursor-pointer select-none rounded-md border bg-neutral-900 px-2.5 py-1.5 ${
          selected ? "border-primary-400" : "border-neutral-800 hover:border-neutral-600"
        } ${focused ? "outline-2 outline-primary-200 outline-offset-2" : ""} ${
          // Discarded ROUTES dim like discarded branches: dashed border and
          // darker fill on the surface, never text opacity. Proposed routes
          // get the same amber dashed border proposed BRANCHES wear.
          routeDimmed ? "border-dashed bg-neutral-950/70" : ""
        } ${routeIsProposal ? "border-dashed border-warning-300" : ""}`}
        style={{ left: `${placed.x}px`, top: `${placed.y}px`, width: `${placed.width}px` }}
      >
        {/* Fixed-height title row: showing the idle trigger never grows the
            card; it rests display:none — out of layout and out of the
            accessibility tree. */}
        <span class="flex h-[18px] items-center gap-1.5">
          <span id={`${cardId}-t`} class="min-w-0 flex-1 truncate font-mono text-[11px] text-neutral-100" title={cardTitleText}>
            {pathText}
          </span>
          {cornerTrigger && (
            <DiscardCardTrigger
              api={makeDiscardApi(routeTarget!.nodeId, null, "card")}
              label={pathText}
              forceVisible={selected}
              keyboardFocused={focused}
              openSeq={menuRequest?.id === placed.id ? menuRequest.seq : 0}
            />
          )}
        </span>
        {single ? (
          <span id={`${cardId}-c`} class="mt-0.5 flex items-center gap-1.5">
            {methodChipKind(single.method) === "method" ? (
              <span class="rounded border border-neutral-700 px-1 font-mono text-[10px] text-neutral-100">{methodLabel(single.method)}</span>
            ) : (
              <span class="shrink-0 text-[10px] text-neutral-400" title={methodUnknownHint()}>{methodLabel(single.method)}</span>
            )}
            <span class="truncate font-mono text-[10px] text-neutral-300">
              {single.operation_key ? `${single.operation_key} · ` : ""}
              {single.observed_statuses.length > 0
                ? single.observed_statuses.join(" ")
                : single.kind === "shadow"
                  ? "JS only"
                  : "—"}
            </span>
            {/* The field may be absent (older server): then no tested UI. */}
            {"tested" in single && single.tested && (
              <>
                <TestedMark />
                <span class="sr-only">tested</span>
              </>
            )}
          </span>
        ) : (
          <span id={`${cardId}-c`} class="mt-1 flex flex-wrap gap-x-1 gap-y-0.5">
            {card.entries.map((entry, index) => {
              const rowSelected =
                tree.selectedRoute !== null &&
                routeRowMatches(tree.selectedRoute, entry);
              const testedSuffix = testedTitleSuffix(entry.tested);
              const statusWord = entry.observed_statuses.join(" ") || (entry.kind === "shadow" ? "JS only" : "");
              const rowTitle = `${methodLabel(entry.method)}${statusWord ? ` ${statusWord}` : ""}${testedSuffix ? ` · ${testedSuffix}` : ""}`;
              return (
                <span
                  key={`${entry.method}:${entry.operation_key}:${index}`}
                  data-row-method={entry.method}
                  data-row-operation={entry.operation_key}
                  title={rowTitle}
                  class={`inline-flex max-w-full cursor-pointer items-center gap-1 rounded px-1 py-0.5 font-mono text-[10px] ${
                    rowSelected ? "border border-primary-400 text-neutral-100" : "border border-transparent text-neutral-300 hover:border-neutral-600"
                  }`}
                >
                  {/* UNKNOWN is not a method word: discreet text, no chip.
                      `data-row-method` keeps the server's raw value so filters
                      and selection still use it. */}
                  {methodChipKind(entry.method) === "method" ? (
                    <span class="rounded border border-neutral-700 px-1 text-neutral-100">{methodLabel(entry.method)}</span>
                  ) : (
                    <span class="shrink-0 text-neutral-400">{methodLabel(entry.method)}</span>
                  )}
                  <span class="min-w-0 truncate">
                    {entry.operation_key ? `${entry.operation_key} ` : ""}
                    {entry.observed_statuses.length > 0 ? entry.observed_statuses.join(" ") : entry.kind === "shadow" ? "JS only" : "—"}
                  </span>
                  {/* The field may be absent (older server): then no tested UI. */}
                  {"tested" in entry && entry.tested && (
                    <>
                      <TestedMark size={10} />
                      <span class="sr-only">tested</span>
                    </>
                  )}
                </span>
              );
            })}
          </span>
        )}
        {(routeAnnotation !== null || (routeTarget !== null && routeTarget.scope === "row")) && (
          <DiscardControls
            compact
            label={pathText}
            inheritFrom={routeInheritFrom}
            statusId={routeShowsStatusLine ? `${cardId}-s` : undefined}
            api={makeDiscardApi(routeTarget ? routeTarget.nodeId : null, routeAnnotation, "card")}
          />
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
    // What the session draws: the sum of the root children's own counts —
    // never `category_counts`, whose tally includes discarded routes the
    // view hides.
    const visibleRoutes = sumRootChildRoutes(tree.root?.children ?? []);
    const testedSummary = sessionLine(visibleRoutes, tree.root?.tested_count ?? null, filters.tested, formatCount);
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
        <span class="block truncate text-[12px] font-semibold text-neutral-100" title={sessionName ?? "Session"}>
          {sessionName ?? "Session"}
        </span>
        {tree.root?.has_run && (
          <span class="mt-0.5 block text-[11px] leading-snug text-neutral-300">
            {testedSummary.lead}
            {testedSummary.tail !== null && (
              <>
                {" · "}
                {/* Kept whole on one line: a tail split from its number reads
                    as a lone digit («9» / «tested»). */}
                <span class="whitespace-nowrap">{testedSummary.tail}</span>
              </>
            )}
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

  /* Search runs over the nodes already loaded (open branches and route
   *  cards), never a server-wide query. */
  const loadedNodes: LoadedNode[] = useMemo(() => {
    const nodes: LoadedNode[] = [];
    for (const payload of built.meta.payloadById.values()) {
      nodes.push({
        id: payload.id,
        label: payload.level === "category" ? categoryLabel(payload.category || payload.label) : payload.label,
        kind: payload.level === "category" ? "Category" : payload.level === "host" ? "Host" : "Branch",
        isRoute: false,
      });
    }
    for (const meta of built.meta.routeByLayoutId.values()) {
      nodes.push({ id: routeSelectionKey(meta.ownerId, meta.card.key), label: meta.card.pathTemplate, kind: "Route", isRoute: true });
    }
    return nodes;
  }, [built.meta]);
  const searchResults = useMemo(() => searchLoadedNodes(loadedNodes, searchQuery), [loadedNodes, searchQuery]);
  // The search popup is shown only with a non-empty query: with text and no
  // matches it shows the no-match line, with matches the listbox. Either way
  // the combobox is expanded (aria-expanded) and points at it (aria-controls).
  const searchExpanded = searchOpen && searchQuery.trim() !== "";
  const searchListboxId = "map-search-results";

  /**
   * Keyboard of the combobox: ArrowUp/ArrowDown move the highlighted option
   * (wrapping), Enter picks the highlighted one — or the first while nothing
   * is highlighted — and Escape closes ONLY the list: the document-level
   * Escape handler that closes the detail panel never sees it.
   */
  function onSearchKeyDown(event: KeyboardEvent) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      if (searchQuery.trim() === "") return;
      if (!searchOpen) {
        setSearchOpen(true);
        return;
      }
      event.preventDefault();
      setSearchActive((current) =>
        nextSearchActive(current, searchResults.length, event.key === "ArrowDown" ? 1 : -1),
      );
      return;
    }
    if (event.key === "Enter") {
      if (!searchExpanded || searchResults.length === 0) return;
      event.preventDefault();
      const chosen = searchResults[searchActive >= 0 && searchActive < searchResults.length ? searchActive : 0];
      if (chosen) selectSearchResult(chosen);
      return;
    }
    if (event.key === "Escape") {
      if (!searchExpanded) return;
      event.preventDefault();
      event.stopPropagation();
      setSearchOpen(false);
      setSearchActive(-1);
    }
  }

  function selectSearchResult(node: LoadedNode) {
    setSearchOpen(false);
    setSearchActive(-1);
    setSearchQuery("");
    if (node.isRoute) {
      const sep = node.id.indexOf("\u0000");
      const ownerId = node.id.slice(0, sep);
      const cardKey = node.id.slice(sep + 1);
      const meta = built.meta.routeByLayoutId.get(node.id);
      if (!meta) return;
      const entry = meta.card.entries[0];
      pickRoute({
        ownerId,
        cardKey,
        method: meta.card.entries.length === 1 && entry ? entry.method || null : null,
        operationKey: meta.card.entries.length === 1 && entry ? entry.operation_key ?? "" : null,
      });
      return;
    }
    // Branch: walk its parent links and reopen the whole trail, so a node
    // whose branch was closed earlier still lands selected and visible.
    const trail: string[] = [];
    const seen = new Set<string>();
    let cur: string | undefined = node.id;
    while (cur && cur !== ROOT_KEY && !seen.has(cur)) {
      seen.add(cur);
      trail.unshift(cur);
      cur = tree.parents.get(cur);
    }
    if (trail.length === 0) return;
    void openTrail({ trail, host: "", pathTemplate: "" });
  }

  async function toggleFullscreen() {
    const el = mapRootRef.current;
    if (!el) return;
    if (fullscreenFallback) {
      setFullscreenFallback(false);
      return;
    }
    if (document.fullscreenElement) {
      await document.exitFullscreen().catch(() => {});
      return;
    }
    if (typeof el.requestFullscreen === "function") {
      try {
        await el.requestFullscreen();
        return;
      } catch {
        // Fall through to the fallback below.
      }
    }
    setFullscreenFallback(true);
  }

  useEffect(() => {
    const onFullscreenChange = () => setIsFullscreen(document.fullscreenElement === mapRootRef.current);
    document.addEventListener("fullscreenchange", onFullscreenChange);
    return () => document.removeEventListener("fullscreenchange", onFullscreenChange);
  }, []);

  const showPanel = (selectedPayload !== undefined && tree.selectedId !== SESSION_ID) || tree.selectedRoute !== null;

  /* Escape closes one layer: the detail panel first (focus back to the
   * tree), then the fullscreen fallback. The native dialog/popover handle
   * their own Escape. */
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      // Native modal dialog or popover: they own their Escape (one layer).
      if (document.querySelector("dialog[open]")) return;
      try {
        if (document.querySelector(":popover-open")) return;
      } catch {
        // Selector unsupported: no popover can be open through this path.
      }
      if (fullscreenFallback) {
        setFullscreenFallback(false);
        return;
      }
      if (showPanel) {
        updateTree((state) => selectNode(state, SESSION_ID));
        treeBoxRef.current?.focus({ preventScroll: true });
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [showPanel, fullscreenFallback]);

  // Whether the map strip has anything to say. The strip itself STAYS MOUNTED
  // either way (see below); this only decides its chrome.
  const hasNoticeStrip = notice !== "" || actionNotice !== null || rootTestedNotes.length > 0;

  return (
    <div
      class={
        fullscreenFallback
          ? "fixed inset-0 z-50 flex min-h-0 flex-col bg-neutral-950"
          : "relative flex h-full min-h-0 flex-col bg-neutral-950"
      }
      data-map-root
      ref={mapRootRef}
    >
      {/* Reduced motion: nothing on this map animates for users who ask.
          NOT the old 0.01ms recipe: `transition-property` defaults to `all`,
          so shrinking only the duration turns EVERY transform change into a
          transition — and `getBoundingClientRect()` then reads the PRE-move
          position on the same frame (measured: a 44 px gap between the open
          reason menu and its button after one wheel tick). `none` kills the
          transitions outright, so measurements land on the right frame. Do
          not bring the 0.01ms recipe back. */}
      <style>{`@media (prefers-reduced-motion: reduce) { [data-map-root], [data-map-root] * { transition: none !important; animation: none !important; } }`}</style>
      {/* Map notices (filters, jumps, «That branch is no longer in the view.»)
          and THE discard notice: one action result at a time, each replaces
          the previous. Both `role="status"` regions STAY MOUNTED in the DOM
          (empty when there is nothing to say) so screen readers announce the
          replacement; a strip mounted only when it has content would be a
          region that appears with its text already in it and announces
          nothing. While empty the strip is `sr-only`: no height, no border,
          and still in the accessibility tree (never `display:none`, which
          would drop the live regions out of it). A tested-notes line is not
          a live region and only appears when there is one. */}
      <div
        class={
          hasNoticeStrip
            ? "flex flex-none flex-wrap items-center gap-x-4 gap-y-1 border-b border-neutral-800 bg-neutral-900 px-3 py-1.5 text-xs text-neutral-400"
            : "sr-only"
        }
      >
        <span role="status">{notice !== "" ? notice : null}</span>
        <span role="status" class="flex flex-wrap items-center gap-2 text-neutral-300">
          {actionNotice !== null && (
            <>
              <span>{actionNotice.text}</span>
              {actionNotice.undoId !== null && (
                <button
                  type="button"
                  class="rounded border border-neutral-700 bg-neutral-800 px-1.5 py-0.5 text-[11px] font-medium text-neutral-100 hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200 aria-disabled:cursor-not-allowed aria-disabled:opacity-50"
                  aria-disabled={discardBusyKey !== null ? "true" : undefined}
                  onClick={() => {
                    // Never `disabled`: the browser would drop the focus off
                    // this button mid-action. A press during a run does
                    // nothing.
                    if (discardBusyKey !== null) return;
                    const id = actionNotice!.undoId!;
                    void runDiscardAction(
                      `revoke:${id}`,
                      async () => {
                        const revoked = await revokeCartographerDiscard(id);
                        setActionNotice({ text: "Discard undone — the routes are visible again.", undoId: null });
                        return { id: revoked.id, status: revoked.status };
                      },
                      null,
                      "notice",
                    );
                  }}
                >
                  Undo
                </button>
              )}
              {actionNotice.undoId !== null &&
                discardError !== null &&
                discardError.key === `revoke:${actionNotice.undoId}` && (
                  <span class="text-[11px] leading-snug text-red-300">{discardError.message}</span>
                )}
            </>
          )}
        </span>
        {rootTestedNotes.map((note) => (
          <p key={note}>{note}</p>
        ))}
      </div>

      <div class="relative flex min-h-0 flex-1">
        <div
          ref={viewportRef}
          class={`relative min-h-0 min-w-0 flex-1 overflow-clip bg-neutral-950 ${dragging ? "cursor-grabbing" : "cursor-grab"}`}
          style={{ touchAction: "none" }}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={endDrag}
          onPointerCancel={endDrag}
          aria-label="Route map canvas. Drag to pan, wheel to zoom."
        >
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
                  style={{ stroke: highlighted.has(edge.childId) ? "var(--color-primary-400)" : "var(--color-neutral-600)" }}
                  stroke-width="1.5"
                />
              ))}
              {layout.connections.map((line) => (
                <g key={line.key}>
                  <path d={line.path} fill="none" style={{ stroke: "var(--color-info-300)" }} stroke-width="1.5" stroke-dasharray="5 4" />
                  <rect
                    x={line.chip.x - line.chip.width / 2}
                    y={line.chip.y - line.chip.height / 2}
                    width={line.chip.width}
                    height={line.chip.height}
                    rx="4"
                    style={{ fill: "var(--color-neutral-900)", stroke: "var(--color-info-300)" }}
                  />
                  <text
                    x={line.chip.x}
                    y={line.chip.y + 3.5}
                    text-anchor="middle"
                    font-size="9"
                    font-family="ui-monospace, monospace"
                    style={{ fill: "var(--color-info-300)" }}
                  >
                    {line.label}
                  </text>
                </g>
              ))}
            </svg>
            <div
              ref={treeBoxRef}
              role="tree"
              aria-label={`Route tree for session ${sessionName ?? "Session"}`}
              aria-activedescendant={focusedIndex >= 0 ? `map-card-${focusedIndex}` : undefined}
              aria-keyshortcuts="Delete"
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
          {/* Empty-canvas notices live in ONE wrapper, placed AFTER the tree
              layer on purpose: a later sibling paints over it, so the session
              card (drawn top-left INSIDE the layer) can neither cover a notice
              nor swallow the «Retry» click. The wrapper itself is
              pointer-events-NONE — canvas drags pass straight through it —
              only each box takes the pointer. Anchored at the top, below where
              the session card lands: «Fit» centers that card when it is the
              only one, so a vertically centered notice would overlap it.
              Horizontally centered, wrappable and max-w-full keep every box
              inside a narrow canvas with its padding. Roles and texts
              unchanged. Anchored below BOTH the session card and the
              hidden-routes card: with `pt-24` a notice could sit on top of
              them. */}
          <div class="pointer-events-none absolute inset-0 flex flex-wrap items-start justify-center gap-2 px-4 pt-32 pb-4">
            {rootLoading && !tree.root && (
              <p class={`${canvasNoticeBox} border-neutral-700 bg-neutral-900 text-neutral-400`} role="status">
                Loading map…
              </p>
            )}
            {!rootLoading && rootError && !tree.root && (
              <div class={`${canvasNoticeBox} border-red-800 bg-red-900/20 text-red-300`} role="alert">
                <p>{rootError}</p>
                <button
                  type="button"
                  class="mt-1.5 rounded border border-red-700 px-2 py-1 text-[11px] font-semibold hover:bg-red-900/40 focus-visible:outline-2 focus-visible:outline-primary-200"
                  onClick={() => {
                    initializedRef.current = false;
                    setErrorFor(ROOT_KEY, "");
                    const gen = ++seqRef.current;
                    void loadInitial(gen);
                    // The discard surface rides along: a first read that failed
                    // left every reason menu dead until this Retry too.
                    void loadDiscards();
                  }}
                >
                  Retry
                </button>
              </div>
            )}
            {tree.root && !tree.root.has_run && (
              <div class={`${canvasNoticeBox} border-neutral-700 bg-neutral-900 text-neutral-300`}>
                <p role="status">No cartographer runs yet. Run the cartographer to see the route map.</p>
                {onRun && (
                  <button
                    type="button"
                    class="mt-2 rounded-md border border-neutral-700 px-3 py-1 text-[11px] font-medium text-neutral-200 transition-colors hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-200"
                    onClick={onRun}
                  >
                    Run cartographer
                  </button>
                )}
              </div>
            )}
            {hostEmptyNotice !== null && (
              <p class={`${canvasNoticeBox} border-neutral-700 bg-neutral-900 text-neutral-300`} role="status">
                {hostEmptyNotice}
              </p>
            )}
            {testedEmptyNotice !== null && (
              <p class={`${canvasNoticeBox} border-neutral-700 bg-neutral-900 text-neutral-300`} role="status">
                {testedEmptyNotice}
              </p>
            )}
            {plainEmptyNotice && (
              <p class={`${canvasNoticeBox} border-neutral-700 bg-neutral-900 text-neutral-300`} role="status">
                No routes match the current filters.
              </p>
            )}
          </div>
        </div>

          {/* Floating chrome: breadcrumbs + search (top-left), legend
              (bottom-left), zoom (bottom-right). They overlay the canvas
              only; the tree stays mounted underneath. */}
          <div
            class="absolute left-3 z-20 flex items-center gap-2"
            style={{
              // Sit BELOW the page's overlay stack (run strip / run notice):
              // `--carto-overlay-h` is its measured height, so the breadcrumb
              // and search are never covered while a run is followed.
              top: "calc(0.75rem + var(--carto-overlay-h, 0px))",
              maxWidth: showPanel ? "calc(100% - 340px - 24px)" : "calc(100% - 24px)",
            }}
          >
            <nav aria-label="Breadcrumb" class="flex min-w-0 items-center gap-0.5 overflow-hidden whitespace-nowrap rounded-md border border-neutral-800 bg-neutral-900/90 px-1.5 py-1">
              <button
                type="button"
                class={`max-w-[160px] truncate rounded px-1.5 py-0.5 text-xs hover:bg-neutral-800 ${
                  tree.selectedId === SESSION_ID && !tree.selectedRoute ? "font-semibold text-neutral-50" : "text-neutral-300"
                } focus-visible:outline-2 focus-visible:outline-primary-200`}
                aria-current={tree.selectedId === SESSION_ID && !tree.selectedRoute ? "page" : undefined}
                onClick={() => updateTree((state) => selectNode(state, SESSION_ID))}
              >
                {sessionName ?? "Session"}
              </button>
              {crumbs.map((crumb, index) => (
                <span key={crumb.id} class="flex min-w-0 items-center gap-0.5">
                  <span aria-hidden="true" class="text-xs text-muted-500">›</span>
                  <button
                    type="button"
                    class={`max-w-[180px] truncate rounded px-1.5 py-0.5 font-mono text-xs hover:bg-neutral-800 ${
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
            <div class="relative w-48 flex-none">
              <input
                type="search"
                role="combobox"
                // The ARIA combobox pattern names its popup through
                // `aria-controls`, not the `list` datalist attribute: Preact's
                // input types want `list` whenever a search input is a
                // combobox, so it is passed as undefined (no attribute).
                list={undefined}
                value={searchQuery}
                placeholder="Search loaded nodes"
                aria-label="Search loaded nodes"
                aria-expanded={searchExpanded ? "true" : "false"}
                aria-controls={searchListboxId}
                aria-autocomplete="list"
                aria-activedescendant={
                  searchExpanded && searchActive >= 0 && searchActive < searchResults.length
                    ? `${searchListboxId}-option-${searchActive}`
                    : undefined
                }
                onInput={(e) => { setSearchQuery((e.target as HTMLInputElement).value); setSearchOpen(true); setSearchActive(-1); }}
                onFocus={() => setSearchOpen(true)}
                // The mouse path cancels mousedown on an option (below), so the
                // input never blurs while clicking one; leaving the field with
                // Tab (or a click elsewhere) closes the list.
                onBlur={() => { setSearchOpen(false); setSearchActive(-1); }}
                onKeyDown={onSearchKeyDown}
                class="w-full rounded-md border border-neutral-800 bg-neutral-900/90 px-2 py-1.5 text-xs text-neutral-100 placeholder:text-neutral-500 focus:border-primary-500 focus:outline-none"
              />
              {searchExpanded && searchResults.length > 0 && (
                <ul id={searchListboxId} role="listbox" aria-label="Loaded nodes" class="absolute left-0 right-0 top-full z-30 mt-1 overflow-hidden rounded-md border border-neutral-700 bg-neutral-900 shadow-xl">
                  {searchResults.map((node, index) => (
                    <li
                      key={node.id}
                      id={`${searchListboxId}-option-${index}`}
                      role="option"
                      aria-selected={index === searchActive}
                      // mousedown is cancelled so the input keeps the focus
                      // (no blur, the list stays open for the click) — the
                      // option is still chosen by the click itself.
                      onMouseDown={(event) => event.preventDefault()}
                      onClick={() => selectSearchResult(node)}
                      class={`flex w-full cursor-pointer items-center gap-2 px-2 py-1.5 text-left text-xs ${
                        index === searchActive ? "bg-neutral-800 text-neutral-50" : "text-neutral-200 hover:bg-neutral-800"
                      }`}
                    >
                      <span class="flex-none rounded border border-neutral-700 px-1 text-[10px] uppercase text-neutral-400">{node.kind}</span>
                      <span class="min-w-0 flex-1 truncate font-mono">{node.label}</span>
                    </li>
                  ))}
                </ul>
              )}
              {searchExpanded && searchResults.length === 0 && (
                <p id={searchListboxId} role="status" class="absolute left-0 right-0 top-full z-30 mt-1 rounded-md border border-neutral-700 bg-neutral-900 px-2 py-1.5 text-xs text-neutral-300 shadow-xl">
                  No loaded node matches
                </p>
              )}
            </div>
          </div>
          <details class="absolute bottom-3 left-3 z-20 w-64 max-w-[calc(100%-1.5rem)] rounded-md border border-neutral-800 bg-neutral-900/90">
            <summary class="cursor-pointer px-2.5 py-1.5 text-xs font-medium text-neutral-200 focus-visible:outline-2 focus-visible:outline-primary-200">Legend</summary>
            <ul class="space-y-1 px-2.5 pb-2 pt-1 text-[11px] text-neutral-300">
              <li class="flex items-center gap-2"><span class="h-3 w-1 flex-none rounded-sm bg-red-400" /> Card stripe: high risk</li>
              <li class="flex items-center gap-2"><span class="h-3 w-1 flex-none rounded-sm bg-yellow-400" /> Card stripe: medium risk</li>
              <li class="flex items-center gap-2"><span class="h-3 w-1 flex-none rounded-sm bg-neutral-600" /> Card stripe: no high/medium risk</li>
              <li class="flex items-center gap-2"><span class="h-3 w-1 flex-none rounded-sm bg-primary-400" /> Session card</li>
              <li class="flex items-center gap-2"><span class="h-px w-4 flex-none bg-neutral-500" /> Hierarchy (parent → child)</li>
              <li class="flex items-center gap-2"><span class="h-px w-4 flex-none bg-primary-400" /> Path to the selection</li>
              <li class="flex items-center gap-2"><span class="h-px w-4 flex-none border-t border-dashed border-info-300" /> Shared id link (chip names it)</li>
              <li><span class="text-neutral-200">Method unknown</span> — {methodUnknownHint()}</li>
            </ul>
          </details>
          <div
            class="absolute bottom-3 z-20 flex items-center gap-1 rounded-md border border-neutral-800 bg-neutral-900/90 p-1"
            style={{ right: showPanel ? "352px" : "12px" }}
            role="group"
            aria-label="Zoom"
          >
            <button type="button" class="h-6 w-6 rounded border border-neutral-700 bg-neutral-800 text-sm leading-none text-neutral-200 hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200 disabled:opacity-50" aria-label="Zoom out" disabled={zoom <= MIN_ZOOM} onClick={() => stepZoom(1 / 1.25)}>−</button>
            <span class="w-11 text-center font-mono text-[11px] text-neutral-300" aria-live="polite">{Math.round(zoom * 100)}%</span>
            <button type="button" class="h-6 w-6 rounded border border-neutral-700 bg-neutral-800 text-sm leading-none text-neutral-200 hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200 disabled:opacity-50" aria-label="Zoom in" disabled={zoom >= MAX_ZOOM} onClick={() => stepZoom(1.25)}>+</button>
            <button type="button" class="ml-1 h-6 rounded border border-neutral-700 bg-neutral-800 px-2 text-[11px] text-neutral-200 hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200" onClick={fitView}>Fit</button>
            <button type="button" class="h-6 rounded border border-neutral-700 bg-neutral-800 px-2 text-[11px] text-neutral-200 hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200" onClick={() => void toggleFullscreen()}>{isFullscreen || fullscreenFallback ? "Exit fullscreen" : "Fullscreen"}</button>
          </div>

        {showPanel && (
          <aside
            aria-label={tree.selectedRoute ? "Route details" : "Branch details"}
            class="absolute bottom-0 right-0 top-0 z-30 w-[340px] max-w-[calc(100%-2rem)] overflow-y-auto border-l border-neutral-800 bg-neutral-900 px-4 py-3 shadow-xl"
          >
            <div class="mb-2 flex justify-end">
              <button
                type="button"
                aria-label="Close details"
                class="rounded border border-transparent px-1.5 py-0.5 text-neutral-300 hover:border-neutral-700 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-primary-200"
                onClick={() => {
                  updateTree((state) => selectNode(state, SESSION_ID));
                  treeBoxRef.current?.focus({ preventScroll: true });
                }}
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
                discardApi={routePanelApi}
                wholeBranch={routeWholeBranchOffer}
                coverageNote={routeCoverageNote}
              />
            ) : tree.selectedRoute ? (
              <p class="text-xs text-muted-500">{goneText("route", filters.tested)}</p>
            ) : selectedPayload ? (
              <BranchPanel
                node={selectedPayload}
                level={selectedLevel}
                tested={filters.tested}
                onOpenTrail={(request) => void openTrail(request)}
                discardApi={branchPanelApi}
                coverageNote={branchCoverageNote}
              />
            ) : null}
          </aside>
        )}
      </div>
    </div>
  );
}
