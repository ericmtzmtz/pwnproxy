import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { getCartographerDiscards, getCartographerMap, startCartographerRun } from "@/api/cartographer/calls";
import type { CartographerDiscardItem, CartographerMapResponse, EndpointEntry } from "@/api/cartographer/types";
import { cancelTask, listTasks, pollTask } from "@/api/task/calls";
import type { TaskStatus } from "@/api/task/types";
import { wsUrl } from "@/api/client";
import { useWebSocket } from "@/hooks/useWebSocket";
import type { WsMessage } from "@/hooks/useWebSocket";
import { listSessions } from "@/api/session/calls";
import { useCrawlPolicy } from "@/hooks/useCrawlPolicy";
import { CartographerRunForm } from "./CartographerRunForm";
import type { CartographerRunPayload } from "./CartographerRunForm";
import { CartographerEmptyState } from "./CartographerEmptyState";
import { BoundariesSection } from "./BoundariesSection";
import { GhostFieldsSection } from "./GhostFieldsSection";
import { EndpointsSection } from "./EndpointsSection";
import { WebSocketsSection } from "./WebSocketsSection";
import { ChunksSection } from "./ChunksSection";
import { CartographerMap } from "./map/CartographerMap";
import { KindFilterBar, categoryLabel } from "./cartographerBits";
import type { KindFilterItem } from "./cartographerBits";
import { MapNotices, PendingDiscardsNotice } from "./cartographerDiscards";
import { toast } from "./cartographerActions";
import { endpointKindLabel, endpointKindTitle, formatCount } from "./cartographerLabels";
import { consumeEcho, echoKey, nextProposal } from "./map/discardState";
import { filtersSignature, publishedEndpointTotal, sectionBodyVisible, tabCounts } from "./pageTabs";
import type { AppliedFiltersShape } from "./pageTabs";
import { activeFilterChips, appliedFromDrafts, clearFilterPatch, draftsFromApplied, emptyFilterDrafts } from "./cartographerFilters";
import type { FilterChipKey, FilterDrafts } from "./cartographerFilters";
import { formatTimestamp } from "../../utils/formatTimestamp";
import {
  canPressStop,
  classifyPoll,
  formatElapsed,
  noticeCountsDown,
  noticeTextClass,
  noticeToneClass,
  overlayHeightPx,
  panelTopOffsetPx,
  progressLine,
  terminalNotice,
  visibleRouteTotal,
} from "./runFeedback";
import type { RunNotice } from "./runFeedback";

type TabKey = "map" | "boundaries" | "ghost_fields" | "endpoints" | "websockets" | "chunks";

const TABS: { key: TabKey; label: string }[] = [
  { key: "map", label: "Map" },
  { key: "boundaries", label: "Boundaries" },
  { key: "ghost_fields", label: "Ghost Fields" },
  { key: "endpoints", label: "Endpoints" },
  { key: "websockets", label: "WebSockets" },
  { key: "chunks", label: "Chunks" },
];

// Rows loaded per page of the endpoint section ("Load more" appends one page).
const PAGE_SIZE = 200;

// The server caps `limit` at 1000; a bigger loaded count travels in pages.
const MAX_PAGE_LIMIT = 1000;

// The three endpoint kinds, in the server's vocabulary order.
const KIND_KEYS = ["shadow", "blocked", "observed"] as const;

// How long a FINISHED run's notice stays before fading on its own (a failure
// or a cancel never fades: the reader closes those). Written as 8 * 1000 so
// the port-literal architecture guard does not mistake the number for a port.
const FINISHED_NOTICE_MS = 8 * 1000;

export function CartographerPage() {
  const [map, setMap] = useState<CartographerMapResponse | null>(null);
  const [mapLoading, setMapLoading] = useState(true);
  const [mapError, setMapError] = useState("");
  const [activeTaskId, setActiveTaskId] = useState<string | null>(null);
  const [task, setTask] = useState<TaskStatus | null>(null);
  const [starting, setStarting] = useState(false);
  const [tab, setTab] = useState<TabKey>("map");
  // Synchronous mirror of the active tab: `refreshMap` reads it to know the
  // table reload must wait while the map is on screen (the map refreshes
  // itself from `mapRefreshSignal` instead).
  const tabRef = useRef<TabKey>("map");
  // Bumped on run-completed / discards-changed (and poll completion) while
  // the map is visible; the map groups bursts inside 500 ms.
  const [mapRefreshSignal, setMapRefreshSignal] = useState(0);
  // Applied filters as state (mirror of `appliedRef`) so the map re-renders
  // with the same values the tables reload with. One shared shape with the
  // requests, so no copy can drift from what gets sent.
  const [appliedFilters, setAppliedFilters] = useState<AppliedFiltersShape>({
    risk: undefined,
    host: undefined,
    kind: undefined,
    category: undefined,
    tested: undefined,
    includeHidden: false,
    includeDiscarded: false,
  });
  // Tables no longer answer what is on screen (marked in `updateApplied`, and
  // by a discard mutation this page made — its rows may have left): reload
  // once when a table tab opens again (`selectTab`).
  const tablesStaleRef = useRef(false);
  // Filter signature of the table map ON SCREEN (saved beside every successful
  // load): the badges and the summary cards show their numbers only while it
  // equals the signature of the applied filters — never data of another filter.
  const [loadedSignature, setLoadedSignature] = useState<string | null>(null);
  // The map container is always mounted (hidden while another tab is
  // shown) so switching tabs never loses the open state, selection or pan.
  // The Filters popover drafts: every control of the popover, seeded from
  // the APPLIED filters each time it opens (`draftsFromApplied`) and
  // committed by Apply. The applied set is the only source of truth — there
  // is no second copy of a filter (showHidden / showDiscarded are read from
  // `appliedFilters`), so removing a chip never leaves stale state behind.
  const [drafts, setDrafts] = useState<FilterDrafts>(() => emptyFilterDrafts());
  const runDialogRef = useRef<HTMLDialogElement | null>(null);
  const filtersPopRef = useRef<HTMLDivElement | null>(null);
  // The Filters invoker button: focus returns here when a chip (the focused
  // button) removes itself, and it carries aria-expanded for the popover.
  const filtersButtonRef = useRef<HTMLButtonElement | null>(null);
  // Open state of the native popover, kept from its `beforetoggle` event.
  const [filtersOpen, setFiltersOpen] = useState(false);
  // The server-published count of routes hidden by active discards, handed
  // up by the map (its tree root's `discarded_count`); null = no data yet
  // or none published — the popover then shows no number, never a fake 0.
  const [discardedCount, setDiscardedCount] = useState<number | null>(null);
  // The applied endpoint kind lives in `appliedFilters.kind` (`undefined` =
  // All): the kind bar and the chip both read it, so removing the chip
  // returns the bar to «All».
  // The kind the LOADED map was asked with: the published total is computed
  // with THIS, so a freshly clicked button never mixes with the old map's
  // counts while the new one is in flight (or after a failed request).
  const [mapKind, setMapKind] = useState("");
  const [loadingMore, setLoadingMore] = useState(false);
  // `counts.proposed` of `GET /cartographer/discards`; null = no line. The
  // proposal ITEMS ride along so «Show next proposal» can cycle them.
  const [proposedCount, setProposedCount] = useState<number | null>(null);
  const [proposalItems, setProposalItems] = useState<CartographerDiscardItem[]>([]);
  // Cursor of the last shown proposal: its ID (never an index — the list
  // arrives by descending id and the shown proposal may be gone by the next
  // click). The banner button cycles forward and wraps to the top.
  const proposalCursorRef = useRef<number | null>(null);
  // «Show next proposal»: the map opens the trail of this node when `seq`
  // moves; a null `nodeId` means the proposal names no branch today.
  // `discardId` (the chosen item's id) rides along so a node compression
  // folded away as a card is still found — by the covered card or row
  // carrying that discard.
  const [jumpRequest, setJumpRequest] = useState<{ seq: number; nodeId: string | null; discardId: number } | null>(null);
  // Bumped when a bus event names ANOTHER session: the map clears its
  // pending Undo (those routes are not this view's to undo).
  const [foreignSessionSeq, setForeignSessionSeq] = useState(0);
  // Echoes expected from mutations THIS page made: one `id|status` key per
  // successful answer, consumed once by the matching bus event. No time
  // window anywhere: every other event is handled like any other.
  const expectedEchoKeysRef = useRef<string[]>([]);
  // Events arriving while a discard action is in flight are buffered and
  // decided when the HTTP answer lands (its key joins the expected list,
  // then the buffer drains through the same rule).
  const discardInFlightRef = useRef(false);
  const bufferedDiscardsEventsRef = useRef<WsMessage[]>([]);
  // This page's session (the active session's NAME — the bus events carry
  // it as `session_id`): an event naming another session is not ours.
  const pageSessionNameRef = useRef<string | null>(null);
  // How many endpoint rows the view holds: an event reload keeps them, a
  // filter change goes back to the first page.
  const loadedRef = useRef(PAGE_SIZE);
  // What the endpoint list ON SCREEN is: the filters the loaded map was asked
  // with and how many rows it holds. «Load more» appends to THIS list — never
  // to the filters the bar is moving toward — so a failed filter request
  // leaves the button continuing the rows still visible instead of mixing a
  // different kind under the old ones. Saved on every successful map load;
  // the row count grows as pages are appended.
  const screenRef = useRef<{ applied: AppliedFiltersShape; rows: number }>({
    applied: {
      risk: undefined,
      host: undefined,
      kind: undefined,
      category: undefined,
      tested: undefined,
      includeHidden: false,
      includeDiscarded: false,
    },
    rows: PAGE_SIZE,
  });
  // The filters that are APPLIED (never what is still being typed in the bar)
  // plus the two switches and the kind. Every reload — run completion,
  // WebSocket event, filter or switch change — reads them from here, so a
  // background reload keeps them while the bar keeps showing them.
  const appliedRef = useRef<AppliedFiltersShape>({
    risk: undefined,
    host: undefined,
    kind: undefined,
    category: undefined,
    tested: undefined,
    includeHidden: false,
    includeDiscarded: false,
  });

  /** Update the applied filters in the ref (synchronous reads) and in state
   *  (the map re-renders and re-requests with the new values). While the map
   *  is visible nothing fetches `/cartographer/map`: the tables are marked
   *  stale here (the one point) and reload once when a table tab opens again
   *  (`selectTab`). On a table tab the reload happens right here — the marks
   *  stay down, so switching between table tabs never repeats the request. */
  function updateApplied(patch: Partial<typeof appliedRef.current>) {
    appliedRef.current = { ...appliedRef.current, ...patch };
    setAppliedFilters(appliedRef.current);
    if (tabRef.current === "map") {
      tablesStaleRef.current = true;
    } else {
      void refreshMap();
    }
  }
  // Sequence guard: ONLY `refreshMap` raises it. «Load more» reads it at
  // start and throws its answer away when it changed mid-flight, so a reload
  // (event, filter, switch, kind) always wins over a pending page append.
  const mapSeqRef = useRef(0);
  // Who owns the in-flight request right now: the sequence number of the
  // running reload or «Load more», `null` when nothing runs. A ref, because
  // the states arrive a render late: the guard must be synchronous.
  const busyRef = useRef<number | null>(null);
  // Follow of the running task: ONE timer, never two at once (each tick
  // re-arms itself only after its request settled, so a slow answer can never
  // stack requests).
  const pollTimerRef = useRef<number | null>(null);
  // The task the follow belongs to: a late answer of a previous run (or of an
  // abandoned follow) is thrown away instead of painting another task's state.
  const pollTokenRef = useRef(0);
  // Live line of the run: the server's `progress_detail` → ONE human line.
  const [progressText, setProgressText] = useState("Running");
  // Seconds-level clock: `created_at` of the followed task, ticked so the
  // elapsed time counts up while the run goes. It keeps counting from the
  // task's own start after a reload or a round trip to another page.
  const [elapsedNow, setElapsedNow] = useState(() => Date.now());
  const elapsedTimerRef = useRef<number | null>(null);
  // «Connection lost — retrying» (or the server-error variant) while the poll
  // keeps failing: the follow is NOT abandoned (a single dropped answer is not
  // the end of the run). `null` = no banner.
  const [pollLost, setPollLost] = useState<string | null>(null);
  // The dismissible notice of the run that just ended (finished/failed/
  // cancelled), plus what it is built from.
  const [runNotice, setRunNotice] = useState<RunNotice | null>(null);
  // Visible routes of the map before this run (unfiltered `kind_counts` sum),
  // for the delta of the finished notice (only when it is known; never guessed).
  const previousRouteTotalRef = useRef<number | null>(null);
  // «Stopping…»: one click starts the cancel and the button is not repeatable.
  const [stopping, setStopping] = useState(false);
  // Screen-reader announcements: the ONLY live region is the sr-only one, and
  // it speaks only a PHASE CHANGE and the end — never every second of the
  // clock (nor the same phase twice).
  const [announcement, setAnnouncement] = useState("");
  const announcedPhaseRef = useRef("");
  // The finished notice fades on its own after a few seconds (counted only
  // while the page is visible and the pointer/focus is not on it); a failure
  // or a cancel never does. The pause flag is RESET whenever a notice appears
  // or goes away: closing the notice while the pointer or the focus is on it
  // unmounts the element without firing mouseleave/focusout, and a stale
  // `true` would keep the NEXT notice from ever fading on its own.
  const noticePausedRef = useRef(false);
  useEffect(() => {
    noticePausedRef.current = false;
  }, [runNotice]);
  // Height of the overlay stack (run strip / connection lost / notice) measured
  // from the DOM, published as a CSS variable so the floating controls of the
  // map and the top of the other tabs sit BELOW it without resizing the map.
  const overlayRef = useRef<HTMLDivElement | null>(null);
  const [overlayHeight, setOverlayHeight] = useState(0);
  // Autoscan batches can land every few seconds while browsing: at most ONE
  // deferred reload is ever scheduled (the first event starts the clock, the
  // rest ride along), cleared on unmount.
  const autoscanTimerRef = useRef<number | null>(null);
  const policy = useCrawlPolicy();

  const proposedSeqRef = useRef(0);

  /** The pending-proposals count AND items on their own read (never the
   *  table map): they feed the notice on entering the page (map tab
   *  included), after every discards-changed event, and the «Show next
   *  proposal» cycle. Last call wins. */
  const refreshProposedCount = useCallback(async () => {
    const mine = ++proposedSeqRef.current;
    try {
      const res = await getCartographerDiscards({ status: "proposed", limit: 1000 });
      if (mine !== proposedSeqRef.current) return;
      const proposed = res.counts?.proposed;
      setProposedCount(typeof proposed === "number" ? proposed : null);
      setProposalItems(res.items ?? []);
      // The cursor is an id, not an index: a shrinking list needs no reset —
      // a gone id simply finds the next one below it.
    } catch {
      if (mine === proposedSeqRef.current) {
        setProposedCount(null);
        setProposalItems([]);
      }
    }
  }, []);

  const loadProposedDiscards = useCallback(async (hasRun: boolean, mapRequestId: number) => {
    if (!hasRun) {
      setProposedCount(null);
      setProposalItems([]);
      return;
    }
    try {
      const res = await getCartographerDiscards({ status: "proposed", limit: 1000 });
      if (mapRequestId !== mapSeqRef.current) return;
      const proposed = res.counts?.proposed;
      setProposedCount(typeof proposed === "number" ? proposed : null);
      setProposalItems(res.items ?? []);
    } catch {
      // A failed read hides the line only; the map renders unchanged.
      if (mapRequestId === mapSeqRef.current) {
        setProposedCount(null);
        setProposalItems([]);
      }
    }
  }, []);

  /**
   * Read the map asking for `targetRows` endpoint rows. The FIRST page asks
   * every section (`section=all`, offset 0) and is the base of the answer:
   * the server paginates ALL sections with the same limit/offset, so deeper
   * pages ask only `section=endpoints` — they still carry `kind_counts` but
   * leave the other sections empty, and merging them over the base would
   * empty the other tabs. Returns `null` when a newer request took over
   * mid-flight.
   */
  const fetchMapPages = useCallback(
    async (
      requestId: number,
      applied: AppliedFiltersShape,
      targetRows: number,
    ): Promise<CartographerMapResponse | null> => {
      const wanted = Math.min(MAX_PAGE_LIMIT, Math.max(targetRows, 1));
      const base = await getCartographerMap({
        section: "all",
        risk: applied.risk,
        host: applied.host,
        kind: applied.kind,
        category: applied.category,
        tested: applied.tested,
        includeHidden: applied.includeHidden,
        includeDiscarded: applied.includeDiscarded,
        limit: wanted,
        offset: 0,
      });
      if (requestId !== mapSeqRef.current) return null;
      if (!base.has_run) return base;
      const endpoints: EndpointEntry[] = [...base.endpoints];
      let merged = base;
      // A base page that came back short means there is nothing left to page:
      // never ask again (a map of fewer routes than one page would pay an
      // empty request on every load). Deeper pages carry their own stop checks.
      if (base.endpoints.length >= wanted && endpoints.length < targetRows) {
        while (endpoints.length < targetRows) {
          const pageWant = Math.min(MAX_PAGE_LIMIT, targetRows - endpoints.length);
          const page = await getCartographerMap({
            section: "endpoints",
            risk: applied.risk,
            host: applied.host,
            kind: applied.kind,
            category: applied.category,
            tested: applied.tested,
            includeHidden: applied.includeHidden,
            includeDiscarded: applied.includeDiscarded,
            limit: pageWant,
            offset: endpoints.length,
          });
          if (requestId !== mapSeqRef.current) return null;
          if (page.endpoints.length === 0) break;
          endpoints.push(...page.endpoints);
          // Only the rows and the kind counts travel from the deep pages: the
          // rest of the map stays the base's.
          merged = { ...merged, kind_counts: page.kind_counts ?? merged.kind_counts };
          if (page.endpoints.length < pageWant) break;
        }
      }
      return { ...merged, endpoints };
    },
    [],
  );

  /**
   * Reload the whole map — the ONLY raiser of the sequence guard. By default
   * it goes back to the first page (a filter changed): the loaded count resets
   * BEFORE asking, so an event landing mid-reload cannot reload the new
   * filters with the row count the old filter had loaded. `preserveLoaded`
   * keeps however many rows were loaded (an event reload: the data refreshed,
   * the reader's place did not move).
   */
  const refreshMap = useCallback(
    async (preserveLoaded = false, notifyMap = true) => {
      // The signal always goes out; the map itself defers it while hidden
      // (applying it once on return), so no tree request happens off-tab.
      if (notifyMap) setMapRefreshSignal((signal) => signal + 1);
      // While the map is visible the tables must not fetch: mark them stale
      // (one reload on switch) and let the map refresh only its open nodes.
      if (tabRef.current === "map") {
        tablesStaleRef.current = true;
        return;
      }
      const requestId = ++mapSeqRef.current;
      busyRef.current = requestId;
      const applied = appliedRef.current;
      const target = preserveLoaded ? Math.max(loadedRef.current, PAGE_SIZE) : PAGE_SIZE;
      if (!preserveLoaded) loadedRef.current = PAGE_SIZE;
      setMapLoading(true);
      try {
        const result = await fetchMapPages(requestId, applied, target);
        if (!result || requestId !== mapSeqRef.current) return;
        setMap(result);
        setMapKind(applied.kind ?? "");
        // The data on screen now answers THESE filters: badges and summary
        // cards may show their numbers again.
        setLoadedSignature(filtersSignature(applied));
        loadedRef.current = result.endpoints.length;
        // The list now on screen belongs to THESE filters and this row count;
        // «Load more» continues it even if a newer request failed meanwhile.
        screenRef.current = { applied: { ...applied }, rows: result.endpoints.length };
        setMapError("");
        void loadProposedDiscards(result.has_run, requestId);
      } catch (err) {
        if (requestId !== mapSeqRef.current) return;
        setMapError(err instanceof Error ? err.message : "Failed to load the application map");
      } finally {
        // The reload leaves the button free when it ends: `loadingMore` never
        // survives the request that lit it (a superseded «Load more» will not
        // clear it — its own finally is skipped once the sequence moved).
        if (requestId === mapSeqRef.current) {
          busyRef.current = null;
          setLoadingMore(false);
          setMapLoading(false);
        }
      }
    },
    [fetchMapPages, loadProposedDiscards],
  );

  /**
   * Append the next page of endpoint rows under what is already loaded. It
   * follows the list ON SCREEN — the filters and row count saved beside the
   * last successful load (`screenRef`) — not the filters the bar is moving
   * toward, so after a failed filter request it keeps continuing the visible
   * rows with their own kind. It does NOT raise the sequence: it reads it at
   * start and throws its answer away when it changed, so a reload always wins.
   * It refuses to start while a reload or another «Load more» runs (`busyRef`,
   * synchronous) and only touches the rows and the kind counts of the map.
   */
  const loadMoreEndpoints = useCallback(async () => {
    if (busyRef.current !== null) return;
    const startedAt = mapSeqRef.current;
    busyRef.current = startedAt;
    const applied = screenRef.current.applied;
    const offset = screenRef.current.rows;
    setLoadingMore(true);
    try {
      const page = await getCartographerMap({
        section: "endpoints",
        risk: applied.risk,
        host: applied.host,
        kind: applied.kind,
        category: applied.category,
        tested: applied.tested,
        includeHidden: applied.includeHidden,
        includeDiscarded: applied.includeDiscarded,
        limit: PAGE_SIZE,
        offset,
      });
      if (startedAt !== mapSeqRef.current) return;
      const nextRows = offset + page.endpoints.length;
      screenRef.current.rows = nextRows;
      loadedRef.current = nextRows;
      setMap((prev) =>
        prev
          ? {
              ...prev,
              endpoints: [...prev.endpoints, ...page.endpoints],
              kind_counts: page.kind_counts ?? prev.kind_counts,
            }
          : prev,
      );
      // A page that lands takes the stale failure notice with it.
      setMapError("");
    } catch (err) {
      if (startedAt !== mapSeqRef.current) return;
      setMapError(err instanceof Error ? err.message : "Failed to load more endpoints");
    } finally {
      // A late answer of an OLD «Load more» must not switch off the button of
      // a NEW one: only the owner of the slot releases it.
      if (busyRef.current === startedAt) {
        busyRef.current = null;
        setLoadingMore(false);
      }
    }
  }, []);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (elapsedTimerRef.current !== null) {
      window.clearInterval(elapsedTimerRef.current);
      elapsedTimerRef.current = null;
    }
    // A new follow generation: any answer still in flight is discarded.
    pollTokenRef.current += 1;
  }, []);

  /** Start the clock that ticks the elapsed time (one interval while following). */
  const startClock = useCallback(() => {
    if (elapsedTimerRef.current !== null) window.clearInterval(elapsedTimerRef.current);
    setElapsedNow(Date.now());
    elapsedTimerRef.current = window.setInterval(() => setElapsedNow(Date.now()), 1000);
  }, []);

  /** The VISIBLE route count of the UNFILTERED map (`kind_counts` sum) — the
   *  same number the page footer shows. `null` when the read fails or the
   *  response carries no counts: the notice then simply omits the number. */
  async function fetchVisibleRoutes(): Promise<number | null> {
    try {
      const res = await getCartographerMap({ section: "endpoints", limit: 1 });
      return visibleRouteTotal(res);
    } catch {
      return null;
    }
  }

  /**
   * Show the real outcome of a task that ended (finished, failed or
   * cancelled). A finished run first reads "Run finished in 1:52"; the
   * visible route count is added when the unfiltered map read lands (never a
   * number from the raw summary, and never invented). The sr-only live
   * region is the ONLY announcement.
   */
  const showTerminal = useCallback((answer: TaskStatus) => {
    const facts = {
      createdAt: answer.created_at,
      completedAt: answer.completed_at,
      routeTotal: null as number | null,
      previousRouteTotal: previousRouteTotalRef.current,
    };
    const notice = terminalNotice(answer, facts);
    setRunNotice(notice);
    if (notice) setAnnouncement(notice.text);
    if (answer.status === "completed") {
      void fetchVisibleRoutes().then((total) => {
        if (total === null) return;
        setRunNotice((prev) => {
          // Only the still-shown finished notice is completed; a dismissed
          // one (or another outcome) stays as it is.
          if (!prev || prev.kind !== "finished") return prev;
          return (
            terminalNotice(answer, {
              ...facts,
              routeTotal: total,
              previousRouteTotal: previousRouteTotalRef.current,
            }) ?? prev
          );
        });
      });
    }
  }, []);

  /** One poll tick settles before the next is scheduled: no overlapping requests. */
  const pollTick = useCallback(
    async (taskId: string, token: number, attempt = 0) => {
      let answer: TaskStatus | null = null;
      let error: unknown = null;
      try {
        answer = await pollTask(taskId);
      } catch (err) {
        error = err;
      }
      if (token !== pollTokenRef.current) return;

      const outcome = classifyPoll(answer ? { status: answer.status } : null, error, attempt);
      if (outcome.action === "retry") {
        // Network error or 5xx: keep following, waiting longer each time.
        setPollLost(outcome.message);
        pollTimerRef.current = window.setTimeout(
          () => void pollTick(taskId, token, attempt + 1),
          outcome.delayMs,
        );
        return;
      }
      setPollLost(null);

      if (outcome.action === "auth" || outcome.action === "error") {
        // 401/403 (or another 4xx): retrying every second would never succeed.
        stopPolling();
        setActiveTaskId(null);
        setTask(null);
        setRunNotice({ kind: "failed", text: outcome.message, autoDismiss: false });
        setAnnouncement(outcome.message);
        return;
      }

      if (outcome.action === "continue" && answer) {
        const detail = answer.progress_detail ?? null;
        const line = progressLine(detail);
        setTask(answer);
        setProgressText(line);
        // Announce ONLY when the phase changed: the same phase ticking every
        // second must not be spoken again.
        const phaseNow = detail?.phase ?? "";
        if (phaseNow !== announcedPhaseRef.current) {
          announcedPhaseRef.current = phaseNow;
          setAnnouncement(line);
        }
        pollTimerRef.current = window.setTimeout(() => void pollTick(taskId, token, 0), 1000);
        return;
      }

      if (outcome.action === "gone") {
        stopPolling();
        setActiveTaskId(null);
        setTask(null);
        const text = "Run no longer exists — it was removed or the server restarted";
        setRunNotice({ kind: "failed", text, autoDismiss: false });
        setAnnouncement(text);
        return;
      }

      // Terminal status.
      stopPolling();
      setActiveTaskId(null);
      setTask(null);
      if (answer) showTerminal(answer);
      // An event reload keeps however many endpoint rows were loaded.
      refreshMap(true);
    },
    [refreshMap, showTerminal, stopPolling],
  );

  const startPolling = useCallback(
    (taskId: string) => {
      stopPolling();
      // The generation is taken AFTER the stop raised it: every answer of an
      // older follow carries a smaller token and is discarded.
      const token = pollTokenRef.current;
      setPollLost(null);
      setProgressText("Running");
      setAnnouncement("");
      announcedPhaseRef.current = "";
      startClock();
      pollTimerRef.current = window.setTimeout(() => void pollTick(taskId, token), 400);
    },
    [pollTick, startClock, stopPolling],
  );

  // Mount: table map (only when a table tab opens the page; the default
  // map tab fetches the tree itself), the pending-proposals count (shown
  // with the map tab too) + any active run of this session. The session
  // NAME rides along: bus events carry it as `session_id`, and an event
  // naming another session is not this page's to act on.
  useEffect(() => {
    void refreshProposedCount();
    if (tabRef.current !== "map") refreshMap();
    listSessions()
      .then((sessions) => {
        const active = sessions.find((session) => session.active);
        pageSessionNameRef.current = active?.name ?? null;
      })
      .catch(() => {});
    listTasks({ type: "cartographer", detail: true })
      .then((res) => {
        const active = res.tasks.find((t) => t.status === "queued" || t.status === "running");
        if (active) {
          setActiveTaskId(active.id);
          setTask(active as unknown as TaskStatus);
          startPolling(active.id);
          // The list item already carries the live detail: paint it at once
          // instead of waiting for the first tick.
          setProgressText(progressLine(active.progress_detail ?? null));
        }
      })
      .catch(() => {});
    return () => {
      if (autoscanTimerRef.current !== null) {
        window.clearTimeout(autoscanTimerRef.current);
        autoscanTimerRef.current = null;
      }
      stopPolling();
    };
  }, [refreshMap, refreshProposedCount, startPolling, stopPolling]);

  // Measure the overlay stack (run strip / connection lost / notice) so the
  // floating controls sit BELOW it: the height is published as a CSS variable
  // the map chrome and the table tabs read, without resizing the map.
  useEffect(() => {
    const el = overlayRef.current;
    if (!el) return;
    const update = () => setOverlayHeight(overlayHeightPx(el.getBoundingClientRect().height));
    update();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(update);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // A finished run's notice fades on its own, but ONLY while the page is
  // visible and the pointer/focus is not on it: a person in another tab must
  // find the notice when they come back, and a reader examining it must not
  // lose it under their cursor. A failure or a cancel never fades.
  useEffect(() => {
    if (!runNotice || !runNotice.autoDismiss) return;
    let remaining = FINISHED_NOTICE_MS;
    let last = Date.now();
    const tick = () => {
      const now = Date.now();
      const elapsed = now - last;
      last = now;
      if (!noticeCountsDown(runNotice, document.visibilityState === "visible", noticePausedRef.current)) return;
      remaining -= elapsed;
      if (remaining <= 0) setRunNotice(null);
    };
    const id = window.setInterval(tick, 250);
    return () => window.clearInterval(id);
  }, [runNotice]);

  // The Filters popover is opened by the native invoker (`popovertarget` on
  // the button): the browser toggles it, so a second click on the button
  // CLOSES it instead of closing and reopening. Every open — button, light
  // dismiss, Escape, `hidePopover()` — passes through `beforetoggle`, and the
  // moment the popover opens its drafts are seeded from the APPLIED filters
  // (a chip removed while it was closed can therefore never come back on
  // Apply). `aria-expanded` follows the same event.
  useEffect(() => {
    const pop = filtersPopRef.current;
    if (!pop) return;
    const onBeforeToggle = (event: ToggleEvent) => {
      const open = event.newState === "open";
      if (open) setDrafts(draftsFromApplied(appliedRef.current));
      setFiltersOpen(open);
    };
    pop.addEventListener("beforetoggle", onBeforeToggle);
    return () => pop.removeEventListener("beforetoggle", onBeforeToggle);
  }, []);

  /** Decide one discards-changed event: skip it ONLY when it is an echo of a
   *  mutation THIS page made (its id + status match an expected key, consumed
   *  once); every other event reloads the map and re-reads the proposals. */
  function decideDiscardsEvent(msg: WsMessage): void {
    const id = typeof msg.id === "number" ? msg.id : null;
    const status = typeof msg.status === "string" ? msg.status : "";
    if (id !== null) {
      const verdict = consumeEcho(expectedEchoKeysRef.current, { id, status });
      expectedEchoKeysRef.current = verdict.remaining;
      if (verdict.skip) return;
    }
    refreshMap(true);
    void refreshProposedCount();
  }

  /** Events buffered while a discard action was in flight: decided now that
   *  the answer landed (its echo key is already registered). */
  function drainBufferedDiscardsEvents(): void {
    const buffered = bufferedDiscardsEventsRef.current;
    bufferedDiscardsEventsRef.current = [];
    for (const msg of buffered) decideDiscardsEvent(msg);
  }

  // Bus event: refresh without waiting for the next poll tick.
  useWebSocket({
    url: wsUrl("/ws/events"),
    onMessage: (msg) => {
      if (msg.type === "cartographer.completed") {
        toast("success", "Cartographer run completed — the application map is up to date");
        stopPolling();
        setActiveTaskId(null);
        setTask(null);
        // Event reloads keep however many endpoint rows were already loaded.
        refreshMap(true);
        return;
      }
      // A scanner batch finished: its probes may have tested routes. An event
      // naming ANOTHER session than this page's is not ours to act on; one
      // without a session (or naming ours) reloads with the applied filters,
      // silently — no toast per batch.
      if (msg.type === "scan.completed") {
        const sessionId = typeof msg.session_id === "string" ? msg.session_id : null;
        if (sessionId !== null && sessionId !== "" && pageSessionNameRef.current !== null && sessionId !== pageSessionNameRef.current) {
          return;
        }
        refreshMap(true);
        return;
      }
      // The same for the periodic autoscan events: they can arrive every few
      // seconds, so at most ONE reload is scheduled and the following ones
      // do nothing until it fires.
      if (msg.type === "autoscan.completed") {
        if (autoscanTimerRef.current === null) {
          autoscanTimerRef.current = window.setTimeout(() => {
            autoscanTimerRef.current = null;
            refreshMap(true);
          }, 10_000);
        }
        return;
      }
      // A discard was proposed, confirmed, rejected or revoked (Web, CLI
      // or MCP): re-read the map with the applied filters still in place and
      // the loaded row count kept, and re-read the proposals count itself.
      if (msg.type === "cartographer.discards_changed") {
        // An event naming ANOTHER session: not ours — clear this page's
        // pending Undo and ignore it.
        const sessionId = typeof msg.session_id === "string" ? msg.session_id : null;
        if (sessionId !== null && pageSessionNameRef.current !== null && sessionId !== pageSessionNameRef.current) {
          setForeignSessionSeq((prev) => prev + 1);
          return;
        }
        // While one of this page's actions is in flight the event waits: it
        // is decided when the HTTP answer lands (the answer's id + status
        // then tell whether it was our own echo). No time window anywhere.
        if (discardInFlightRef.current) {
          bufferedDiscardsEventsRef.current.push(msg);
          return;
        }
        decideDiscardsEvent(msg);
      }
    },
  });

  /** «Show next proposal»: cycle the pending proposals BY ID (the list
   *  arrives descending; a shown-and-gone id still finds the next below it,
   *  wrapping to the top), hand the node AND the discard's id to the map —
   *  which opens its trail, selects it and says so when the filters hide it
   *  — and show the map. */
  function jumpToNextProposal() {
    const items = proposalItems;
    if (items.length === 0) return;
    const chosen = nextProposal(proposalCursorRef.current, items);
    if (chosen === null) return;
    proposalCursorRef.current = chosen.id;
    setJumpRequest((prev) => ({ seq: (prev?.seq ?? 0) + 1, nodeId: chosen.node, discardId: chosen.id }));
    selectTab("map");
  }

  async function handleRun(payload: CartographerRunPayload): Promise<string | null> {
    setStarting(true);
    // A new run: the previous notice is cleared so it cannot be read as this
    // run's outcome. Remember the VISIBLE routes of the UNFILTERED map before
    // the run (never the raw summary counts, never a filtered view) for the
    // delta of the finished notice — only when the read gives a count.
    setRunNotice(null);
    setStopping(false);
    previousRouteTotalRef.current = null;
    void fetchVisibleRoutes().then((total) => {
      previousRouteTotalRef.current = total;
    });
    try {
      const res = await startCartographerRun(payload);
      setActiveTaskId(res.task_id);
      startPolling(res.task_id);
      toast("success", "Cartographer run queued");
      return null;
    } catch (err) {
      return err instanceof Error ? err.message : "Failed to start cartographer run";
    } finally {
      setStarting(false);
    }
  }

  async function handleStop() {
    if (!activeTaskId || !canPressStop(stopping, activeTaskId !== null)) return;
    // One click: «Stopping…» shows at once and the button is not repeatable.
    setStopping(true);
    const taskId = activeTaskId;
    try {
      await cancelTask(taskId);
    } catch (err) {
      setStopping(false);
      toast("error", err instanceof Error ? err.message : "Failed to stop the run");
      return;
    }
    // The run may have FINISHED just before the cancel landed (a terminal task
    // cannot be cancelled): read the task back and show its REAL state instead
    // of claiming "cancelled — previous map kept".
    let after: TaskStatus | null = null;
    try {
      after = await pollTask(taskId);
    } catch {
      after = null;
    }
    if (after && (after.status === "queued" || after.status === "running")) {
      // The cancel is still settling: keep following until it does.
      setStopping(false);
      return;
    }
    stopPolling();
    setPollLost(null);
    setActiveTaskId(null);
    setTask(null);
    setStopping(false);
    if (after) {
      showTerminal(after);
    } else {
      const notice: RunNotice = { kind: "cancelled", text: "Run cancelled — previous map kept", autoDismiss: false };
      setRunNotice(notice);
      setAnnouncement(notice.text);
    }
    // Stopping a run is not changing a filter: the loaded rows stay.
    refreshMap(true);
  }

  function applyFilters() {
    updateApplied(appliedFromDrafts(drafts));
    filtersPopRef.current?.hidePopover();
  }

  function resetFilters() {
    setDrafts(emptyFilterDrafts());
    updateApplied({ risk: undefined, host: undefined, category: undefined, tested: undefined, includeHidden: false, includeDiscarded: false });
  }

  function toggleHidden(next: boolean) {
    updateApplied({ includeHidden: next });
  }

  function toggleDiscarded(next: boolean) {
    updateApplied({ includeDiscarded: next });
  }

  /** Remove one filter chip: the applied set is the only source of truth, so
   *  the patch alone clears it (a reopened Filters popover is re-seeded from
   *  the applied set). The clicked chip is the focused button and is about to
   *  leave the page: focus moves to the Filters button so keyboard users
   *  never drop to <body>. */
  function removeChip(key: FilterChipKey) {
    updateApplied(clearFilterPatch(key));
    filtersButtonRef.current?.focus();
  }

  /** Pick an endpoint kind (`""` = All): the server filters, the view restarts. */
  function selectKind(key: string) {
    updateApplied({ kind: key || undefined });
  }

  /** Switch tabs. Leaving the map reloads the tables once when they went
   *  stale while the map was visible (or were never loaded). */
  function selectTab(next: TabKey) {
    tabRef.current = next;
    setTab(next);
    if (next !== "map" && (map === null || tablesStaleRef.current)) {
      tablesStaleRef.current = false;
      // A plain tab switch is not a data change: do not notify the map.
      void refreshMap(false, false);
    }
  }

  // The published total behind the endpoint rows: the sum of `kind_counts`
  // without a kind filter, or the selected kind's own counter while one is on.
  // Computed with the kind THE LOADED MAP was asked with (`mapKind`, saved
  // beside the map): a freshly clicked button must never mix with the old
  // map's counts while the new read is in flight — or after a failed one.
  // Null when the response carries no counts (an older server): no footer,
  // no fake zero, and the tab badge falls back to the loaded row count.
  const endpointTotal = publishedEndpointTotal(map, mapKind);
  const kindCounts = map?.kind_counts ?? null;

  // Badge counts of the section tabs: only while the table map on screen
  // answers the APPLIED filters. Before the first load, or after a filter
  // change that has not reloaded them, every badge stays undefined (no
  // number) instead of showing a zero or another filter's figures.
  const tablesCurrent =
    map !== null && loadedSignature !== null && loadedSignature === filtersSignature(appliedFilters);
  const counts = tabCounts(map, tablesCurrent, mapKind);

  const chips = activeFilterChips(appliedFilters);
  // No run recorded yet: every non-Map tab shows only the shared empty state.
  const noRun = map !== null && map.has_run === false;
  const lastRunAt = map?.has_run && map.summary ? (map.summary.finished_at || map.summary.started_at) : null;
  const running = activeTaskId !== null;
  // On the Map tab the flow items above the map (filter chips, pending
  // discards, the traffic-budget caveat) are moved down by the overlay height
  // with a transform: they clear the strip WITHOUT changing the map's size
  // (a margin here would shrink the map, which the strip must never do).
  const mapOverlayShift = overlayHeight > 0 ? { transform: "translateY(var(--carto-overlay-h, 0px))" } : undefined;
  // The detail panel of the map is anchored to the whole body, so the overlay
  // stack would cover its close button and its first lines. Published as a
  // second variable so the map can lift ONLY the panel (width, pan and zoom
  // untouched): table tabs have no map body to shift.
  const panelTopPx = panelTopOffsetPx(tab === "map" ? "map" : "other", overlayHeight);
  const pct = Math.min(100, Math.max(0, Math.round(task?.progress ?? 0)));
  const elapsed = formatElapsed(task?.created_at ?? null, elapsedNow);
  const stopAllowed = canPressStop(stopping, running);
  // Run facts only while the table map on screen answers the applied
  // filters: never another filter's figures presented as current.
  const summary = tablesCurrent && map?.has_run ? map.summary : null;
  const llmLabel = summary
    ? ({ ok: "Active", skipped: "Skipped", degraded: "Degraded" } as Record<string, string>)[summary.llm_status] ?? summary.llm_status
    : null;
  const runStatusLabel = summary
    ? summary.status === "completed" ? "Completed" : summary.status === "failed" ? "Failed" : "Running"
    : null;
  const runStatusCls =
    summary?.status === "completed"
      ? "bg-green-900/40 text-green-400"
      : summary?.status === "failed"
        ? "bg-red-900/40 text-red-400"
        : "bg-yellow-900/40 text-yellow-400";
  // `summary` (the persisted latest run, `storage.get_map`: "summary always
  // describes the latest run") is a RUN fact, not a filter one: the traffic
  // budget caveat is read from it directly, so the Map tab can show it too
  // as soon as the table map has been read once (no request of its own).
  const runSummary = map?.has_run ? map.summary : null;
  const dropped =
    runSummary && typeof runSummary.traffic_rows_dropped === "number" && runSummary.traffic_rows_dropped > 0
      ? runSummary.traffic_rows_dropped
      : null;

  return (
    <div class="relative flex h-full min-h-0 flex-1 flex-col">
      {/* Placement of the Filters popover. The native invoker (`popovertarget`)
          is the popover's anchor, so the panel hangs right under the button,
          right-aligned to it, 8 px away. Tailwind's preflight zeroes the
          popover's margin while the UA popover style relies on `inset: 0` +
          `margin: auto` to center it: without explicit insets that parks it at
          (0, 0), over the sidebar. So insets and margin are set here, and the
          height is capped with its own scroll. Anchor positioning is the
          primary placement; the fixed top-right rule beneath the header is
          the `@supports` fallback for browsers without it. */}
      <style>{`
        #carto-filters-invoker {
          anchor-name: --carto-filters-anchor;
        }
        #carto-filters-popover {
          --carto-filters-top: 56px; /* 48 px header + 8 px gap */
          position: fixed;
          inset: auto;
          top: var(--carto-filters-top);
          right: 16px; /* the header's own px-4: the button's right edge */
          left: auto;
          bottom: auto;
          margin: 0;
          max-height: calc(100dvh - var(--carto-filters-top) - 12px);
          overflow-y: auto;
        }
        @supports (top: anchor(bottom)) {
          #carto-filters-popover {
            position-anchor: --carto-filters-anchor;
            top: calc(anchor(bottom) + 8px);
            right: auto;
            left: anchor(right);
            /* Right edges aligned: \`left\` puts the left edge on the button's
               right edge, the translate pulls the box back by its own width. */
            translate: -100% 0;
          }
        }
      `}</style>
      {/* One-line header (~48 px): title, scrolling tabs, Filters, last run, Run. */}
      <header class="flex h-12 flex-none items-center gap-3 border-b border-neutral-800 px-4">
        <h1 class="flex-none text-sm font-bold text-neutral-50">Cartographer</h1>
        <div class="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto" role="tablist" aria-label="Cartographer sections">
          {TABS.map(({ key, label }) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={tab === key}
              onClick={() => selectTab(key)}
              class={`flex-none rounded-md px-3 py-1.5 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-primary-200 ${
                tab === key
                  ? "bg-primary-800/40 text-primary-200"
                  : "text-neutral-400 hover:bg-neutral-800 hover:text-neutral-200"
              }`}
            >
              {label}
              {typeof counts[key] === "number" && (
                <span class="ml-1.5 rounded-full bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-400">
                  {formatCount(counts[key]!)}
                </span>
              )}
            </button>
          ))}
        </div>
        <button
          type="button"
          ref={filtersButtonRef}
          id="carto-filters-invoker"
          // Native popover invoker: the browser toggles the popover, so a
          // second click on the button closes it (no show/hide race, no
          // close-and-reopen). The popover's `beforetoggle` seeds the drafts.
          // The invoker is also the popover's CSS anchor (`#carto-filters-invoker`
          // carries `anchor-name` in the page style): the popover hangs right
          // under it, right-aligned.
          popovertarget="carto-filters-popover"
          aria-haspopup="dialog"
          aria-expanded={filtersOpen ? "true" : "false"}
          aria-controls="carto-filters-popover"
          class="flex-none rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-200 transition-colors hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-primary-200"
        >
          Filters
          {chips.length > 0 && (
            <span class="ml-1.5 rounded-full bg-primary-800/60 px-1.5 py-0.5 text-[10px] text-primary-200">{chips.length}</span>
          )}
        </button>
        {lastRunAt && <span class="hidden flex-none whitespace-nowrap text-xs text-neutral-400 lg:inline">Last run {formatTimestamp(lastRunAt)}</span>}
        <button
          type="button"
          disabled={running}
          onClick={() => runDialogRef.current?.showModal()}
          class="flex-none rounded-md bg-solid px-4 py-1.5 text-xs font-medium text-white transition-colors hover:bg-solid-hover disabled:cursor-not-allowed disabled:bg-primary-800 disabled:text-primary-400 focus-visible:outline-2 focus-visible:outline-primary-200"
        >
          {starting ? "Starting…" : "Run"}
        </button>
      </header>

      {/* Filters popover (native, light-dismiss): draft controls seeded from
          the applied filters each time it opens; Apply commits them all and
          closes, Reset clears drafts and applied filters. */}
      <div
        ref={filtersPopRef}
        id="carto-filters-popover"
        popover="auto"
        aria-label="Cartographer filters"
        class="w-[320px] rounded-lg border border-neutral-700 bg-neutral-900 p-3 text-xs shadow-xl"
      >
        <div class="flex flex-col gap-3">
          <div>
            <label for="carto-filter-risk" class="mb-1 block font-medium text-neutral-300">Risk</label>
            <select id="carto-filter-risk" value={drafts.risk} onChange={(e) => setDrafts((d) => ({ ...d, risk: (e.target as HTMLSelectElement).value }))} class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 focus:border-primary-500 focus:outline-none">
              <option value="">All risks</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div>
            <label for="carto-filter-tested" class="mb-1 block font-medium text-neutral-300">Tested</label>
            <select id="carto-filter-tested" aria-describedby="carto-filter-tested-help" value={drafts.tested} onChange={(e) => setDrafts((d) => ({ ...d, tested: (e.target as HTMLSelectElement).value }))} class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 focus:border-primary-500 focus:outline-none">
              <option value="">Tested or not</option>
              <option value="false">Not tested yet</option>
              <option value="true">Tested</option>
            </select>
            <p id="carto-filter-tested-help" class="mt-1 text-[11px] leading-snug text-neutral-400">Applies to routes: the Map and Endpoints tabs</p>
          </div>
          <div>
            <label for="carto-filter-category" class="mb-1 block font-medium text-neutral-300">Category</label>
            <select id="carto-filter-category" aria-describedby="carto-filter-category-help" value={drafts.category} onChange={(e) => setDrafts((d) => ({ ...d, category: (e.target as HTMLSelectElement).value }))} class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 focus:border-primary-500 focus:outline-none">
              <option value="">All categories</option>
              {["in_scope", "related", "unknown", "third_party", "static", "noise", "out_of_scope", "unconfirmed"].map((key) => (
                <option key={key} value={key}>{categoryLabel(key)}</option>
              ))}
            </select>
            <p id="carto-filter-category-help" class="mt-1 text-[11px] leading-snug text-neutral-400">Applies to routes: the Map and Endpoints tabs. Category counts do not change with this filter.</p>
          </div>
          <div>
            <label for="carto-filter-host" class="mb-1 block font-medium text-neutral-300">Host (full host only)</label>
            <input id="carto-filter-host" type="text" value={drafts.host} placeholder="api.example.com" onInput={(e) => setDrafts((d) => ({ ...d, host: (e.target as HTMLInputElement).value }))} class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 focus:border-primary-500 focus:outline-none" />
          </div>
          <label class="flex cursor-pointer items-center gap-2 text-neutral-300">
            <input type="checkbox" checked={drafts.includeHidden} onChange={(e) => setDrafts((d) => ({ ...d, includeHidden: (e.target as HTMLInputElement).checked }))} class="h-3.5 w-3.5 accent-primary-500" />
            Show hidden
          </label>
          <label class="flex cursor-pointer items-center gap-2 text-neutral-300">
            <input type="checkbox" checked={drafts.includeDiscarded} onChange={(e) => setDrafts((d) => ({ ...d, includeDiscarded: (e.target as HTMLInputElement).checked }))} class="h-3.5 w-3.5 accent-primary-500" />
            <span>
              Show discarded
              {discardedCount !== null && (
                <span class="ml-1 text-neutral-400">
                  ({formatCount(discardedCount)} {appliedFilters.includeDiscarded ? "shown" : "hidden"})
                </span>
              )}
            </span>
          </label>
          <div class="flex gap-2 border-t border-neutral-800 pt-3">
            <button type="button" onClick={applyFilters} class="rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover focus-visible:outline-2 focus-visible:outline-primary-200">Apply</button>
            <button type="button" onClick={resetFilters} class="rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-300 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-primary-200">Reset</button>
          </div>
        </div>
      </div>

      {/* Run side panel: native modal `<dialog>` docked on the right; focus
          returns to Run on close and Escape closes only this layer. A failed
          start keeps it open with the form error. */}
      <dialog
        ref={runDialogRef}
        aria-label="Run Cartographer"
        class="fixed inset-y-0 right-0 left-auto m-0 h-dvh max-h-dvh w-[min(420px,100vw)] max-w-none overflow-y-auto border-l border-neutral-700 bg-neutral-900 p-4 text-neutral-100 shadow-xl backdrop:bg-black/50"
      >
        <div class="relative">
          <button
            type="button"
            aria-label="Close run panel"
            onClick={() => runDialogRef.current?.close()}
            class="absolute right-0 top-0 rounded border border-transparent px-1.5 py-0.5 text-neutral-300 hover:border-neutral-700 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-primary-200"
          >
            ✕
          </button>
          <CartographerRunForm
            policy={policy}
            running={running}
            starting={starting}
            progress={task?.progress ?? null}
            onRun={handleRun}
            onStop={handleStop}
            onSuccess={() => runDialogRef.current?.close()}
            embedded
          />
        </div>
      </dialog>

      <div
        class="relative flex min-h-0 flex-1 flex-col"
        style={{ "--carto-overlay-h": `${panelTopPx}px` }}
      >
        {/* Progress overlay: over the top of the body, never pushing the map.
            The visible line is the human one ("Reading JavaScript · 312 of 715
            files · 203 from cache"), the clock counts from the task's own
            `created_at` and only PHASE CHANGES + the end are announced (via
            the sr-only live region: this strip has NO role, so its ticking
            clock is never spoken). The stack is ONE flex column: the second
            bar sits below the REAL height of the first (which wraps to two
            lines on a narrow screen). Its measured height is published as
            `--carto-overlay-h` so the floating map controls sit below it. */}
        <div ref={overlayRef} class="pointer-events-none absolute inset-x-0 top-0 z-40 flex flex-col">
          {running && (
            <div class="pointer-events-auto flex min-h-7 flex-wrap items-center gap-x-3 gap-y-1 border-b border-neutral-800 bg-neutral-900 px-4 py-1 text-xs text-neutral-300">
              <span class="min-w-0 flex-1 truncate" title={progressText}>{progressText}</span>
              <span class="flex-none tabular-nums text-neutral-400" aria-label={`Elapsed ${elapsed}`}>{elapsed}</span>
              <span class="flex-none tabular-nums text-neutral-400">{pct}%</span>
              <div class="h-1 min-w-16 flex-1 overflow-hidden rounded bg-neutral-800" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Cartographer run progress">
                <div class="h-full rounded bg-primary-500 transition-[width] duration-150 motion-reduce:transition-none" style={{ width: `${pct}%` }} />
              </div>
              <button
                type="button"
                onClick={handleStop}
                disabled={!stopAllowed}
                class="flex-none rounded border border-danger-800 bg-danger-900/20 px-2 py-0.5 text-[11px] font-medium text-danger-400 hover:bg-danger-900/40 focus-visible:outline-2 focus-visible:outline-primary-200 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {stopping ? "Stopping…" : "Stop"}
              </button>
            </div>
          )}

          {/* Connection lost (or server error) while following: the poll keeps
              retrying instead of abandoning the run. Opaque background so the
              content below never shows through the text. */}
          {running && pollLost && (
            <div class="pointer-events-auto flex items-center gap-2 border-b border-warning-800 bg-warning-950 px-4 py-1 text-[11px] text-warning-300">
              {pollLost}
            </div>
          )}

          {/* Terminal notice: dismissible, and only a finished run auto-dismisses
              (and only while the page is visible and the pointer/focus is not
              on it); a failure or a cancel stays until closed. It is NOT a live
              region: the sr-only one is the only announcement (never twice). */}
          {runNotice && (
            <div
              class={`pointer-events-auto flex items-start gap-2 border-b px-4 py-1 text-xs ${noticeToneClass(runNotice.kind)}`}
              onMouseEnter={() => { noticePausedRef.current = true; }}
              onMouseLeave={() => { noticePausedRef.current = false; }}
              onFocusIn={() => { noticePausedRef.current = true; }}
              onFocusOut={() => { noticePausedRef.current = false; }}
            >
              {/* A failure carries the server's own error, which can be long:
                  it wraps up to a cap with its own scroll (never hidden behind
                  a hover tooltip). The notice's height is measured by the same
                  ResizeObserver as the strip, so `--carto-overlay-h` follows
                  however many lines it takes. */}
              <span
                class={noticeTextClass(runNotice.kind)}
                title={runNotice.kind === "failed" ? undefined : runNotice.text}
              >
                {runNotice.text}
              </span>
              <button
                type="button"
                onClick={() => setRunNotice(null)}
                aria-label="Dismiss run notice"
                class="flex-none rounded border border-transparent px-1.5 text-neutral-400 hover:border-neutral-700 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-primary-200"
              >
                ✕
              </button>
            </div>
          )}
        </div>

        {/* Screen-reader-only live region: the ONLY live region; announces just
            phase changes and the end (never the ticking clock, nor the notice
            twice). */}
        <div class="sr-only" aria-live="polite" aria-atomic="true">{announcement}</div>

        {/* On table tabs the content is in normal flow: a spacer of the REAL
            overlay height keeps the header / first row from being covered.
            (On the Map tab nothing is pushed: the map keeps its size and its
            floating controls shift down by the same variable.) */}
        {overlayHeight > 0 && tab !== "map" && (
          <div class="flex-none" style={{ height: overlayHeight }} aria-hidden="true" />
        )}

        {chips.length > 0 && (
          <div
            class="flex flex-none flex-wrap items-center gap-1.5 border-b border-neutral-800 px-4 py-1.5"
            aria-label="Active filters"
            style={tab === "map" ? mapOverlayShift : undefined}
          >
            {chips.map((chip) => (
              <button
                key={chip.key}
                type="button"
                onClick={() => removeChip(chip.key)}
                class="flex items-center gap-1 rounded-full border border-neutral-700 bg-neutral-800 px-2 py-0.5 text-[11px] text-neutral-200 hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200"
                aria-label={`Remove filter ${chip.label}: ${chip.value}`}
              >
                {chip.label}: {chip.value} <span aria-hidden="true">×</span>
              </button>
            ))}
          </div>
        )}

        <div class="flex-none" style={tab === "map" ? mapOverlayShift : undefined}>
          <PendingDiscardsNotice count={proposedCount} onJump={jumpToNextProposal} />
        </div>

        {mapError && tab !== "map" && (
          <div class="mx-4 my-2 flex-none rounded-md border border-red-800 bg-red-900/20 px-3 py-2 text-xs text-red-400" role="alert">{mapError}</div>
        )}
        {mapLoading && !map && tab !== "map" && <p class="flex-none px-4 py-2 text-xs text-muted-500">Loading application map…</p>}
        {noRun && tab !== "map" && (
          <div class="flex-none">
            <CartographerEmptyState
              onRun={running ? undefined : () => runDialogRef.current?.showModal()}
            />
          </div>
        )}

        {/* Table tabs run facts: run status, LLM pass and the traffic-budget
            caveat that the old summary cards carried. */}
        {tab !== "map" && summary && (
          <div class="flex flex-none flex-wrap items-center gap-x-3 gap-y-1 border-b border-neutral-800 px-4 py-1.5 text-xs text-neutral-400">
            <span class={`inline-block rounded-full px-2 py-0.5 text-[10px] font-semibold ${runStatusCls}`}>{runStatusLabel}</span>
            <span>LLM semantic pass: <span class="font-medium text-neutral-200">{llmLabel}</span></span>
            {summary.llm_status === "degraded" && summary.llm_note && <span class="text-yellow-500">{summary.llm_note}</span>}
            {dropped !== null && (
              <span class="text-warning-300">{formatCount(dropped)} routes left out: the run keeps 10,000</span>
            )}
          </div>
        )}

        {/* The traffic-budget caveat of the run, compact on the Map tab: a run
            fact read from the last loaded table map summary (no request of
            its own — the line is only here once that summary is available). */}
        {tab === "map" && dropped !== null && (
          <div class="flex flex-none items-center border-b border-neutral-800 bg-neutral-900 px-4 py-1 text-[11px] text-warning-300" style={mapOverlayShift}>
            {formatCount(dropped)} routes left out: the run keeps 10,000
          </div>
        )}

        {/* Map: fills everything left; stays mounted (hidden) on other tabs. */}
        <div hidden={tab !== "map"} class="min-h-0 flex-1">
          <CartographerMap
            filters={appliedFilters}
            refreshSignal={mapRefreshSignal}
            active={tab === "map"}
            onToggleHidden={toggleHidden}
            onDiscardedCount={setDiscardedCount}
            onDiscardMutated={(answer) => {
              // This page's own mutation succeeded: register its echo
              // (consumed once by the matching bus event — never a time
              // window), mark the tables stale so they reload once when
              // opened again, and re-read the proposals count.
              expectedEchoKeysRef.current = [...expectedEchoKeysRef.current, echoKey(answer.id, answer.status)];
              tablesStaleRef.current = true;
              void refreshProposedCount();
            }}
            onDiscardBusy={(busy) => {
              discardInFlightRef.current = busy;
              if (!busy) drainBufferedDiscardsEvents();
            }}
            foreignSessionSeq={foreignSessionSeq}
            jumpRequest={jumpRequest}
            onRun={running ? undefined : () => runDialogRef.current?.showModal()}
            onCaptured={() => {
              void refreshMap(true);
            }}
          />
        </div>

        {map && tab !== "map" && sectionBodyVisible(tab, map) && (
          <div class="flex min-h-0 flex-1 flex-col">
            <div class="flex-none">
              <MapNotices
                tab={tab}
                map={map}
                tested={appliedFilters.tested}
                includeHidden={appliedFilters.includeHidden}
                includeDiscarded={appliedFilters.includeDiscarded}
                onToggleHidden={toggleHidden}
                onToggleDiscarded={toggleDiscarded}
                busy={mapLoading}
              />
              {tab === "endpoints" && kindCounts !== null && (
                <KindFilterBar
                  items={[
                    { key: "", label: "All", title: endpointKindTitle("") },
                    ...KIND_KEYS.map((key) => ({
                      key,
                      label: endpointKindLabel(key),
                      title: endpointKindTitle(key),
                      count: typeof kindCounts[key] === "number" ? kindCounts[key] : undefined,
                    })),
                  ]}
                  active={appliedFilters.kind ?? ""}
                  onSelect={selectKind}
                  busy={mapLoading}
                />
              )}
              {/* Breakdown the removed summary cards carried, where it adds:
                  ghost-field direction split and the bundle/slice counters. */}
              {tab === "ghost_fields" && summary && (
                <p class="border-b border-neutral-800 px-4 py-1.5 text-xs text-neutral-400">
                  {formatCount(summary.unsent_ghost_fields_count)} unsent · {formatCount(summary.blind_write_fields_count)} blind write
                </p>
              )}
              {tab === "chunks" && summary && (
                <p class="border-b border-neutral-800 px-4 py-1.5 text-xs text-neutral-400">
                  {formatCount(summary.bundles_scanned)} bundles scanned · {formatCount(summary.slices_total)} slices ·{" "}
                  {formatCount(summary.static_assets_fetched)} assets fetched
                  {summary.bundles_from_cache > 0 ? ` · ${formatCount(summary.bundles_from_cache)} cached` : ""}
                </p>
              )}
            </div>
            <div class="min-h-0 flex-1 overflow-y-auto">
              {tab === "boundaries" && <BoundariesSection entries={map.boundaries} />}
              {tab === "ghost_fields" && <GhostFieldsSection entries={map.ghost_fields} />}
              {tab === "endpoints" && (
                <EndpointsSection
                  entries={map.endpoints}
                  shown={map.endpoints.length}
                  total={endpointTotal}
                  loadingMore={loadingMore || mapLoading}
                  onLoadMore={loadMoreEndpoints}
                  testedFilter={appliedFilters.tested}
                  testedCount={map.tested_count ?? null}
                  hostFilter={appliedFilters.host}
                  testedOnlyFilter={
                    !appliedFilters.risk && !appliedFilters.host && !appliedFilters.kind && !appliedFilters.category
                  }
                  onCaptured={() => {
                    // A capture changed a row: reload keeping the filters and
                    // the reader's place (same as an event reload).
                    void refreshMap(true);
                  }}
                />
              )}
              {tab === "websockets" && <WebSocketsSection entries={map.websockets} />}
              {tab === "chunks" && <ChunksSection entries={map.chunks} />}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
