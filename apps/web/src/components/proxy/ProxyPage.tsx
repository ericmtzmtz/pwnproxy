/** @jsxImportSource preact */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { AutoScanSwitch } from "./AutoScanSwitch";
import { FlowTable } from "./FlowTable";
import { FlowDetail } from "./FlowDetail";
import { ActionMenu, type MenuItem } from "./Menu";
import { ConfirmDialog } from "./ConfirmDialog";
import { API_HOST } from "@/core";
import { wsUrl } from "@/api/client";
import { useWebSocket } from "@/hooks/useWebSocket";
import { getFlow, listFlowPage } from "@/api/traffic/calls";
import { getProxyStatus, ProxyActionError, setAutoScan, startProxy, stopProxy } from "@/api/proxy/calls";
import { ApiRequestError } from "@/api/requestError";
import type { FlowSummary } from "@/api/traffic/types";
import type { Finding } from "@/api/findings/types";
import {
  applyStatus,
  autoScanFailed,
  autoScanRequested,
  autoScanSucceeded,
  autoScanView,
  initialProxyUiState,
  proxyView,
  startFailed,
  startRequested,
  startSucceeded,
  stopFailed,
  stopRequested,
  stopSucceeded,
} from "./proxyState";
import type { ProxyActionFailure, ProxyUiState } from "./proxyState";
import {
  EMPTY_FILTERS,
  applyFilterPatch,
  filtersEqual,
  flowMatchesFilters,
  flowQueryParams,
  hasActiveFilters,
  readProxyFilters,
  STATUS_CLASS_CHOICES,
  statusClassLabel,
  writeProxyFilters,
  type ProxyFilters,
  type StatusClass,
} from "./proxyFilters";
import {
  FLOW_PAGE_SIZE,
  appendOlder,
  bandCounts,
  catchUpAction,
  countFresh,
  createFlushQueue,
  endOfListLabel,
  fresherThanPage,
  liveArrival,
  mergeLiveMany,
  olderCursor,
  summarySegments,
} from "./flowFeed";
import { addFinding, findingsByFlowId } from "./flowFindings";
import { useFlowActions } from "./useFlowActions";

const METHODS = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/** An action failure as the pure proxy state understands it. */
function actionFailure(err: unknown, fallback: string): ProxyActionFailure {
  if (err instanceof ProxyActionError) return { status: err.status, message: err.message };
  if (err instanceof Error && err.message.length > 0) return { status: null, message: err.message };
  return { status: null, message: fallback };
}

/** Write the filters to the address bar without a reload.
 *  `replace` keeps typing in the search box from adding one history entry per
 *  pause; a filter change or opening a flow is a real step (`push`).
 *  The router's history state (`index`, scroll…) is spread in, never
 *  replaced with `{}` — the ClientRouter depends on it to tell a Back into
 *  this entry from another page apart from an in-page move (the inline
 *  same-view guard in Base.astro swallows the in-page ones before the router
 *  sees them). */
function writeUrl(filters: ProxyFilters, flowId: number | null, mode: "push" | "replace") {
  const params = new URLSearchParams(writeProxyFilters(filters).replace(/^\?/, ""));
  if (flowId !== null) params.set("flow", String(flowId));
  const query = params.toString();
  const next = `${window.location.pathname}${query === "" ? "" : `?${query}`}`;
  if (next === `${window.location.pathname}${window.location.search}`) return;
  const state = { ...(window.history.state ?? {}) };
  if (mode === "replace") window.history.replaceState(state, "", next);
  else window.history.pushState(state, "", next);
}

function readFlowParam(): number | null {
  const raw = new URLSearchParams(window.location.search).get("flow");
  if (!raw || !/^\d+$/.test(raw)) return null;
  return Number(raw);
}

export function ProxyPage() {
  const [flows, setFlows] = useState<FlowSummary[]>([]);
  // Start empty so the first client render matches the static HTML; the URL is
  // read right after mount (hydrate: Preact does not diff props on the initial
  // pass, so starting from the URL would leave the chips stale until a change).
  const [filters, setFilters] = useState<ProxyFilters>(EMPTY_FILTERS);
  const [searchText, setSearchText] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [focusedId, setFocusedId] = useState<number | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [proxyUi, setProxyUi] = useState<ProxyUiState>(initialProxyUiState);
  const view = proxyView(proxyUi);
  const [loadingHead, setLoadingHead] = useState(true);
  const [headError, setHeadError] = useState<string | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [noMoreOlder, setNoMoreOlder] = useState(false);
  const [pendingNew, setPendingNew] = useState({ count: 0 });
  const [menu, setMenu] = useState<{ flow: FlowSummary; x: number; y: number } | null>(null);
  const [confirm, setConfirm] = useState<{ kind: "outscope" | "delete"; flow: FlowSummary } | null>(null);
  const [busyRow, setBusyRow] = useState<number | null>(null);

  const pollTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const statusSeqRef = useRef(0);
  const atTopRef = useRef(true);
  const flowsRef = useRef<FlowSummary[]>([]);
  const filtersRef = useRef(filters);
  const headSeqRef = useRef(0);
  const olderSeqRef = useRef(0);
  const pendingNewRef = useRef(0);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const selectedIdRef = useRef<number | null>(null);
  const searchTextRef = useRef(searchText);
  /** A catch-up is in flight: a new tick is skipped instead of overlapping. */
  const catchUpBusyRef = useRef(false);

  flowsRef.current = flows;
  filtersRef.current = filters;
  selectedIdRef.current = selectedId;
  searchTextRef.current = searchText;

  const active = hasActiveFilters(filters);
  const counts = useMemo(() => bandCounts(flows), [flows]);
  const segments = useMemo(() => summarySegments(counts), [counts]);
  const findingsMap = useMemo(() => findingsByFlowId(flows, findings), [flows, findings]);

  const refreshStatus = useCallback(async () => {
    const seq = ++statusSeqRef.current;
    try {
      const status = await getProxyStatus();
      setProxyUi((prev) => applyStatus(prev, status, seq));
    } catch {
      // Silent: keep the last known state.
    }
  }, []);

  /** Load the newest page for the given filters. A slow older answer is
   *  dropped by the sequence guard so it never overwrites a newer one.
   *  Live flows that arrived while the request was in flight are merged on
   *  top of the page instead of being lost when the list is replaced. */
  const loadHead = useCallback(async (nextFilters: ProxyFilters) => {
    const seq = ++headSeqRef.current;
    setLoadingHead(true);
    setHeadError(null);
    try {
      const page = await listFlowPage({ limit: FLOW_PAGE_SIZE, ...flowQueryParams(nextFilters) });
      if (seq !== headSeqRef.current) return;
      // Live flows newer than the page's newest row that also pass the
      // filters survived in `flows` while the request was in flight.
      const live = flowsRef.current.filter((f) => flowMatchesFilters(f, nextFilters));
      setFlows(fresherThanPage(page, live));
      setNoMoreOlder(page.length < FLOW_PAGE_SIZE);
      // Tab stop only: `focusedId` decides which row is the Tab stop; the
      // DOM focus is never moved from here (it may be in the search box).
      setFocusedId(page.length > 0 ? page[0]!.id : null);
      // The filter set changed: the old "N new" notice is no longer about
      // this view.
      pendingNewRef.current = 0;
      setPendingNew({ count: 0 });
    } catch (err) {
      if (seq !== headSeqRef.current) return;
      setHeadError(err instanceof Error ? err.message : "Failed to load flows");
    } finally {
      if (seq === headSeqRef.current) setLoadingHead(false);
    }
  }, []);

  const loadOlder = useCallback(async () => {
    if (loadingOlder) return;
    const cursor = olderCursor(flowsRef.current);
    if (cursor === undefined) return;
    // Stamp the request with the head sequence it belongs to: if the filters
    // (and with them the head) change while this request is in flight, the
    // older page belongs to the previous filter set and must be dropped.
    const seq = olderSeqRef.current;
    setLoadingOlder(true);
    try {
      const older = await listFlowPage({
        limit: FLOW_PAGE_SIZE,
        before_id: cursor,
        ...flowQueryParams(filtersRef.current),
      });
      if (seq !== olderSeqRef.current) return;
      setFlows((prev) => appendOlder(prev, older));
      if (older.length < FLOW_PAGE_SIZE) setNoMoreOlder(true);
    } catch (err) {
      if (seq !== olderSeqRef.current) return;
      toast("error", err instanceof Error ? err.message : "Failed to load older flows");
    } finally {
      if (seq === olderSeqRef.current) setLoadingOlder(false);
    }
  }, [loadingOlder]);

  /** Put a batch of live flows in the list and update the "N new" notice.
   *  Pure state updates only: the notice is computed here, never inside a
   *  `setFlows` updater (updaters must stay pure). */
  const ingestLive = useCallback((incoming: FlowSummary[]) => {
    if (incoming.length === 0) return;
    const existing = new Set(flowsRef.current.map((f) => f.id));
    const freshCount = countFresh(existing, incoming);
    setFlows((prev) => mergeLiveMany(prev, incoming));
    const arrival = liveArrival(atTopRef.current, { count: pendingNewRef.current }, freshCount);
    pendingNewRef.current = arrival.pending.count;
    setPendingNew(arrival.pending);
  }, []);

  /** A burst of live flows is queued and flushed every 100 ms: fifty rows in
   *  one second cost about ten state updates instead of fifty (each one
   *  re-renders the table). A 100 ms timer, not requestAnimationFrame: rAF
   *  is paused completely in a hidden tab, so a burst would sit in the queue
   *  until the tab became visible; a timer keeps running. Nothing is dropped:
   *  the flush empties the whole queue. */
  const liveQueueRef = useRef<ReturnType<typeof createFlushQueue<FlowSummary>> | null>(null);
  if (liveQueueRef.current === null) {
    liveQueueRef.current = createFlushQueue<FlowSummary>({
      schedule: (callback) => window.setTimeout(callback, 100),
      cancel: (handle) => window.clearTimeout(handle),
      onFlush: (items) => {
        const from = filtersRef.current;
        // Filters may have changed while the burst was queued: each row is
        // tested against the filters in force at flush time.
        const kept = items.filter((f) => flowMatchesFilters(f, from));
        ingestLive(kept);
      },
    });
  }
  const queueLive = useCallback((flow: FlowSummary) => {
    liveQueueRef.current?.push(flow);
  }, []);

  /**
   * One catch-up pass: ask for the first page with the active filters and
   * merge it; while it is full and does not meet any loaded row, keep asking
   * below it (`before_id`), at most MAX_CATCH_UP_PAGES pages. If the pages
   * still do not meet the loaded list, reload the head instead of leaving a
   * silent hole. Used by the polling fallback and once on every socket
   * connection (including the first): `since_id` has no page limit on the
   * server, so a cursor taken from a filtered view could download the whole
   * session.
   *
   * A pass already in flight is not overlapped (the caller's tick is
   * skipped); an answer whose filters are no longer the active ones is
   * dropped.
   */
  const catchUp = useCallback(async () => {
    if (catchUpBusyRef.current) return;
    catchUpBusyRef.current = true;
    const snapshot = filtersRef.current;
    const stale = () => !filtersEqual(filtersRef.current, snapshot);
    try {
      let beforeId: number | undefined;
      let collected: FlowSummary[] = [];
      for (let pages = 1; ; pages += 1) {
        const page = await listFlowPage({
          limit: FLOW_PAGE_SIZE,
          ...(beforeId !== undefined ? { before_id: beforeId } : {}),
          ...flowQueryParams(snapshot),
        });
        if (stale()) return;
        collected = mergeLiveMany(collected, page);
        const loadedIds = new Set(flowsRef.current.map((f) => f.id));
        const action = catchUpAction(loadedIds, page, pages, FLOW_PAGE_SIZE);
        if (action.kind === "done") {
          ingestLive(collected);
          return;
        }
        if (action.kind === "reload") {
          void loadHead(snapshot);
          return;
        }
        beforeId = action.beforeId;
      }
    } catch {
      // Silent: the next tick (or the next connection) tries again.
    } finally {
      catchUpBusyRef.current = false;
    }
  }, [ingestLive, loadHead]);

  const startPolling = useCallback(() => {
    if (pollTimerRef.current) return;
    pollTimerRef.current = setInterval(() => void catchUp(), 3000);
  }, [catchUp]);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current) {
      clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const findingToastRef = useRef(new Map<string, number>());
  /** Findings arrive in bursts too (a scan finishing emits many at once):
   *  the same 100 ms flush queue (a timer, not rAF: rAF is paused in a hidden
   *  tab) keeps a burst from re-rendering the page on every single finding. */
  const findingQueueRef = useRef<ReturnType<typeof createFlushQueue<Finding>> | null>(null);
  if (findingQueueRef.current === null) {
    findingQueueRef.current = createFlushQueue<Finding>({
      schedule: (callback) => window.setTimeout(callback, 100),
      cancel: (handle) => window.clearTimeout(handle),
      onFlush: (items) => {
        setFindings((prev) => items.reduce((list, item) => addFinding(list, item), prev));
      },
    });
  }
  const onWsMessage = useCallback(
    (msg: { type: string; [key: string]: unknown }) => {
      if (msg.type === "flow") {
        // The socket row is only a summary (id, method, url, status_code):
        // the FlowSummary type documents that there are no headers or body.
        const f = msg as unknown as FlowSummary;
        if (!flowMatchesFilters(f, filtersRef.current)) return;
        queueLive(f);
      } else if (msg.type === "finding") {
        const finding = msg as unknown as Finding;
        findingQueueRef.current?.push(finding);
        const scanner = finding.scanner ?? "scanner";
        const now = Date.now();
        const last = findingToastRef.current.get(scanner) ?? 0;
        if (now - last <= 1200) return;
        findingToastRef.current.set(scanner, now);
        const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warning", low: "info" };
        window.dispatchEvent(
          new CustomEvent("pwnproxy-toast", {
            detail: {
              title: `${scanner} — ${finding.severity ?? ""}`,
              message: finding.url ?? "",
              severity: sevMap[finding.severity ?? ""] ?? "info",
            },
          }),
        );
      }
    },
    [queueLive],
  );

  const { connected } = useWebSocket({ url: wsUrl("/ws/events"), onMessage: onWsMessage });

  // Read the filters (and the open flow) from the URL on mount, before the
  // first fetch: the page may arrive as /proxy/?status_class=4&flow=12, and
  // the fetch must already use those filters.
  const [ready, setReady] = useState(false);
  useEffect(() => {
    const next = readProxyFilters(window.location.search);
    setFilters(next);
    setSearchText(next.q);
    setSelectedId(readFlowParam());
    setReady(true);
  }, []);

  // First load + reload whenever the filters change — but only once the URL
  // has been read, so the very first request already carries the filters.
  useEffect(() => {
    if (!ready) return;
    // A filter change invalidates any in-flight "load older".
    olderSeqRef.current += 1;
    setLoadingOlder(false);
    void loadHead(filters);
  }, [ready, filters, loadHead]);

  // Live socket down → fall back to polling; socket up → stop it and catch
  // up once (every connection, the first included): what landed between the
  // head answer and the socket being up (a slow handshake, a failed first
  // attempt, a reconnect seconds later) would otherwise never appear. With
  // `include_bodies=false` a catch-up page is a few tens of KB.
  useEffect(() => {
    if (!ready) return;
    if (connected) {
      stopPolling();
      void catchUp();
    } else {
      startPolling();
    }
  }, [connected, ready, startPolling, stopPolling, catchUp]);

  // Leaving the page: stop the poller and the status timer, and drop any
  // queued live burst so a flush can never update an unmounted page.
  useEffect(
    () => () => {
      stopPolling();
      liveQueueRef.current?.dispose();
      findingQueueRef.current?.dispose();
    },
    [stopPolling],
  );

  useEffect(() => {
    const t = setInterval(() => void refreshStatus(), 5000);
    return () => clearInterval(t);
  }, [refreshStatus]);

  // Reload / back / forward inside the same section: re-read the URL. When
  // the filters are the same as the current ones (opening a flow and going
  // back, for example) the SAME object is kept so the list is not reloaded
  // and the older pages and the scroll position survive.
  //
  // A traversal that stays in this view is caught by the inline guard in
  // Base.astro before the ClientRouter sees it; that guard stops propagation
  // (so the router cannot swap the page) and re-announces the move as
  // `pwnproxy:sameview-popstate`. A traversal the guard lets through reaches
  // the router and remounts the island, so plain `popstate` is not needed.
  useEffect(() => {
    const onPop = () => {
      const next = readProxyFilters(window.location.search);
      setFilters((prev) => (filtersEqual(prev, next) ? prev : next));
      setSearchText(next.q);
      setSelectedId(readFlowParam());
    };
    window.addEventListener("pwnproxy:sameview-popstate", onPop);
    return () => window.removeEventListener("pwnproxy:sameview-popstate", onPop);
  }, []);

  // Search box: debounce into the URL and the filters. Typing replaces the
  // current history entry instead of pushing one per pause (Atrás would
  // otherwise walk through every keystroke). The updater is pure: the URL
  // and the search box are written outside `setFilters`.
  useEffect(() => {
    const trimmed = searchText.trim();
    if (trimmed === filters.q) return;
    const timer = setTimeout(() => {
      const next = { ...filtersRef.current, q: trimmed };
      setFilters(next);
      writeUrl(next, selectedIdRef.current, "replace");
    }, 250);
    return () => clearTimeout(timer);
  }, [searchText, filters.q]);

  // "/" focuses the search unless the person is already typing somewhere.
  // Works with the detail panel open too: Escape is what closes that.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target?.isContentEditable) return;
      event.preventDefault();
      searchInputRef.current?.focus();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Filter changes happen in the event handler, not inside a state updater:
  // the patch folds in search text still waiting for its debounce, so
  // clicking a filter never throws away what the person typed.
  const updateFilters = (patch: Partial<ProxyFilters>) => {
    const next = applyFilterPatch(filtersRef.current, patch, searchTextRef.current);
    if (patch.q === undefined) setSearchText(next.q);
    setFilters(next);
    writeUrl(next, selectedIdRef.current, "push");
  };

  const clearFilters = () => {
    setSearchText("");
    updateFilters({ q: "", method: "", statusClass: null, status: null, host: "" });
  };

  const openDetail = (flow: FlowSummary) => {
    setSelectedId(flow.id);
    writeUrl(filtersRef.current, flow.id, "push");
  };

  const closeDetail = useCallback(() => {
    const id = selectedIdRef.current;
    setSelectedId(null);
    writeUrl(filtersRef.current, null, "push");
    if (id !== null) {
      // Return focus to the row that opened the panel.
      requestAnimationFrame(() => {
        const row = document.querySelector<HTMLElement>(`tr[data-flow-id="${id}"]`);
        row?.focus();
      });
    }
  }, []);

  // Escape closes the detail and returns focus to the row that opened it.
  useEffect(() => {
    if (selectedId === null) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      if (menu || confirm) return;
      event.preventDefault();
      closeDetail();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selectedId, menu, confirm, closeDetail]);

  /** After a delete, put focus on the row that took the deleted one's place
   *  (the next one in the list, or the last when it was the last row). */
  const focusRowAfterDelete = (deletedId: number) => {
    requestAnimationFrame(() => {
      const rows = [...document.querySelectorAll<HTMLElement>("tr[data-flow-id]")];
      if (rows.length === 0) return;
      const next = rows.find((r) => Number(r.dataset.flowId) < deletedId) ?? rows[rows.length - 1]!;
      next.focus();
    });
  };

  const onDeleted = useCallback(
    (id: number) => {
      setFlows((prev) => prev.filter((f) => f.id !== id));
      if (selectedIdRef.current === id) closeDetail();
      focusRowAfterDelete(id);
    },
    [closeDetail],
  );

  // An outscoped flow stays in the list: it is still stored, and it would
  // reappear on reload if the row were dropped here.
  const onOutscoped = useCallback((_flow: { id: number }) => {}, []);

  const actions = useFlowActions({ onDeleted: (f) => onDeleted(f.id), onOutscoped }, setBusyRow, getFlow);

  const menuItems = (flow: FlowSummary): MenuItem[] => [
    { id: "repeater", label: "Send to Repeater", onSelect: () => void actions.sendToRepeater(flow) },
    { id: "intruder", label: "Send to Intruder", onSelect: () => void actions.sendToIntruder(flow) },
    { id: "scanner", label: "Send to Scanner", onSelect: () => void actions.sendToScanner(flow) },
    { id: "copy-url", label: "Copy URL", onSelect: () => void actions.copyUrl(flow) },
    { id: "copy-curl", label: "Copy as cURL (bash)", onSelect: () => void actions.copyCurl(flow) },
    { id: "outscope", label: "Outscope", onSelect: () => setConfirm({ kind: "outscope", flow }) },
    { id: "delete", label: "Delete", danger: true, onSelect: () => setConfirm({ kind: "delete", flow }) },
  ];

  // ---- Header actions -------------------------------------------------------

  const handleStart = async () => {
    setProxyUi((prev) => startRequested(prev));
    try {
      const status = await startProxy();
      const seq = ++statusSeqRef.current;
      setProxyUi((prev) => applyStatus(startSucceeded(prev), status, seq));
    } catch (err) {
      setProxyUi((prev) => startFailed(prev, actionFailure(err, "Failed to start proxy")));
    }
    await refreshStatus();
  };

  const handleStop = async () => {
    setProxyUi((prev) => stopRequested(prev));
    try {
      await stopProxy();
      setProxyUi((prev) => stopSucceeded(prev));
    } catch (err) {
      setProxyUi((prev) => stopFailed(prev, actionFailure(err, "Failed to stop proxy")));
    }
    await refreshStatus();
  };

  /** Turn the server's auto-scan on or off. Nothing is flipped optimistically:
   *  the answer carries the state the server kept, and it is numbered when it
   *  arrives so a status read issued before it cannot paint over it. */
  const handleAutoScan = async (next: boolean) => {
    setProxyUi((prev) => autoScanRequested(prev));
    try {
      const result = await setAutoScan(next);
      const seq = ++statusSeqRef.current;
      setProxyUi((prev) => autoScanSucceeded(prev, result, seq));
      void refreshStatus();
    } catch (err) {
      setProxyUi((prev) => autoScanFailed(prev, actionFailure(err, "Failed to change auto-scan")));
    }
  };

  const onAtTopChange = (atTop: boolean) => {
    atTopRef.current = atTop;
    if (atTop && pendingNewRef.current > 0) {
      pendingNewRef.current = 0;
      setPendingNew({ count: 0 });
    }
  };

  const scrollBoxRef = useRef<HTMLDivElement>(null);
  const showNew = () => {
    pendingNewRef.current = 0;
    setPendingNew({ count: 0 });
    scrollBoxRef.current?.scrollTo({ top: 0 });
  };

  const doConfirm = async () => {
    if (!confirm) return;
    const flow = confirm.flow;
    setConfirm(null);
    if (confirm.kind === "outscope") await actions.outscope(flow);
    else await actions.remove(flow);
  };

  return (
    <div class="flex h-[calc(100vh-7rem)] flex-col">
      <div class="mb-3 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 class="text-xl font-bold text-neutral-50">Proxy Traffic</h1>
          <p class="mt-0.5 flex items-center gap-1.5 text-xs text-neutral-400">
            <span class={`inline-flex h-2 w-2 rounded-full ${connected ? "bg-success-500" : "bg-warning-500"}`} />
            {connected ? "Live" : "Polling"} · API {API_HOST}
          </p>
        </div>
        <div class="flex flex-wrap items-center gap-4">
          <div class="flex items-center gap-2 text-sm">
            <span class={`inline-flex h-2.5 w-2.5 rounded-full ${view.phase === "running" ? "bg-success-500" : view.phase === "stopped" ? "bg-danger-500" : "bg-warning-500"}`} />
            <span class="text-neutral-200">
              Proxy {view.label}
              {view.address !== null && (view.phase === "running" || view.phase === "starting") && (
                <span class="text-muted-500"> on {view.address}</span>
              )}
            </span>
          </div>
          <AutoScanSwitch view={autoScanView(proxyUi)} onToggle={(next) => void handleAutoScan(next)} />
          <div class="flex items-center gap-4">
            {view.showStop && (
              <button
                onClick={() => void handleStop()}
                disabled={view.stopDisabled}
                class="cursor-pointer rounded-md border border-danger-700 bg-danger-900/30 px-3 py-1 text-xs font-medium text-danger-200 transition-colors hover:bg-danger-900/50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                Stop
              </button>
            )}
            {view.showStart && (
              <button
                onClick={() => void handleStart()}
                class="cursor-pointer rounded-md border border-success-700 bg-success-900/30 px-3 py-1 text-xs font-medium text-success-200 transition-colors hover:bg-success-900/50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
              >
                Start
              </button>
            )}
          </div>
        </div>
      </div>
      {view.message !== null && (
        <p role="alert" class="mb-2 text-sm text-danger-300">
          {view.message}
        </p>
      )}

      {/* Filters */}
      <div class="mb-2 flex flex-wrap items-center gap-2">
        <input
          ref={searchInputRef}
          type="search"
          value={searchText}
          id="proxy-flow-search"
          aria-label="Search flows by URL"
          placeholder="Search URL…  (press /)"
          onInput={(e) => setSearchText((e.target as HTMLInputElement).value)}
          class="w-72 rounded-md border border-neutral-800 bg-neutral-950 px-3 py-1.5 text-sm text-neutral-100 placeholder-muted-600 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-primary-400"
        />
        <label class="sr-only" for="proxy-method">Method</label>
        <select
          id="proxy-method"
          value={filters.method}
          onChange={(e) => updateFilters({ method: (e.target as HTMLSelectElement).value })}
          class="rounded-md border border-neutral-800 bg-neutral-950 px-2 py-1.5 text-xs text-neutral-200 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-primary-400"
        >
          {METHODS.map((m) => (
            <option key={m} value={m}>
              {m || "All methods"}
            </option>
          ))}
        </select>
        <div class="flex gap-1" role="group" aria-label="Status class">
          {STATUS_CLASS_CHOICES.map((value) => (
            <button
              key={value}
              type="button"
              aria-pressed={filters.statusClass === value}
              onClick={() => updateFilters({ statusClass: filters.statusClass === value ? null : (value as StatusClass), status: null })}
              class={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
                filters.statusClass === value
                  ? "bg-solid text-on-solid"
                  : "bg-neutral-800 text-neutral-300 hover:bg-neutral-700"
              }`}
            >
              {statusClassLabel(value)}
            </button>
          ))}
        </div>
        {active && (
          <button
            type="button"
            onClick={clearFilters}
            class="cursor-pointer rounded-md border border-neutral-700 px-2.5 py-1 text-xs font-medium text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
          >
            Clear
          </button>
        )}
        <span class="ml-auto text-xs text-muted-500" aria-label="Status classes among loaded flows">
          {segments.map((s) => `${s.count} ${s.label}`).join(" · ")}
        </span>
      </div>

      <div class="flex min-h-0 flex-1 gap-3">
        <div class="flex min-h-0 min-w-0 flex-1 flex-col">
          <FlowTable
            flows={flows}
            findingsMap={findingsMap}
            selectedId={selectedId}
            hasActiveFilters={active}
            loadingHead={loadingHead}
            headError={headError}
            loadingOlder={loadingOlder}
            noMoreOlder={noMoreOlder}
            endLabel={endOfListLabel(active)}
            pendingNew={pendingNew.count}
            onAtTopChange={onAtTopChange}
            onOpen={openDetail}
            onMenu={(flow, x, y) => setMenu({ flow, x, y })}
            onLoadOlder={() => void loadOlder()}
            onShowNew={showNew}
            onRetry={() => void loadHead(filters)}
            focusedId={focusedId}
            onFocusedIdChange={setFocusedId}
            scrollBoxRef={scrollBoxRef}
            detailOpen={selectedId !== null}
          />
        </div>
        {selectedId !== null && (
          <div class="flex w-[46%] min-w-[380px] max-w-[720px] flex-none flex-col">
            <FlowDetail
              flowId={selectedId}
              findings={findings}
              onClose={closeDetail}
              onDeleted={(flow) => onDeleted(flow.id)}
            />
          </div>
        )}
      </div>

      {menu && (
        <ActionMenu
          x={menu.x}
          y={menu.y}
          label={`Actions for flow ${menu.flow.id}`}
          items={menuItems(menu.flow)}
          onClose={() => setMenu(null)}
        />
      )}

      {confirm && (
        <ConfirmDialog
          title={`${confirm.kind === "outscope" ? "Outscope" : "Delete"} flow ${confirm.flow.id}?`}
          message={
            confirm.kind === "outscope"
              ? actions.outscopeMessageFor(confirm.flow)
              : "The flow and its comments are removed from this session. This cannot be undone."
          }
          confirmLabel={confirm.kind === "outscope" ? "Outscope" : "Delete"}
          danger={confirm.kind === "delete"}
          busy={busyRow === confirm.flow.id}
          onConfirm={() => void doConfirm()}
          onCancel={() => setConfirm(null)}
        />
      )}
    </div>
  );
}

function toast(severity: "success" | "error", message: string) {
  const title = severity === "success" ? "Done" : "Error";
  window.dispatchEvent(new CustomEvent("pwnproxy-toast", { detail: { title, message, severity } }));
}
