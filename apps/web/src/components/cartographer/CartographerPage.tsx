import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { getCartographerDiscards, getCartographerMap, startCartographerRun } from "@/api/cartographer/calls";
import type { CartographerMapResponse, EndpointEntry } from "@/api/cartographer/types";
import { cancelTask, listTasks, pollTask } from "@/api/task/calls";
import type { TaskStatus } from "@/api/task/types";
import { wsUrl } from "@/api/client";
import { useWebSocket } from "@/hooks/useWebSocket";
import { useCrawlPolicy } from "@/hooks/useCrawlPolicy";
import { CartographerRunForm } from "./CartographerRunForm";
import type { CartographerRunPayload } from "./CartographerRunForm";
import { CartographerSummaryCards } from "./CartographerSummaryCards";
import { CartographerEmptyState } from "./CartographerEmptyState";
import { BoundariesSection } from "./BoundariesSection";
import { GhostFieldsSection } from "./GhostFieldsSection";
import { EndpointsSection } from "./EndpointsSection";
import { WebSocketsSection } from "./WebSocketsSection";
import { ChunksSection } from "./ChunksSection";
import { KindFilterBar, MapFilterBar } from "./cartographerBits";
import type { KindFilterItem } from "./cartographerBits";
import { MapNotices, PendingDiscardsNotice } from "./cartographerDiscards";
import { toast } from "./cartographerActions";
import { endpointKindLabel, endpointKindTitle } from "./cartographerLabels";

type TabKey = "boundaries" | "ghost_fields" | "endpoints" | "websockets" | "chunks";

const TABS: { key: TabKey; label: string }[] = [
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

/**
 * The published total of the endpoint section: the sum of `kind_counts` (the
 * same request without `kind`, before pagination), or the selected kind's own
 * counter while a kind filter is on. `null` when the response carries no
 * counts (older server): the client never guesses a total from loaded rows.
 */
function publishedEndpointTotal(
  map: CartographerMapResponse | null,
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

export function CartographerPage() {
  const [map, setMap] = useState<CartographerMapResponse | null>(null);
  const [mapLoading, setMapLoading] = useState(true);
  const [mapError, setMapError] = useState("");
  const [activeTaskId, setActiveTaskId] = useState<string | null>(null);
  const [task, setTask] = useState<TaskStatus | null>(null);
  const [starting, setStarting] = useState(false);
  const [tab, setTab] = useState<TabKey>("boundaries");
  const [riskDraft, setRiskDraft] = useState("");
  const [hostDraft, setHostDraft] = useState("");
  const [filtersOn, setFiltersOn] = useState(false);
  const [showHidden, setShowHidden] = useState(false);
  const [showDiscarded, setShowDiscarded] = useState(false);
  // The APPLIED endpoint kind (`""` = All); the server does the filtering.
  const [kindFilter, setKindFilter] = useState("");
  // The kind the LOADED map was asked with: the published total is computed
  // with THIS, so a freshly clicked button never mixes with the old map's
  // counts while the new one is in flight (or after a failed request).
  const [mapKind, setMapKind] = useState("");
  const [loadingMore, setLoadingMore] = useState(false);
  // `counts.proposed` of `GET /cartographer/discards`; null = no line.
  const [proposedCount, setProposedCount] = useState<number | null>(null);
  // How many endpoint rows the view holds: an event reload keeps them, a
  // filter change goes back to the first page.
  const loadedRef = useRef(PAGE_SIZE);
  // What the endpoint list ON SCREEN is: the filters the loaded map was asked
  // with and how many rows it holds. «Load more» appends to THIS list — never
  // to the filters the bar is moving toward — so a failed filter request
  // leaves the button continuing the rows still visible instead of mixing a
  // different kind under the old ones. Saved on every successful map load;
  // the row count grows as pages are appended.
  const screenRef = useRef({
    applied: {
      risk: undefined as string | undefined,
      host: undefined as string | undefined,
      kind: undefined as string | undefined,
      includeHidden: false,
      includeDiscarded: false,
    },
    rows: PAGE_SIZE,
  });
  // The filters that are APPLIED (never what is still being typed in the bar)
  // plus the two switches and the kind. Every reload — run completion,
  // WebSocket event, filter or switch change — reads them from here, so a
  // background reload keeps them while the bar keeps showing them.
  const appliedRef = useRef({
    risk: undefined as string | undefined,
    host: undefined as string | undefined,
    kind: undefined as string | undefined,
    includeHidden: false,
    includeDiscarded: false,
  });
  // Sequence guard: ONLY `refreshMap` raises it. «Load more» reads it at
  // start and throws its answer away when it changed mid-flight, so a reload
  // (event, filter, switch, kind) always wins over a pending page append.
  const mapSeqRef = useRef(0);
  // Who owns the in-flight request right now: the sequence number of the
  // running reload or «Load more», `null` when nothing runs. A ref, because
  // the states arrive a render late: the guard must be synchronous.
  const busyRef = useRef<number | null>(null);
  const pollRef = useRef<number | null>(null);
  const policy = useCrawlPolicy();

  const loadProposedDiscards = useCallback(async (hasRun: boolean, mapRequestId: number) => {
    if (!hasRun) {
      setProposedCount(null);
      return;
    }
    try {
      const res = await getCartographerDiscards({ status: "proposed", limit: 1 });
      if (mapRequestId !== mapSeqRef.current) return;
      const proposed = res.counts?.proposed;
      setProposedCount(typeof proposed === "number" ? proposed : null);
    } catch {
      // A failed read hides the line only; the map renders unchanged.
      if (mapRequestId === mapSeqRef.current) setProposedCount(null);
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
      applied: {
        risk?: string;
        host?: string;
        kind?: string;
        includeHidden: boolean;
        includeDiscarded: boolean;
      },
      targetRows: number,
    ): Promise<CartographerMapResponse | null> => {
      const wanted = Math.min(MAX_PAGE_LIMIT, Math.max(targetRows, 1));
      const base = await getCartographerMap({
        section: "all",
        risk: applied.risk,
        host: applied.host,
        kind: applied.kind,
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
    async (preserveLoaded = false) => {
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
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, []);

  const startPolling = useCallback(
    (taskId: string) => {
      stopPolling();
      pollRef.current = window.setInterval(async () => {
        try {
          const status = await pollTask(taskId);
          setTask(status);
          if (status.status === "queued" || status.status === "running") return;
          stopPolling();
          setActiveTaskId(null);
          setTask(null);
          // An event reload keeps however many endpoint rows were loaded.
          refreshMap(true);
        } catch {
          stopPolling();
          setActiveTaskId(null);
          setTask(null);
        }
      }, 2000);
    },
    [refreshMap, stopPolling],
  );

  // Mount: map + any already-queued/running run of this session, in parallel.
  useEffect(() => {
    refreshMap();
    listTasks({ type: "cartographer", detail: true })
      .then((res) => {
        const active = res.tasks.find((t) => t.status === "queued" || t.status === "running");
        if (active) {
          setActiveTaskId(active.id);
          startPolling(active.id);
        }
      })
      .catch(() => {});
    return stopPolling;
  }, [refreshMap, startPolling, stopPolling]);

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
      // A discard was proposed, confirmed, rejected or revoked (Web, CLI
      // or MCP): re-read the map with the applied filters still in place and
      // the loaded row count kept.
      if (msg.type === "cartographer.discards_changed") refreshMap(true);
    },
  });

  async function handleRun(payload: CartographerRunPayload): Promise<string | null> {
    setStarting(true);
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
    if (!activeTaskId) return;
    try {
      await cancelTask(activeTaskId);
      toast("info", "Cartographer run stopped");
      stopPolling();
      setActiveTaskId(null);
      setTask(null);
      // Stopping a run is not changing a filter: the loaded rows stay.
      refreshMap(true);
    } catch (err) {
      toast("error", err instanceof Error ? err.message : "Failed to stop the run");
    }
  }

  function applyFilters() {
    const risk = riskDraft.trim() || undefined;
    const host = hostDraft.trim() || undefined;
    appliedRef.current = { ...appliedRef.current, risk, host };
    setFiltersOn(Boolean(risk || host));
    refreshMap();
  }

  function resetFilters() {
    setRiskDraft("");
    setHostDraft("");
    setFiltersOn(false);
    appliedRef.current = { ...appliedRef.current, risk: undefined, host: undefined };
    refreshMap();
  }

  function toggleHidden(next: boolean) {
    setShowHidden(next);
    appliedRef.current = { ...appliedRef.current, includeHidden: next };
    refreshMap();
  }

  function toggleDiscarded(next: boolean) {
    setShowDiscarded(next);
    appliedRef.current = { ...appliedRef.current, includeDiscarded: next };
    refreshMap();
  }

  /** Pick an endpoint kind (`""` = All): the server filters, the view restarts. */
  function selectKind(key: string) {
    setKindFilter(key);
    appliedRef.current = { ...appliedRef.current, kind: key || undefined };
    refreshMap();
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

  const counts: Record<TabKey, number> = {
    boundaries: map?.boundaries.length ?? 0,
    ghost_fields: map?.ghost_fields.length ?? 0,
    endpoints: endpointTotal ?? map?.endpoints.length ?? 0,
    websockets: map?.websockets.length ?? 0,
    chunks: map?.chunks.length ?? 0,
  };

  return (
    <div class="space-y-6">
      <div>
        <h1 class="text-xl font-bold text-neutral-50">Cartographer</h1>
        <p class="mt-0.5 text-sm text-neutral-400">
          Map the JavaScript your target ships: shadow endpoints, ghost fields, lazy chunks and dangerous runtime
          boundaries
        </p>
      </div>

      {map?.has_run && <PendingDiscardsNotice count={proposedCount} />}

      <CartographerRunForm
        policy={policy}
        running={activeTaskId !== null}
        starting={starting}
        progress={task?.progress ?? null}
        onRun={handleRun}
        onStop={handleStop}
      />

      {mapError && (
        <div class="rounded-md border border-red-800 bg-red-900/20 px-3 py-2 text-xs text-red-400" role="alert">
          {mapError}
        </div>
      )}

      {mapLoading && !map && <p class="text-xs text-neutral-500">Loading application map…</p>}

      {map && !map.has_run && <CartographerEmptyState />}

      {map && map.has_run && map.summary && (
        <>
          <CartographerSummaryCards summary={map.summary} />

          <div class="rounded-lg border border-neutral-700 bg-neutral-900">
            <MapFilterBar
              tabs={TABS.map(({ key, label }) => ({ key, label, count: counts[key] }))}
              active={tab}
              onSelect={setTab}
              risk={riskDraft}
              host={hostDraft}
              onRiskChange={setRiskDraft}
              onHostChange={setHostDraft}
              onApply={applyFilters}
              onReset={resetFilters}
              resetDisabled={!filtersOn && !riskDraft && !hostDraft}
            />
            <MapNotices
              tab={tab}
              map={map}
              includeHidden={showHidden}
              includeDiscarded={showDiscarded}
              onToggleHidden={toggleHidden}
              onToggleDiscarded={toggleDiscarded}
              busy={mapLoading}
            />
            {/* The kind filter rides on the server's published counts: an older
                server without `kind_counts` shows no bar (it would 400 too). */}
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
                active={kindFilter}
                onSelect={selectKind}
                busy={mapLoading}
              />
            )}
            <div class="p-1">
              {tab === "boundaries" && <BoundariesSection entries={map.boundaries} />}
              {tab === "ghost_fields" && <GhostFieldsSection entries={map.ghost_fields} />}
              {tab === "endpoints" && (
                <EndpointsSection
                  entries={map.endpoints}
                  shown={map.endpoints.length}
                  total={endpointTotal}
                  loadingMore={loadingMore || mapLoading}
                  onLoadMore={loadMoreEndpoints}
                />
              )}
              {tab === "websockets" && <WebSocketsSection entries={map.websockets} />}
              {tab === "chunks" && <ChunksSection entries={map.chunks} />}
            </div>
          </div>
        </>
      )}
    </div>
  );
}