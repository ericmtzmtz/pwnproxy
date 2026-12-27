import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { getCartographerDiscards, getCartographerMap, startCartographerRun } from "@/api/cartographer/calls";
import type { CartographerMapResponse } from "@/api/cartographer/types";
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
import { MapFilterBar } from "./cartographerBits";
import { MapNotices, PendingDiscardsNotice } from "./cartographerDiscards";
import { toast } from "./cartographerActions";

type TabKey = "boundaries" | "ghost_fields" | "endpoints" | "websockets" | "chunks";

const TABS: { key: TabKey; label: string }[] = [
  { key: "boundaries", label: "Boundaries" },
  { key: "ghost_fields", label: "Ghost Fields" },
  { key: "endpoints", label: "Endpoints" },
  { key: "websockets", label: "WebSockets" },
  { key: "chunks", label: "Chunks" },
];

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
  // `counts.proposed` of `GET /cartographer/discards` (D19); null = no line.
  const [proposedCount, setProposedCount] = useState<number | null>(null);
  // The filters that are APPLIED (never what is still being typed in the bar)
  // plus the two switches. Every reload — run completion, WebSocket event,
  // filter or switch change — reads them from here, so a background reload
  // keeps them while the bar keeps showing them.
  const appliedRef = useRef({
    risk: undefined as string | undefined,
    host: undefined as string | undefined,
    includeHidden: false,
    includeDiscarded: false,
  });
  // Sequence guard: when two reloads overlap, only the last one requested may
  // write its answer (a slower, older response is dropped).
  const mapSeqRef = useRef(0);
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

  const refreshMap = useCallback(async () => {
    const requestId = ++mapSeqRef.current;
    const applied = appliedRef.current;
    setMapLoading(true);
    try {
      const result = await getCartographerMap({
        section: "all",
        risk: applied.risk,
        host: applied.host,
        includeHidden: applied.includeHidden,
        includeDiscarded: applied.includeDiscarded,
        limit: 200,
      });
      if (requestId !== mapSeqRef.current) return;
      setMap(result);
      setMapError("");
      void loadProposedDiscards(result.has_run, requestId);
    } catch (err) {
      if (requestId !== mapSeqRef.current) return;
      setMapError(err instanceof Error ? err.message : "Failed to load the application map");
    } finally {
      if (requestId === mapSeqRef.current) setMapLoading(false);
    }
  }, [loadProposedDiscards]);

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
          refreshMap();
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
        refreshMap();
        return;
      }
      // D19: a discard was proposed, confirmed, rejected or revoked (Web, CLI
      // or MCP); re-read the map with the applied filters still in place.
      if (msg.type === "cartographer.discards_changed") refreshMap();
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
      refreshMap();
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

  const counts: Record<TabKey, number> = {
    boundaries: map?.boundaries.length ?? 0,
    ghost_fields: map?.ghost_fields.length ?? 0,
    endpoints: map?.endpoints.length ?? 0,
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
            <div class="p-1">
              {tab === "boundaries" && <BoundariesSection entries={map.boundaries} />}
              {tab === "ghost_fields" && <GhostFieldsSection entries={map.ghost_fields} />}
              {tab === "endpoints" && <EndpointsSection entries={map.endpoints} />}
              {tab === "websockets" && <WebSocketsSection entries={map.websockets} />}
              {tab === "chunks" && <ChunksSection entries={map.chunks} />}
            </div>
          </div>
        </>
      )}
    </div>
  );
}