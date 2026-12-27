import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { getCartographerMap, startCartographerRun } from "@/api/cartographer/calls";
import type { CartographerMapResponse } from "@/api/cartographer/types";
import { cancelTask, listTasks, pollTask } from "@/api/task/calls";
import type { TaskStatus } from "@/api/task/types";
import { wsUrl } from "@/api/client";
import { useWebSocket } from "@/hooks/useWebSocket";
import { useCrawlPolicy } from "@/hooks/useCrawlPolicy";
import { CartographerRunForm } from "./CartographerRunForm";
import type { CartographerRunPayload } from "./CartographerRunForm";
import { CartographerSummaryCards } from "./CartographerSummaryCards";
import { BoundariesSection } from "./BoundariesSection";
import { GhostFieldsSection } from "./GhostFieldsSection";
import { EndpointsSection } from "./EndpointsSection";
import { WebSocketsSection } from "./WebSocketsSection";
import { ChunksSection } from "./ChunksSection";
import { HiddenEndpointsNotice, MapFilterBar } from "./cartographerBits";

type TabKey = "boundaries" | "ghost_fields" | "endpoints" | "websockets" | "chunks";

const TABS: { key: TabKey; label: string }[] = [
  { key: "boundaries", label: "Boundaries" },
  { key: "ghost_fields", label: "Ghost Fields" },
  { key: "endpoints", label: "Endpoints" },
  { key: "websockets", label: "WebSockets" },
  { key: "chunks", label: "Chunks" },
];

function toast(severity: "success" | "error" | "info", message: string): void {
  window.dispatchEvent(
    new CustomEvent("pwnproxy-toast", {
      detail: { title: severity === "success" ? "Done" : severity === "error" ? "Error" : "Notice", message, severity },
    }),
  );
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
  // Keeps the latest include_hidden choice available to the callbacks that
  // refresh the map (polling completion, WebSocket event) without re-creating them.
  const showHiddenRef = useRef(false);
  const pollRef = useRef<number | null>(null);
  const policy = useCrawlPolicy();

  const refreshMap = useCallback(async (risk?: string, host?: string, includeHidden?: boolean) => {
    setMapLoading(true);
    try {
      const result = await getCartographerMap({
        section: "all",
        risk,
        host,
        includeHidden: includeHidden ?? showHiddenRef.current,
        limit: 200,
      });
      setMap(result);
      setMapError("");
    } catch (err) {
      setMapError(err instanceof Error ? err.message : "Failed to load the application map");
    } finally {
      setMapLoading(false);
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
      if (msg.type !== "cartographer.completed") return;
      toast("success", "Cartographer run completed — the application map is up to date");
      stopPolling();
      setActiveTaskId(null);
      setTask(null);
      refreshMap();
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
    setFiltersOn(Boolean(riskDraft.trim() || hostDraft.trim()));
    refreshMap(riskDraft.trim() || undefined, hostDraft.trim() || undefined);
  }

  function resetFilters() {
    setRiskDraft("");
    setHostDraft("");
    setFiltersOn(false);
    refreshMap();
  }

  function toggleHidden(next: boolean) {
    showHiddenRef.current = next;
    setShowHidden(next);
    refreshMap(riskDraft.trim() || undefined, hostDraft.trim() || undefined, next);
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

      {map && !map.has_run && (
        <div class="rounded-lg border border-neutral-700 bg-neutral-900 p-10 text-center">
          <svg
            xmlns="http://www.w3.org/2000/svg"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            class="mx-auto h-10 w-10 text-neutral-600"
            aria-hidden="true"
          >
            <polygon points="3 6 9 3 15 6 21 3 21 18 15 21 9 18 3 21" />
            <line x1="9" y1="3" x2="9" y2="18" />
            <line x1="15" y1="6" x2="15" y2="21" />
          </svg>
          <h2 class="mt-3 text-sm font-bold text-neutral-200">No application map recorded yet</h2>
          <p class="mx-auto mt-2 max-w-md text-xs leading-relaxed text-neutral-400">
            Cartographer reads the JavaScript your target ships — bundles, chunks, sourcemaps and unpacked extensions
            — and extracts shadow endpoints, ghost fields, lazy chunks, WebSocket routes and dangerous runtime
            boundaries, then diffs them against the traffic that actually flowed. Run a pass to build the map.
          </p>
        </div>
      )}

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
            {tab === "endpoints" && (
              <HiddenEndpointsNotice
                counts={map.category_counts}
                includeHidden={showHidden}
                onToggle={toggleHidden}
                busy={mapLoading}
              />
            )}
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