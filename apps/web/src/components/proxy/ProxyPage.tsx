/** @jsxImportSource preact */
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { FlowTable } from "./FlowTable";
import { API_HOST } from "@/core";
import { wsUrl } from "@/api/client";
import { useWebSocket } from "@/hooks/useWebSocket";
import { clearFlows, listFlows, listFlowsSince } from "@/api/traffic/calls";
import { getProxyStatus, ProxyActionError, startProxy, stopProxy } from "@/api/proxy/calls";
import type { FlowRecord } from "@/api/traffic/types";
import {
  applyStatus,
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

const PAGE_SIZE = 20;
const METHODS = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

interface Finding {
  id: number;
  scanner: string;
  url: string;
  method: string;
  severity: "info" | "low" | "medium" | "high";
  title: string;
  description: string;
  /** Repeat counter of the logical finding; replaces the row when it climbs. */
  occurrences?: number;
  last_seen?: string | null;
}

/**
 * Turn whatever a Start or Stop call threw into the failure shape the
 * pure state understands: the server's reply code and sentence when
 * the call layer carried them, a network error's own message when the
 * request never arrived, and the fixed fallback otherwise.
 */
function actionFailure(err: unknown, fallback: string): ProxyActionFailure {
  if (err instanceof ProxyActionError) {
    return { status: err.status, message: err.message };
  }
  if (err instanceof Error && err.message.length > 0) {
    return { status: null, message: err.message };
  }
  return { status: null, message: fallback };
}

export function ProxyPage() {
  const [flows, setFlows] = useState<FlowRecord[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [findingsMap, setFindingsMap] = useState<Record<number, number>>({});
  const [proxyUi, setProxyUi] = useState<ProxyUiState>(initialProxyUiState);
  const view = proxyView(proxyUi);
  const [page, setPage] = useState(0);
  const [methodFilter, setMethodFilter] = useState("");
  const pollTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  // Status requests are numbered when issued, so a slow answer that was
  // asked for before a newer one cannot overwrite it when it lands.
  const statusSeqRef = useRef(0);
  const maxFlowIdRef = useRef(0);
  const wsConnectedRef = useRef(false);
  const loadedRef = useRef(false);

  const filtered = methodFilter
    ? flows.filter((f) => f.method === methodFilter)
    : flows;
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages - 1);
  const pagedFlows = filtered.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);

  const count1xx = flows.filter((f) => f.status_code && f.status_code >= 100 && f.status_code < 200).length;
  const count2xx = flows.filter((f) => f.status_code && f.status_code >= 200 && f.status_code < 300).length;
  const count3xx = flows.filter((f) => f.status_code && f.status_code >= 300 && f.status_code < 400).length;
  const countErr = flows.filter((f) => f.status_code && (f.status_code >= 400 || f.error)).length;

  const buildFindingsMap = useCallback((ff: Finding[]) => {
    const map: Record<number, number> = {};
    for (const f of ff) {
      const match = flows.find((fl) => fl.url === f.url && fl.method === f.method);
      if (match) {
        map[match.id] = (map[match.id] ?? 0) + 1;
      }
    }
    setFindingsMap(map);
  }, [flows]);

  // Ask for the status now and apply it under the sequence given to
  // this request: the post-action refresh and the 5 s poll share this,
  // and a late older answer is dropped by the pure state.
  const refreshStatus = useCallback(async () => {
    const seq = ++statusSeqRef.current;
    try {
      const status = await getProxyStatus();
      setProxyUi((prev) => applyStatus(prev, status, seq));
    } catch { /* silent: keep the last known state */ }
  }, []);

  const loadInitialData = useCallback(async () => {
    try {
      const flowData = await listFlows(100, 0);
      setFlows(flowData);
      if (flowData.length > 0) {
        maxFlowIdRef.current = Math.max(...flowData.map((f) => f.id));
      }
    } catch { /* silent */ }
    await refreshStatus();
  }, [refreshStatus]);

  const startPolling = useCallback(() => {
    if (pollTimerRef.current) return;
    pollTimerRef.current = setInterval(async () => {
      try {
        if (maxFlowIdRef.current > 0) {
          const newFlows = await listFlowsSince(maxFlowIdRef.current);
          if (newFlows.length > 0) {
            setFlows((prev) => [...newFlows, ...prev].slice(0, 200));
            maxFlowIdRef.current = Math.max(...newFlows.map((f) => f.id));
          }
        }
      } catch { /* silent */ }
    }, 3000);
  }, []);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current) {
      clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const toastDebounceMap = new Map<string, number>();
const onWsMessage = useCallback(
    (msg: { type: string; [key: string]: unknown }) => {
      wsConnectedRef.current = true;
      stopPolling();

      if (msg.type === "flow") {
        const f = msg as unknown as FlowRecord;
        setFlows((prev) => {
          if (prev.some((p) => p.id === f.id)) return prev;
          return [f, ...prev].slice(0, 200);
        });
        if (f.id > maxFlowIdRef.current) maxFlowIdRef.current = f.id;
      } else if (msg.type === "finding") {
        const finding = msg as unknown as Finding;
        setFindings((prev) => {
          // A repeat keeps the same id (merge/upgrade): replace the row we
          // already show instead of appending a duplicate.
          const idx = prev.findIndex((p) => p.id === finding.id && p.scanner === finding.scanner);
          if (idx >= 0) {
            const next = [...prev];
            next[idx] = { ...next[idx], ...finding };
            return next;
          }
          return [finding, ...prev].slice(0, 200);
        });
        // Toast notification with debounce per scanner
        const now = Date.now();
        const last = toastDebounceMap.get(finding.scanner) ?? 0;
        if (now - last > 1000) {
          toastDebounceMap.set(finding.scanner, now);
          const sevMap: Record<string, string> = {
            critical: "error",
            high: "error",
            medium: "warning",
            low: "info",
          };
          const toastSev = sevMap[finding.severity] ?? "info";
          window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
            detail: {
              title: `${finding.scanner} — ${finding.severity}`,
              message: finding.url,
              severity: toastSev,
            },
          }));
        }
      }
    },
    [stopPolling],
  );

  const { connected } = useWebSocket({
    url: wsUrl("/ws/events"),
    onMessage: onWsMessage,
  });

  useEffect(() => {
    if (!connected && loadedRef.current && !wsConnectedRef.current) {
      startPolling();
    } else {
      stopPolling();
    }
  }, [connected, startPolling, stopPolling]);

  // Leaving the page unmounts the island: stop the fallback poller with it,
  // otherwise a disconnected socket would keep polling on the next section.
  useEffect(() => () => stopPolling(), [stopPolling]);

  if (!loadedRef.current) {
    loadedRef.current = true;
    loadInitialData();
  }

  useEffect(() => {
    buildFindingsMap(findings);
  }, [findings, buildFindingsMap]);

  useEffect(() => {
    setPage(0);
  }, [methodFilter]);

  useEffect(() => {
    const t = setInterval(() => {
      void refreshStatus();
    }, 5000);
    return () => clearInterval(t);
  }, [refreshStatus]);

  // Start may take a while, so the header follows this tab's own
  // request meanwhile. The status is asked again the moment the
  // action settles, instead of waiting for the next poll, so the
  // painted state is the server's newest word.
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

  const handleDeleted = (id: number) => {
    setFlows((prev) => prev.filter((f) => f.id !== id));
  };

  return (
    <div>
      <div class="mb-6 flex items-center justify-between">
        <div>
          <h1 class="text-xl font-bold text-neutral-50">Proxy Traffic</h1>
          <p class="mt-0.5 text-sm text-neutral-400">Live HTTP traffic intercepted by the proxy</p>
        </div>
        <div class="flex items-center gap-3">
          <span class="flex items-center gap-1.5 text-xs text-neutral-400">
            <span class={`inline-flex h-2 w-2 rounded-full ${connected ? "bg-success-500" : "bg-yellow-500"}`} />
            API connected to {API_HOST}
          </span>
        </div>
      </div>

      <div class="mb-4 rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-3">
            <span class="flex items-center gap-2 text-sm font-medium text-neutral-50">
              <span class={`inline-flex h-2.5 w-2.5 rounded-full ${view.phase === "running" ? "bg-success-500" : view.phase === "stopped" ? "bg-danger-500" : "bg-yellow-500"}`} />
              Proxy
            </span>
            <span class="text-sm text-neutral-300">
              {view.label}
              {view.address !== null && (view.phase === "running" || view.phase === "starting") && (
                <span class="text-neutral-400"> on {view.address}</span>
              )}
            </span>
          </div>
          <div class="flex items-center gap-2">
            {view.showStop && (
              <button
                onClick={() => { void handleStop(); }}
                disabled={view.stopDisabled}
                class="cursor-pointer rounded-md border border-danger-800 bg-danger-900/20 px-3 py-1 text-xs font-medium text-danger-400 transition-colors hover:bg-danger-900/40 disabled:cursor-not-allowed disabled:opacity-50"
              >
                Stop
              </button>
            )}
            {view.showStart && (
              <button
                onClick={() => { void handleStart(); }}
                class="cursor-pointer rounded-md border border-success-800 bg-success-900/20 px-3 py-1 text-xs font-medium text-success-400 transition-colors hover:bg-success-900/40"
              >
                Start
              </button>
            )}
          </div>
        </div>
        {view.message !== null && (
          <p role="alert" class="mt-2 text-sm text-danger-300">{view.message}</p>
        )}
      </div>

      <div class="grid grid-cols-5 gap-3">
        <div class="rounded-lg border border-neutral-800 bg-neutral-900 p-3">
          <span class="text-xs text-neutral-400">Total Flows</span>
          <p class="mt-0.5 text-lg font-bold text-neutral-50">{flows.length}</p>
        </div>
        <div class="rounded-lg border border-neutral-800 bg-neutral-900 p-3">
          <span class="text-xs text-neutral-400">2xx</span>
          <p class="mt-0.5 text-lg font-bold text-success-500">{count2xx}</p>
        </div>
        <div class="rounded-lg border border-neutral-800 bg-neutral-900 p-3">
          <span class="text-xs text-neutral-400">3xx</span>
          <p class="mt-0.5 text-lg font-bold text-blue-400">{count3xx}</p>
        </div>
        <div class="rounded-lg border border-neutral-800 bg-neutral-900 p-3">
          <span class="text-xs text-neutral-400">1xx</span>
          <p class="mt-0.5 text-lg font-bold text-neutral-400">{count1xx}</p>
        </div>
        <div class="rounded-lg border border-neutral-800 bg-neutral-900 p-3">
          <span class="text-xs text-neutral-400">4xx/5xx</span>
          <p class="mt-0.5 text-lg font-bold text-danger-500">{countErr}</p>
        </div>
      </div>

      <div class="mt-4 flex items-center justify-between">
        <div class="flex items-center gap-1">
          {METHODS.map((m) => (
            <button
              key={m}
              onClick={() => setMethodFilter(m)}
              class={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                methodFilter === m
                  ? "bg-solid text-white"
                  : "bg-neutral-800 text-neutral-400 hover:bg-neutral-700"
              }`}
            >
              {m || "All"}
            </button>
          ))}
        </div>
        {totalPages > 1 && (
          <div class="flex items-center gap-2 text-xs text-neutral-400">
            <button
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              disabled={safePage === 0}
              class="rounded px-2 py-1 disabled:opacity-30 hover:bg-neutral-800"
            >
              ← Prev
            </button>
            <span>{safePage + 1} / {totalPages}</span>
            <button
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              disabled={safePage >= totalPages - 1}
              class="rounded px-2 py-1 disabled:opacity-30 hover:bg-neutral-800"
            >
              Next →
            </button>
          </div>
        )}
      </div>

      <div class="mt-2">
        <FlowTable flows={pagedFlows} findingsMap={findingsMap} onAutoScrolled={() => {}} onDeleted={handleDeleted} />
      </div>
    </div>
  );
}
