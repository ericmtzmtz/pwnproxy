import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { createTab } from "@/api/repeater/calls";
import { launchScan } from "@/api/scan/calls";
import type { DetectionDepth } from "@/api/scan/types";
import { listPlugins } from "@/api/plugins/calls";
import type { PluginInfo } from "@/api/plugins/types";
import { getWorkers } from "@/api/workers/calls";
import { PluginList } from "./PluginList";
import { DEFAULT_TARGET_URL, scanLaunchError, scanSummary } from "./scannersModel";
import { listTasks, pollTask, cancelTask, deleteTask } from "@/api/task/calls";
import { coverageNeedsAttention, scanCoverage, scanVerdict } from "@/api/task/types";
import type { ScanVerdictKind, TaskStatus, TaskSummary } from "@/api/task/types";
import { ScanCoveragePanel } from "@/components/task/TaskPoller";
import { useWebSocket } from "@/hooks/useWebSocket";
import { wsUrl } from "@/api/client";
import { readScanTargetFromCurrentLocation } from "@/utils/scanTarget";

const PER_PAGE = 10;
const POLL_INTERVAL = 2000;

const SCANNER_BADGES: Record<string, string> = {
  All: "bg-neutral-700 text-neutral-200",
  sqli: "bg-red-900/60 text-red-300",
  xss: "bg-orange-900/60 text-orange-300",
  lfi: "bg-yellow-900/60 text-yellow-300",
  xxe: "bg-purple-900/60 text-purple-300",
  ssrf: "bg-cyan-900/60 text-cyan-300",
};

function badgeClass(scanner: string): string {
  const key = scanner.toLowerCase();
  return SCANNER_BADGES[key] ?? SCANNER_BADGES.All;
}

// History-row verdict colors: only failed/findings/clean keep the old hues;
// everything else that is not a clean result reads as neutral or yellow.
const VERDICT_COLORS: Record<ScanVerdictKind, string> = {
  failed: "text-red-400",
  findings: "text-orange-400",
  clean: "text-success-500",
  incomplete: "text-yellow-400",
  cancelled: "text-muted-500",
  unknown: "text-muted-500",
  untested: "text-muted-500",
};

const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "OPTIONS", "DELETE", "HEAD"];

// The four depths the server accepts for POST /scan (it rejects anything
// else with a 400). Labels describe budget/depth, not a technique: every
// scanner runs over the same BudgetChain, so "error-based" would be a lie.
const DETECTION_DEPTHS: DetectionDepth[] = ["fast", "standard", "deep", "hunt"];
const DETECTION_DEPTH_LABELS: Record<DetectionDepth, string> = {
  fast: "Fast — quick pass, shortest budget",
  standard: "Standard — adds deeper payloads and stages",
  deep: "Deep — every stage, longest budget",
  hunt: "Hunt — all stages, no time cap (manual only)",
};

/**
 * Parse the "Request headers" textarea into a header map. Accepts either a
 * JSON object ({"Authorization": "Bearer ..."}) or one `Name: value` pair per
 * line. Throws Error on anything the server would reject with a 400.
 */
export function parseHeadersInput(raw: string): Record<string, string> {
  const text = raw.trim();
  if (!text) return {};
  if (text.startsWith("{")) {
    const parsed: unknown = JSON.parse(text);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new Error("Headers must be a JSON object or Name: value lines");
    }
    const result: Record<string, string> = {};
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
        result[key] = String(value);
      } else {
        throw new Error("Each header value must be a string");
      }
    }
    return result;
  }
  const result: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const idx = line.indexOf(":");
    const name = idx === -1 ? "" : line.slice(0, idx).trim();
    if (!name) {
      throw new Error(`Invalid header line: "${line}" (expected Name: value)`);
    }
    result[name] = line.slice(idx + 1).trim();
  }
  return result;
}

// The New Scan form prefill lives in utils/scanTarget.ts: `?seed=<id>` payloads
// travel through sessionStorage (large bodies/cookies no longer hit the dev
// server's request-header limit) with legacy query params as fallback.

export function ScannersPage() {
  const init = useRef(readScanTargetFromCurrentLocation());
  // The form starts empty (placeholder only): an example URL is never a
  // pre-filled target. The Proxy handoff ("Send to Scanner") still fills it.
  const [targetUrl, setTargetUrl] = useState(init.current.url || DEFAULT_TARGET_URL);
  const [method, setMethod] = useState(init.current.method);
  const [body, setBody] = useState(init.current.body);
  const [contentType, setContentType] = useState(init.current.content_type);
  const [cookies, setCookies] = useState(init.current.cookies);
  const [headersText, setHeadersText] = useState(init.current.headersText);
  const [selectedScanner, setSelectedScanner] = useState(init.current.scanners);
  const [detectionDepth, setDetectionDepth] = useState<DetectionDepth>(init.current.detection_depth);
  const [scanning, setScanning] = useState(false);
  const [plugins, setPlugins] = useState<PluginInfo[]>([]);
  const [pluginsError, setPluginsError] = useState<string | null>(null);
  const [pluginsLoaded, setPluginsLoaded] = useState(false);
  const [droppedFlows, setDroppedFlows] = useState<Record<string, number>>({});
  const [history, setHistory] = useState<TaskStatus[]>([]);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const pollTimers = useRef<Map<string, ReturnType<typeof setInterval>>>(new Map());
  // Task ids THIS page already follows (its background poll toasts their
  // start from the submit handler and their end when the poll sees the
  // terminal state). The WebSocket toast stays silent for those ids, so a
  // scan launched here shows one "started" and one completion toast instead
  // of two of each; a scan launched elsewhere is not followed and keeps
  // toasting over the WebSocket as before. Ids stay for the page's lifetime:
  // a late WebSocket event after the poll already toasted must not re-toast.
  const followedTaskIdsRef = useRef<Set<string>>(new Set());

  useWebSocket({
    url: wsUrl("/ws/events"),
    onMessage(msg) {
      const eventTaskId = (msg as { task_id?: unknown }).task_id;
      if (typeof eventTaskId === "string" && followedTaskIdsRef.current.has(eventTaskId)) return;
      if (msg.type === "scan.started") {
        window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
          detail: { title: "Scan started", message: msg.target as string, severity: "info" },
        }));
      } else if (msg.type === "scan.completed") {
        window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
          detail: {
            title: "Scan completed",
            message: `${(msg as any).findings_count ?? 0} findings`,
            // The event carries no coverage: 0 findings is not provably clean.
            severity: (msg as any).findings_count > 0 ? "warning" : "info",
          },
        }));
      }
    },
  });

  function upsertHistory(task: TaskStatus) {
    setHistory((prev) => {
      const idx = prev.findIndex((t) => t.id === task.id);
      if (idx >= 0) {
        const copy = [...prev];
        copy[idx] = task;
        return copy;
      }
      return [task, ...prev];
    });
  }

  function startBackgroundPoll(taskId: string) {
    followedTaskIdsRef.current.add(taskId);
    if (pollTimers.current.has(taskId)) return;
    const timer = setInterval(async () => {
      try {
        const task = await pollTask(taskId);
        upsertHistory(task);
        if (task.status === "completed" || task.status === "failed" || task.status === "cancelled") {
          clearInterval(timer);
          pollTimers.current.delete(taskId);
          if (task.type === "scan") {
            const verdict = scanVerdict(task);
            let message: string;
            let severity: string;
            switch (verdict.kind) {
              case "failed":
                message = task.error || "The scan did not finish";
                severity = "error";
                break;
              case "cancelled":
                message = "";
                severity = "info";
                break;
              case "findings":
                message = verdict.label;
                severity = "warning";
                break;
              case "incomplete":
                message = "No vulnerabilities found, but some checks did not run";
                severity = "warning";
                break;
              case "untested":
                message = "Nothing was tested";
                severity = "info";
                break;
              default:
                message = "No vulnerabilities found";
                severity = verdict.kind === "clean" ? "success" : "info";
                break;
            }
            window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
              detail: {
                title: `Scan ${task.status}`,
                message,
                severity,
              },
            }));
          }
        }
      } catch {
        clearInterval(timer);
        pollTimers.current.delete(taskId);
      }
    }, POLL_INTERVAL);
    pollTimers.current.set(taskId, timer);
  }

  useEffect(() => {
    return () => {
      pollTimers.current.forEach((t) => clearInterval(t));
      pollTimers.current.clear();
    };
  }, []);

  const loadPlugins = useCallback(async () => {
    try {
      const data = await listPlugins();
      setPlugins(data.plugins);
      setPluginsError(data.error);
    } catch (err: unknown) {
      setPlugins([]);
      setPluginsError(err instanceof Error ? err.message : "Could not reach the API");
    } finally {
      setPluginsLoaded(true);
    }
  }, []);

  useEffect(() => {
    void loadPlugins();
  }, [loadPlugins]);

  // Per-scanner flows its bounded queue dropped (status strip endpoint).
  useEffect(() => {
    let alive = true;
    const poll = async () => {
      try {
        const workers = await getWorkers();
        if (alive) setDroppedFlows(workers.dropped_flows ?? {});
      } catch {
        /* status unavailable: keep the last counts */
      }
    };
    void poll();
    const timer = setInterval(() => void poll(), POLL_INTERVAL);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  // A `?scanners=` name that is not an active plugin can no longer be scanned:
  // drop it once the catalog is known (a failed load leaves the URL untouched).
  useEffect(() => {
    if (!pluginsLoaded || pluginsError !== null || !selectedScanner) return;
    if (!plugins.some((p) => p.name === selectedScanner && p.enabled)) setSelectedScanner("");
  }, [pluginsLoaded, pluginsError, plugins, selectedScanner]);

  useEffect(() => {
    (async () => {
      try {
        const { tasks } = await listTasks("scan");
        const details = await Promise.all(
          tasks.map((t: TaskSummary) => pollTask(t.id).catch(() => null)),
        );
        setHistory(details.filter(Boolean) as TaskStatus[]);
        // Restart background polling for still-running tasks
        for (const t of details) {
          if (t && t.status === "running") startBackgroundPoll(t.id);
        }
      } catch {}
    })();
  }, []);

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    const url = targetUrl.trim();
    // Blank URL and an obvious typo are rejected before any request; the
    // server's own refusal (out-of-scope target, 409/422) is shown as-is.
    const precheck = scanLaunchError(url);
    if (precheck !== null) {
      window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
        detail: { title: "Scan error", message: precheck, severity: "error" },
      }));
      return;
    }
    let headers: Record<string, string>;
    try {
      headers = parseHeadersInput(headersText);
    } catch (err: unknown) {
      window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
        detail: { title: "Scan error", message: err instanceof Error ? err.message : "Invalid headers", severity: "error" },
      }));
      return;
    }
    setScanning(true);
    try {
      const opts: { method?: string; body?: string; content_type?: string; cookies?: string; headers?: Record<string, string>; detection_depth?: DetectionDepth } = { method, detection_depth: detectionDepth };
      if (cookies) opts.cookies = cookies;
      // Auth headers apply to every method (a GET /userinfo without its JWT is
      // exactly the bare request that hid the OAuth flow in live validation).
      if (Object.keys(headers).length > 0) opts.headers = headers;
      const bodyCapable = !["GET", "HEAD"].includes(method);
      if (bodyCapable && body) opts.body = body;
      if (bodyCapable && contentType) opts.content_type = contentType;
      const { scan_id } = await launchScan(url, selectedScanner, opts);
      const placeholder = {
        id: scan_id, status: "running", type: "scan",
        progress: 0, total: 0,
        config: { url, scanners: selectedScanner || "All", method, detection_depth: detectionDepth },
        result: null, error: null,
        created_at: new Date().toISOString(), completed_at: null,
      } as TaskStatus;
      upsertHistory(placeholder);
      startBackgroundPoll(scan_id);
      window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
        detail: { title: "Scan started", message: url, severity: "info" },
      }));
    } catch (err: any) {
      const message = scanLaunchError(url, err?.message ?? "Unknown error") ?? "Unknown error";
      window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
        detail: { title: "Scan error", message, severity: "error" },
      }));
    } finally {
      setScanning(false);
    }
  };

  function toggleExpand(id: string) {
    setExpandedId((prev) => (prev === id ? null : id));
  }

  async function handleDelete(id: string, e: MouseEvent) {
    e.stopPropagation();
    try {
      await deleteTask(id);
    } catch {}
    removeFromState(id);
    window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
      detail: { title: "Scan deleted", message: "Task removed from database", severity: "info" },
    }));
  }

  function removeFromState(id: string) {
    setHistory((prev) => prev.filter((t) => t.id !== id));
    const t = pollTimers.current.get(id);
    if (t) { clearInterval(t); pollTimers.current.delete(id); }
  }

  const totalPages = Math.max(1, Math.ceil(history.length / PER_PAGE));
  const safePage = Math.min(page, totalPages - 1);
  const paged = history.slice(safePage * PER_PAGE, (safePage + 1) * PER_PAGE);
  // Only plugins the server reports as enabled can be targeted by a new scan.
  const enabledPlugins = plugins.filter((p) => p.enabled);
  // What the server will really run, from the catalog it published (null while
  // it loads or after a failed load — no number is invented).
  const summary = scanSummary(plugins, selectedScanner, detectionDepth, pluginsError);

  return (
    <div>
      <div class="mb-6">
        <h1 class="text-xl font-bold text-neutral-50">Scanners</h1>
        <p class="mt-0.5 text-sm text-neutral-400">Run vulnerability scans against targets</p>
      </div>

      <section class="rounded-lg border border-neutral-800 bg-neutral-950 p-4">
        <h2 class="mb-3 text-sm font-semibold text-neutral-200">New Scan</h2>
        <form onSubmit={handleSubmit} class="min-w-0 max-w-full">
          <div class="flex flex-wrap items-end gap-3">
            <div class="min-w-0 flex-1 basis-full sm:basis-0">
              <label for="target-url" class="mb-1 block text-xs font-medium text-neutral-400">Target URL</label>
              <input
                id="target-url"
                type="url"
                value={targetUrl}
                onInput={(e) => setTargetUrl((e.target as HTMLInputElement).value)}
                placeholder="https://example.com"
                class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-100 placeholder-muted-500 transition-colors focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500"
              />
            </div>
            <div class="min-w-0">
              <label for="method-select" class="mb-1 block text-xs font-medium text-neutral-400">Method</label>
              <select
                id="method-select"
                value={method}
                onChange={(e) => setMethod((e.target as HTMLSelectElement).value)}
                class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-100 transition-colors focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500"
              >
                {HTTP_METHODS.map((m) => <option value={m}>{m}</option>)}
              </select>
            </div>
            <div class="min-w-0">
              <label for="scanner-select" class="mb-1 block text-xs font-medium text-neutral-400">Scanners</label>
              <select
                id="scanner-select"
                value={selectedScanner}
                onChange={(e) => setSelectedScanner((e.target as HTMLSelectElement).value)}
                class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-100 transition-colors focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500"
              >
                <option value="">All scanners</option>
                {enabledPlugins.map((p) => (
                  <option key={p.name} value={p.name}>{p.name.toUpperCase()} only</option>
                ))}
              </select>
            </div>
            <div class="min-w-0 max-w-full flex-1 basis-full sm:basis-0">
              <label for="depth-select" class="mb-1 block text-xs font-medium text-neutral-400">Detection depth</label>
              <select
                id="depth-select"
                value={detectionDepth}
                onChange={(e) => setDetectionDepth((e.target as HTMLSelectElement).value as DetectionDepth)}
                class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-100 transition-colors focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500"
              >
                {DETECTION_DEPTHS.map((d) => (
                  <option key={d} value={d}>{DETECTION_DEPTH_LABELS[d]}</option>
                ))}
              </select>
            </div>
            <button
              type="submit"
              disabled={scanning}
              class="inline-flex items-center justify-center gap-2 rounded-md bg-solid px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-solid-hover disabled:cursor-not-allowed disabled:bg-primary-800 disabled:text-primary-400"
            >
              {scanning ? (
                <svg class="spinner h-4 w-4 border-2 border-white border-t-transparent" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">
                  <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                  <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
              ) : (
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="h-4 w-4"><polygon points="5 3 19 12 5 21 5 3"/></svg>
              )}
              {scanning ? "Scanning..." : "Scan"}
            </button>
          </div>
          {!["GET", "HEAD"].includes(method) && (
            <div class="mt-3 grid grid-cols-2 gap-3">
              <div>
                <label for="scan-content-type" class="mb-1 block text-xs font-medium text-neutral-400">Content-Type</label>
                <input
                  id="scan-content-type"
                  type="text"
                  value={contentType}
                  onInput={(e) => setContentType((e.target as HTMLInputElement).value)}
                  placeholder="application/json"
                  class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 text-sm text-neutral-100 placeholder-muted-500 transition-colors focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500"
                />
              </div>
              <div class="col-span-2">
                <label for="scan-body" class="mb-1 block text-xs font-medium text-neutral-400">Request body</label>
                <textarea
                  id="scan-body"
                  value={body}
                  onInput={(e) => setBody((e.target as HTMLTextAreaElement).value)}
                  rows={4}
                  placeholder='{"key": "value"}'
                  class="w-full resize-y rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 font-mono text-xs text-neutral-100 placeholder-muted-500 transition-colors focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500"
                />
              </div>
            </div>
          )}
          <details open={Boolean(init.current.cookies || init.current.headersText)} class="mt-3 rounded-md border border-neutral-800">
            <summary class="cursor-pointer select-none px-3 py-2 text-xs font-medium text-neutral-300">
              <span class="inline-flex flex-wrap items-center gap-x-2 gap-y-1 align-middle">
                Auth &amp; headers
                {(cookies || headersText.trim()) && (
                  <span class="rounded-full bg-primary-900/40 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-primary-300">configured</span>
                )}
              </span>
            </summary>
            <div class="grid gap-3 border-t border-neutral-800 px-3 py-3 sm:grid-cols-2">
              <div>
                <label for="scan-cookies" class="mb-1 block text-xs font-medium text-neutral-400">Cookies</label>
                <input
                  id="scan-cookies"
                  type="text"
                  value={cookies}
                  onInput={(e) => setCookies((e.target as HTMLInputElement).value)}
                  placeholder="session=...; csrf=..."
                  class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 font-mono text-xs text-neutral-100 placeholder-muted-500 transition-colors focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500"
                />
              </div>
              <div>
                <label for="scan-headers" class="mb-1 block text-xs font-medium text-neutral-400">Request headers</label>
                <textarea
                  id="scan-headers"
                  value={headersText}
                  onInput={(e) => setHeadersText((e.target as HTMLTextAreaElement).value)}
                  rows={3}
                  placeholder={"Authorization: Bearer ...\nX-CSRF-Token: ..."}
                  class="w-full resize-y rounded-md border border-neutral-700 bg-neutral-800 px-3 py-2 font-mono text-xs text-neutral-100 placeholder-muted-500 transition-colors focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500"
                />
              </div>
            </div>
          </details>
          {summary !== null ? (
            <p class="mt-3 text-xs text-neutral-400" role="status" aria-live="polite">
              {summary}
            </p>
          ) : null}
        </form>
      </section>

      {/* Scan history — the section consulted most, right under the form. */}
      <section class="mt-6">
        <h2 class="mb-3 text-sm font-semibold text-neutral-200">Scan History ({history.length})</h2>

        {history.length === 0 && (
          <div class="flex flex-col items-center justify-center rounded-lg border border-dashed border-neutral-800 py-16 text-muted-600">
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" class="mb-3 h-10 w-10"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
            <p class="text-sm">No scans yet</p>
            <p class="mt-1 text-xs">Enter a target URL and click Scan</p>
          </div>
        )}

        {history.length > 0 && (
          <>
            <div class="space-y-3">
              {paged.map((task) => {
                const completed = task.status === "completed";
                const cancelled = task.status === "cancelled";
                const failed = task.status === "failed";
                const findings = (task.result?.findings as any[]) ?? [];
                const isOpen = expandedId === task.id;
                const ts = new Date(task.created_at);
                const label = ts.toLocaleString();
                const cfgUrl = (task.config?.url as string) ?? "";
                const cfgScanners = (task.config?.scanners as string) || "All";
                const cfgDepth = (task.config?.detection_depth as string) || "";
                const coverage = scanCoverage(task.result);
                const verdict = scanVerdict(task);
                const defaultCoverageOpen =
                  findings.length === 0 || coverage.some(coverageNeedsAttention);
                return (
                  <div class="group rounded-lg border border-neutral-800 bg-neutral-950">
                    <button
                      onClick={() => toggleExpand(task.id)}
                      class="flex w-full items-center justify-between px-4 py-3 text-left transition-colors hover:bg-neutral-900/50"
                    >
                      <div class="flex items-center gap-3">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"
                          class={`h-4 w-4 text-muted-500 transition-transform ${isOpen ? "rotate-90" : ""}`}
                        ><polyline points="9 18 15 12 9 6"/></svg>
                        <span class="text-sm font-medium text-neutral-200">Scan #{task.id.slice(0, 8)}</span>
                        <span class="max-w-[200px] truncate text-xs text-muted-500" title={cfgUrl}>{cfgUrl}</span>
                        <span class="text-xs text-muted-500">{label}</span>
                      </div>
                      <div class="flex items-center gap-3">
                        <span class={`hidden rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider sm:inline ${badgeClass(cfgScanners)}`}>
                          {cfgScanners}
                        </span>
                        {cfgDepth && (
                          <span
                            class={`hidden rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider sm:inline ${
                              cfgDepth === "hunt" ? "bg-violet-900/50 text-violet-300" : "bg-neutral-800 text-neutral-400"
                            }`}
                            title={`Detection depth: ${cfgDepth}`}
                          >
                            {cfgDepth}
                          </span>
                        )}
                        {!completed && !cancelled && !failed ? (
                          <>
                            <span class="inline-flex items-center gap-1.5 rounded-full bg-blue-900/40 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-blue-400">
                              <span class="inline-block h-1.5 w-1.5 animate-pulse rounded-full bg-blue-400" />
                              Running
                            </span>
                            <button
                              onClick={async (e) => {
                                e.stopPropagation();
                                try {
                                  await cancelTask(task.id);
                                } catch {}
                                setHistory((prev) => prev.map((t) =>
                                  t.id === task.id ? { ...t, status: "cancelled", completed_at: new Date().toISOString() } : t
                                ));
                                const t = pollTimers.current.get(task.id);
                                if (t) { clearInterval(t); pollTimers.current.delete(task.id); }
                                window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
                                  detail: { title: "Scan cancelled", message: "", severity: "info" },
                                }));
                              }}
                              class="inline-flex items-center gap-1 rounded bg-red-900/40 px-2 py-1 text-[11px] font-semibold uppercase tracking-wider text-red-400 transition-colors hover:bg-red-800/60"
                              title="Stop scan"
                            >
                              <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="h-3 w-3"><rect x="6" y="6" width="12" height="12" rx="1"/></svg>
                              Stop
                            </button>
                          </>
                        ) : (
                          <span class={`text-xs ${VERDICT_COLORS[verdict.kind]}`}>
                            {verdict.label}
                          </span>
                        )}
                        <span class="text-xs text-muted-500">{task.completed_at ? `${Math.round((new Date(task.completed_at).getTime() - new Date(task.created_at).getTime()) / 1000)}s` : "-"}</span>
                        <button
                          onClick={(e) => handleDelete(task.id, e)}
                          class="rounded p-1 text-muted-500 transition-colors hover:bg-neutral-800 hover:text-red-400"
                          title="Delete scan"
                        >
                          <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="h-4 w-4"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a4 4 0 0 1 2 2v2"/></svg>
                        </button>
                      </div>
                    </button>
                    {isOpen && (
                      <div class="border-t border-neutral-800 px-4 py-3">
                        {task.status === "failed" && task.error ? (
                          <p class="text-xs text-red-400">{task.error}</p>
                        ) : findings.length === 0 ? (
                          <div>
                            <p class="text-xs text-muted-500">No vulnerabilities found</p>
                            {coverage.length > 0 && (
                              <div class="mt-2">
                                <ScanCoveragePanel coverage={coverage} defaultOpen={defaultCoverageOpen} />
                              </div>
                            )}
                          </div>
                        ) : (
                          <>
                          <div class="overflow-x-auto rounded-md border border-neutral-800">
                            <table class="w-full text-xs">
                              <thead>
                                <tr class="border-b border-neutral-800 bg-neutral-900">
                                  <th class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Severity</th>
                                  <th class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Scanner</th>
                                  <th class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">URL</th>
                                  <th class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Param</th>
                                  <th class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Confidence</th>
                                  <th class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Payload</th>
                                   <th class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Action</th>
                                </tr>
                              </thead>
                              <tbody class="divide-y divide-neutral-800">
                                {findings.map((f: any, i: number) => (
                                  <tr key={i} class="bg-neutral-950 hover:bg-neutral-900/50">
                                    <td class={`px-3 py-2 font-semibold ${sevColor(f.severity)}`}>{f.severity}</td>
                                    <td class="px-3 py-2 font-mono uppercase text-neutral-300">{f.scanner}</td>
                                    <td class="max-w-[300px] truncate px-3 py-2 text-neutral-400" title={f.url}>{f.url}</td>
                                    <td class="px-3 py-2 font-mono text-neutral-300">{f.param_name || "-"}</td>
                                    <td class="px-3 py-2">
                                      <span class={`inline-flex items-center rounded-full ${f.confidence === "confirmed" ? "bg-red-900/40 text-red-400" : "bg-yellow-900/40 text-yellow-400"} px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider`}>
                                        {f.confidence}
                                      </span>
                                    </td>
                                    <td class="max-w-[200px] truncate px-3 py-2 font-mono text-neutral-400" title={f.payload}>{f.payload || "-"}</td>
                                        <td class="px-3 py-2">
                                          <button
                                            onClick={async () => {
                                              try {
                                                let rawRequest: string;
                                                let tabName: string;
                                                if (f.request_data?.url) {
                                                  // Payload-exact: stored request with the triggering payload
                                                  const rd = f.request_data;
                                                  const u = new URL(rd.url);
                                                  const path = u.pathname + u.search;
                                                  const headers = Object.entries(rd.headers || {})
                                                    .map(([k, v]) => `${k}: ${v}`)
                                                    .join("\n");
                                                  const body = rd.body ? `\n\n${rd.body}` : "\n\n";
                                                  rawRequest = `${rd.method || "GET"} ${rd.url} HTTP/1.1\n${headers}${body}`;
                                                  tabName = `${rd.method || "GET"} ${path.slice(0, 30)}`;
                                                } else {
                                                  const u = new URL(f.url);
                                                  const path = u.pathname + u.search;
                                                  const method = f.method || "GET";
                                                  // Rebuild with the finding payload when it was a param/header injection
                                                  let headers = `Host: ${u.host}\nUser-Agent: pwnproxy-repeater/0.1\nAccept: */*`;
                                                  if (f.param_location === "header" && f.param_name && f.payload) {
                                                    headers = `Host: ${u.host}\n${f.param_name}: ${f.payload}\nAccept: */*`;
                                                  }
                                                  rawRequest = `${method} ${f.url} HTTP/1.1\n${headers}\n\n`;
                                                  tabName = `${method} ${path.slice(0, 30)}`;
                                                }
                                                const tab = await createTab({ name: tabName, raw_request: rawRequest });
                                                new BroadcastChannel("pwnproxy-repeater").postMessage({ type: "new-tab", focusId: tab.id });
                                                window.dispatchEvent(new CustomEvent("pwnproxy-toast", { detail: { title: "Sent to Repeater", message: `Tab #${tab.id} created`, severity: "success", navTo: "/repeater" } }));
                                              } catch {
                                                window.dispatchEvent(new CustomEvent("pwnproxy-toast", { detail: { title: "Repeater error", message: "Failed to send", severity: "error" } }));
                                              }
                                            }}
                                            class="rounded px-1.5 py-0.5 text-xs text-muted-500 hover:text-primary-400 hover:bg-neutral-800"
                                            title="Send to Repeater"
                                          >
                                            Repeater
                                          </button>
                                        </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                          {coverage.length > 0 && (
                            <div class="mt-3">
                              <ScanCoveragePanel coverage={coverage} defaultOpen={defaultCoverageOpen} />
                            </div>
                          )}
                          </>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {totalPages > 1 && (
              <div class="mt-4 flex items-center justify-center gap-2">
                <button
                  disabled={safePage === 0}
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  class="rounded border border-neutral-700 px-3 py-1.5 text-xs text-neutral-400 transition-colors hover:bg-neutral-800 hover:text-neutral-200 disabled:opacity-40"
                >
                  Previous
                </button>
                {Array.from({ length: totalPages }, (_, i) => (
                  <button
                    key={i}
                    onClick={() => setPage(i)}
                    class={`rounded px-3 py-1.5 text-xs transition-colors ${
                      i === safePage
                        ? "bg-solid text-white"
                        : "border border-neutral-700 text-neutral-400 hover:bg-neutral-800 hover:text-neutral-200"
                    }`}
                  >
                    {i + 1}
                  </button>
                ))}
                <button
                  disabled={safePage >= totalPages - 1}
                  onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                  class="rounded border border-neutral-700 px-3 py-1.5 text-xs text-neutral-400 transition-colors hover:bg-neutral-800 hover:text-neutral-200 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            )}
          </>
        )}
      </section>

      <section class="mt-6">
        <div class="mb-2 flex items-center justify-between gap-3">
          <h2 class="text-sm font-semibold text-neutral-200">Plugins</h2>
          {pluginsError === null && plugins.length > 0 ? (
            <span class="text-[11px] text-muted-500">
              {enabledPlugins.length} of {plugins.length} active
            </span>
          ) : null}
        </div>
        <p class="mb-2 text-xs text-neutral-400">
          Each switch decides whether a plugin scans new traffic. A scan only runs the plugins
          that are on.
        </p>
        <div class="rounded-lg border border-neutral-800 bg-neutral-950 px-4">
          <PluginList
            plugins={plugins}
            pluginsLoaded={pluginsLoaded}
            pluginsError={pluginsError}
            droppedFlows={droppedFlows}
            onChanged={loadPlugins}
          />
        </div>
      </section>
    </div>
  );
}

function sevColor(severity: string): string {
  const map: Record<string, string> = {
    critical: "text-red-400",
    high: "text-orange-400",
    medium: "text-yellow-400",
    low: "text-blue-400",
    info: "text-neutral-400",
  };
  return map[severity] ?? "text-neutral-400";
}
