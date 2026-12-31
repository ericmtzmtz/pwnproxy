import { useEffect, useRef, useState } from "preact/hooks";
import { pollTask } from "@/api/task/calls";
import { intruderResults, repeaterResult, resultText, scanFindings } from "@/api/task/result";
import { coverageNeedsAttention, isCoverageIncomplete, scanCoverage } from "@/api/task/types";
import type { RepeaterTaskResult, ScanFinding, ScannerCoverageEntry, TaskStatus } from "@/api/task/types";
import type { IntruderResult } from "@/api/intruder/types";

interface TaskPollerProps {
  taskId: string;
  onComplete?: (task: TaskStatus) => void;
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

function findingRow(f: ScanFinding, i: number) {
  const isConfirmed = f.confidence === "confirmed";
  return (
    <tr key={i} class="bg-neutral-950 hover:bg-neutral-900/50">
      <td class={`px-3 py-2 text-xs font-semibold ${sevColor(f.severity)}`}>{f.severity}</td>
      <td class="px-3 py-2 font-mono text-xs uppercase text-neutral-300">{f.scanner}</td>
      <td class="max-w-[300px] truncate px-3 py-2 text-xs text-neutral-400" title={f.url}>{f.url}</td>
      <td class="px-3 py-2 font-mono text-xs text-neutral-300">{f.param_name || "-"}</td>
      <td class="px-3 py-2">
        <span class={`inline-flex items-center rounded-full ${isConfirmed ? "bg-red-900/40 text-red-400" : "bg-yellow-900/40 text-yellow-400"} px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider`}>
          {f.confidence}
        </span>
      </td>
      <td class="max-w-[200px] truncate px-3 py-2 font-mono text-xs text-neutral-400" title={f.payload}>{f.payload || "-"}</td>
    </tr>
  );
}

function intruderResultRow(r: IntruderResult, i: number) {
  const sc = r.status_code >= 400 ? "text-danger-500" : r.status_code >= 200 && r.status_code < 300 ? "text-success-500" : "text-muted-500";
  return (
    <tr key={i} class="bg-neutral-950 hover:bg-neutral-900/50">
      <td class="px-2 py-1.5 text-xs text-muted-500">{r.request_id}</td>
      <td class="max-w-[150px] truncate px-2 py-1.5 font-mono text-xs text-neutral-300">{r.payload}</td>
      <td class={`px-2 py-1.5 text-xs font-semibold ${sc}`}>{r.status_code}</td>
      <td class="px-2 py-1.5 text-xs text-neutral-400">{r.response_length}</td>
      <td class="px-2 py-1.5 text-xs text-muted-500">{r.timing_ms?.toFixed(0)}ms</td>
    </tr>
  );
}

export function TaskPoller({ taskId, onComplete }: TaskPollerProps) {
  const [task, setTask] = useState<TaskStatus | null>(null);
  const [done, setDone] = useState(false);
  const calledRef = useRef(false);

  useEffect(() => {
    let active = true;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    calledRef.current = false;

    const tick = async () => {
      if (!active) return;
      try {
        const t = await pollTask(taskId);
        if (!active) return;
        setTask(t);

        if (t.status === "completed" || t.status === "failed" || t.status === "cancelled") {
          setDone(true);
          if (!calledRef.current) {
            calledRef.current = true;
            window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
              detail: {
                title: `${t.type} ${t.status}`,
                message: t.error ?? `${t.type} finished (${t.progress}/${t.total})`,
                severity: t.status === "completed" ? (scanFindings(t.result).length > 0 ? "warning" : "success") : "error",
              },
            }));
            onComplete?.(t);
          }
        }
      } catch {
        if (active) retryTimer = setTimeout(tick, 1000);
      }
    };

    tick();
    const interval = setInterval(tick, 1000);
    return () => {
      active = false;
      if (retryTimer !== null) clearTimeout(retryTimer);
      clearInterval(interval);
    };
  }, [taskId]);

  if (!task) {
    return (
      <div class="flex items-center justify-center py-8">
        <svg class="h-6 w-6 animate-spin text-primary-400" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24"><circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4" /><path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" /></svg>
        <span class="ml-2 text-sm text-neutral-400">Starting...</span>
      </div>
    );
  }

  if (!done && task.status === "running") {
    const phase = resultText(task.result, "phase");
    return (
      <div class="flex items-center justify-center py-8">
        <svg class="h-6 w-6 animate-spin text-primary-400" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24"><circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4" /><path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" /></svg>
        <span class="ml-2 text-sm text-neutral-400">
          {task.type === "intruder"
            ? `${task.progress} / ${task.total} requests`
            : task.type === "report" && phase
              ? `report — ${phase} (${task.progress}%)`
              : `${task.type}...`}
        </span>
      </div>
    );
  }

  if (task.status === "failed") {
    return (
      <div class="rounded-lg border border-red-800 bg-red-900/20 p-4">
        <p class="text-sm font-medium text-danger-500">Failed</p>
        <p class="mt-1 text-xs text-neutral-400">{task.error}</p>
      </div>
    );
  }

  if (task.type === "scan" && task.result && Array.isArray(task.result.findings)) {
    return <ScanResults findings={scanFindings(task.result)} coverage={scanCoverage(task.result)} />;
  }

  if (task.type === "intruder" && task.result && Array.isArray(task.result.results)) {
    return <IntruderResults results={intruderResults(task.result)} total={task.total} />;
  }

  const repeater = task.type === "repeater" ? repeaterResult(task.result) : null;
  if (repeater) {
    return <RepeaterResult result={repeater} />;
  }

  return (
    <div class="flex flex-col items-center justify-center py-12 text-sm text-muted-600">
      <p>{task.type} {task.status}</p>
    </div>
  );
}

function ScanResults({ findings, coverage }: { findings: ScanFinding[]; coverage: ScannerCoverageEntry[] }) {
  // Open the glass box when the verdict is unclear (nothing found) or when
  // something needs attention; fold it away when findings exist and the scan
  // ran clean, to keep the result page quiet.
  const defaultOpen = findings.length === 0 || coverage.some(coverageNeedsAttention);
  if (!findings || findings.length === 0) {
    return (
      <div>
        <div class="flex flex-col items-center justify-center py-12 text-sm text-muted-600">
          <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" class="mb-3 h-10 w-10"><path d="M20 6 9 17l-5-5" /></svg>
          <p>No vulnerabilities found</p>
        </div>
        {coverage.length > 0 && <ScanCoveragePanel coverage={coverage} defaultOpen={defaultOpen} />}
      </div>
    );
  }
  return (
    <div>
      <div class="overflow-x-auto rounded-lg border border-neutral-800">
        <table class="w-full text-sm">
          <thead>
            <tr class="border-b border-neutral-800 bg-neutral-900">
              <th scope="col" class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Severity</th>
              <th scope="col" class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Scanner</th>
              <th scope="col" class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">URL</th>
              <th scope="col" class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Param</th>
              <th scope="col" class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Confidence</th>
              <th scope="col" class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Payload</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-neutral-800">
            {findings.map(findingRow)}
          </tbody>
        </table>
      </div>
      <div class="mt-2 text-right text-xs text-muted-500">{findings.length} finding{findings.length !== 1 ? "s" : ""}</div>
      {coverage.length > 0 && (
        <div class="mt-4">
          <ScanCoveragePanel coverage={coverage} defaultOpen={defaultOpen} />
        </div>
      )}
    </div>
  );
}

interface CoverageMetrics {
  ran: number;
  requests: number;
  requestsFailed: number;
  skipped: number;
  failed: number;
  incomplete: number;
  truncated: number;
  capped: number;
}

function coverageMetrics(coverage: ScannerCoverageEntry[]): CoverageMetrics {
  const metrics: CoverageMetrics = { ran: 0, requests: 0, requestsFailed: 0, skipped: 0, failed: 0, incomplete: 0, truncated: 0, capped: 0 };
  for (const entry of coverage) {
    if (entry.status === "ran") metrics.ran += 1;
    else if (entry.status === "skipped") metrics.skipped += 1;
    else metrics.failed += 1;
    if (isCoverageIncomplete(entry)) metrics.incomplete += 1;
    metrics.requests += entry.requests_sent;
    // Absent on reports persisted before requests_failed existed: not a zero.
    if (typeof entry.requests_failed === "number") metrics.requestsFailed += entry.requests_failed;
    metrics.truncated += entry.points_truncated;
    if (entry.capped) metrics.capped += 1;
  }
  return metrics;
}

function coverageStatusBadge(entry: ScannerCoverageEntry): { label: string; className: string } {
  if (entry.status === "failed") return { label: "Failed", className: "bg-red-900/40 text-red-400" };
  if (entry.status === "skipped") return { label: "Skipped", className: "bg-neutral-800 text-muted-500" };
  if (isCoverageIncomplete(entry)) return { label: "Incomplete", className: "bg-yellow-900/40 text-yellow-400" };
  if (entry.capped || entry.points_truncated > 0) return { label: "Capped", className: "bg-yellow-900/40 text-yellow-400" };
  return { label: "Ran", className: "bg-green-900/40 text-green-400" };
}

/** A zero that never applied (skipped/failed scanner) is not a measurement. */
function coverageRequests(entry: ScannerCoverageEntry) {
  const failed = entry.requests_failed ?? 0;
  // Only when the report actually carries lost requests; legacy entries
  // without the field render exactly as before.
  if (failed > 0) {
    return (
      <span>
        <span class="font-mono text-neutral-300">{entry.requests_sent}</span>
        <span class="text-neutral-400"> sent, </span>
        <span class="font-mono text-red-400">{failed}</span>
        <span class="text-red-400"> failed</span>
      </span>
    );
  }
  if (entry.status !== "ran" && entry.requests_sent === 0) return <span class="text-muted-600">—</span>;
  return <span class="font-mono text-neutral-300">{entry.requests_sent}</span>;
}

function coveragePoints(entry: ScannerCoverageEntry) {
  if (entry.status === "skipped" && entry.points_total === 0) return <span class="text-muted-600">—</span>;
  // Flow-level scanners (cors, authorization-matrix) analyze the whole flow:
  // there are no per-point parameters to count.
  if (entry.status === "ran" && entry.points_total === 0) return <span class="text-neutral-400">Flow-level</span>;
  if (entry.points_truncated > 0) {
    const cut = entry.points
      .filter((point) => point.truncated)
      .map((point) => `${point.name} (${point.location})`)
      .join(", ");
    return (
      <div>
        <span class="font-mono text-neutral-300">{entry.points_total}</span>
        <span class="text-yellow-400"> ({entry.points_truncated} cut)</span>
        {cut && <div class="mt-0.5 text-[11px] text-muted-500">{cut}</div>}
      </div>
    );
  }
  return <span class="font-mono text-neutral-300">{entry.points_total}</span>;
}

function coverageNote(entry: ScannerCoverageEntry): string {
  if (entry.status === "failed") return entry.error || "Scanner failed";
  if (entry.status === "skipped") return entry.skip_reason || "Skipped for this request";
  const parts: string[] = [];
  // A "ran" scanner with an error text is incomplete: show the server's error
  // verbatim; a budget cut is a second, separate fact about the same run.
  if (isCoverageIncomplete(entry)) parts.push(entry.error as string);
  if (entry.capped || entry.points_truncated > 0) {
    parts.push("Stopped at time/request budget — re-run with Hunt depth for full coverage");
  }
  return parts.length > 0 ? parts.join(" · ") : "Completed all applicable stages";
}

/**
 * Glass box of a scan: per-scanner coverage — what ran, how many requests it
 * sent, what was skipped or failed, and what the budget cut. Native
 * `<details>` (no scripted toggle, no interactive elements inside the
 * `<summary>`) so the browser owns the disclosure state across the poller's
 * re-renders; the flex wrapper lives inside the summary so the native
 * triangle stays visible.
 */
export function ScanCoveragePanel({ coverage, defaultOpen }: { coverage: ScannerCoverageEntry[]; defaultOpen: boolean }) {
  const metrics = coverageMetrics(coverage);
  const cappedBadge = metrics.truncated > 0 || metrics.capped > 0;
  return (
    <details open={defaultOpen} class="rounded-lg border border-neutral-800 bg-neutral-950">
      <summary class="cursor-pointer select-none px-3 py-2 text-xs text-neutral-400">
        <span class="inline-flex flex-wrap items-center gap-x-2 gap-y-1 align-middle">
          <span class="font-semibold text-neutral-200">Scan coverage</span>
          <span class="text-muted-600">·</span>
          <span><span class="font-mono text-neutral-300">{metrics.ran}</span> ran</span>
          <span class="text-muted-600">·</span>
          {metrics.requestsFailed > 0 ? (
            <span>
              <span class="font-mono text-neutral-300">{metrics.requests}</span> sent,{" "}
              <span class="font-mono text-red-400">{metrics.requestsFailed}</span> failed
            </span>
          ) : (
            <span><span class="font-mono text-neutral-300">{metrics.requests}</span> requests</span>
          )}
          {metrics.skipped > 0 && (
            <>
              <span class="text-muted-600">·</span>
              <span><span class="font-mono text-neutral-300">{metrics.skipped}</span> skipped</span>
            </>
          )}
          {metrics.failed > 0 && (
            <span class="inline-flex items-center rounded-full bg-red-900/40 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-red-400">
              {metrics.failed} failed
            </span>
          )}
          {metrics.incomplete > 0 && (
            <span class="inline-flex items-center rounded-full bg-yellow-900/40 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-yellow-400">
              {metrics.incomplete} incomplete
            </span>
          )}
          {cappedBadge && (
            <span class="inline-flex items-center rounded-full bg-yellow-900/40 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-yellow-400">
              Budget capped{metrics.truncated > 0 ? ` · ${metrics.truncated} point${metrics.truncated !== 1 ? "s" : ""} truncated` : ""}
            </span>
          )}
        </span>
      </summary>
      <div class="overflow-x-auto border-t border-neutral-800">
        <table class="w-full text-xs">
          <thead>
            <tr class="border-b border-neutral-800 bg-neutral-900">
              <th scope="col" class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Scanner</th>
              <th scope="col" class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Status</th>
              <th scope="col" class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Requests</th>
              <th scope="col" class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Points</th>
              <th scope="col" class="px-3 py-2 text-left font-semibold uppercase tracking-wider text-neutral-400">Notes</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-neutral-800">
            {coverage.map((entry, i) => {
              const badge = coverageStatusBadge(entry);
              return (
                <tr key={entry.scanner || i} class="bg-neutral-950 hover:bg-neutral-900/50">
                  <td class="px-3 py-2 font-mono font-semibold uppercase text-neutral-300">{entry.scanner}</td>
                  <td class="px-3 py-2">
                    <span class={`inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${badge.className}`}>
                      {badge.label}
                    </span>
                  </td>
                  <td class="px-3 py-2">{coverageRequests(entry)}</td>
                  <td class="px-3 py-2 text-neutral-300">{coveragePoints(entry)}</td>
                  <td class="max-w-[360px] px-3 py-2 text-neutral-400">{coverageNote(entry)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </details>
  );
}

function IntruderResults({ results, total }: { results: IntruderResult[]; total: number }) {
  if (!results || results.length === 0) {
    return <div class="flex flex-col items-center justify-center py-12 text-sm text-muted-600">No results</div>;
  }
  return (
    <div>
      <div class="mb-2 text-xs text-muted-500">{total} total requests · {results.length} results</div>
      <div class="overflow-x-auto rounded-md border border-neutral-800">
        <table class="w-full text-xs">
          <thead>
            <tr class="border-b border-neutral-800 bg-neutral-900">
              <th class="px-2 py-1.5 text-left font-semibold uppercase tracking-wider text-neutral-400">#</th>
              <th class="px-2 py-1.5 text-left font-semibold uppercase tracking-wider text-neutral-400">Payload</th>
              <th class="px-2 py-1.5 text-left font-semibold uppercase tracking-wider text-neutral-400">Status</th>
              <th class="px-2 py-1.5 text-left font-semibold uppercase tracking-wider text-neutral-400">Length</th>
              <th class="px-2 py-1.5 text-left font-semibold uppercase tracking-wider text-neutral-400">Time</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-neutral-800">
            {results.map(intruderResultRow)}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function RepeaterResult({ result }: { result: RepeaterTaskResult }) {
  const bodyPreview = result.body?.slice(0, 500) + (result.body?.length > 500 ? "..." : "");
  return (
    <div class="space-y-2">
      <div class="flex gap-4 text-xs">
        <span class="font-semibold text-neutral-400">Status:</span>
        <span class={result.status_code >= 400 ? "text-danger-500" : "text-success-500"}>{result.status_code}</span>
        <span class="font-semibold text-neutral-400">Time:</span>
        <span class="text-neutral-300">{result.duration_ms?.toFixed(0)}ms</span>
      </div>
      <pre class="max-h-48 overflow-auto rounded border border-neutral-800 bg-neutral-950 p-2 font-mono text-xs text-neutral-300">{bodyPreview}</pre>
    </div>
  );
}
