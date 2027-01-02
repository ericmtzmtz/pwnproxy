import { Fragment } from "preact";
import type { ComponentChildren } from "preact";
import { useEffect, useState } from "preact/hooks";
import { deleteFinding, deleteFindings, triageFeedback } from "@/api/findings/calls";
import { createTab } from "@/api/repeater/calls";
import { buildScanTargetQuery } from "@/utils/scanTarget";
import { goTo } from "@/navigation/goTo";
import type { Finding, ResponseData } from "@/api/findings/types";
import { findingSource } from "@/components/dashboard/findingSource";
import { formatDateTimeShort, formatTimestamp } from "@/utils/formatTimestamp";
import { formatBytes } from "@/utils/formatBytes";
import { ErrorBoundary } from "@/components/ErrorBoundary";

interface FindingsTableProps {
  findings: Finding[];
  onDeleted?: (id: number) => void;
  /** What the empty box says: "none yet" and "none match" are different truths. */
  emptyMessage?: string;
  /** One sentence on what to do about it, when there is a real next step. */
  emptyHint?: string;
  /** The one real next step of the empty box: Clear filters or Open Scanners. */
  emptyAction?: ComponentChildren;
}

const severityColors: Record<string, string> = {
  critical: "text-red-400",
  high: "text-orange-400",
  medium: "text-yellow-400",
  low: "text-blue-400",
  info: "text-neutral-400",
};

const scannerColors: Record<string, string> = {
  sqli: "text-red-300",
  xss: "text-orange-300",
  lfi: "text-yellow-300",
  xxe: "text-purple-300",
  ssrf: "text-cyan-300",
  pwnagent: "text-blue-300",
};

function truncateUrl(url: string, max = 50): string {
  if (url.length <= max) return url;
  return url.slice(0, max) + "…";
}

const triageBadge: Record<string, string> = {
  true_positive: "bg-green-900/40 text-green-400",
  false_positive: "bg-neutral-800 text-muted-500 line-through",
  uncertain: "bg-yellow-900/40 text-yellow-400",
};

const confidenceBadge: Record<string, string> = {
  confirmed: "bg-red-900/50 text-red-300",
  inferred: "bg-blue-900/50 text-blue-300",
  tentative: "bg-neutral-800 text-neutral-400",
};

function TriageCell({ f }: { f: Finding }) {
  if (!f.triage_verdict) {
    return (
      <span class="inline-flex items-center gap-1.5 text-xs text-muted-600">
        <span class={`rounded px-1 py-0.5 font-semibold ${confidenceBadge[f.confidence] ?? "bg-neutral-800 text-neutral-400"}`}>
          {f.confidence}
        </span>
        pending
      </span>
    );
  }
  const score = typeof f.triage_score === "number" ? f.triage_score.toFixed(2) : "";
  return (
    <span class="inline-flex items-center gap-1.5">
      <span
        class={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-semibold ${triageBadge[f.triage_verdict] ?? "bg-neutral-800 text-neutral-400"}`}
        title={f.triage_reason ?? ""}
      >
        {f.triage_verdict === "true_positive" ? "TP" : f.triage_verdict === "false_positive" ? "FP" : "?"}
        {score && <span class="font-mono opacity-70">{score}</span>}
      </span>
      <span
        class={`rounded px-1 py-0.5 text-xs font-semibold ${confidenceBadge[f.confidence] ?? "bg-neutral-800 text-neutral-400"}`}
        title="Scanner confidence"
      >
        {f.confidence}
      </span>
    </span>
  );
}

function toast(severity: string, message: string) {
  const title = severity === "error" ? "Error" : "Done";
  window.dispatchEvent(new CustomEvent("pwnproxy-toast", { detail: { title, message, severity } }));
}

/** The response that triggered the finding: status and size on the summary, body on demand. */
function ResponseBlock({ response }: { response: ResponseData }) {
  const { status, body, body_truncated, length } = response;
  if (body == null || body === "") {
    return (
      <div class="text-xs text-neutral-400">
        <span class="font-semibold text-neutral-300">Response:</span>{" "}
        <span class="font-mono">{status}</span> · <span class="font-mono">{formatBytes(length)}</span> ·{" "}
        <span class="text-muted-500">No body</span>
      </div>
    );
  }
  return (
    <details class="text-xs text-neutral-400">
      <summary class="cursor-pointer select-none">
        <span class="font-semibold text-neutral-300">Response:</span>{" "}
        <span class="font-mono">{status}</span> · <span class="font-mono">{formatBytes(length)}</span>
      </summary>
      <div class="mt-1.5 space-y-1">
        <pre
          role="region"
          aria-label="Response body"
          tabIndex={0}
          class="max-h-64 overflow-auto rounded border border-neutral-800 bg-neutral-950 p-2"
        ><code>{body}</code></pre>
        {body_truncated && <p class="text-muted-500">Response body truncated</p>}
      </div>
    </details>
  );
}

export function FindingsTable({
  findings,
  onDeleted,
  emptyMessage = "No findings",
  emptyHint,
  emptyAction,
}: FindingsTableProps) {
  const [expanded, setExpanded] = useState<number | null>(null);
  const [busy, setBusy] = useState<Record<string, boolean>>({});
  const [triageOverride, setTriageOverride] = useState<Record<number, Finding>>({});
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [deletingSelected, setDeletingSelected] = useState(false);

  const allSelected = findings.length > 0 && findings.every((f) => selected.has(f.id));

  function toggleSelect(id: number) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleSelectAll() {
    setSelected((prev) => {
      const next = new Set(prev);
      if (allSelected) {
        for (const f of findings) next.delete(f.id);
      } else {
        for (const f of findings) next.add(f.id);
      }
      return next;
    });
  }

  async function handleDeleteSelected() {
    if (selected.size === 0) return;
    setDeletingSelected(true);
    try {
      await deleteFindings([...selected]);
      const ids = [...selected];
      toast("success", `Deleted ${ids.length} finding${ids.length > 1 ? "s" : ""}`);
      setSelected(new Set());
      for (const id of ids) onDeleted?.(id);
    } catch (err: any) {
      toast("error", err.message ?? "Failed to delete findings");
    } finally {
      setDeletingSelected(false);
    }
  }

  useEffect(() => {
    const handler = (e: Event) => {
      const d = (e as CustomEvent).detail as { finding_id?: number; verdict?: string; method?: string; score?: number | null; reason?: string | null };
      if (!d?.finding_id || !d.verdict) return;
      setTriageOverride((prev) => ({
        ...prev,
        [d.finding_id as number]: {
          ...(prev[d.finding_id as number] ?? findings.find((f) => f.id === d.finding_id)),
          id: d.finding_id as number,
          triage_verdict: d.verdict as Finding["triage_verdict"],
          triage_method: (d.method ?? "heuristic") as Finding["triage_method"],
          triage_score: d.score ?? null,
          triage_reason: d.reason ?? null,
        } as Finding,
      }));
    };
    window.addEventListener("pwnproxy-triage-updated", handler);
    return () => window.removeEventListener("pwnproxy-triage-updated", handler);
  }, [findings]);

  if (findings.length === 0) {
    // No check mark here on purpose: an empty table is not a clean bill of
    // health, and a green tick in front of "No findings" reads like one.
    return (
      <div class="flex flex-col items-center justify-center rounded-lg border border-dashed border-neutral-800 py-12 text-muted-600">
        <p class="text-sm text-neutral-400">{emptyMessage}</p>
        {emptyHint && <p class="mt-1 text-xs text-muted-500">{emptyHint}</p>}
        {emptyAction && <div class="mt-3">{emptyAction}</div>}
      </div>
    );
  }

  return (
    <div class="overflow-x-auto rounded-lg border border-neutral-800" style="min-height:580px">
      <div class="flex items-center justify-between border-b border-neutral-800 bg-neutral-900 px-3 py-2">
        <label class="flex cursor-pointer items-center gap-2 text-xs text-neutral-400">
          <input
            type="checkbox"
            checked={allSelected}
            onChange={toggleSelectAll}
            class="h-3.5 w-3.5 accent-primary-500"
          />
          Select all on page ({findings.length})
        </label>
        {selected.size > 0 && (
          <button
            onClick={handleDeleteSelected}
            disabled={deletingSelected}
            class="inline-flex items-center gap-1 rounded bg-red-900/40 px-2.5 py-1 text-xs font-semibold uppercase tracking-wider text-red-400 transition-colors hover:bg-red-800/60 disabled:opacity-50"
          >
            {deletingSelected ? "Deleting..." : `Delete selected (${selected.size})`}
          </button>
        )}
      </div>
      <table class="w-full text-sm">
        <thead>
          <tr class="border-b border-neutral-800 bg-neutral-900">
            <th class="w-8 px-2 py-2"></th>
            <th class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Severity</th>
            <th class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Method</th>
            <th class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">URL</th>
            <th class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Param</th>
            <th class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Scanner</th>
            <th class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Triage</th>
            <th class="px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider text-neutral-400">Time</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-neutral-800">
          {findings.map((raw) => {
            const f = triageOverride[raw.id] ?? raw;
            const key = `${f.scanner}-${f.id}`;
            const isOpen = expanded === f.id;
            const isBusy = busy[key];
            const isSelected = selected.has(f.id);
            return (
              <Fragment key={key}>
                <tr
                  onClick={() => setExpanded(isOpen ? null : f.id)}
                  class={`cursor-pointer bg-neutral-950 hover:bg-neutral-900/50 ${isSelected ? "bg-primary-950/40" : ""}`}
                >
                  <td class="px-2 py-2">
                    <input
                      type="checkbox"
                      checked={isSelected}
                      onClick={(e) => e.stopPropagation()}
                      onChange={() => toggleSelect(f.id)}
                      class="h-3.5 w-3.5 accent-primary-500"
                    />
                  </td>
                  <td class={`px-3 py-2 text-xs font-semibold ${severityColors[f.severity] ?? "text-neutral-400"}`}>
                    {f.severity}
                    {(f.occurrences ?? 1) > 1 && (
                      <span
                        class="ml-1 rounded bg-neutral-800 px-1 py-0.5 text-xs font-semibold text-neutral-300"
                        title={`Seen ${f.occurrences} times${f.last_seen ? ` — last ${formatTimestamp(f.last_seen)}` : ""}`}
                      >
                        ×{f.occurrences}
                      </span>
                    )}
                  </td>
                  <td class="px-3 py-2 text-xs text-neutral-400">{f.method || "—"}</td>
                  <td class="max-w-[300px] truncate px-3 py-2 text-xs text-neutral-300" title={f.url}>
                    {truncateUrl(f.url)}
                  </td>
                  <td class="px-3 py-2 font-mono text-xs text-neutral-400">{f.param_name || "—"}</td>
                  <td class={`px-3 py-2 text-xs font-semibold uppercase ${scannerColors[f.scanner] ?? "text-neutral-400"}`}>
                    {f.scanner}
                  </td>
                  <td class="px-3 py-2"><TriageCell f={f} /></td>
                  <td class="whitespace-nowrap px-3 py-2 text-xs text-muted-500">
                    {/* Repeated findings are dated by their latest sighting. */}
                    {(f.occurrences ?? 1) > 1 && f.last_seen ? (
                      <span title={formatTimestamp(f.last_seen)}>{formatDateTimeShort(f.last_seen)}</span>
                    ) : (
                      <span title={formatTimestamp(f.timestamp)}>{formatDateTimeShort(f.timestamp)}</span>
                    )}
                  </td>
                </tr>
                {isOpen && (
                  <ErrorBoundary key={`${key}-detail-boundary`} findingId={f.id}>
                  <tr key={`${key}-detail`} class="bg-neutral-900">
                    <td colspan={8} class="px-6 py-3">
                      <div class="space-y-2">
                        {f.payload && (
                          <div class="text-xs text-neutral-400">
                            <span class="font-semibold text-neutral-300">Payload:</span>{" "}
                            <code class="rounded bg-neutral-800 px-1.5 py-0.5 font-mono text-neutral-200">{f.payload}</code>
                          </div>
                        )}
                        {f.technique && (
                          <div class="text-xs text-neutral-400">
                            <span class="font-semibold text-neutral-300">Technique:</span> {f.technique}
                          </div>
                        )}
                        {(() => {
                          const source = findingSource(f);
                          if (!source) return null;
                          return (
                            <div class="text-xs text-neutral-400">
                              <span class="font-semibold text-neutral-300">Found by:</span> {source.reportedBy}
                              {source.reportedScanner && <span class="text-muted-500"> · reported as {source.reportedScanner}</span>}
                            </div>
                          );
                        })()}
                        {f.evidence && (
                          <div class="text-xs text-neutral-400">
                            <span class="font-semibold text-neutral-300">Evidence:</span>{" "}
                            <code class="rounded bg-neutral-800 px-1.5 py-0.5 font-mono text-neutral-200">{f.evidence}</code>
                          </div>
                        )}
                        {f.response_data && <ResponseBlock response={f.response_data} />}
                        {f.triage_verdict && (
                          <div class="text-xs text-neutral-400">
                            <span class="font-semibold text-neutral-300">Triage:</span>{" "}
                            <span class={`rounded px-1.5 py-0.5 text-xs font-semibold ${triageBadge[f.triage_verdict] ?? ""}`}>{f.triage_verdict}</span>{" "}
                            <span class="font-mono text-muted-500">{typeof f.triage_score === "number" ? f.triage_score.toFixed(2) : "—"}</span>
                            {f.triage_method && <span class="ml-1 text-muted-600">via {f.triage_method}</span>}
                            {f.triage_reason && <span class="ml-1 text-muted-500">· {f.triage_reason}</span>}
                          </div>
                        )}
                        <div class="flex items-center gap-2 pt-1">
                          <button
                            onClick={async (e) => {
                              e.stopPropagation();
                              setBusy((prev) => ({ ...prev, [key]: true }));
                              try {
                                let raw: string;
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
                                  raw = `${rd.method || "GET"} ${rd.url} HTTP/1.1\n${headers}${body}`;
                                  tabName = `${rd.method || "GET"} ${path.slice(0, 30)}`;
                                } else {
                                  const u = new URL(f.url);
                                  const path = u.pathname + u.search;
                                  const method = f.method || "GET";
                                  let headers = `Host: ${u.host}\nUser-Agent: pwnproxy-repeater/0.1\nAccept: */*`;
                                  if (f.param_location === "header" && f.param_name && f.payload) {
                                    headers = `Host: ${u.host}\n${f.param_name}: ${f.payload}\nAccept: */*`;
                                  }
                                  raw = `${method} ${f.url} HTTP/1.1\n${headers}\n\n`;
                                  tabName = `${method} ${path.slice(0, 30)}`;
                                }
                                const tab = await createTab({ name: tabName, raw_request: raw });
                                new BroadcastChannel("pwnproxy-repeater").postMessage({ type: "new-tab", focusId: tab.id });
                                window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
                                  detail: { title: "Sent to Repeater", message: `Tab #${tab.id} created`, severity: "success", navTo: "/repeater" },
                                }));
                              } catch {
                                window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
                                  detail: { title: "Error", message: "Failed to create repeater tab", severity: "error" },
                                }));
                              } finally {
                                setBusy((prev) => ({ ...prev, [key]: false }));
                              }
                            }}
                            disabled={isBusy}
                            class="cursor-pointer rounded bg-neutral-800 px-2.5 py-1 text-xs font-medium text-neutral-300 transition-colors hover:bg-neutral-700 disabled:opacity-50"
                          >
                            {isBusy ? "..." : "Send to Repeater"}
                          </button>
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              goTo(buildScanTargetQuery({
                                method: f.method,
                                url: f.url,
                                headers: {},
                                body: null,
                                request_data: f.request_data ?? null,
                              }));
                            }}
                            class="cursor-pointer rounded bg-neutral-800 px-2.5 py-1 text-xs font-medium text-neutral-300 transition-colors hover:bg-neutral-700"
                            title="Send to Scanner"
                          >
                            Send to Scanner
                          </button>
                          <button
                            disabled={isBusy}
                            onClick={async (e) => {
                              e.stopPropagation();
                              setBusy((prev) => ({ ...prev, [key]: true }));
                              try {
                                await deleteFinding(f.id);
                                toast("success", `Deleted finding #${f.id}`);
                                onDeleted?.(f.id);
                              } catch (err: any) {
                                toast("error", err.message);
                              } finally {
                                setBusy((prev) => ({ ...prev, [key]: false }));
                              }
                            }}
                            class="cursor-pointer rounded bg-neutral-800 px-2.5 py-1 text-xs font-medium text-neutral-400 transition-colors hover:bg-red-800/40 hover:text-red-400 disabled:opacity-50"
                          >
                            {isBusy ? "..." : "Delete"}
                          </button>
                          <button
                            disabled={isBusy}
                            onClick={async (e) => {
                              e.stopPropagation();
                              setBusy((prev) => ({ ...prev, [key]: true }));
                              try {
                                await triageFeedback(f.id, "true_positive");
                                setTriageOverride((prev) => ({ ...prev, [f.id]: { ...f, triage_verdict: "true_positive", triage_method: "human" } }));
                                toast("success", `Marked #${f.id} as true positive`);
                              } catch (err: any) {
                                toast("error", err.message);
                              } finally {
                                setBusy((prev) => ({ ...prev, [key]: false }));
                              }
                            }}
                            class="cursor-pointer rounded bg-neutral-800 px-2.5 py-1 text-xs font-medium text-green-400 transition-colors hover:bg-green-900/40 disabled:opacity-50"
                          >
                            {isBusy ? "..." : "Mark TP"}
                          </button>
                          <button
                            disabled={isBusy}
                            onClick={async (e) => {
                              e.stopPropagation();
                              setBusy((prev) => ({ ...prev, [key]: true }));
                              try {
                                await triageFeedback(f.id, "false_positive");
                                setTriageOverride((prev) => ({ ...prev, [f.id]: { ...f, triage_verdict: "false_positive", triage_method: "human" } }));
                                toast("success", `Marked #${f.id} as false positive`);
                              } catch (err: any) {
                                toast("error", err.message);
                              } finally {
                                setBusy((prev) => ({ ...prev, [key]: false }));
                              }
                            }}
                            class="cursor-pointer rounded bg-neutral-800 px-2.5 py-1 text-xs font-medium text-yellow-400 transition-colors hover:bg-yellow-800/40 disabled:opacity-50"
                          >
                            {isBusy ? "..." : "Mark FP"}
                          </button>
                        </div>
                      </div>
                    </td>
                  </tr>
                  </ErrorBoundary>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
