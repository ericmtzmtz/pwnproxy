import type { CartographerRunSummary } from "@/api/cartographer/types";
import { formatTimestamp } from "@/utils/formatTimestamp";
import { formatCount } from "./cartographerLabels";

/**
 * Scannable summary of the latest run. No UUIDs, no raw ISO timestamps:
 * counts in words, the LLM pass in plain language and a localized timestamp.
 * A counter the run did not record (null/absent on an old-format run) is
 * never mentioned — not as 0 and not as a dash.
 */

const LLM_LABELS: Record<string, string> = {
  ok: "Active",
  skipped: "Skipped",
  degraded: "Degraded",
};

function SummaryCard({ label, value, sub }: { label: string; value: number; sub?: string }) {
  return (
    <div class="rounded-lg border border-neutral-800 bg-neutral-950 px-3 py-2">
      <p class="text-lg font-bold text-neutral-50">{formatCount(value)}</p>
      <p class="text-[10px] text-neutral-500">{label}</p>
      {sub && <p class="mt-0.5 text-[10px] text-neutral-600">{sub}</p>}
    </div>
  );
}

/** The breakdown under the shadow-routes card: only the buckets the run recorded. */
function routeBreakdown(summary: CartographerRunSummary): string | undefined {
  const parts: string[] = [`${formatCount(summary.blocked_endpoints_count)} blocked`];
  if (typeof summary.observed_endpoints_count === "number") {
    parts.push(`${formatCount(summary.observed_endpoints_count)} observed`);
  }
  // «Unconfirmed, hidden» says something only when there ARE unconfirmed rows;
  // blocked/observed are stated with their zero too (the field came).
  if (typeof summary.unconfirmed_endpoints_count === "number" && summary.unconfirmed_endpoints_count > 0) {
    parts.push(`${formatCount(summary.unconfirmed_endpoints_count)} unconfirmed, hidden`);
  }
  return parts.join(" · ");
}

export function CartographerSummaryCards({ summary }: { summary: CartographerRunSummary }) {
  const llmLabel = LLM_LABELS[summary.llm_status] ?? summary.llm_status;
  const statusLabel =
    summary.status === "completed" ? "Completed" : summary.status === "failed" ? "Failed" : "Running";
  const statusCls =
    summary.status === "completed"
      ? "bg-green-900/40 text-green-400"
      : summary.status === "failed"
        ? "bg-red-900/40 text-red-400"
        : "bg-yellow-900/40 text-yellow-400";
  // Rows the run's traffic budget cut: a warning, shown only when some were
  // dropped (the sentence names the budget the run keeps).
  const dropped =
    typeof summary.traffic_rows_dropped === "number" && summary.traffic_rows_dropped > 0
      ? summary.traffic_rows_dropped
      : null;

  return (
    <div class="space-y-3">
      <div class="flex flex-wrap items-center gap-2">
        <span class={`inline-block rounded-full px-2 py-0.5 text-[10px] font-semibold ${statusCls}`}>
          {statusLabel}
        </span>
        <span class="text-xs text-neutral-400">
          LLM semantic pass: <span class="font-medium text-neutral-200">{llmLabel}</span>
        </span>
        {summary.llm_status === "degraded" && summary.llm_note && (
          <span class="text-xs text-yellow-500">{summary.llm_note}</span>
        )}
        <span class="ml-auto text-[11px] text-neutral-500">
          {summary.finished_at ? "Finished" : "Started"} {formatTimestamp(summary.finished_at || summary.started_at)}
        </span>
      </div>
      <div class="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <SummaryCard
          label="Shadow routes"
          value={summary.shadow_endpoints_count}
          sub={routeBreakdown(summary)}
        />
        <SummaryCard
          label="Ghost fields"
          value={summary.unsent_ghost_fields_count + summary.blind_write_fields_count}
          sub={`${summary.unsent_ghost_fields_count} unsent · ${summary.blind_write_fields_count} blind write`}
        />
        <SummaryCard
          label="High-risk boundaries"
          value={summary.high_risk_boundaries_count}
          sub={`${summary.websockets_count} WebSocket routes`}
        />
        <SummaryCard
          label="Bundles & slices"
          value={summary.bundles_scanned}
          sub={`${summary.slices_total} slices · ${summary.static_assets_fetched} assets fetched${
            summary.bundles_from_cache > 0 ? ` · ${summary.bundles_from_cache} cached` : ""
          }`}
        />
      </div>
      {dropped !== null && (
        <div
          class="rounded-md border border-warning-800 bg-warning-900/20 px-3 py-2 text-xs text-warning-300"
          role="status"
        >
          {formatCount(dropped)} routes left out: the run keeps 10,000
        </div>
      )}
    </div>
  );
}