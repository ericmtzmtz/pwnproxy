import type { CartographerRunSummary } from "@/api/cartographer/types";
import { formatTimestamp } from "@/utils/formatTimestamp";

/**
 * Scannable summary of the latest run. No UUIDs, no raw ISO timestamps:
 * counts in words, the LLM pass in plain language and a localized timestamp.
 */

const LLM_LABELS: Record<string, string> = {
  ok: "Active",
  skipped: "Skipped",
  degraded: "Degraded",
};

function SummaryCard({ label, value, sub }: { label: string; value: number; sub?: string }) {
  return (
    <div class="rounded-lg border border-neutral-800 bg-neutral-950 px-3 py-2">
      <p class="text-lg font-bold text-neutral-50">{value}</p>
      <p class="text-[10px] text-neutral-500">{label}</p>
      {sub && <p class="mt-0.5 text-[10px] text-neutral-600">{sub}</p>}
    </div>
  );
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
          label="Shadow & blocked routes"
          value={summary.shadow_endpoints_count}
          sub={`${summary.blocked_endpoints_count} blocked in traffic`}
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
    </div>
  );
}