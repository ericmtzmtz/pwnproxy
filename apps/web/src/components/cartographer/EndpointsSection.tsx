import { useState } from "preact/hooks";
import type { EndpointEntry } from "@/api/cartographer/types";
import {
  NO_HOST_MESSAGE,
  NOT_TARGETABLE_MESSAGE,
  effectiveHost,
  sendEndpointToRepeater,
  sendEndpointToScanner,
  targetUnavailableMessage,
} from "./cartographerActions";
import { endpointKindLabel, shortAsset } from "./cartographerLabels";
import { DiscardedBadge, discardedRowClass } from "./cartographerDiscards";
import { CategoryBadge, DataTable, EmptySection, Notes, RiskBadge, Snippet } from "./cartographerBits";

type EndpointAction = "repeater" | "scanner";

function keyList(label: string, keys: string[]): preact.JSX.Element {
  return (
    <span class="block">
      <span class="text-neutral-500">{label}: </span>
      {keys.length > 0 ? (
        <span class="font-mono text-[11px] text-neutral-300">{keys.join(", ")}</span>
      ) : (
        <span class="text-neutral-600">—</span>
      )}
    </span>
  );
}

/**
 * Shadow endpoints (present in JS, never seen in traffic) and blocked
 * endpoints (attempted, but stopped by a gate). Keys/gates/sinks are rendered
 * as readable words; the raw slice stays behind a details toggle.
 */
export function EndpointsSection({ entries }: { entries: EndpointEntry[] }) {
  const [busyKey, setBusyKey] = useState<string | null>(null);

  if (entries.length === 0) {
    return <EmptySection text="No endpoints recorded for these filters." />;
  }

  async function send(entry: EndpointEntry, action: EndpointAction, key: string) {
    setBusyKey(key);
    try {
      if (action === "repeater") await sendEndpointToRepeater(entry);
      else sendEndpointToScanner(entry);
    } finally {
      setBusyKey(null);
    }
  }

  return (
    <DataTable
      headers={["Risk", "Category", "Kind", "Route", "Keys / gates / sinks", "Traffic", "Notes", "Actions"]}
    >
      {entries.map((entry, index) => {
        const rowKey = `${entry.host}${entry.path_template}:${index}`;
        const host = effectiveHost(entry);
        // Server rule (`can_target`): rows without a concrete host stay readable
        // but never build a URL nor trigger active actions.
        const unavailable = targetUnavailableMessage(entry);
        const candidates = Array.isArray(entry.candidate_hosts)
          ? entry.candidate_hosts.filter((candidate) => Boolean(candidate))
          : [];
        const otherCandidates = candidates.filter((candidate) => candidate !== host);
        // Server flag (D19): the default view hides this row; it is only listed
        // when `Show discarded` is on. The badge carries the word, never color alone.
        const discarded = entry.discarded === true;
        const buttonCls =
          "rounded border border-primary-700 px-2 py-1 text-[11px] font-medium text-primary-300 transition-colors hover:bg-primary-900/30 hover:text-primary-200 disabled:cursor-not-allowed disabled:opacity-50";
        return (
          <tr key={rowKey} class={`border-t border-neutral-800 align-top${discardedRowClass(discarded)}`}>
            <td class="px-3 py-2">
              <RiskBadge risk={entry.risk} />
            </td>
            <td class="px-3 py-2">
              <CategoryBadge category={entry.category} />
            </td>
            <td class="px-3 py-2">
              <span class="flex flex-col items-start gap-1">
                <span
                  class={`inline-block whitespace-nowrap rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                    entry.kind === "blocked"
                      ? "bg-red-900/40 text-red-400"
                      : entry.kind === "observed"
                        ? "bg-neutral-800 text-neutral-300"
                        : "bg-blue-900/40 text-blue-400"
                  }`}
                >
                  {endpointKindLabel(entry.kind)}
                </span>
                {discarded && <DiscardedBadge />}
              </span>
            </td>
            <td class="break-all px-3 py-2">
              <span class={`block font-mono text-[11px] ${discarded ? "text-neutral-300" : "text-neutral-200"}`}>
                {entry.method} {host}
                {entry.path_template}
              </span>
              {!host && (
                <span class="mt-0.5 block text-[10px] text-warning-300" title={NO_HOST_MESSAGE}>
                  No host resolved — cannot build a URL
                </span>
              )}
              {host && unavailable !== null && (
                <span
                  class="mt-0.5 block text-[10px] text-warning-300"
                  title={NOT_TARGETABLE_MESSAGE}
                >
                  Not a concrete destination
                </span>
              )}
              {otherCandidates.length > 0 && (
                <span
                  class="mt-0.5 block font-mono text-[10px] text-neutral-500"
                  title={`Candidate hosts: ${candidates.join(", ")}`}
                >
                  candidates: {otherCandidates.join(", ")}
                </span>
              )}
              {entry.operation_key && (
                <span class="block font-mono text-[10px] text-neutral-500" title={entry.operation_key}>
                  operation: {entry.operation_key}
                </span>
              )}
              <span class="mt-0.5 block font-mono text-[10px] text-neutral-600" title={entry.source_asset}>
                {shortAsset(entry.source_asset)}
              </span>
            </td>
            <td class="max-w-[220px] px-3 py-2">
              {keyList("Body", entry.body_keys)}
              {keyList("Query", entry.query_keys)}
              {keyList("Gates", entry.required_gates)}
              {keyList("Sinks", entry.sink_tags)}
            </td>
            <td class="px-3 py-2 text-[11px] text-neutral-400">
              {entry.hit_count > 0 ? (
                <>
                  Seen {entry.hit_count}×
                  {entry.observed_statuses.length > 0 && (
                    <span class="block font-mono text-[10px] text-neutral-500">
                      {entry.observed_statuses.join(", ")}
                    </span>
                  )}
                </>
              ) : (
                <span class="text-neutral-600">Never observed</span>
              )}
            </td>
            <td class="max-w-[240px] px-3 py-2">
              <Notes text={entry.semantic_notes} />
              <Snippet text={entry.slice_snippet} />
            </td>
            <td class="px-3 py-2">
              <span class="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  class={buttonCls}
                  title={unavailable ?? undefined}
                  disabled={unavailable !== null || busyKey === `${rowKey}:repeater`}
                  onClick={() => send(entry, "repeater", `${rowKey}:repeater`)}
                >
                  Repeater
                </button>
                <button
                  type="button"
                  class={buttonCls}
                  title={unavailable ?? undefined}
                  disabled={unavailable !== null || busyKey === `${rowKey}:scanner`}
                  onClick={() => send(entry, "scanner", `${rowKey}:scanner`)}
                >
                  Scan
                </button>
              </span>
            </td>
          </tr>
        );
      })}
    </DataTable>
  );
}