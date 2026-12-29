import type { BoundaryEntry } from "@/api/cartographer/types";
import { boundaryTypeLabel, shortAsset } from "./cartographerLabels";
import { DataTable, EmptySection, Notes, RiskBadge, SignalChip, Snippet } from "./cartographerBits";

/**
 * JavaScript runtime boundaries: message/IPC sinks that accept data from the
 * page or other frames. Internal offsets are never shown — only the security
 * signals that matter to a tester.
 */
export function BoundariesSection({ entries }: { entries: BoundaryEntry[] }) {
  if (entries.length === 0) {
    return <EmptySection text="No JavaScript boundaries recorded for these filters." />;
  }
  return (
    <DataTable headers={["Risk", "Type", "Asset", "Security signals", "Callback", "Notes"]}>
      {entries.map((entry, index) => (
        <tr key={index} class="border-t border-neutral-800 align-top">
          <td class="px-3 py-2">
            <RiskBadge risk={entry.risk} />
          </td>
          <td class="px-3 py-2 font-medium text-neutral-200">{boundaryTypeLabel(entry.boundary_type)}</td>
          <td class="px-3 py-2">
            <span class="font-mono text-[11px] text-neutral-400" title={entry.source_asset}>
              {shortAsset(entry.source_asset)}
            </span>
          </td>
          <td class="px-3 py-2">
            <span class="flex flex-wrap gap-1">
              {entry.war_exposed && (
                <SignalChip tone="red" label="WAR exposed" title="Exposed in manifest web_accessible_resources to arbitrary web origins" />
              )}
              {entry.checks_origin ? (
                <SignalChip tone="green" label="Origin checked" />
              ) : (
                <SignalChip tone="red" label="No origin check" title="Handler does not verify the message origin" />
              )}
              {entry.forwards_to_ipc && (
                <SignalChip tone="amber" label="IPC forward" title="Data is forwarded to a privileged IPC channel" />
              )}
              {entry.nullable_strict_equality_risk && (
                <SignalChip tone="amber" label="Nullable ===" title="Strict equality against a nullable value" />
              )}
            </span>
          </td>
          <td class="px-3 py-2 text-neutral-300">
            {entry.callback_name || <span class="text-neutral-600">—</span>}
            {entry.callback_resolved_hops > 0 && (
              <span class="ml-1 text-[10px] text-neutral-500">
                ({entry.callback_resolved_hops} hop{entry.callback_resolved_hops === 1 ? "" : "s"} to sink)
              </span>
            )}
          </td>
          <td class="px-3 py-2">
            <Notes text={entry.semantic_notes} />
            <Snippet text={entry.slice_snippet} />
          </td>
        </tr>
      ))}
    </DataTable>
  );
}