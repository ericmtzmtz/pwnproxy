import type { WebSocketRouteEntry } from "@/api/cartographer/types";
import { shortAsset } from "./cartographerLabels";
import { Chips, DataTable, EmptySection, Snippet } from "./cartographerBits";

/**
 * WebSocket routes found in the JavaScript: endpoint templates, the in-band
 * actions they accept and how they authenticate. No row actions — a WS route
 * is not a plain HTTP request.
 */
export function WebSocketsSection({ entries }: { entries: WebSocketRouteEntry[] }) {
  if (entries.length === 0) {
    return <EmptySection text="No WebSocket routes recorded for these filters." />;
  }
  return (
    <DataTable headers={["URL", "Auth mode", "In-band actions", "Asset", "Snippet"]}>
      {entries.map((entry, index) => (
        <tr key={index} class="border-t border-neutral-800 align-top">
          <td class="px-3 py-2 font-mono text-[11px] text-neutral-200">
            {entry.scheme}://{entry.url_template}
          </td>
          <td class="px-3 py-2 text-neutral-300">{entry.auth_mode || <span class="text-neutral-600">—</span>}</td>
          <td class="px-3 py-2">
            <Chips items={entry.inband_actions} />
          </td>
          <td class="px-3 py-2">
            <span class="font-mono text-[11px] text-neutral-400" title={entry.source_asset}>
              {shortAsset(entry.source_asset)}
            </span>
          </td>
          <td class="px-3 py-2">
            <Snippet text={entry.slice_snippet} />
          </td>
        </tr>
      ))}
    </DataTable>
  );
}