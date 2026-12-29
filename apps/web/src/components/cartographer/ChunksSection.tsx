import type { ChunkManifestEntry } from "@/api/cartographer/types";
import { shortAsset, sourcemapLabel, trafficStatusLabel } from "./cartographerLabels";
import { DataTable, EmptySection } from "./cartographerBits";

/**
 * Lazy chunks discovered in the bundles: which ones the traffic actually
 * loaded, which stayed hidden (attack surface the app never exercises) and
 * whether their sourcemaps could be fetched.
 */
export function ChunksSection({ entries }: { entries: ChunkManifestEntry[] }) {
  if (entries.length === 0) {
    return <EmptySection text="No chunks recorded for these filters." />;
  }
  return (
    <DataTable headers={["Chunk", "Priority", "Traffic status", "Sourcemap"]}>
      {entries.map((entry, index) => (
        <tr key={index} class="border-t border-neutral-800 align-top">
          <td class="px-3 py-2">
            <span class="block font-mono text-[11px] text-neutral-200" title={entry.chunk_url}>
              {shortAsset(entry.chunk_url)}
            </span>
            {entry.chunk_label && (
              <span class="block text-[10px] text-neutral-500" title={entry.from_asset}>
                {entry.chunk_label}
              </span>
            )}
          </td>
          <td class="px-3 py-2 font-mono text-[11px] text-neutral-300">{entry.priority_score}</td>
          <td class="px-3 py-2">
            <span
              class={`inline-block rounded px-1.5 py-0.5 text-[10px] font-medium ${
                entry.loaded_in_traffic ? "bg-green-900/40 text-green-400" : "bg-neutral-800 text-neutral-300"
              }`}
            >
              {trafficStatusLabel(entry.loaded_in_traffic, entry.truncated_in_traffic)}
            </span>
          </td>
          <td class="px-3 py-2">
            <span
              class={`text-[11px] ${
                entry.fetched ? "text-green-400" : entry.sourcemap_status && entry.sourcemap_status !== "none" ? "text-yellow-400" : "text-neutral-500"
              }`}
            >
              {sourcemapLabel(entry.fetched, entry.sourcemap_status)}
            </span>
          </td>
        </tr>
      ))}
    </DataTable>
  );
}