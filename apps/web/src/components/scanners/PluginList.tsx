import type { PluginInfo } from "@/api/plugins/types";
import { PluginRow } from "./PluginRow";

interface PluginListProps {
  plugins: PluginInfo[];
  pluginsLoaded: boolean;
  pluginsError: string | null;
  /** Per-scanner flows its queue dropped before scanning (`GET /workers`). */
  droppedFlows: Record<string, number>;
  /** Reload the catalog after a toggle (the server decides the new state). */
  onChanged: () => void;
}

/**
 * The Scanners plugin list: one compact row per plugin instead of a card
 * grid, so the always-relevant sections above (the New Scan form and the
 * scan history) stay in view. Every state the card grid had is kept per row:
 * loading, empty catalog, catalog failed, broken, installed-but-off, dropped
 * flows.
 */
export function PluginList({
  plugins,
  pluginsLoaded,
  pluginsError,
  droppedFlows,
  onChanged,
}: PluginListProps) {
  if (pluginsError !== null) {
    return (
      <div role="alert" class="rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2">
        <p class="text-xs font-medium text-danger-400">Plugin catalog unavailable</p>
        <p class="mt-0.5 break-words text-[11px] text-neutral-400">{pluginsError}</p>
      </div>
    );
  }
  if (plugins.length === 0) {
    return (
      <div class="rounded-md border border-dashed border-neutral-800 px-3 py-6 text-center text-xs text-muted-500">
        {pluginsLoaded ? "No plugins discovered" : "Loading plugins..."}
      </div>
    );
  }
  return (
    <ul class="divide-y divide-neutral-800">
      {plugins.map((p) => (
        <PluginRow
          key={p.name}
          plugin={p}
          onChanged={onChanged}
          droppedFlows={droppedFlows[p.name] ?? 0}
        />
      ))}
    </ul>
  );
}
