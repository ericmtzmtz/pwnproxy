import { useId, useState } from "preact/hooks";
import type { PluginInfo } from "@/api/plugins/types";
import { pluginOrigin, pluginState, pluginStatus, pluginStatusClass } from "@/utils/plugins";
import { togglePluginWithFeedback } from "@/components/plugins/toggleFeedback";

interface PluginRowProps {
  plugin: PluginInfo;
  /** Called after the server answered, so the caller can reload the catalog. */
  onChanged?: () => void;
  /** Flows its queue dropped before scanning (from `GET /workers`). */
  droppedFlows?: number;
}

/**
 * One compact row of the Scanners plugin list: name, full description, state
 * and the activation switch.
 *
 * Everything the old card carried is still here: the state word and its tone
 * (`pluginStatus` / `pluginStatusClass`), where the plugin comes from
 * (`pluginOrigin`), the broken reason (kept in the row's `aria-describedby`),
 * the installed-but-off explanation, and the dropped-flows count. The
 * description is NOT clamped: it is read in full without a hover, and wraps
 * inside the row at 390 px.
 *
 * The switch reflects `plugin.enabled` — the server's effective state — and is
 * never moved on its own: after a toggle the parent reloads the catalog. A
 * broken plugin keeps its switch off and unfocusable-but-readable
 * (`aria-disabled`), because the server answers `409` for it.
 */
export function PluginRow({ plugin, onChanged, droppedFlows = 0 }: PluginRowProps) {
  const [pending, setPending] = useState(false);
  const errorId = useId();
  const detailId = useId();
  const state = pluginState(plugin);
  const broken = state === "broken";
  const needsActivation = state === "disabled" && plugin.source === "installed";

  async function handleClick() {
    if (pending || broken) return;
    setPending(true);
    try {
      await togglePluginWithFeedback(plugin.name);
      onChanged?.();
    } finally {
      setPending(false);
    }
  }

  return (
    <li
      class={`flex flex-col gap-1.5 py-3 sm:flex-row sm:items-start sm:gap-4 ${
        broken ? "bg-danger-900/10" : ""
      }`}
    >
      <div class="min-w-0 flex-1">
        <div class="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
          <span
            class={`text-xs font-semibold uppercase tracking-wider ${
              state === "active" ? "text-neutral-200" : "text-neutral-400"
            }`}
          >
            {plugin.name}
          </span>
          <span class="text-[11px] text-muted-500">{pluginOrigin(plugin)}</span>
          <span class={`text-[11px] font-medium ${pluginStatusClass(plugin)}`}>
            {pluginStatus(plugin)}
          </span>
        </div>
        {plugin.description ? (
          <p id={detailId} class="mt-1 text-xs leading-snug text-neutral-400">
            {plugin.description}
          </p>
        ) : null}
        {broken ? (
          <p
            id={errorId}
            class="mt-1 break-words rounded bg-danger-900/30 px-1.5 py-1 font-mono text-[11px] text-danger-300"
          >
            {plugin.error}
          </p>
        ) : null}
        {needsActivation ? (
          <p class="mt-1 text-[11px] text-muted-500">
            New packages start disabled so nothing scans without your consent.
          </p>
        ) : null}
        {droppedFlows > 0 ? (
          <p
            class="mt-1 text-[11px] font-medium text-warning-300"
            title="Flows skipped before reaching this scanner because its queue was full"
          >
            {droppedFlows.toLocaleString()} flows dropped before scanning
          </p>
        ) : null}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={plugin.enabled}
        aria-label={plugin.name}
        aria-disabled={broken || pending ? "true" : undefined}
        aria-busy={pending ? "true" : undefined}
        aria-describedby={broken ? errorId : plugin.description ? detailId : undefined}
        onClick={handleClick}
        title={
          broken
            ? "This plugin cannot be turned on while it is broken"
            : plugin.enabled
              ? "Turn off"
              : "Turn on"
        }
        class={`relative inline-flex h-5 w-9 shrink-0 items-center self-start rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-primary-500 focus:ring-offset-2 focus:ring-offset-neutral-950 ${
          plugin.enabled ? "bg-solid" : "bg-neutral-700"
        } ${broken ? "cursor-not-allowed opacity-50" : "cursor-pointer"} ${
          pending ? "opacity-60" : ""
        }`}
      >
        <span
          class={`inline-block h-3.5 w-3.5 transform rounded-full bg-knob shadow transition duration-200 ease-in-out ${
            plugin.enabled ? "translate-x-4" : "translate-x-0.5"
          }`}
        />
      </button>
    </li>
  );
}
