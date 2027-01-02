/** @jsxImportSource preact */
import type { AgentSummary } from "@/api/agents/types";
import { cardRouteLine } from "./llmFieldsModel";
import { categoryOf, roleInitials } from "./rolesCategory";
import { roleCardFooter } from "./rolesPageModel";

/**
 * One role in the catalog grid: a real `<button>` so it is reachable and
 * activatable from the keyboard. Everything shown comes from `AgentSummary`
 * — there is no skill count in the list route, so the card never invents one.
 *
 * The model line is the one of `model_route` (what will really be used). A
 * route that is not usable adds a mark with its `title`; the line keeps its
 * height either way. A role with no `model_route` (or a kept `legacy_pin`)
 * shows nothing rather than "Default".
 */
interface RoleCardProps {
  agent: AgentSummary;
  onSelect: (key: string) => void;
}

export function RoleCard({ agent, onSelect }: RoleCardProps) {
  const category = categoryOf(agent.key);
  const enabledLabel = agent.enabled ? "Enabled" : "Disabled";
  const route = agent.model_route ?? null;
  const line = cardRouteLine(route);
  const modelName = line.model;

  return (
    <button
      type="button"
      aria-label={`${agent.name} (${agent.key}) — ${enabledLabel}, version ${agent.version}`}
      onClick={() => onSelect(agent.key)}
      class="relative flex flex-col gap-3 overflow-hidden rounded-xl border border-neutral-800 bg-neutral-900 p-5 text-left transition-colors hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
    >
      <span
        aria-hidden="true"
        class={`absolute inset-x-0 top-0 h-1 rounded-t-xl ${category.accentClass}`}
      />
      <span class="flex items-center gap-3.5">
        <span
          aria-hidden="true"
          class={`inline-flex h-13 w-13 flex-none items-center justify-center rounded-full text-base font-bold ${category.badgeClass}`}
        >
          {roleInitials(agent.key)}
        </span>
        <span class="min-w-0 flex-1">
          <span class="block truncate text-[15px] font-semibold text-neutral-50">
            {agent.name}
          </span>
          <span class="mt-0.5 block truncate font-mono text-xs text-neutral-400">
            {agent.key}
          </span>
        </span>
      </span>

      <span class="inline-flex items-center gap-1.5 text-xs font-semibold text-neutral-300">
        <span
          aria-hidden="true"
          class={`inline-block h-2 w-2 rounded-full ${agent.enabled ? "bg-success-500" : "bg-neutral-600"}`}
        />
        {enabledLabel}
      </span>

      <span class="flex h-4 min-w-0 items-center gap-1.5 text-xs" title={line.title ?? undefined}>
        {modelName !== null ? (
          <span class="min-w-0 truncate font-mono text-neutral-400" title={modelName}>
            {modelName}
          </span>
        ) : null}
        {line.mark !== null ? (
          <span class="flex-none rounded border border-warning-800/60 bg-warning-900/20 px-1 text-[10px] font-semibold text-warning-300">
            {line.mark}
          </span>
        ) : null}
      </span>

      <span class="block border-t border-neutral-800 pt-3 text-xs text-neutral-400">
        {roleCardFooter(agent)}
      </span>
    </button>
  );
}
