/**
 * Small shared presentational pieces for the cartographer sections: risk
 * badges, per-row code snippets (plain text, never innerHTML), chip lists and
 * the per-section empty state.
 */

const RISK_CLASSES: Record<string, string> = {
  high: "bg-red-900/40 text-red-400",
  medium: "bg-yellow-900/40 text-yellow-400",
  low: "bg-green-900/40 text-green-400",
};

export function RiskBadge({ risk }: { risk: string }) {
  const cls = RISK_CLASSES[risk] ?? "bg-neutral-800 text-neutral-400";
  return (
    <span class={`inline-block rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${cls}`}>
      {risk || "—"}
    </span>
  );
}

/** Colored signal chip used for boundary/security flags. */
export function SignalChip({ tone, label, title }: { tone: "red" | "amber" | "green"; label: string; title?: string }) {
  const cls =
    tone === "red"
      ? "bg-red-900/40 text-red-400"
      : tone === "amber"
        ? "bg-yellow-900/40 text-yellow-400"
        : "bg-green-900/40 text-green-400";
  return (
    <span class={`inline-block rounded px-1.5 py-0.5 text-[10px] font-medium ${cls}`} title={title}>
      {label}
    </span>
  );
}

/**
 * Collapsible code snippet. Native `<details>`/`<summary>` (summary as first
 * child, no JS); the body is plain JSX text so snippets can never inject HTML.
 */
export function Snippet({ text, label = "View code snippet" }: { text: string; label?: string }) {
  if (!text) return null;
  return (
    <details class="mt-1">
      <summary class="cursor-pointer text-[11px] text-primary-300 hover:text-primary-200">{label}</summary>
      <pre
        tabIndex={0}
        role="region"
        aria-label="Code snippet"
        class="mt-1 max-h-48 overflow-auto rounded border border-neutral-800 bg-neutral-950 p-2"
      >
        <code>{text}</code>
      </pre>
    </details>
  );
}

export function Notes({ text }: { text: string }) {
  if (!text) return null;
  return <p class="mt-1 max-w-md text-[11px] leading-relaxed text-neutral-400">{text}</p>;
}

export function Chips({ items }: { items: string[] }) {
  if (!items || items.length === 0) return <span class="text-neutral-600">—</span>;
  return (
    <span class="flex flex-wrap gap-1">
      {items.map((item) => (
        <span key={item} class="rounded bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-300">
          {item}
        </span>
      ))}
    </span>
  );
}

export function EmptySection({ text }: { text: string }) {
  return <p class="px-4 py-8 text-center text-xs text-neutral-500">{text}</p>;
}

/** Shared table shell: semantic table, horizontal scroll only when needed. */
export function DataTable({ headers, children }: { headers: string[]; children: preact.ComponentChildren }) {
  return (
    <div class="overflow-x-auto">
      <table class="w-full text-xs">
        <thead>
          <tr class="text-left text-[10px] uppercase tracking-wide text-neutral-500">
            {headers.map((header) => (
              <th scope="col" class="px-3 py-2 font-medium">
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

const selectCls = "rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 focus:border-primary-500 focus:outline-none";
const inputCls = "rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 placeholder-neutral-600 focus:border-primary-500 focus:outline-none";

export interface MapTabItem<T extends string> { key: T; label: string; count: number }

interface MapFilterBarProps<T extends string> {
  tabs: MapTabItem<T>[];
  active: T;
  onSelect: (key: T) => void;
  risk: string;
  host: string;
  onRiskChange: (value: string) => void;
  onHostChange: (value: string) => void;
  onApply: () => void;
  onReset: () => void;
  resetDisabled: boolean;
}

/**
 * Section tabs with live counts plus the risk/host filter row (Apply/Reset).
 * Generic over the tab key so the page keeps its `TabKey` union typed.
 */
export function MapFilterBar<T extends string>(props: MapFilterBarProps<T>) {
  const { tabs, active, onSelect, risk, host, onRiskChange, onHostChange, onApply, onReset, resetDisabled } = props;
  return (
    <div class="flex flex-wrap items-center gap-2 border-b border-neutral-800 px-3 py-2">
      <div class="flex flex-wrap gap-1" role="tablist" aria-label="Map sections">
        {tabs.map((tab) => (
          <button
            key={tab.key}
            type="button"
            role="tab"
            aria-selected={active === tab.key}
            onClick={() => onSelect(tab.key)}
            class={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              active === tab.key
                ? "bg-primary-800/40 text-primary-200"
                : "text-neutral-400 hover:bg-neutral-800 hover:text-neutral-200"
            }`}
          >
            {tab.label}
            <span class="ml-1.5 rounded-full bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-400">
              {tab.count}
            </span>
          </button>
        ))}
      </div>
      <div class="ml-auto flex flex-wrap items-center gap-2">
        <label class="sr-only" for="cartographer-risk-filter">
          Risk filter
        </label>
        <select
          id="cartographer-risk-filter"
          value={risk}
          onChange={(e) => onRiskChange((e.target as HTMLSelectElement).value)}
          class={selectCls}
        >
          <option value="">All risks</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <label class="sr-only" for="cartographer-host-filter">
          Host filter
        </label>
        <input
          id="cartographer-host-filter"
          type="text"
          value={host}
          placeholder="Host filter"
          onInput={(e) => onHostChange((e.target as HTMLInputElement).value)}
          class={`${inputCls} w-40`}
        />
        <button
          type="button"
          onClick={onApply}
          class="rounded-md bg-primary-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-primary-500"
        >
          Apply
        </button>
        <button
          type="button"
          onClick={onReset}
          disabled={resetDisabled}
          class="rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-300 transition-colors hover:bg-neutral-800 hover:text-neutral-100 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Reset
        </button>
      </div>
    </div>
  );
}