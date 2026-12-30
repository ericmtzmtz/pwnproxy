/**
 * Small shared presentational pieces for the cartographer sections: risk
 * badges, per-row code snippets (plain text, never innerHTML), chip lists and
 * the per-section empty state.
 */
import type { CartographerCategory, CartographerCategoryCounts } from "@/api/cartographer/types";
import { formatCount, humanize } from "./cartographerLabels";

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

const CATEGORY_LABELS: Record<string, string> = {
  in_scope: "In scope",
  related: "Related",
  unknown: "Unknown",
  third_party: "Third party",
  static: "Static asset",
  noise: "Noise",
  out_of_scope: "Out of scope",
  unconfirmed: "Unconfirmed",
};

const CATEGORY_TITLES: Record<string, string> = {
  in_scope: "Host and path match the session scope",
  related: "Shares a brand or templates with an in-scope host",
  unknown: "No scope verdict yet (for example, no host resolved)",
  third_party: "Outside the scope and unrelated to it",
  static: "Static asset by file extension",
  noise: "Malformed host or a path that is code, not a route",
  out_of_scope: "Explicitly excluded by the session scope",
  unconfirmed:
    "Nothing confirmed this route (only 404/410, a shared block page, temporary errors, only OPTIONS, or no answer) and no script mentions it",
};

const CATEGORY_CLASSES: Record<string, string> = {
  in_scope: "bg-success-900/40 text-success-300",
  related: "bg-info-900/40 text-info-300",
  unknown: "bg-neutral-800 text-neutral-300",
  third_party: "bg-warning-900/40 text-warning-300",
  static: "bg-neutral-800 text-muted-500",
  noise: "bg-neutral-800 text-neutral-400",
  out_of_scope: "bg-danger-900/40 text-danger-300",
  unconfirmed: "bg-neutral-800 text-muted-500",
};

/** The eight categories in `category_counts` order, for the filter selector. */
const CATEGORY_FILTER_KEYS: readonly CartographerCategory[] = [
  "in_scope",
  "related",
  "unknown",
  "third_party",
  "static",
  "noise",
  "out_of_scope",
  "unconfirmed",
];

/** Readable words for a view category; never the raw snake_case enum. */
export function categoryLabel(value?: string): string {
  if (!value) return "—";
  return CATEGORY_LABELS[value] ?? humanize(value);
}

export function CategoryBadge({ category }: { category?: string }) {
  if (!category) return <span class="text-muted-600">—</span>;
  const cls = CATEGORY_CLASSES[category] ?? "bg-neutral-800 text-neutral-400";
  return (
    <span
      class={`inline-block rounded-full px-2 py-0.5 text-[10px] font-semibold ${cls}`}
      title={CATEGORY_TITLES[category]}
    >
      {categoryLabel(category)}
    </span>
  );
}

/** Categories hidden by default (mirrors HIDDEN_CATEGORIES in schemas.py). */
const HIDDEN_CATEGORY_KEYS: readonly CartographerCategory[] = [
  "third_party",
  "static",
  "noise",
  "out_of_scope",
  "unconfirmed",
];

export interface HiddenCategoriesSummary {
  total: number;
  parts: { key: CartographerCategory; label: string; count: number }[];
}

/**
 * Sum the hidden-category counts from the server's `category_counts`.
 * Returns `null` when the response carries no counts (older server or a
 * section without endpoints): the UI then shows no zeros and no switch.
 */
export function summarizeHiddenCategories(
  counts?: CartographerCategoryCounts | null,
): HiddenCategoriesSummary | null {
  if (!counts || typeof counts !== "object") return null;
  const known = HIDDEN_CATEGORY_KEYS.filter((key) => typeof counts[key] === "number");
  if (known.length === 0) return null;
  const parts = known
    .map((key) => ({ key, label: categoryLabel(key), count: counts[key] as number }))
    .filter((part) => part.count > 0);
  return { total: parts.reduce((sum, part) => sum + part.count, 0), parts };
}

/**
 * "The map hides rows, and here is what and how many": hidden endpoints are
 * excluded by default, counted here from `category_counts`, and the switch
 * reloads with `include_hidden=true`. The headline follows the state: hidden
 * says how many are left out, shown says how many of the rows come from the
 * hidden categories.
 */
export function HiddenEndpointsNotice({
  counts,
  includeHidden,
  onToggle,
  busy = false,
}: {
  counts?: CartographerCategoryCounts | null;
  includeHidden: boolean;
  onToggle: (next: boolean) => void;
  busy?: boolean;
}) {
  const summary = summarizeHiddenCategories(counts);
  if (!summary) return null;
  const plural = summary.total === 1 ? "" : "s";
  const headline =
    summary.total === 0
      ? "No hidden endpoints"
      : includeHidden
        ? `Showing ${summary.total} endpoint${plural} from hidden categories`
        : `${summary.total} hidden endpoint${plural}`;
  return (
    <div class="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-neutral-800 px-3 py-2 text-xs text-neutral-400">
      <span>
        {headline}
        {summary.parts.length > 0 && (
          <span class="ml-1.5 text-muted-500">
            ({summary.parts.map((part) => `${part.label}: ${part.count}`).join(" · ")})
          </span>
        )}
      </span>
      <label class="ml-auto flex cursor-pointer items-center gap-1.5 whitespace-nowrap text-neutral-300">
        <input
          type="checkbox"
          class="h-3.5 w-3.5 cursor-pointer accent-primary-500"
          checked={includeHidden}
          disabled={busy}
          onChange={(event) => onToggle((event.target as HTMLInputElement).checked)}
        />
        Show hidden categories
      </label>
    </div>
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
  if (!items || items.length === 0) return <span class="text-muted-600">—</span>;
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
  return <p class="px-4 py-8 text-center text-xs text-muted-500">{text}</p>;
}

/**
 * The single "tested" check mark: one SVG component shared by every surface
 * that marks a tested route (map cards, endpoint table), so no copy drifts.
 * It paints the mark only; callers place an `<span class="sr-only">tested</span>`
 * beside it when screen readers must hear the word (a bare SVG is silent).
 */
export function TestedMark({ size = 11 }: { size?: number }) {
  return (
    <svg aria-hidden="true" viewBox="0 0 14 14" width={size} height={size} class="flex-none text-success-300">
      <path d="M2.5 7.5 L5.5 10.5 L11.5 3.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
    </svg>
  );
}

/** Shared table shell: semantic table, horizontal scroll only when needed. */
export function DataTable({ headers, children }: { headers: string[]; children: preact.ComponentChildren }) {
  return (
    <div class="overflow-x-auto">
      <table class="w-full text-xs">
        <thead>
          <tr class="text-left text-[10px] uppercase tracking-wide text-muted-500">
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

const selectCls = "rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 focus:border-primary-500 focus-visible:outline-2 focus-visible:outline-primary-200";
const inputCls = "rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 placeholder-muted-600 focus:border-primary-500 focus-visible:outline-2 focus-visible:outline-primary-200";

export interface MapTabItem<T extends string> { key: T; label: string; count?: number }

interface MapFilterBarProps<T extends string> {
  tabs: MapTabItem<T>[];
  active: T;
  onSelect: (key: T) => void;
  risk: string;
  host: string;
  /** Tested-filter DRAFT value: `""` off, `"false"` not tested yet, `"true"` tested. */
  tested: string;
  /** Category-filter DRAFT value: `""` = All categories, else a server category key. */
  category: string;
  onRiskChange: (value: string) => void;
  onHostChange: (value: string) => void;
  onTestedChange: (value: string) => void;
  onCategoryChange: (value: string) => void;
  onApply: () => void;
  onReset: () => void;
  resetDisabled: boolean;
}

/**
 * Section tabs with live counts plus the risk/host/tested/category filter
 * row (Apply/Reset). Generic over the tab key so the page keeps its `TabKey`
 * union typed.
 */
export function MapFilterBar<T extends string>(props: MapFilterBarProps<T>) {
  const { tabs, active, onSelect, risk, host, tested, category, onRiskChange, onHostChange, onTestedChange, onCategoryChange, onApply, onReset, resetDisabled } = props;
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
            class={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-primary-200 ${
              active === tab.key
                ? "bg-primary-800/40 text-primary-200"
                : "text-neutral-400 hover:bg-neutral-800 hover:text-neutral-200"
            }`}
          >
            {tab.label}
            {typeof tab.count === "number" && (
              <span class="ml-1.5 rounded-full bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-400">
                {formatCount(tab.count)}
              </span>
            )}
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
        <label class="sr-only" for="cartographer-tested-filter">
          Tested filter
        </label>
        <select
          id="cartographer-tested-filter"
          value={tested}
          title="Applies to routes: the Map and Endpoints tabs"
          onChange={(e) => onTestedChange((e.target as HTMLSelectElement).value)}
          class={selectCls}
        >
          <option value="">Tested or not</option>
          <option value="false">Not tested yet</option>
          <option value="true">Tested</option>
        </select>
        <label class="sr-only" for="cartographer-category-filter">
          Category filter
        </label>
        <select
          id="cartographer-category-filter"
          value={category}
          title="Applies to routes: the Map and Endpoints tabs. The server's category counts do not change with this filter."
          onChange={(e) => onCategoryChange((e.target as HTMLSelectElement).value)}
          class={selectCls}
        >
          <option value="">All categories</option>
          {CATEGORY_FILTER_KEYS.map((key) => (
            <option key={key} value={key}>
              {categoryLabel(key)}
            </option>
          ))}
        </select>
        <label class="sr-only" for="cartographer-host-filter">
          Host filter
          <span class="sr-only"> (full host only — a partial host matches nothing)</span>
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
          class="rounded-md bg-primary-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-primary-500 focus-visible:outline-2 focus-visible:outline-primary-200"
        >
          Apply
        </button>
        <button
          type="button"
          onClick={onReset}
          disabled={resetDisabled}
          class="rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-300 transition-colors hover:bg-neutral-800 hover:text-neutral-100 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-primary-200"
        >
          Reset
        </button>
      </div>
    </div>
  );
}

export interface KindFilterItem {
  /** Empty key = no kind filter (`All`). */
  key: string;
  label: string;
  /** Published count of this kind; `undefined` shows no number (never a fake zero). */
  count?: number;
  title?: string;
}

/**
 * The endpoint-kind filter: one exclusive toggle per kind plus `All`, each
 * button carrying the server's published count. The choice is applied by the
 * server (`kind=`), so the buttons only report state (`aria-pressed`) and ask
 * for a reload; nothing here counts or filters rows itself.
 */
export function KindFilterBar({
  items,
  active,
  onSelect,
  busy = false,
}: {
  items: KindFilterItem[];
  active: string;
  onSelect: (key: string) => void;
  busy?: boolean;
}) {
  return (
    <div
      class="flex flex-wrap items-center gap-1 border-b border-neutral-800 px-3 py-2"
      role="group"
      aria-label="Endpoint kind filter"
    >
      {items.map((item) => (
        <button
          key={item.key}
          type="button"
          aria-pressed={active === item.key}
          disabled={busy}
          title={item.title}
          onClick={() => onSelect(item.key)}
          class={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-primary-200 ${
            active === item.key
              ? "bg-primary-800/40 text-primary-200"
              : "text-neutral-400 hover:bg-neutral-800 hover:text-neutral-200"
          }`}
        >
          {item.label}
          {typeof item.count === "number" && (
            <span class="ml-1.5 rounded-full bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-400">
              {formatCount(item.count)}
            </span>
          )}
        </button>
      ))}
    </div>
  );
}