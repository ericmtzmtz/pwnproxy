/** @jsxImportSource preact */
import { memo } from "preact/compat";
import { formatDateTimeShort, formatTimestamp } from "@/utils/formatTimestamp";
import type { FlowRecord } from "@/api/traffic/types";

interface FlowRowProps {
  flow: FlowRecord;
  selected: boolean;
  /** 1-based position in the visible list, for the accessibility label. */
  position: number;
  /** Findings matching this flow (from the page's Map), shown as a badge. */
  findingCount: number;
  onOpen: (flow: FlowRecord) => void;
  /** Open the row action menu at viewport coordinates (⋯ button or right-click). */
  onMenu: (flow: FlowRecord, x: number, y: number) => void;
  /**
   * Whether this row is the Tab stop of the list (roving tabindex). It is
   * ONLY the tab stop: moving the DOM focus is done by whoever navigates
   * (arrow keys, closing the detail, after a delete), never by a render
   * effect — a row that takes focus whenever it becomes the stop would
   * steal it from the search box while the person types.
   */
  tabStop: boolean;
  onFocus: (flow: FlowRecord) => void;
}

const methodColors: Record<string, string> = {
  GET: "text-success-400",
  POST: "text-primary-400",
  PUT: "text-warning-400",
  PATCH: "text-warning-400",
  DELETE: "text-danger-400",
  HEAD: "text-neutral-400",
  OPTIONS: "text-neutral-400",
};

const statusColors: Record<string, string> = {
  "2": "text-success-400",
  "3": "text-primary-400",
  "4": "text-warning-400",
  "5": "text-danger-400",
};

function statusColor(code: number | null): string {
  if (!code) return "text-muted-500";
  const prefix = String(code)[0];
  return statusColors[prefix] ?? "text-neutral-400";
}

/**
 * One row of the traffic table. Wrapped in `memo`: with 2000 rows loaded, a
 * focus move (arrow keys) changes `focused` on two rows only — without the
 * memo every row re-rendered and the move took ~475 ms.
 */
export const FlowRow = memo(function FlowRow({
  flow,
  selected,
  position,
  findingCount,
  onOpen,
  onMenu,
  tabStop,
  onFocus,
}: FlowRowProps) {
  const openMenuFromButton = (event: MouseEvent) => {
    event.stopPropagation();
    const button = event.currentTarget as HTMLButtonElement;
    const rect = button.getBoundingClientRect();
    onMenu(flow, rect.left, rect.bottom + 4);
  };

  const handleContextMenu = (event: MouseEvent) => {
    event.preventDefault();
    onMenu(flow, event.clientX, event.clientY);
  };

  const statusText = flow.error ? "failed" : flow.status_code === null ? "no response" : String(flow.status_code);

  return (
    <tr
      // Roving tabindex: the focused row is the Tab stop; when nothing is
      // focused the first row (the selected one) is the stop, set by the
      // table. Only the ⋯ of the tab stop's row sits in the tab order so
      // 100 rows are not 100 extra stops.
      tabIndex={tabStop ? 0 : -1}
      aria-selected={selected}
      aria-label={`${flow.method} ${flow.url} ${statusText}`}
      data-flow-id={flow.id}
      onClick={() => onOpen(flow)}
      onContextMenu={handleContextMenu}
      onFocus={() => onFocus(flow)}
      onKeyDown={(event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onOpen(flow);
        }
      }}
      class={`cursor-pointer whitespace-nowrap border-b border-neutral-800 outline-none transition-colors focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-primary-400 ${
        selected ? "bg-primary-900/30" : "hover:bg-neutral-800/40"
      }`}
    >
      <td class="px-2 py-1.5 text-xs text-muted-500 tabular-nums">{position}</td>
      <td class="px-2 py-1.5 text-xs text-muted-500 tabular-nums">{flow.id}</td>
      <td class={`px-2 py-1.5 text-xs font-semibold ${methodColors[flow.method] ?? "text-neutral-300"}`}>
        {flow.method}
      </td>
      <td class="max-w-0 truncate px-2 py-1.5 text-xs text-neutral-200" title={flow.url}>
        {flow.url}
      </td>
      <td class={`px-2 py-1.5 text-xs font-semibold tabular-nums ${statusColor(flow.status_code)}`}>
        {flow.status_code ?? "—"}
      </td>
      <td class="px-2 py-1.5 text-xs text-muted-500 tabular-nums" title={formatTimestamp(flow.timestamp)}>
        {formatDateTimeShort(flow.timestamp)}
      </td>
      <td class="px-2 py-1.5 text-xs tabular-nums text-muted-500">
        {flow.duration_ms != null ? `${Math.round(flow.duration_ms)} ms` : "—"}
      </td>
      <td class="px-2 py-1.5 text-xs">
        {findingCount > 0 ? (
          <span class="inline-flex items-center gap-1 rounded-full bg-danger-900/40 px-2 py-0.5 text-[11px] font-semibold text-danger-300">
            <span aria-hidden="true">🛡</span>
            <span class="sr-only">Findings: </span>
            {findingCount}
          </span>
        ) : (
          <span class="text-muted-600">—</span>
        )}
      </td>
      <td class="px-2 py-1.5 text-xs">
        <span class="inline-flex items-center gap-1">
          {(flow.comment_count ?? 0) > 0 && (
            <span class="inline-flex items-center gap-1 rounded-full bg-primary-900/40 px-2 py-0.5 text-[11px] font-semibold text-primary-300">
              {flow.comment_count} notes
            </span>
          )}
          {flow.error && (
            <span class="inline-flex items-center gap-1 rounded-full bg-danger-900/40 px-2 py-0.5 text-[11px] font-semibold text-danger-300">
              error
            </span>
          )}
        </span>
      </td>
      <td class="px-1 py-1.5 text-right">
        <button
          type="button"
          // Only the tab stop's row keeps its ⋯ button in the tab order.
          tabIndex={tabStop ? 0 : -1}
          aria-label={`Actions for flow ${flow.id}`}
          aria-haspopup="menu"
          onClick={openMenuFromButton}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") {
              event.stopPropagation();
            }
          }}
          class="cursor-pointer rounded px-2 py-0.5 text-sm leading-none text-muted-500 hover:bg-neutral-800 hover:text-neutral-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
        >
          ⋯
        </button>
      </td>
    </tr>
  );
});
