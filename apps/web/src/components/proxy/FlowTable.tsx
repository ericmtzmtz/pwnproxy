/** @jsxImportSource preact */
import { useCallback, useEffect, useRef } from "preact/hooks";
import { FlowRow } from "./FlowRow";
import { moveRowFocus, rowIndexFor } from "./flowFeed";
import type { FlowSummary } from "@/api/traffic/types";

interface FlowTableProps {
  flows: FlowSummary[];
  /** Findings per flow id, from the page's one Map — never a scan per row. */
  findingsMap: Record<number, number>;
  selectedId: number | null;
  hasActiveFilters: boolean;
  loadingHead: boolean;
  headError: string | null;
  loadingOlder: boolean;
  noMoreOlder: boolean;
  /** Wording of the "nothing older" note ("start of session" only when true). */
  endLabel: string;
  pendingNew: number;
  /** Scroll container: used to measure "at top" and to keep the position. */
  onAtTopChange: (atTop: boolean) => void;
  onOpen: (flow: FlowSummary) => void;
  onMenu: (flow: FlowSummary, x: number, y: number) => void;
  onLoadOlder: () => void;
  onShowNew: () => void;
  onRetry: () => void;
  focusedId: number | null;
  onFocusedIdChange: (id: number | null) => void;
  scrollBoxRef: { current: HTMLDivElement | null };
  /** The flow detail panel is open: the table compacts via CSS (no row re-render). */
  detailOpen?: boolean;
}

export function FlowTable({
  flows,
  findingsMap,
  selectedId,
  hasActiveFilters,
  loadingHead,
  headError,
  loadingOlder,
  noMoreOlder,
  endLabel,
  pendingNew,
  onAtTopChange,
  onOpen,
  onMenu,
  onLoadOlder,
  onShowNew,
  onRetry,
  focusedId,
  onFocusedIdChange,
  scrollBoxRef,
  detailOpen = false,
}: FlowTableProps) {
  const localScrollRef = useRef<HTMLDivElement>(null);
  const scrollRef = scrollBoxRef ?? localScrollRef;
  const atTopRef = useRef(true);
  const prevCountRef = useRef(flows.length);

  // Latest values for the stable row callbacks: with 2000 rows, memoized
  // rows re-render only when their own props change, so `onOpen`, `onMenu`
  // and `onFocus` must keep the same identity across table renders.
  const focusedIdRef = useRef(focusedId);
  focusedIdRef.current = focusedId;
  const onOpenRef = useRef(onOpen);
  onOpenRef.current = onOpen;
  const onMenuRef = useRef(onMenu);
  onMenuRef.current = onMenu;
  const onFocusedIdChangeRef = useRef(onFocusedIdChange);
  onFocusedIdChangeRef.current = onFocusedIdChange;

  const rowOnOpen = useCallback((flow: FlowSummary) => onOpenRef.current(flow), []);
  const rowOnMenu = useCallback((flow: FlowSummary, x: number, y: number) => onMenuRef.current(flow, x, y), []);
  const rowOnFocus = useCallback((flow: FlowSummary) => {
    if (focusedIdRef.current !== flow.id) onFocusedIdChangeRef.current(flow.id);
  }, []);

  // The row that is the Tab stop: the focused one, otherwise the selected
  // one, otherwise the first row. With `focusedId` null every row had
  // tabindex -1 and Tab could not reach the list at all.
  const tabStopId =
    focusedId !== null && flows.some((f) => f.id === focusedId)
      ? focusedId
      : selectedId !== null && flows.some((f) => f.id === selectedId)
        ? selectedId
        : flows.length > 0
          ? flows[0]!.id
          : null;

  const handleScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    const atTop = el.scrollTop < 40;
    if (atTop !== atTopRef.current) {
      atTopRef.current = atTop;
      onAtTopChange(atTop);
      if (atTop) onShowNew();
    }
  };

  // When new live flows arrive at the top and the person is at the top, keep
  // the newest row in view; when he is scrolled down, leave the scroll alone.
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const grew = flows.length > prevCountRef.current;
    prevCountRef.current = flows.length;
    if (grew && atTopRef.current) el.scrollTop = 0;
  }, [flows.length, scrollRef]);

  /** Move the real DOM focus to a row. Only the keyboard path (and closing
   *  the detail / after a delete, done by the page) moves focus; becoming
   *  the Tab stop never does. */
  const moveFocusToRow = (id: number) => {
    requestAnimationFrame(() => {
      const row = scrollRef.current?.querySelector<HTMLElement>(`tr[data-flow-id="${id}"]`);
      row?.focus();
    });
  };

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp" && event.key !== "Home" && event.key !== "End") {
      return;
    }
    // Only when the focus is on a row (not inside the search box or the menu).
    const target = event.target as HTMLElement;
    if (!target.closest("tr[data-flow-id]")) return;
    event.preventDefault();
    const current = rowIndexFor(flows, focusedId ?? tabStopId);
    const next = moveRowFocus(current, flows.length, event.key);
    if (next >= 0) {
      const id = flows[next]!.id;
      onFocusedIdChange(id);
      moveFocusToRow(id);
    }
  };

  if (headError) {
    return (
      <div role="alert" class="rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-6 text-center">
        <p class="text-sm font-medium text-danger-200">Could not load traffic</p>
        <p class="mt-1 text-xs text-neutral-400">{headError}</p>
        <button
          type="button"
          onClick={onRetry}
          class="mt-3 cursor-pointer rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-on-solid hover:bg-solid-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
        >
          Retry
        </button>
      </div>
    );
  }

  if (loadingHead && flows.length === 0) {
    return (
      <div role="status" aria-live="polite" class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-10 text-center text-sm text-muted-500">
        Loading traffic…
      </div>
    );
  }

  if (flows.length === 0) {
    if (hasActiveFilters) {
      return (
        <div class="rounded-lg border border-dashed border-neutral-700 px-4 py-10 text-center">
          <p class="text-sm text-neutral-300">No flows match these filters</p>
          <p class="mt-1 text-xs text-muted-500">Clear the search or pick a different filter to see more traffic.</p>
        </div>
      );
    }
    return (
      <div class="flex flex-col items-center justify-center rounded-lg border border-dashed border-neutral-800 py-16 text-muted-500">
        <p class="text-sm">No traffic yet</p>
        <p class="mt-1 text-xs">Route traffic through the proxy to see flows here.</p>
      </div>
    );
  }

  return (
    <div class="relative flex min-h-0 flex-1 flex-col rounded-lg border border-neutral-800">
      {pendingNew > 0 && (
        // Floats just BELOW the sticky <thead> (measured 28px) so it never
        // covers a column title — centered horizontally it landed on
        // "Status" (the URL column absorbs the slack and moves its centre).
        // `top-10` (40px) clears the header with ~12px to spare and overlaps
        // the first row only, which the click immediately discards.
        <button
          type="button"
          onClick={onShowNew}
          class="absolute left-1/2 top-10 z-20 -translate-x-1/2 cursor-pointer rounded-full bg-solid px-3 py-1 text-xs font-medium text-on-solid shadow-md hover:bg-solid-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
        >
          {pendingNew} new — show
        </button>
      )}
      <div ref={scrollRef} onScroll={handleScroll} class="min-h-0 flex-1 overflow-auto">
        <table
          class="flows-table w-full min-w-[680px] table-fixed text-sm"
          data-detail-open={detailOpen ? "true" : "false"}
          onKeyDown={onKeyDown}
        >
          <colgroup>
            <col class="w-14" />
            <col class="w-16" />
            <col />
            <col class="w-14" />
            <col class="w-40" />
            <col class="w-20" />
            <col class="w-16" />
            <col class="w-20" />
            <col class="w-9" />
          </colgroup>
          <thead class="sticky top-0 z-10 bg-neutral-900 shadow-[0_1px_0_var(--color-neutral-800)]">
            <tr class="whitespace-nowrap">
              <th scope="col" class="px-2 py-1.5 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-500">ID</th>
              <th scope="col" class="px-2 py-1.5 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-500">Method</th>
              <th scope="col" class="px-2 py-1.5 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-500">URL</th>
              <th scope="col" class="px-2 py-1.5 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-500">Status</th>
              <th scope="col" class="px-2 py-1.5 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-500">Time</th>
              <th scope="col" class="px-2 py-1.5 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-500">Duration</th>
              <th scope="col" class="px-2 py-1.5 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-500">Findings</th>
              <th scope="col" class="px-2 py-1.5 text-left text-[11px] font-semibold uppercase tracking-wider text-muted-500">Notes</th>
              <th scope="col" class="px-1 py-1.5"><span class="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            {flows.map((flow) => (
              <FlowRow
                key={flow.id}
                flow={flow}
                selected={flow.id === selectedId}
                findingCount={findingsMap[flow.id] ?? 0}
                tabStop={flow.id === tabStopId}
                onFocus={rowOnFocus}
                onOpen={rowOnOpen}
                onMenu={rowOnMenu}
              />
            ))}
          </tbody>
        </table>
      </div>
      <div class="flex items-center justify-between gap-3 border-t border-neutral-800 px-3 py-2 text-xs text-muted-500">
        <span>
          {flows.length} loaded
          {noMoreOlder && ` · ${endLabel}`}
        </span>
        {!noMoreOlder && (
          <button
            type="button"
            onClick={onLoadOlder}
            disabled={loadingOlder}
            class="cursor-pointer rounded-md border border-neutral-700 px-3 py-1 text-xs font-medium text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loadingOlder ? "Loading…" : "Load older"}
          </button>
        )}
      </div>
    </div>
  );
}
