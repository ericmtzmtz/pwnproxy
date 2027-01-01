/** @jsxImportSource preact */
import { useEffect } from "preact/hooks";
import { useElementBox } from "./useObstacleEndPadding";

export interface StatusRegionsProps {
  notice: string | null;
  error: string | null;
  /** A notice fades away by itself after this long. */
  noticeMs?: number;
  /** Clear the notice (parent state). */
  onDismissNotice?: () => void;
  /** Clear the error when its Close button is pressed. */
  onDismissError?: () => void;
  /**
   * Extra toasts stacked with the regions (the run's failure notice, which is
   * owned by whoever renders this stack). They go on TOP of the stack, so the
   * transient notice keeps its place at the bottom.
   */
  children?: preact.ComponentChildren;
  /**
   * Bottom offset in px from the anchor's bottom (default 48 = `bottom-12`):
   * the workspace passes the measured height of the approval notice so the
   * stack sits above it when the board is too narrow to hold both side by
   * side.
   */
  bottom?: number;
  /** Called with the stack's own width when it mounts or resizes. */
  onWidth?: (width: number) => void;
  /**
   * A control of the error's own box, shown after the Close button and ONLY
   * while the box carries an error (the page's "Open that run" of a refused
   * resume): same box, same alert, one row.
   */
  errorAction?: preact.ComponentChildren;
}

const DEFAULT_NOTICE_MS = 6000;

/**
 * The ONE stack of notices and errors on the Agents page.
 *
 * Two aria-live regions that stay mounted for the whole life of the page: an
 * empty one is `sr-only` instead of unmounted, so the first notice or error is
 * still announced by screen readers.
 *
 * Both float bottom-right of their anchor: the board column in the workspace
 * (left of the conversation, above the bottom row, never over the approval
 * notice — the parent lifts the stack above it when they would overlap), or
 * the page's own panel in Activity / with no run. Never in the flow: a notice
 * or an error never pushes the board, the graph or the chat. A notice
 * disappears on its own after `noticeMs`; an error stays until it is closed
 * (or replaced). Long text is clamped to 3 lines in the toast; the full text
 * stays in the DOM (accessible) and in the `title` (hover). The region itself
 * is the toast — one element, so the message is announced and seen ONCE,
 * never twice.
 */
export function StatusRegions({
  notice,
  error,
  noticeMs = DEFAULT_NOTICE_MS,
  onDismissNotice,
  onDismissError,
  children,
  bottom = 48,
  onWidth,
  errorAction,
}: StatusRegionsProps) {
  // A notice that has been shown for its lifetime fades on its own.
  useEffect(() => {
    if (notice === null || !onDismissNotice) return undefined;
    const timer = window.setTimeout(() => onDismissNotice(), noticeMs);
    return () => window.clearTimeout(timer);
  }, [notice, noticeMs, onDismissNotice]);

  const stackRef = useElementBox<HTMLDivElement>((box) => {
    onWidth?.(box === null ? 0 : box.width);
  });

  return (
    <div
      ref={stackRef}
      data-status-stack="true"
      style={{ bottom: `${bottom}px` }}
      class="pointer-events-none absolute right-3 z-40 flex max-w-[min(32rem,calc(100%-1.5rem))] flex-col items-end gap-2"
    >
      {children}
      <p
        role="status"
        aria-live="polite"
        data-status-notice="true"
        title={notice ?? undefined}
        class={
          notice
            ? "pointer-events-auto max-w-full break-words rounded-lg border border-neutral-700 bg-neutral-900 px-3 py-1.5 text-xs text-neutral-200 shadow-lg [overflow-wrap:anywhere]"
            : "sr-only"
        }
      >
        {notice ?? ""}
      </p>
      {/* A decision/answer failure is shown ONCE, in the notice or the modal:
          the parent passes a failure that already has its own place as null
          here (never repeated in both regions). */}
      <p
        role="alert"
        data-status-error="true"
        class={
          error
            ? "pointer-events-auto flex max-w-full items-start gap-2 rounded-lg border border-danger-800 bg-neutral-900 px-3 py-1.5 text-xs text-danger-300 shadow-lg"
            : "sr-only"
        }
      >
        {error && (
          <>
            <span
              class="line-clamp-3 min-w-0 break-words [overflow-wrap:anywhere]"
              title={error}
            >
              {error}
            </span>
            {onDismissError && (
              <button
                type="button"
                aria-label="Close error"
                onClick={onDismissError}
                class="flex-none rounded border border-danger-700 px-1.5 py-0.5 text-[11px] font-medium text-danger-300 hover:bg-danger-900/30 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
              >
                Close
              </button>
            )}
            {errorAction}
          </>
        )}
      </p>
    </div>
  );
}
