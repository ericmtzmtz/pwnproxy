/** @jsxImportSource preact */
import { useEffect, useState } from "preact/hooks";
import type { HuntApprovalItem } from "@/api/hunt/types";
import {
  actionHost,
  actionReason,
  actionSummary,
  approvalDecidable,
  askTitle,
  questionSummary,
  questionText,
  waitingLabel,
  type Ask,
  type Asks,
  type QuestionLink,
} from "./asks";
import { BTN, BTN_PRIMARY, LINK_BTN } from "./agentsUi";

const FOCUS =
  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";

const SMALL_BTN = `flex h-6 w-6 flex-none items-center justify-center rounded-md border border-neutral-700 text-xs text-neutral-300 hover:bg-neutral-800 disabled:opacity-40 ${FOCUS}`;

export interface AskNoticeProps {
  /** Everything the run is waiting on the person for (approvals first). */
  asks: Asks;
  /** 0-based index in `asks.all` of the ask on display (clamped here). */
  index: number;
  onIndexChange: (next: number) => void;
  /** The pill: one «N waiting for you» button that reopens the notice. */
  minimized: boolean;
  onMinimize: () => void;
  onRestore: () => void;
  onOpenDetails: () => void;
  decidingId: number | null;
  /** True while the card just switched to another ask: its buttons are briefly disabled (700 ms). */
  switching?: boolean;
  onDecide: (approval: HuntApprovalItem, decision: "approved" | "rejected") => void;
  /** A question that cannot be answered inline opens its task instead. */
  onOpenTask: (taskId: string) => void;
  /** Whether a question's message can be pointed at with certainty (server resumes only then). */
  questionLink?: (taskId: string) => QuestionLink;
  /** Failure of the last decision or answer; shown here until the next try. */
  actionError: string | null;
  /** Pixels from the workspace bottom to the notice's bottom edge (measured by the parent: strip + footer + gap). */
  bottomPx?: number;
  /**
   * Called with the notice's root element when it mounts or changes (null
   * when it unmounts): the board measures its real rect so columns under it
   * get the padding they need.
   */
  nodeRef?: (node: HTMLElement | null) => void;
  /** Called with the notice's own box when it mounts or resizes. */
  onBox?: (box: { width: number; height: number } | null) => void;
}

/**
 * The floating notice of what the run is waiting for: a FIXED-SIZE card
 * over the workspace's lower-left corner that never pushes the board, the
 * chat or the toolbar by a pixel, whatever the reason text says.
 *
 * It never takes focus (no autofocus, not a dialog) and never opens the
 * modal by itself: the person may be typing in the chat. A new approval
 * arriving while the card is minimised only updates the count of the pill
 * and never reopens it. «Details» / «Answer» is the only way into the modal,
 * where the full reason, the request and the decision live.
 *
 * Every decision button is disabled while ANY decision is in flight, while
 * the card just switched (700 ms) and while a double click would land twice.
 */
export function AskNotice({
  asks,
  index,
  onIndexChange,
  minimized,
  onMinimize,
  onRestore,
  onOpenDetails,
  decidingId,
  switching = false,
  onDecide,
  onOpenTask,
  questionLink,
  actionError,
  bottomPx = 48,
  nodeRef,
  onBox,
}: AskNoticeProps) {
  // The root element is reported to the parent once it mounts and every time
  // the notice changes shape (full card <-> pill, content height), with its
  // real box: the board's padding and the toast stack's lift read it.
  const [node, setNode] = useState<HTMLElement | null>(null);
  const attach = (next: HTMLElement | null): void => {
    setNode(next);
    nodeRef?.(next);
  };
  useEffect(() => {
    if (node === null) {
      onBox?.(null);
      return undefined;
    }
    const report = (): void => {
      const rect = node.getBoundingClientRect();
      onBox?.({ width: Math.round(rect.width), height: Math.round(rect.height) });
    };
    report();
    if (typeof ResizeObserver === "undefined") return undefined;
    const observer = new ResizeObserver(report);
    observer.observe(node);
    return () => observer.disconnect();
  }, [node, onBox, minimized]);

  const total = asks.all.length;
  if (total === 0) return null;
  const safeIndex = Math.min(Math.max(index, 0), total - 1);
  const ask: Ask = asks.all[safeIndex];

  if (minimized) {
    return (
      <div
        ref={attach}
        class="pointer-events-none absolute left-3 z-30 flex max-w-[min(22rem,calc(100%-1.5rem))] justify-start"
        style={{ bottom: `${bottomPx}px` }}
      >
        <button
          type="button"
          onClick={onRestore}
          data-ask-pill="true"
          class={`pointer-events-auto flex max-w-full items-center gap-2 rounded-full border border-warning-700 bg-neutral-900 px-3 py-1.5 text-xs font-medium text-warning-300 shadow-lg hover:bg-neutral-800 ${FOCUS}`}
        >
          <svg
            class="h-4 w-4 flex-none"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
          >
            <path d="M12 3 2.5 20h19L12 3Z" />
            <path d="M12 10v4M12 17.5h.01" />
          </svg>
          <span class="truncate">{waitingLabel(total)}</span>
        </button>
      </div>
    );
  }

  const isApproval = ask.kind === "approval";
  const approvalAsk = isApproval ? ask : null;
  const questionAsk = ask.kind === "question" ? ask : null;
  const approvalIndex = approvalAsk !== null ? asks.approvals.indexOf(approvalAsk) : -1;
  const title = askTitle(ask, approvalIndex, asks.approvals.length);
  const nav = total > 1;
  // ANY decision in flight (ours or another approval's) or a fresh switch:
  // every decide button is off.
  const anyDecisionBusy = decidingId !== null;
  const busy = anyDecisionBusy || switching;
  const link = questionAsk !== null ? questionLink?.(questionAsk.taskId) ?? null : null;
  const canAnswerInline = link === null || link.reason === "linked";
  const summary = approvalAsk !== null ? actionSummary(approvalAsk.approval.action) : null;
  // The server decides whether Approve/Reject exist at all (`can_decide`);
  // with false or missing there are no decide buttons, only the way into the
  // details. Never derived from `decider`, `status` or this page's token.
  const decidable = approvalAsk !== null && approvalDecidable(approvalAsk.approval);

  return (
    <div
      ref={attach}
      class="pointer-events-none absolute left-3 z-30 flex w-[22rem] max-w-[calc(100%-1.5rem)] justify-start"
      style={{ bottom: `${bottomPx}px` }}
    >
      <section
        aria-label="Waiting for you"
        data-ask-notice="true"
        class="pointer-events-auto w-full rounded-lg border border-warning-700 bg-neutral-900 shadow-lg"
      >
        <div class="flex items-center gap-2 border-b border-neutral-800 px-3 py-2">
          <svg
            class="h-4 w-4 flex-none text-warning-300"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
          >
            <path d="M12 3 2.5 20h19L12 3Z" />
            <path d="M12 10v4M12 17.5h.01" />
          </svg>
          <h2 class="min-w-0 flex-1 truncate text-xs font-semibold text-neutral-50" title={title}>
            {title}
          </h2>
          <button
            type="button"
            aria-label="Minimize"
            title="Minimize"
            onClick={onMinimize}
            class={SMALL_BTN}
            data-ask-minimize="true"
          >
            <svg
              class="h-3.5 w-3.5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              aria-hidden="true"
            >
              <path d="M5 12h14" />
            </svg>
          </button>
        </div>

        <div class="px-3 py-2">
          {approvalAsk !== null && summary !== null ? (
            <>
              <p
                class="truncate font-mono text-xs text-neutral-100"
                title={summary.line}
                data-ask-action="true"
              >
                {summary.line}
              </p>
              <p
                class="mt-1 truncate font-mono text-[11px] text-neutral-400"
                title={actionHost(approvalAsk.approval.action)}
                data-ask-host="true"
              >
                {summary.host}
              </p>
              <p
                class="mt-1 line-clamp-2 break-words text-xs text-neutral-200"
                title={actionReason(approvalAsk.approval.action)}
                data-ask-reason="true"
              >
                {actionReason(approvalAsk.approval.action)}
              </p>
            </>
          ) : questionAsk !== null ? (
            <>
              <p
                class="truncate text-xs font-medium text-neutral-100"
                title={questionSummary(questionAsk.task)}
                data-ask-question-title="true"
              >
                {questionSummary(questionAsk.task)}
              </p>
              <p
                class="mt-1 line-clamp-2 break-words text-xs text-neutral-200"
                title={questionText(questionAsk)}
                data-ask-question="true"
              >
                {questionText(questionAsk)}
              </p>
            </>
          ) : null}

          {actionError !== null && (
            <p
              role="alert"
              class="mt-2 line-clamp-2 break-words rounded-md border border-danger-800 bg-danger-900/20 px-2 py-1 text-[11px] text-danger-300"
              title={actionError}
              data-ask-error="true"
            >
              {actionError}
            </p>
          )}

          {nav && (
            <div class="mt-2 flex items-center gap-2 text-[11px] text-neutral-400">
              <button
                type="button"
                aria-label="Previous"
                disabled={safeIndex <= 0}
                onClick={() => onIndexChange(safeIndex - 1)}
                class={SMALL_BTN}
              >
                ‹
              </button>
              <button
                type="button"
                aria-label="Next"
                disabled={safeIndex >= total - 1}
                onClick={() => onIndexChange(safeIndex + 1)}
                class={SMALL_BTN}
              >
                ›
              </button>
            </div>
          )}
        </div>

        <div class="flex flex-wrap items-center gap-2 border-t border-neutral-800 px-3 py-2">
          {approvalAsk !== null ? (
            <>
              {decidable && (
                <>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => onDecide(approvalAsk.approval, "approved")}
                    class={BTN_PRIMARY}
                    data-ask-approve="true"
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => onDecide(approvalAsk.approval, "rejected")}
                    class={BTN}
                    data-ask-reject="true"
                  >
                    Reject
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={onOpenDetails}
                class={`${LINK_BTN} ml-auto`}
                data-ask-details="true"
              >
                Details
              </button>
            </>
          ) : (
            <>
              {canAnswerInline ? (
                <button
                  type="button"
                  onClick={onOpenDetails}
                  class={BTN_PRIMARY}
                  data-ask-answer="true"
                >
                  Answer
                </button>
              ) : questionAsk !== null ? (
                <button
                  type="button"
                  onClick={() => onOpenTask(questionAsk.taskId)}
                  class={BTN_PRIMARY}
                  data-ask-open-task="true"
                >
                  Open task
                </button>
              ) : null}
              {canAnswerInline && questionAsk !== null && (
                <button
                  type="button"
                  onClick={() => onOpenTask(questionAsk.taskId)}
                  class={`${LINK_BTN} ml-auto`}
                  data-ask-open-task="true"
                >
                  Open task
                </button>
              )}
            </>
          )}
        </div>
      </section>
    </div>
  );
}
