/** @jsxImportSource preact */
import { formatDateTimeShort } from "@/utils/formatTimestamp";
import { BTN, DIALOG_CLS } from "./agentsUi";
import { runStateChipClass, runTimeView, type RunStateView } from "./runState";
import { useModalDialog } from "./useModalDialog";
import { useNow } from "./useNow";

export interface RunStateChipProps {
  state: RunStateView;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Opens a task waiting for the person (from the dialog). */
  onOpenTask: (taskId: string) => void;
}

const ROW = "flex items-baseline gap-1.5";
const DT = "text-muted-500";
const DD = "font-medium text-neutral-100";

/**
 * Compact run state for the header row: the word ("Working", "Waiting for
 * you", "Paused", "Finished", "Failed"…) in its tone, next to the run
 * selector — always telling the person in which state the run is. Clicking
 * it opens a dialog with the full headline, the detail, the time, the cost
 * and the requests (the summary of the run), plus the way into the
 * task that waits for the person when no notice offers it.
 *
 * The clock lives in THIS leaf (`useNow`): a tick re-renders the chip and its
 * dialog, never the workspace, the board or the chat. While the dialog is
 * closed the chip prints no time, so it does not tick either — no clock at
 * all for a page where nobody is reading one.
 */
export function RunStateChip({ state, open, onOpenChange, onOpenTask }: RunStateChipProps) {
  const { banner, label, waitingForPerson } = state;
  const dialogRef = useModalDialog(open, () => onOpenChange(false));
  // Ticks only while the dialog is open AND the elapsed can still change.
  const nowMs = useNow(open && !state.time.terminal);
  const time = runTimeView({
    time: state.time,
    nowMs,
    costText: state.costText,
    requestsText: state.requestsText,
    formatDate: formatDateTimeShort,
  });
  const chip = `flex flex-none items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold ${runStateChipClass(label.tone)}`;
  return (
    <>
      <button
        type="button"
        data-run-state={banner.kind}
        data-run-state-tone={label.tone}
        aria-haspopup="dialog"
        aria-expanded={open ? "true" : "false"}
        onClick={() => onOpenChange(!open)}
        title={`${banner.title}${banner.detail ? ` — ${banner.detail}` : ""}`}
        class={`${chip} focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400`}
      >
        <span class="truncate">{label.word}</span>
        {waitingForPerson > 0 && (
          <span class="flex-none rounded-full bg-warning-900/40 px-1.5 text-[10px] font-semibold">
            {waitingForPerson}
          </span>
        )}
      </button>

      <dialog
        ref={dialogRef}
        aria-label="Run state"
        data-run-state-dialog="true"
        class={`${DIALOG_CLS} w-[92vw] max-w-md`}
      >
        <div class="flex min-h-0 flex-col">
          <div class="flex items-baseline gap-2">
            <h2 class="min-w-0 flex-1 break-words text-sm font-semibold text-neutral-50">
              {banner.title}
            </h2>
            <span class={`${chip} flex-none`}>{label.word}</span>
          </div>
          {banner.detail !== "" && (
            <p class="mt-2 break-words text-xs text-neutral-200" data-run-state-detail="true">
              {banner.detail}
            </p>
          )}
          {/* Why the closed run ended (`state.endReasonText`, the server's
              sentence verbatim) is already `banner.detail` above for a closed
              run: the server's reason beats the derived one, so it is not
              repeated here and no second notice is created. */}
          {state.endReasonText !== null && state.endReasonText !== banner.detail && (
            <p
              class="mt-2 line-clamp-3 break-words text-xs text-neutral-400 [overflow-wrap:anywhere]"
              title={state.endReasonText}
              data-run-end-reason="true"
            >
              {state.endReasonText}
            </p>
          )}
          <dl class="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            <dt class={DT}>Status</dt>
            <dd class={DD}>{state.statusText}</dd>
            <dt class={DT}>Time</dt>
            <dd class={DD}>
              <span class={ROW}>
                <span>{time.range}</span>
                <span class="text-neutral-400" data-run-elapsed="true">· {time.elapsedText}</span>
              </span>
            </dd>
            <dt class={DT}>Cost</dt>
            <dd class={DD}>{state.costText}</dd>
            <dt class={DT}>Requests</dt>
            <dd class={DD}>{state.requestsText}</dd>
          </dl>
          <div class="mt-4 flex items-center justify-end gap-2">
            {state.waitingTaskId !== null && (
              <button
                type="button"
                class={BTN}
                data-run-state-open-task="true"
                onClick={() => {
                  onOpenChange(false);
                  onOpenTask(state.waitingTaskId as string);
                }}
              >
                Open waiting task
              </button>
            )}
            <button type="button" class={BTN} onClick={() => onOpenChange(false)}>
              Close
            </button>
          </div>
        </div>
      </dialog>
    </>
  );
}

/**
 * The small header metrics line (time, cost, requests): a LEAF that reads the
 * clock itself (`useNow`) only while the elapsed can change (a live PwnAgent
 * run), so a tick re-renders this span alone and never the page. Its time
 * text is the same `runTimeView` the chip's dialog prints.
 */
export function RunStateMetrics({ state }: { state: RunStateView }) {
  const nowMs = useNow(state.time.pwnagent && !state.time.terminal);
  const time = runTimeView({
    time: state.time,
    nowMs,
    costText: state.costText,
    requestsText: state.requestsText,
    formatDate: formatDateTimeShort,
  });
  const m = time.metrics;
  if (m.elapsed === "" && m.cost === "" && m.requests === "") return null;
  return (
    <span
      class="hidden min-w-0 flex-none items-baseline gap-2 truncate text-[11px] text-muted-500 lg:flex"
      data-run-metrics="true"
      title={m.title}
    >
      {m.elapsed !== "" && <span data-run-metrics-elapsed="true">{m.elapsed}</span>}
      {m.cost !== "" && <span>{m.cost}</span>}
      {m.requests !== "" && <span>{m.requests}</span>}
    </span>
  );
}
