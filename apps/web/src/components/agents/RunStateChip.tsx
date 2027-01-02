/** @jsxImportSource preact */
import { formatDateTimeShort } from "@/utils/formatTimestamp";
import { BTN, DIALOG_CLS } from "./agentsUi";
import { RunUsagePanel } from "./RunUsagePanel";
import { runStateChipClass, runTimeView, type RunStateView } from "./runState";
import { countdownText, type RunNextAttemptView } from "./runUsageModel";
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
 * it opens a dialog with the full headline, the detail, the time, the usage
 * and limits panel (rows, unknown-cost note, hosts, the next attempt), plus
 * the way into the task that waits for the person when no notice offers it.
 *
 * A clock lives ONLY in the leaves that print a time, each with its own
 * `useNow` so a tick re-renders that leaf alone — never the workspace, the
 * board, the chat, the chip or the dialog:
 * - the elapsed readout inside the dialog (`RunStateDialogBody`), ticking
 *   while the dialog is open and the elapsed can still change;
 * - the next-attempt countdown: in the header (`NextAttemptShort`, while the
 *   dialog is closed) or inside the dialog (`RunUsagePanel`).
 *
 * While the dialog is closed the chip prints no time, so its clock does not
 * tick either: no clock at all for a page where nobody is reading one.
 */
export function RunStateChip({ state, open, onOpenChange, onOpenTask }: RunStateChipProps) {
  const { banner, label, waitingForPerson, nextAttempt } = state;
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

      {/* The short next-attempt text sits next to the chip in the header row.
          Inside the dialog the full line (title, countdown, attempt number and
          the server's reason) is printed once by the usage panel, so the short
          text stays only while the dialog is closed. No `nextAttempt` (or no
          instant to count to): nothing is printed. */}
      {!open && nextAttempt !== null && nextAttempt.at !== null && (
        <NextAttemptShort nextAttempt={nextAttempt} />
      )}

      <RunStateDialogBody
        open={open}
        state={state}
        chip={chip}
        onOpenChange={onOpenChange}
        onOpenTask={onOpenTask}
      />
    </>
  );
}

/**
 * The dialog and everything inside it. Mounted always (so the native
 * `<dialog>` keeps its ref and its `showModal()`/`close()` transitions are
 * stable across the open toggle) but the elapsed readout — and therefore the
 * clock — lives in its own child leaf, `ElapsedCell`, which reads the clock
 * only while the dialog is open and the elapsed can still change.
 */
function RunStateDialogBody({
  open,
  state,
  chip,
  onOpenChange,
  onOpenTask,
}: {
  open: boolean;
  state: RunStateView;
  chip: string;
  onOpenChange: (open: boolean) => void;
  onOpenTask: (taskId: string) => void;
}) {
  const { banner, label, usage, nextAttempt, modeLabel } = state;
  const dialogRef = useModalDialog(open, () => onOpenChange(false));
  // With the usage panel on screen the dialog does NOT print the Cost and
  // Requests rows of the `<dl>`: those figures come from another source (the
  // turns and the request count) and two numbers for the same datum could
  // disagree. Without the panel (no autonomy, an external run, an older run
  // with neither limits nor usage) the rows stay exactly as they were.
  const showUsage = usage !== null;
  return (
    <dialog
      ref={dialogRef}
      aria-label="Run state"
      data-run-state-dialog="true"
      class={`${DIALOG_CLS} w-[92vw] max-w-md`}
    >
      {/* The dialog is a column: the body scrolls inside it and the actions
          stay below, always reachable even when the panel is taller than the
          viewport (the panel's rows, the hosts list and the next attempt all
          live in the scrolling half). */}
      <div class="flex max-h-[78vh] min-h-0 flex-col gap-3">
        <div class="flex min-h-0 flex-1 flex-col overflow-y-auto pr-1">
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
              <ElapsedCell open={open} state={state} />
            </dd>
            {!showUsage && (
              <>
                <dt class={DT} data-run-dl-cost="true">
                  Cost
                </dt>
                <dd class={DD} data-run-dl-cost-value="true">
                  {state.costText}
                </dd>
                <dt class={DT} data-run-dl-requests="true">
                  Requests
                </dt>
                <dd class={DD} data-run-dl-requests-value="true">
                  {state.requestsText}
                </dd>
              </>
            )}
          </dl>
          {/* The panel (and its next-attempt line) is printed ONLY while the
              dialog is open: closed, the chip shows the short countdown next
              to it instead, and a closed dialog carries no reading at all. */}
          {open && usage !== null && (
            <RunUsagePanel usage={usage} modeLabel={modeLabel} nextAttempt={nextAttempt} />
          )}
        </div>
        <div class="flex flex-none items-center justify-end gap-2">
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
          <button type="button" class={BTN} data-run-state-close="true" onClick={() => onOpenChange(false)}>
            Close
          </button>
        </div>
      </div>
    </dialog>
  );
}

/**
 * The dialog's "Time" value: the range and the elapsed readout. THIS leaf is
 * the one that reads the clock for the elapsed, and only while the dialog is
 * open AND the elapsed can still change — a tick re-renders this span alone.
 */
function ElapsedCell({ open, state }: { open: boolean; state: RunStateView }) {
  const nowMs = useNow(open && !state.time.terminal);
  const time = runTimeView({
    time: state.time,
    nowMs,
    costText: state.costText,
    requestsText: state.requestsText,
    formatDate: formatDateTimeShort,
  });
  return (
    <span class={ROW}>
      <span>{time.range}</span>
      <span class="text-neutral-400" data-run-elapsed="true">· {time.elapsedText}</span>
    </span>
  );
}

/**
 * The short next-attempt text in the header row, next to the chip:
 * "Retrying in 45s", "Continuing in 3m 20s". Its clock is its own leaf
 * (`useNow`) so a tick re-renders this span alone, never the chip, the dialog
 * or the page. No live region: a screen reader is not told a new number every
 * second.
 */
function NextAttemptShort({ nextAttempt }: { nextAttempt: RunNextAttemptView }) {
  const nowMs = useNow(true);
  const countdown = countdownText(nextAttempt.at, nowMs);
  if (countdown === null) return null;
  return (
    <span
      class="flex-none text-[11px] text-muted-500"
      data-run-next-attempt-short="true"
      title={nextAttempt.reason ?? undefined}
    >
      {`${nextAttempt.title} ${countdown}`}
    </span>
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
