/** @jsxImportSource preact */
/**
 * "Steps" of the task detail: what the specialist wrote (its own text) and
 * which tools it called, with the arguments and the result of each call.
 *
 * Contract: `GET /pwnagent/board/{task_id}/steps?after=&limit=100`.
 * Everything the target produced (`text`, `arguments`, `result`) is painted as
 * plain text - never HTML, never Markdown, never a link. The panel is about
 * 415 px wide: every block wraps and scrolls inside itself, nothing overflows
 * sideways.
 *
 * The open state belongs to the task on screen: the parent mounts this with
 * `key={task.id}`, so another task starts from zero, and what the person
 * opened stays open across re-reads (the list is keyed by `seq`). A re-read
 * never closes a call's own `<details>` (the block is keyed by `seq` too).
 * No `aria-live` on the list: updating it every 5 s must not talk over the
 * rest of the page.
 */
import { useState } from "preact/hooks";
import type { PwnAgentStep, PwnAgentStepCall } from "@/api/pwnagent/types";
import { formatTimestamp } from "@/utils/formatTimestamp";
import { BTN, LINK_BTN } from "./agentsUi";
import {
  STEPS_TEXT,
  type StepsState,
  callResultView,
  callStatusView,
  formatArguments,
  groupByAttempt,
  stepsStateFor,
  stepsSummary,
  truncatedNote,
} from "./taskStepsModel";
import { type TaskStepsStatus, useTaskSteps } from "./useTaskSteps";

const HEAD = "text-[11px] font-semibold uppercase tracking-wider text-muted-500";
const CODE_BLOCK =
  "mt-1 max-h-48 overflow-auto rounded-md border border-neutral-800 bg-neutral-950 px-2 py-1.5 font-mono text-[11px] leading-relaxed text-neutral-200 whitespace-pre-wrap break-words";
const STATUS_TEXT: Record<string, string> = {
  ok: "text-neutral-200",
  error: "text-danger-300",
  pending: "text-primary-300",
  unknown: "text-neutral-300",
};
const STATUS_DOT: Record<string, string> = {
  ok: "bg-success-400",
  error: "bg-danger-400",
  pending: "bg-primary-400",
  unknown: "bg-neutral-500",
};
/** Non-colour mark so the state never depends on colour alone. */
const STATUS_MARK: Record<string, string> = { ok: "✓", error: "✕", pending: "…", unknown: "·" };

export interface TaskStepsProps {
  taskId: string;
  /** `updated_at` of the board row: a change re-reads the steps. */
  updatedAt: string | null;
  /** `status` of the board row: `in_progress` polls, another status reads once more. */
  status: string;
}

/** One tool call: its name, its status word and, folded, its arguments and result. */
function StepCall({ call }: { call: PwnAgentStepCall }) {
  const view = callStatusView(call.status);
  const result = callResultView(call);
  const note = truncatedNote(call);
  // The chevron is an svg with no text, so the accessible name of the summary
  // stays its name plus its status word (the mark carries none).
  return (
    <li class="rounded-md border border-neutral-800 bg-neutral-900 px-2 py-1.5" data-step-call="true">
      {/* `group/call` is named: a bare `group` would also follow the section's
          own <details>. The chevron turns 90° when this call opens. */}
      <details class="group/call">
        <summary class="flex cursor-pointer select-none flex-wrap items-baseline gap-x-2 gap-y-0.5">
          {/* A flex summary hides the native triangle, so the open state needs
              its own mark (decorative: the name and status already say what
              the block is). */}
          <svg
            class="h-3 w-3 flex-none self-center text-muted-500 transition-transform duration-150 group-open/call:rotate-90 motion-reduce:transition-none"
            viewBox="0 0 16 16"
            fill="currentColor"
            aria-hidden="true"
            data-call-chevron="true"
          >
            <path d="M6 3.5 10.5 8 6 12.5z" />
          </svg>
          <span class="min-w-0 break-words font-mono text-[11px] text-neutral-100">{call.tool}</span>
          <span class={`inline-flex flex-none items-center gap-1 text-[11px] ${STATUS_TEXT[view.tone]}`} data-call-status={view.tone}>
            <span class={`inline-block h-1.5 w-1.5 flex-none rounded-full ${STATUS_DOT[view.tone]}`} aria-hidden="true" />
            <span aria-hidden="true">{STATUS_MARK[view.tone]}</span>
            <span>{view.label}</span>
          </span>
        </summary>
        <div class="mt-1.5 space-y-1.5">
          <div>
            <p class="text-[11px] font-medium text-neutral-300">Arguments</p>
            <pre class={CODE_BLOCK} data-call-arguments="true">{formatArguments(call.arguments)}</pre>
          </div>
          <div>
            <p class="text-[11px] font-medium text-neutral-300">Result</p>
            <pre
              class={`${CODE_BLOCK} ${result.waiting ? "text-neutral-300 italic" : ""}`}
              data-call-result={result.waiting ? "waiting" : result.none ? "none" : "text"}
            >
              {result.text}
            </pre>
            {note !== null && (
              <p class="mt-1 text-[11px] text-neutral-400" data-call-truncated="true">
                {note}
              </p>
            )}
          </div>
        </div>
      </details>
    </li>
  );
}

/** One step: its time, its text (when any) and its calls. */
function StepItem({ step }: { step: PwnAgentStep }) {
  return (
    <li class="rounded-md border border-neutral-800 bg-neutral-900 px-2.5 py-1.5" data-step-seq={step.seq}>
      <div class="flex items-baseline gap-2">
        <time class="flex-none text-[11px] text-muted-500" dateTime={step.at} title={step.at}>
          {formatTimestamp(step.at)}
        </time>
        <span class="flex-none text-[11px] text-muted-500">Step {step.step}</span>
      </div>
      {step.text !== null && step.text !== "" && (
        <p class="mt-1 whitespace-pre-wrap break-words text-xs text-neutral-100" data-step-text="true">
          {step.text}
        </p>
      )}
      {step.calls.length > 0 && (
        <ul class="mt-1.5 space-y-1">
          {step.calls.map((call, index) => (
            <StepCall key={`${step.seq}-${index}`} call={call} />
          ))}
        </ul>
      )}
    </li>
  );
}

/** The Steps section of the task detail. Mount with `key={task.id}`. */
export function TaskSteps({ taskId, updatedAt, status }: TaskStepsProps) {
  const inProgress = status === "in_progress";
  // Open by default while the task runs, closed otherwise; what the person
  // chooses is kept for as long as the same task is on screen (the parent
  // mounts this component with `key={task.id}`, so another task starts over).
  const [open, setOpen] = useState<boolean>(inProgress);
  const handle = useTaskSteps({ taskId, updatedAt, status, open });
  const failed = handle.status === "failed";
  const unavailable = handle.status === "unavailable";
  const state: StepsState = stepsStateFor({
    loaded: handle.loaded,
    count: handle.steps.length,
    failed,
    unavailable,
    inProgress,
  });
  const groups = groupByAttempt(handle.steps);
  const summary = stepsSummary(handle.loaded && !unavailable, handle.steps.length);

  return (
    <section aria-label="Steps">
      <details open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary class="cursor-pointer select-none">
          <span class={HEAD}>{summary}</span>
        </summary>
        <div class="mt-1.5 space-y-1.5">
          {state === "loading" && (
            <p class="text-xs text-neutral-400" data-steps-state="loading">
              {STEPS_TEXT.loading}
            </p>
          )}
          {state === "empty" && (
            <p class="text-xs text-neutral-400" data-steps-state="empty">
              {STEPS_TEXT.empty}
            </p>
          )}
          {state === "empty-done" && (
            <p class="text-xs text-neutral-400" data-steps-state="empty-done">
              {STEPS_TEXT.emptyDone}
            </p>
          )}
          {state === "failed" && (
            <div class="flex flex-wrap items-center gap-2" role="alert" data-steps-state="failed">
              <span class="min-w-0 flex-1 break-words text-xs text-danger-300">{STEPS_TEXT.failed}</span>
              <button type="button" class={BTN} onClick={handle.retry}>
                {STEPS_TEXT.retry}
              </button>
            </div>
          )}
          {state === "unavailable" && (
            <p class="text-xs text-neutral-400" data-steps-state="unavailable">
              {STEPS_TEXT.unavailable}
            </p>
          )}
          {state === "list" && handle.loaded && (
            <div class="space-y-2">
              {groups.map((group) => (
                <div key={group.id} data-step-attempt={group.id}>
                  {group.label !== null && (
                    <h4 class="mb-1 text-[11px] font-semibold text-neutral-300">{group.label}</h4>
                  )}
                  <ul class="space-y-1.5">
                    {group.steps.map((step) => (
                      <StepItem key={step.seq} step={step} />
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
          {/* A failed re-read never hides the steps already painted. */}
          {state === "list" && failed && (
            <div class="flex flex-wrap items-center gap-2" role="alert" data-steps-stale="failed">
              <span class="min-w-0 flex-1 break-words text-xs text-danger-300">{STEPS_TEXT.failed}</span>
              <button type="button" class={BTN} onClick={handle.retry}>
                {STEPS_TEXT.retry}
              </button>
            </div>
          )}
          {state === "list" && handle.hasMore && (
            <button type="button" class={LINK_BTN} data-steps-more="true" onClick={handle.loadMore}>
              {STEPS_TEXT.loadMore}
            </button>
          )}
        </div>
      </details>
    </section>
  );
}

