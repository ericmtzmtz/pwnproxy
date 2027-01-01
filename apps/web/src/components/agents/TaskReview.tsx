/** @jsxImportSource preact */
/**
 * The task-detail sections the board contract adds (sections 1 and 2):
 * proposal, acceptance criteria, the specialist's own result, the review
 * verdict and the wait for a person.
 *
 * Every section is rendered ONLY when the task carries the data; an older
 * server (fields absent) or a task created by a person (fields null) shows
 * nothing here. All server text is painted as plain text — never HTML, never
 * a link. Colours come from `agentsUi` / `agentsState` / `asks` tokens only;
 * an unknown value stays neutral and a `refuted` verdict is never red.
 */
import type { PwnAgentTask } from "@/api/pwnagent/types";
import { CHIP_CLS, LINK_BTN } from "./agentsUi";
import { taskStatusLabel } from "./agentsState";
import { taskStatePaint } from "./asks";
import { specialistName, taskStateOf } from "./boardModel";
import type { RoleNameMap } from "./boardModel";
import {
  ACCOUNT_WAIT_INSTRUCTION,
  criterionRows,
  discardReasonText,
  proposalView,
  reviewView,
  taskResultView,
  verdictView,
  waitingView,
} from "./taskReviewModel";

const HEAD = "text-[11px] font-semibold uppercase tracking-wider text-muted-500";
const BOX =
  "mt-1.5 whitespace-pre-wrap break-words rounded-md border border-neutral-800 bg-neutral-900 px-2.5 py-1.5 text-neutral-100";

export interface TaskReviewProps {
  task: PwnAgentTask;
  roleNames?: RoleNameMap;
  /** Open a task in the panel, when the caller knows how (the review task). */
  onOpenTask?: (taskId: string) => void;
}

/**
 * «Waiting for you» (contract section 2): what a task waits a person for.
 * Rendered first in the panel, right under the task header, and only when
 * `waiting` carries a kind. In an `account` wait it adds the instruction the
 * contract requires (never write passwords or codes in the chat) — the
 * existing «Question» section and AskModal are not touched.
 */
export function WaitingForYou({ task }: { task: PwnAgentTask }) {
  const waiting = waitingView(task.waiting);
  if (waiting === null) return null;
  return (
    <section aria-label="Waiting for you">
      <h3 class={HEAD}>Waiting for you</h3>
      <p class="mt-1.5 text-neutral-100" data-waiting-kind={waiting.kind}>
        {waiting.kindLabel}
      </p>
      {waiting.text !== null && <p class={`${BOX} mt-1.5`}>{waiting.text}</p>}
      {waiting.kind === "account" && (
        <p class={`${BOX} mt-1.5 text-neutral-200`} data-waiting-account-guidance="true">
          {ACCOUNT_WAIT_INSTRUCTION}
        </p>
      )}
    </section>
  );
}

export function TaskReview({ task, roleNames, onOpenTask }: TaskReviewProps) {
  const proposal = proposalView(task.proposal);
  const criteria = criterionRows(task.acceptance, task.criteria_result);
  const result = taskResultView(task.result);
  const review = reviewView(task.review);
  const ownVerdict = task.kind === "review" ? verdictView(task.verdict) : null;
  const ownReasons =
    task.kind === "review" && typeof task.verdict_reasons === "string" && task.verdict_reasons.trim() !== ""
      ? task.verdict_reasons
      : null;
  const discardedBecause = discardReasonText(task.discard_reason);

  return (
    <>
      {proposal !== null && (
        <section aria-label="Proposed by">
          <h3 class={HEAD}>Proposed by</h3>
          <dl class="mt-1.5 space-y-1">
            <div class="flex gap-2">
              <dt class="w-20 flex-none text-muted-500">Role</dt>
              <dd class="min-w-0 flex-1 break-words text-neutral-100">
                {proposal.byRole !== null ? specialistName(proposal.byRole, roleNames) : "No data"}
              </dd>
            </div>
            <div class="flex gap-2">
              <dt class="w-20 flex-none text-muted-500">Evidence</dt>
              <dd class="min-w-0 flex-1 break-words text-neutral-100">
                {proposal.evidenceCount === 1 ? "1 evidence item" : `${proposal.evidenceCount} evidence items`}
              </dd>
            </div>
          </dl>
          {proposal.reason !== null && <p class={BOX}>{proposal.reason}</p>}
        </section>
      )}

      {criteria.length > 0 && (
        <section aria-label="Acceptance criteria">
          <h3 class={HEAD}>Acceptance criteria</h3>
          <ul class="mt-1.5 space-y-1.5">
            {criteria.map((row) => (
              <li
                key={row.id}
                class="rounded-md border border-neutral-800 bg-neutral-900 px-2.5 py-1.5"
                data-criterion-outcome={row.outcome}
              >
                <div class="flex items-baseline gap-2">
                  <span class="min-w-0 flex-1 break-words text-neutral-100">{row.text}</span>
                  <span
                    class={
                      row.outcome === "met"
                        ? `flex-none text-[11px] ${taskStatePaint("done").text}`
                        : row.outcome === "not_met"
                          ? `flex-none text-[11px] ${taskStatePaint("blocked").text}`
                          : CHIP_CLS
                    }
                  >
                    {row.label}
                  </span>
                </div>
                {row.evidence !== null && (
                  <p class="mt-1 break-words text-[11px] text-neutral-400">{row.evidence}</p>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}

      {result !== null && (
        <section aria-label="Outcome">
          <h3 class={HEAD}>Outcome</h3>
          {/* Neutral: candidate/clean/partial are results, not "in progress";
              amber (warning) only for a blocked close of a task still open
              (a discarded task is closed and no longer asks for attention,
              so its outcome reads neutral); an unknown value stays neutral
              with the server's own text. */}
          <p
            class={
              result.id === "blocked" && taskStateOf(task.status).id !== "discarded"
                ? `mt-1.5 break-words ${taskStatePaint("blocked").text}`
                : "mt-1.5 break-words text-neutral-100"
            }
            data-task-result={result.id}
          >
            {result.label}
          </p>
        </section>
      )}

      {review !== null && (
        <section aria-label="Review">
          <h3 class={HEAD}>Review</h3>
          <dl class="mt-1.5 space-y-1">
            {review.status !== null && (
              <div class="flex gap-2">
                <dt class="w-20 flex-none text-muted-500">Status</dt>
                <dd
                  class="min-w-0 flex-1 break-words text-neutral-100"
                  data-review-status={taskStateOf(review.status).id}
                >
                  {taskStatusLabel(review.status)}
                </dd>
              </div>
            )}
            {review.verdict !== null && (
              <div class="flex gap-2">
                <dt class="w-20 flex-none text-muted-500">Verdict</dt>
                <dd class="min-w-0 flex-1 break-words text-neutral-100" data-review-verdict={review.verdict.id}>
                  {review.verdict.label}
                </dd>
              </div>
            )}
          </dl>
          {review.reasons !== null && <p class={BOX}>{review.reasons}</p>}
          {review.taskId !== null && onOpenTask !== undefined && (
            <button type="button" class={`${LINK_BTN} mt-1.5`} onClick={() => onOpenTask(review.taskId!)}>
              Open review task
            </button>
          )}
        </section>
      )}

      {ownVerdict !== null && (
        <section aria-label="Verdict">
          <h3 class={HEAD}>Verdict</h3>
          <p class="mt-1.5 break-words text-neutral-100" data-task-verdict={ownVerdict.id}>
            {ownVerdict.label}
          </p>
          {ownReasons !== null && <p class={BOX}>{ownReasons}</p>}
        </section>
      )}

      {discardedBecause !== null && (
        <section aria-label="Discarded because">
          <h3 class={HEAD}>Discarded because</h3>
          <p class={`${BOX} mt-1.5`} data-discard-reason="true">
            {discardedBecause}
          </p>
        </section>
      )}
    </>
  );
}
