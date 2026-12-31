/**
 * Pure rules of the light board (contract v1, `docs/api.md` «Light board and
 * task detail»): a task's `summary` may arrive as a preview cut at 300
 * characters (`summary_truncated: true`), the whole text comes from
 * `GET /pwnagent/board/{task_id}`, and a `pwnagent.board` WebSocket row is
 * always complete.
 *
 * Two things can go wrong on screen and the rules here prevent both:
 * - a cut text painted as if it were the whole result (the visible text of a
 *   cut preview ends in «…»), and
 * - a later preview reload (30 s relay, reconnect, a person's action) pulling
 *   a task detail back from the full text to the cut one when the result did
 *   not change.
 *
 * No DOM, no network: `summaryPreview.test.ts` and the mounted panel test
 * (`taskDetailPreview.test.ts`) drive these.
 */

import type { PwnAgentTask } from "../../api/pwnagent/types.ts";
import { sameJsonValue } from "./pwnagentState.ts";

/** Characters a preview summary keeps (`_BOARD_SUMMARY_PREVIEW_CHARS`). */
export const SUMMARY_PREVIEW_CHARS = 300;

/** True only when the task's `summary` is a cut preview. Missing means complete. */
export function isSummaryPreview(task: Pick<PwnAgentTask, "summary_truncated">): boolean {
  return task.summary_truncated === true;
}

/** True for a `404`: the task does not exist in the active session anymore. */
export function isTaskGone(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    (err as { status?: unknown }).status === 404
  );
}

/**
 * The text a card or a notice prints: the summary as is, except that a cut
 * preview visibly ends in «…» so a preview can never read as a complete
 * result. `null` when there is no text to show at all.
 */
export function visibleSummary(
  task: Pick<PwnAgentTask, "summary" | "summary_truncated">,
): string | null {
  const text = task.summary;
  if (text === null || text === undefined || text === "") return null;
  if (!isSummaryPreview(task)) return text;
  if (text.endsWith("…")) return text;
  return `${text.trimEnd()}…`;
}

function updateStamp(task: { updated_at?: unknown }): string | null {
  return typeof task.updated_at === "string" && task.updated_at !== "" ? task.updated_at : null;
}

/** The cut text a preview answer carries (its whole summary is the first 300). */
function cutPrefix(summary: string | null | undefined): string | null {
  if (typeof summary !== "string") return null;
  return summary.slice(0, SUMMARY_PREVIEW_CHARS);
}

/**
 * Whether `answer` (a preview) is the SAME result as `previous` (a complete
 * row we already hold): the task's update stamp when both carry one, else the
 * cut prefix — `answer`'s summary IS the cut prefix, and a changed result
 * produces a different one.
 */
export function previewIsSameResult(
  previous: PwnAgentTask,
  answer: PwnAgentTask,
): boolean {
  const prevAt = updateStamp(previous);
  const nextAt = updateStamp(answer);
  if (prevAt !== null && nextAt !== null) return prevAt === nextAt;
  return cutPrefix(previous.summary) === cutPrefix(answer.summary);
}

/**
 * Whether two rows describe the same complete task: everything equal except
 * that an absent `summary_truncated` and a `false` one mean the same thing (a
 * missing field and an explicit `false` are both "complete").
 */
function sameCompleteTask(a: PwnAgentTask, b: PwnAgentTask): boolean {
  return sameJsonValue(normalizeComplete(a), normalizeComplete(b));
}

function normalizeComplete(task: PwnAgentTask): PwnAgentTask {
  // `summary_truncated: false`, `summary_truncated: undefined` and the field
  // absent all mean the same complete row: compare them as one shape (never
  // as a change).
  if (task.summary_truncated !== true) {
    const { summary_truncated: _flag, ...rest } = task;
    void _flag;
    return rest as PwnAgentTask;
  }
  return task;
}

/**
 * Settle one read answer into the row we hold for the same id.
 *
 * - A complete answer always wins.
 * - A preview answer of a row we hold as a preview wins (it is the newer
 *   preview).
 * - A preview answer of a row we hold COMPLETE:
 *   - same result (`previewIsSameResult`) → keep the previous WHOLE text but
 *     the ARRIVING row's other fields: `updated_at` did not move, yet the
 *     server's new row can carry fields derived from other tables (`report_id`
 *     from a different table, `review`/`proposal`/`waiting` from related
 *     rows). The settled row is `answer` with `summary: previous.summary` and
 *     `summary_truncated: false`; identical to `previous` → the previous
 *     object (no re-render);
 *   - changed result → the preview wins; the panel asks for the detail again
 *     (the caller sees `isSummaryPreview` flip back to true).
 * - Identical content → the previous object (no re-render).
 */
export function settleTaskOverPreview(
  previous: PwnAgentTask,
  answer: PwnAgentTask,
): PwnAgentTask {
  if (isSummaryPreview(answer) && !isSummaryPreview(previous)) {
    if (!previewIsSameResult(previous, answer)) return answer;
    const settled: PwnAgentTask = {
      ...answer,
      summary: previous.summary,
      summary_truncated: false,
    };
    return sameCompleteTask(previous, settled) ? previous : settled;
  }
  return sameCompleteTask(previous, answer) ? previous : answer;
}

/**
 * Settle a whole task read (`GET /pwnagent/board/{task_id}`) into the row the
 * board holds: a live notice that arrived while the read was on the wire may
 * be NEWER than the answer. The newer update stamp wins; with no stamp on
 * either side the answer is taken (a whole read is a complete row). Identical
 * content keeps the previous object (no re-render).
 */
export function settleWholeTask(
  previous: PwnAgentTask,
  answer: PwnAgentTask,
): PwnAgentTask {
  if (sameCompleteTask(previous, answer)) return previous;
  const prevAt = updateStamp(previous);
  const nextAt = updateStamp(answer);
  if (prevAt !== null && nextAt !== null && prevAt > nextAt) return previous;
  return answer;
}
