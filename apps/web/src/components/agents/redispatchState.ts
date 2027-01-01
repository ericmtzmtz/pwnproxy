/**
 * The «Try again» relaunch of a blocked task, as a pure projection of the
 * server's fields (`docs/api.md` "Relaunch a blocked task",
 * `pwnproxy/services/pwnagent/redispatch.py`).
 *
 * The server decides: `can_redispatch` and `redispatch_blocked_reason` come
 * straight from the task. Nothing here derives whether a task may be relaunched
 * from its status; a missing value (`null` or absent on an older server) offers
 * no button and no note, never a guess.
 *
 * `POST /pwnagent/board/{task_id}/redispatch` refuses with `409`
 * `{detail: {code, text}}` (`not_blocked`, `run_closed`). The reply is applied
 * only when it still belongs to the task and the attempt that asked for it:
 * a late answer of another task, of another attempt, or of a panel that was
 * closed, is dropped silently.
 */
import type { PwnAgentTask } from "@/api/pwnagent/types";
import type { TaskMoveOption } from "./boardModel";

/** Kept beside the button: what relaunching does to the saved progress. */
export const REDISPATCH_NOTE = "Keeps the saved progress.";
/** Same note while the run is paused: the relaunch only queues the task. */
export const REDISPATCH_NOTE_PAUSED = "Keeps the saved progress. Runs when you continue.";
/** Label of the button while its request is on the wire. */
export const REDISPATCH_PENDING_LABEL = "Trying again…";
/** Notice once the server answered `200 {task}` and the row was applied. */
export const REDISPATCH_DONE_NOTICE = "Task sent back to Proposed.";

export interface RedispatchView {
  /** Offer «Try again»: `can_redispatch === true` on a `blocked` task. */
  show: boolean;
  /** The server's sentence for why it cannot be relaunched (`blocked` only), else null. */
  reason: string | null;
  /** The short line beside the button, else null. */
  note: string | null;
}

function sentence(value: string | null | undefined): string | null {
  const text = (value ?? "").trim();
  return text === "" ? null : text;
}

/**
 * What the task detail paints for the relaunch of one task.
 *
 * - The button shows ONLY from `can_redispatch === true` and a `blocked` task
 *   (the server's route refuses anything else with `not_blocked`).
 * - A `blocked` task the server marked `false` shows the server's
 *   `redispatch_blocked_reason` and no button; absent or blank shows nothing.
 * - Any other status never shows the reason: it would be noise.
 */
export function redispatchView(
  task: Pick<PwnAgentTask, "status" | "can_redispatch" | "redispatch_blocked_reason">,
  paused: boolean,
): RedispatchView {
  if (task.status !== "blocked") return { show: false, reason: null, note: null };
  if (task.can_redispatch === true) {
    return {
      show: true,
      reason: null,
      note: paused ? REDISPATCH_NOTE_PAUSED : REDISPATCH_NOTE,
    };
  }
  if (task.can_redispatch === false) {
    return { show: false, reason: sentence(task.redispatch_blocked_reason), note: null };
  }
  return { show: false, reason: null, note: null };
}

/**
 * The «Move to» options of one task.
 *
 * A blocked task the server says can be relaunched keeps its progress ONLY
 * through `POST /redispatch`; the plain `PATCH {status: "proposed"}` is a legal
 * move on the server (`contracts.py` `BLOCKED -> PROPOSED`) that leaves
 * `agent_state` alone too, but it is NOT the relaunch path: in an active run
 * the redispatch route also queues the `manual` turn the task needs to run
 * again, and the PATCH does not. So `proposed` is dropped from the select for
 * that task, leaving «Try again» as the one way back that resumes it.
 *
 * Every other task keeps the options as they come.
 */
export function moveOptionsForTask(
  task: Pick<PwnAgentTask, "status" | "can_redispatch">,
  options: ReadonlyArray<TaskMoveOption>,
): ReadonlyArray<TaskMoveOption> {
  if (task.status === "blocked" && task.can_redispatch === true) {
    return options.filter((option) => option.status !== "proposed");
  }
  return options;
}

/** One relaunch attempt that is on the wire: the task and the run it belongs to. */
export interface RedispatchAttempt {
  taskId: string;
  runId: string;
}

/** The panel's synchronous guard against a double click and its reply routing. */
export interface RedispatchGuard {
  /** True while an attempt for THAT task and THAT run is on the wire. */
  isPending(taskId: string, runId: string): boolean;
  /**
   * Claim one attempt for that task and run. Returns false when that same
   * task and run already has one on the wire (a double click): the caller
   * must not send a second request.
   */
  begin(taskId: string, runId: string): boolean;
  /**
   * Whether a reply is still the one the screen is waiting for: same task,
   * same run, and the attempt is still the current one (not closed, not
   * superseded). A late reply of another task or another run is dropped.
   */
  accepts(attempt: RedispatchAttempt, taskId: string, runId: string): boolean;
  /** Close the current attempt (its reply landed, failed, or the panel closed). */
  end(taskId: string, runId: string): void;
  /** Close whatever is on the wire (the panel unmounted or the task changed). */
  reset(): void;
}

/**
 * The guard is a ref-shaped object the component keeps outside render state:
 * `begin` flips a flag synchronously, so two clicks in the same tick can never
 * both reach the network (state alone would let the second one through before
 * its re-render).
 */
export function createRedispatchGuard(): RedispatchGuard {
  let current: RedispatchAttempt | null = null;
  const keyOf = (taskId: string, runId: string): string => `${taskId}\u0000${runId}`;
  const same = (attempt: RedispatchAttempt | null, taskId: string, runId: string): boolean =>
    attempt !== null && keyOf(attempt.taskId, attempt.runId) === keyOf(taskId, runId);
  return {
    isPending(taskId, runId) {
      return same(current, taskId, runId);
    },
    begin(taskId, runId) {
      if (same(current, taskId, runId)) return false;
      current = { taskId, runId };
      return true;
    },
    accepts(attempt, taskId, runId) {
      return (
        current !== null &&
        keyOf(attempt.taskId, attempt.runId) === keyOf(taskId, runId) &&
        same(current, taskId, runId)
      );
    },
    end(taskId, runId) {
      if (same(current, taskId, runId)) current = null;
    },
    reset() {
      current = null;
    },
  };
}

/**
 * The sentence to show for a failed relaunch call: the server's own text
 * (`detail.text` of the `409 {code, text}`, a plain-text `detail`, or the
 * fallback for a network error). It never rewrites the server's words.
 */
export function redispatchErrorMessage(err: unknown, fallback: string): string {
  if (err && typeof err === "object" && "text" in err) {
    const text = sentence((err as { text?: unknown }).text as string | null | undefined);
    if (text !== null) return text;
  }
  if (err instanceof Error && sentence(err.message) !== null) return sentence(err.message)!;
  return fallback;
}
