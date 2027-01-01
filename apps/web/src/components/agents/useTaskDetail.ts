/**
 * Reads one opened task's WHOLE object (`GET /pwnagent/board/{task_id}`,
 * contract v1) when the board row only carries a cut preview
 * (`summary_truncated: true`).
 *
 * Rules (task `board-preview-ui`):
 * 2. The preview is painted at once, the detail is asked in the background
 *    and replaces it when it lands; a complete task asks nothing at all.
 * 3. A live `pwnagent.board` notice is the whole row: it clears
 *    `summary_truncated` and the panel shows it without a request. A preview
 *    reload that changes nothing (same update stamp / same cut text) must NOT
 *    ask again: the board's `settleTaskOverPreview` keeps the row complete. A
 *    changed result (the preview is truncated again, with a new stamp) asks
 *    again.
 * 4. Races: every response is checked against the epoch of the request that
 *    asked for it — the epoch moves when the task, the run or the session
 *    changes — so a late answer of another task, run or session is discarded
 *    and never painted.
 * A `404` says the task is gone; any other failure keeps the preview and
 * offers Retry.
 */

import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { getPwnAgentTask } from "@/api/pwnagent/calls";
import type { PwnAgentTask } from "@/api/pwnagent/types";
import { isSummaryPreview, isTaskGone } from "./summaryPreview";

export type TaskDetailState = "idle" | "loading" | "failed" | "gone";

export interface UseTaskDetailOptions {
  sessionName: string;
  runId: string;
  taskId: string | null;
  /**
   * The board's row as the preview list (or a live notice, or a previous
   * whole read) left it. Its `summary_truncated` is what decides a read.
   */
  task: PwnAgentTask | null;
  /** Mark the whole task into the board the list already carries. */
  onWholeTask: (task: PwnAgentTask) => void;
}

export interface TaskDetailHandle {
  /** State of the whole read for the task on screen. */
  state: TaskDetailState;
  /** Ask for the whole task again after a failed read. */
  retry: () => void;
}

export function useTaskDetail(opts: UseTaskDetailOptions): TaskDetailHandle {
  const { sessionName, runId, taskId, task, onWholeTask } = opts;
  const [state, setState] = useState<TaskDetailState>("idle");
  const [retryTick, setRetryTick] = useState(0);
  // Moves whenever the task, run or session changes: an answer asked by an
  // older epoch is stale and never painted.
  const epochRef = useRef(0);
  const onWholeTaskRef = useRef(onWholeTask);
  onWholeTaskRef.current = onWholeTask;

  const truncated = task !== null && isSummaryPreview(task);
  const previewKey =
    truncated && task !== null
      ? `${sessionName}|${runId}|${task.id}|${task.updated_at ?? ""}|${task.summary ?? ""}`
      : null;

  useEffect(() => {
    // Entering or leaving this preview: anything still on the wire belongs to
    // the previous task / run / session and is dropped.
    epochRef.current += 1;
    const epoch = epochRef.current;
    if (!truncated || taskId === null || previewKey === null) {
      setState("idle");
      return;
    }
    setState("loading");
    void (async () => {
      try {
        const whole = await getPwnAgentTask(taskId);
        if (epochRef.current !== epoch) return;
        onWholeTaskRef.current(whole);
        setState("idle");
      } catch (err) {
        if (epochRef.current !== epoch) return;
        setState(isTaskGone(err) ? "gone" : "failed");
      }
    })();
    // `retryTick` re-runs the read after a hand Retry.
  }, [truncated, taskId, previewKey, sessionName, runId, retryTick]);

  const retry = useCallback((): void => {
    // A hand Retry asks even when the preview did not move.
    setRetryTick((n) => n + 1);
  }, []);

  // A live notice (or a previous whole read) makes the row complete: the
  // effect above has already gone back to idle without asking anything.
  return {
    state: truncated ? state : "idle",
    retry,
  };
}
