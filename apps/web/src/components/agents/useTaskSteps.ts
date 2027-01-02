/**
 * Reads the steps a specialist took on one task
 * (`GET /pwnagent/board/{task_id}/steps?after=&limit=100`).
 *
 * Rules:
 * 1. Nothing is asked while the section is closed.
 * 2. Every answer is checked against the epoch of the request that asked for
 *    it: the epoch moves when the task on screen changes, when the section
 *    closes and when the hook unmounts, so a late answer is dropped and never
 *    painted, and a closing section asks no more pages.
 * 3. One read asks pages of 100 until `has_more` is false, at most
 *    `MAX_PAGES_PER_READ` pages; when the server still says there are more,
 *    the caller offers "Load more steps". Inside a read the cursor of the
 *    next page is the HIGHEST `seq` of the page just received - never
 *    `resumeCursor`, which an old pending step would pin, starving the new
 *    steps. A page that does not move the cursor stops the read.
 * 4. `resumeCursor` decides only where a re-read STARTS: the step just before
 *    the oldest step carrying a `pending` call (so the call answered later
 *    under the same `seq` replaces it), else the highest `seq` read. A
 *    re-read from a pending step may only see that step, so `hasMore` keeps
 *    the state: the server's last word about more pages is never lost.
 * 5. "Load more steps" starts at the highest `seq` on screen and keeps what
 *    is painted. A Retry keeps the painted steps too: "Loading steps…" only
 *    shows while nothing was ever read. A `404` stops asking at all.
 * 6. A re-read happens when `task.updated_at` or `task.status` moves, and
 *    every 5 s ONLY while the task is `in_progress`, the section is open and
 *    the page is visible. A read is never on the wire twice at once: a read
 *    asked while one is running is remembered (one only) and runs when the
 *    current one ends, unless the task changed or the section was torn down.
 *    When the task stops being `in_progress`, one last read runs and the
 *    timer stops; the row effect does not ask the same read a second time.
 * 7. A failed re-read keeps the steps already painted (the failure is shown
 *    beside them, never instead of them).
 */

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { PwnAgentRequestError, listPwnAgentTaskSteps } from "@/api/pwnagent/calls";
import type { PwnAgentStep } from "@/api/pwnagent/types";
import { mergeSteps, resumeCursor } from "./taskStepsModel";

/** Steps asked per page (the server caps `limit` at 200). */
export const STEP_PAGE_LIMIT = 100;
/** Most pages one read asks before it stops and offers "Load more steps". */
export const MAX_PAGES_PER_READ = 10;
/** Re-read period while the task is `in_progress`. */
export const STEPS_POLL_MS = 5000;

export type TaskStepsStatus = "loading" | "ready" | "failed" | "unavailable";

export interface UseTaskStepsOptions {
  taskId: string;
  /** The board's row: its `updated_at` and `status` drive the re-reads. */
  updatedAt: string | null;
  status: string;
  /** False while the section is closed: nothing is read. */
  open: boolean;
}

export interface TaskStepsHandle {
  steps: PwnAgentStep[];
  /** True once a read landed for this task (even with zero steps). */
  loaded: boolean;
  /** Status of the reads for the task on screen. */
  status: TaskStepsStatus;
  /** True when the server said more steps follow after the ones on screen. */
  hasMore: boolean;
  /** Ask the next pages from the cursor of the steps already on screen. */
  loadMore: () => void;
  /** Ask again after a failed read (keeps the painted steps). */
  retry: () => void;
}

function isGone(err: unknown): boolean {
  return err instanceof PwnAgentRequestError && err.status === 404;
}

/** What a read is asked to do. */
type ReadMode =
  /** First read of the task: empty screen, cursor 0. */
  | "first"
  /** Re-read after a row change, the timer or the task ending. */
  | "poll"
  /** Hand Retry: keeps the painted steps, starts from `resumeCursor`. */
  | "retry"
  /** "Load more steps": keeps the painted steps, starts at the highest `seq`. */
  | "more";

/** A read + the epoch that asked for it: a stale one is dropped, never run. */
interface QueuedRead {
  mode: ReadMode;
  epoch: number;
}

interface ReadState {
  steps: PwnAgentStep[];
  loaded: boolean;
  status: TaskStepsStatus;
  hasMore: boolean;
}

const EMPTY_READ: ReadState = { steps: [], loaded: false, status: "loading", hasMore: false };

function highestSeq(steps: readonly PwnAgentStep[]): number {
  let highest = 0;
  for (const step of steps) if (step.seq > highest) highest = step.seq;
  return highest;
}

export function useTaskSteps(opts: UseTaskStepsOptions): TaskStepsHandle {
  const { taskId, updatedAt, status, open } = opts;
  const [read, setRead] = useState<ReadState>(EMPTY_READ);
  // A hand ask (`retry` / `loadMore`): one counter and the mode it asks for.
  const [manualTick, setManualTick] = useState(0);
  const manualModeRef = useRef<ReadMode>("retry");

  // Moves when the task on screen changes, the section closes and the hook
  // unmounts: an answer asked by an older epoch is stale and never painted.
  const epochRef = useRef(0);
  // Latest steps on screen, for the cursor of the next page without waiting
  // for a render.
  const stepsRef = useRef<PwnAgentStep[]>([]);
  // True while a read is on the wire: reads never overlap.
  const busyRef = useRef(false);
  // A read asked while one was running: runs once when the current one ends,
  // provided its epoch is still the current one.
  const pendingRef = useRef<QueuedRead | null>(null);
  // Latest `open` for the fetch loop (kept current by the effects below).
  const openRef = useRef(open);
  // Latest `hasMore` from the server: a re-read from a pending step may only
  // see the pending step, so it must not clear what the server last said.
  const hasMoreRef = useRef(false);
  // `404` on the open task: no more reads at all.
  const goneRef = useRef(false);
  // Latest `runRead` for the timer and the effects.
  const runReadRef = useRef<(mode: ReadMode) => void>(() => {});
  // The row key already answered, so a re-render that changes nothing does
  // not read again.
  const lastRowRef = useRef("");
  // The same row key right behind a read that already asked for it (the row
  // effect and the "task ended" effect in the same commit) asks once.
  const askedKeyRef = useRef("");
  // True between the first read of a task and its change: the mount itself
  // is not a row change.
  const mountedRef = useRef(false);

  /**
   * One read, or a remembered ask when another read is on the wire. `mode`
   * decides the starting cursor and whether the painted steps are cleared;
   * inside the read the cursor is always the highest `seq` of the page just
   * received.
   */
  const runRead = useCallback(
    async (mode: ReadMode): Promise<void> => {
      if (busyRef.current) {
        // One remembered read only: the latest ask wins.
        pendingRef.current = { mode, epoch: epochRef.current };
        return;
      }
      if (goneRef.current && mode !== "retry") return;
      const epoch = epochRef.current;
      if (mode === "first") {
        stepsRef.current = [];
        setRead(EMPTY_READ);
      }
      if (mode === "first" || mode === "retry") {
        goneRef.current = false;
      }
      busyRef.current = true;
      // Cursor of the first page of this read.
      let cursor =
        mode === "more"
          ? highestSeq(stepsRef.current)
          : mode === "first"
            ? 0
            : resumeCursor(stepsRef.current);
      let hasMore = hasMoreRef.current;
      try {
        for (let page = 0; page < MAX_PAGES_PER_READ; page += 1) {
          const after = cursor;
          const answer = await listPwnAgentTaskSteps(taskId, {
            after,
            limit: STEP_PAGE_LIMIT,
          });
          if (epochRef.current !== epoch) return;
          const incoming = Array.isArray(answer.data) ? answer.data : [];
          hasMore = answer.has_more === true;
          hasMoreRef.current = hasMore;
          const merged = mergeSteps(stepsRef.current, incoming);
          stepsRef.current = merged;
          setRead({ steps: merged, loaded: true, status: "ready", hasMore });
          const next = highestSeq(incoming);
          // A page that does not move the cursor stops the read: asking
          // again would return the same page forever.
          if (!hasMore || next === after) break;
          cursor = next;
        }
      } catch (err) {
        if (epochRef.current !== epoch) return;
        const gone = isGone(err);
        if (gone) goneRef.current = true;
        // A failed re-read keeps the steps already painted.
        setRead((prev) => ({
          ...prev,
          loaded: prev.loaded,
          status: gone ? "unavailable" : "failed",
        }));
      } finally {
        if (epochRef.current === epoch) {
          busyRef.current = false;
          const next = pendingRef.current;
          pendingRef.current = null;
          // One remembered read, run after this one, never overlapping. It is
          // dropped when the section closed, the task changed or it unmounted:
          // its epoch (or `openRef`) no longer matches.
          if (next !== null && next.epoch === epochRef.current && openRef.current) {
            runReadRef.current(next.mode);
          }
        }
      }
    },
    [taskId],
  );
  runReadRef.current = (mode: ReadMode): void => {
    void runRead(mode);
  };

  // The section opens or closes: keep `openRef` current and drop what the
  // other side left on the wire (its epoch moves, so no more pages are asked
  // and a stale answer is never painted). A reopen reads the row again.
  // `useLayoutEffect` so the epoch moves with the commit: closing half-way
  // through a read stops the next page before the answer even lands.
  const wasOpenRef = useRef(open);
  useLayoutEffect(() => {
    const was = wasOpenRef.current;
    wasOpenRef.current = open;
    openRef.current = open;
    if (was === open) return;
    epochRef.current += 1;
    busyRef.current = false;
    pendingRef.current = null;
    if (open) {
      lastRowRef.current = "";
      askedKeyRef.current = "";
      mountedRef.current = false;
    }
  }, [open]);

  // The task on screen changed without a remount (the parent normally
  // mounts this with `key={task.id}`, so this is a safety net): everything
  // still on the wire belongs to the previous task and is dropped.
  const wasTaskRef = useRef(taskId);
  useLayoutEffect(() => {
    if (wasTaskRef.current === taskId) return;
    wasTaskRef.current = taskId;
    epochRef.current += 1;
    stepsRef.current = [];
    busyRef.current = false;
    pendingRef.current = null;
    hasMoreRef.current = false;
    goneRef.current = false;
    lastRowRef.current = "";
    askedKeyRef.current = "";
    mountedRef.current = false;
    setRead(EMPTY_READ);
  }, [taskId]);

  // The first read of the task, and every read asked by a changed row.
  // Closed: nothing is asked. A row key that repeats (the same read asked
  // twice by two effects in the same commit) asks once: `askedKeyRef` holds
  // the last key a read was started for.
  useEffect(() => {
    if (!open) return;
    const key = `${taskId}|${updatedAt ?? ""}|${status}`;
    if (key === lastRowRef.current) return;
    const first = !mountedRef.current;
    mountedRef.current = true;
    lastRowRef.current = key;
    if (askedKeyRef.current === key) return;
    askedKeyRef.current = key;
    runReadRef.current(first ? "first" : "poll");
  }, [open, taskId, updatedAt, status]);

  // A hand Retry or "Load more steps".
  useEffect(() => {
    if (!open || manualTick === 0) return;
    askedKeyRef.current = "";
    runReadRef.current(manualModeRef.current);
  }, [open, manualTick]);

  // Every 5 s while `in_progress`, open and visible. Cleared on unmount and
  // as soon as any of the three stops being true. `window.setInterval` /
  // `window.clearInterval` explicitly (not the bare globals): the pair the
  // page owns, and the one a test can take over.
  const inProgress = status === "in_progress";
  useEffect(() => {
    if (!inProgress || !open) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "hidden") return;
      runReadRef.current("poll");
    }, STEPS_POLL_MS);
    return () => window.clearInterval(timer);
  }, [inProgress, open, taskId]);

  // One last read when the task stops being `in_progress`: the final steps
  // are on the board by then. The row effect above already asks for THIS
  // status change (it carries `status` in its key and runs first); this one
  // only covers a status move the row effect could not see (the row's own
  // key already matched), so a task ending never asks twice the same read.
  const wasInProgressRef = useRef(inProgress);
  useEffect(() => {
    const was = wasInProgressRef.current;
    wasInProgressRef.current = inProgress;
    if (!was || inProgress) return;
    if (!openRef.current) return;
    const key = `${taskId}|${updatedAt ?? ""}|${status}`;
    if (askedKeyRef.current === key) return;
    askedKeyRef.current = key;
    runReadRef.current("poll");
  }, [inProgress, taskId, updatedAt, status]);

  // Unmount: any answer still on the wire is stale and never painted, and a
  // read asked after the teardown never runs. `useLayoutEffect` (not
  // `useEffect`): its cleanup runs synchronously with the commit, so a page
  // that lands right after the teardown is already stale and never asks the
  // next page.
  useLayoutEffect(() => {
    return () => {
      epochRef.current += 1;
      busyRef.current = false;
      pendingRef.current = null;
      openRef.current = false;
    };
  }, []);

  const loadMore = useCallback((): void => {
    manualModeRef.current = "more";
    setManualTick((n) => n + 1);
  }, []);
  const retry = useCallback((): void => {
    manualModeRef.current = "retry";
    setManualTick((n) => n + 1);
  }, []);

  return {
    steps: read.steps,
    loaded: read.loaded,
    status: read.status,
    hasMore: read.hasMore,
    loadMore,
    retry,
  };
}
