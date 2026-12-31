/**
 * Pure rules of a Workspace run's read model (`useWorkspaceRun.ts`).
 *
 * These rules decide WHAT a read's answer may change once it lands (a live
 * notice can be newer than a read that was already on the wire, a failure
 * only clears when every failed source is read again) and WHICH waiting
 * promises a finished read answers (only the ones already waiting when the
 * read started). The hook only runs the I/O and calls these; `runRules.test.ts`
 * checks them with invented data.
 */

import { reconcileList } from "./pwnagentState.ts";
import { settleTaskOverPreview } from "./summaryPreview.ts";
import { wantCovers, type LoadWant } from "./workspaceLoad.ts";

/* ------------------------------------------------------------------------- */
/* Live-vs-read races                                                        */
/* ------------------------------------------------------------------------- */

/**
 * Rows merged in live while a read of the same source was in flight, by id
 * (the last notice of an id is the newest state of that row).
 */
export class LiveMarks<T> {
  private readonly rows: Map<string | number, T> = new Map();

  get size(): number {
    return this.rows.size;
  }

  mark(id: string | number, row: T): void {
    this.rows.set(id, row);
  }

  get(id: string | number): T | undefined {
    return this.rows.get(id);
  }

  clear(): void {
    this.rows.clear();
  }

  entries(): IterableIterator<[string | number, T]> {
    return this.rows.entries();
  }
}

function compareIds(a: string | number, b: string | number): number {
  if (typeof a === "number" && typeof b === "number") return a - b;
  const as = String(a);
  const bs = String(b);
  return as < bs ? -1 : as > bs ? 1 : 0;
}

/**
 * Apply a read's answer to a list while honouring the rows merged in live
 * during that read:
 *
 * - A row the answer carries that was also marked live is replaced by the
 *   live row (the live notice is newer than the read).
 * - A marked row the answer does not carry is KEPT (it was created live after
 *   the server built the answer), placed in id order.
 * - Every other row follows the answer, deletions included: a row absent
 *   from the answer that was never seen live during the read is gone.
 * - Unchanged rows keep their old object; an unchanged list keeps the old
 *   array.
 * - `settle(previousRow, row)` (optional, for the board source) has the last
 *   word on each row: a preview answer never replaces a complete row for the
 *   same result (`settleTaskOverPreview`), and the complete row stays.
 */
export function applyReadWithLive<T>(
  previous: ReadonlyArray<T>,
  answer: ReadonlyArray<T>,
  marks: LiveMarks<T>,
  idOf: (row: T) => string | number,
  settle?: (previousRow: T, answerRow: T) => T,
): T[] {
  if (marks.size === 0 && settle === undefined) return reconcileList(previous, answer, idOf);
  const previousById = new Map<string | number, T>();
  for (const row of previous) previousById.set(idOf(row), row);
  const inAnswer = new Set<string | number>();
  const merged: T[] = [];
  for (const row of answer) {
    const id = idOf(row);
    inAnswer.add(id);
    const live = marks.get(id);
    const old = previousById.get(id);
    // A row merged live during the read is newer than the answer, EXCEPT a
    // preview answer of a row we already hold complete for the same result
    // (see `settleTaskOverPreview`): a relay must not pull an open task back
    // to the cut text.
    const candidate = live !== undefined ? live : row;
    merged.push(settle !== undefined && old !== undefined ? settle(old, candidate) : candidate);
  }
  let extra = false;
  for (const [id, row] of marks.entries()) {
    if (!inAnswer.has(id)) {
      merged.push(row);
      extra = true;
    }
  }
  if (extra) merged.sort((a, b) => compareIds(idOf(a), idOf(b)));
  return reconcileList(previous, merged, idOf);
}

/* ------------------------------------------------------------------------- */
/* Waiting promises                                                          */
/* ------------------------------------------------------------------------- */

/** One promise waiting for a read that covers its want. */
export interface ReadWaiter {
  want: LoadWant;
  resolve: () => void;
}

/**
 * Resolve the waiters a finished read answers.
 *
 * - Only the waiters already queued when this read was handed out
 *   (`waitersBefore`) can be answered by it. A waiter that arrived during
 *   the read asked AFTER its answer was on the wire: it waits for the next
 *   read (the one its own want starts).
 * - A failed read still resolves what it was asked for: an await never hangs.
 * - A read from an older epoch (the run was cancelled / switched) resolves
 *   nobody: its waiters stay queued for the live run.
 *
 * `waiters` is the queue (mutated in place). `ask` is the want the read was
 * started with and `answered` what it really covered (all of `ask` on
 * success, the good sources on a partial one).
 */
export function resolveReadWaiters(
  waiters: ReadWaiter[],
  read: { ask: LoadWant; answered: LoadWant; waitersBefore: number; epoch: number },
  liveEpoch: number,
): void {
  if (read.epoch !== liveEpoch) return;
  // What the read covered: everything it asked for (a failed read still
  // answers the await) plus whatever a partial answer brought back.
  const covered: LoadWant = {
    state: read.ask.state || read.answered.state,
    approvals: read.ask.approvals || read.answered.approvals,
    board: read.ask.board || read.answered.board,
    turns: read.ask.turns || read.answered.turns,
    chat: read.ask.chat || read.answered.chat,
  };
  const before = Math.max(0, Math.min(waiters.length, read.waitersBefore));
  const kept: ReadWaiter[] = [];
  for (let i = 0; i < waiters.length; i += 1) {
    const waiter = waiters[i] as ReadWaiter;
    if (i < before && wantCovers(covered, waiter.want)) waiter.resolve();
    else kept.push(waiter);
  }
  waiters.length = 0;
  for (const waiter of kept) waiters.push(waiter);
}

/* ------------------------------------------------------------------------- */
/* Failed sources                                                            */
/* ------------------------------------------------------------------------- */

/** Which sources still have a failed read waiting for a good answer. */
export interface FailedSources {
  state: boolean;
  approvals: boolean;
  board: boolean;
  turns: boolean;
}

export function noFailedSources(): FailedSources {
  return { state: false, approvals: false, board: false, turns: false };
}

/** What one read attempt really gave back: the good sources and the failed ones. */
export interface ReadOutcome {
  ok: FailedSources;
  failed: FailedSources;
}

/**
 * New failed-source set after a read attempt.
 *
 * A source the want asked for and the attempt answered is cleared; one the
 * want asked for and the attempt failed is marked; a source the want did
 * NOT ask for keeps its previous mark. The run's error banner only goes away
 * when this set is empty: a good cheap `state` read never hides a failed
 * `board`.
 */
export function failedAfterAttempt(previous: FailedSources, want: LoadWant, outcome: ReadOutcome): FailedSources {
  const next = { ...previous };
  const keys: Array<keyof FailedSources> = ["state", "approvals", "board", "turns"];
  for (const key of keys) {
    if (!want[key]) continue;
    if (outcome.ok[key]) next[key] = false;
    else next[key] = true;
  }
  return next;
}

export function hasFailedSources(failed: FailedSources): boolean {
  return failed.state || failed.approvals || failed.board || failed.turns;
}
