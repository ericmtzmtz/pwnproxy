/**
 * Pure scheduling rules for the Workspace's run reads.
 *
 * The server announces every committed change on the run's room
 * (`pwnagent.board`, `pwnagent.turn`, `pwnagent.message`, `pwnagent.presence`
 * and the system `hunt.event`s). Each of those can move the run's state
 * (`pwnagent.state`), and the approvals list (`awaiting_approval`,
 * `approval_decided`, `approval_handed_over`) is NOT carried by `hunt.event`
 * alone: when a task pauses
 * for an approval, `turn._apply_result` calls `hunt.create_approval` and
 * publishes no hunt event — what arrives, in this order, is a
 * `pwnagent.message` (`kind: "question"`, `payload.approval_id`) and a
 * `pwnagent.board` with the task in `awaiting_human`. A task that leaves
 * `awaiting_human` (or whose approval was decided elsewhere) is announced the
 * same way. `wantForNotice` below is the one rule that maps a notice to its
 * want; none of them needs the expensive board (hundreds of KB on a long run)
 * nor the turns list — those are read on mount, on reconnect, on the 30 s
 * relay and after a person's own action (see `useWorkspaceRun`).
 *
 * Every notice becomes a WANT (which sources to re-read) and the scheduler
 * below merges wants, runs at most one read at a time, keeps at most one
 * pending read that runs when the current one ends, and never drops a want
 * that arrived during a read. There is no DOM, no timer and no network in
 * here: `workspaceLoad.test.ts` drives the clock and the calls.
 */

import { isSystemEventType } from "./agentsState.ts";

/** Which sources of the run a read touches. */
export interface LoadWant {
  state: boolean;
  approvals: boolean;
  board: boolean;
  turns: boolean;
  chat: boolean;
}

export const NOTHING_WANT: LoadWant = {
  state: false,
  approvals: false,
  board: false,
  turns: false,
  chat: false,
};

/** A live board/presence notice: the task itself was merged, only the run's state may have moved. */
export const CHEAP_WANT: LoadWant = {
  state: true,
  approvals: false,
  board: false,
  turns: false,
  chat: false,
};

/** An approval asked for, decided or withdrawn (see `wantForNotice`): approvals and state. */
export const APPROVALS_WANT: LoadWant = {
  state: true,
  approvals: true,
  board: false,
  turns: false,
  chat: false,
};

/** Everything: mount, reconnect, the 30 s relay and a person's own action. */
export const FULL_WANT: LoadWant = {
  state: true,
  approvals: true,
  board: true,
  turns: true,
  chat: true,
};

/** Merge two wants (what is still needed after both arrived). */
export function mergeWant(a: LoadWant, b: LoadWant): LoadWant {
  if (a === b) return a;
  return {
    state: a.state || b.state,
    approvals: a.approvals || b.approvals,
    board: a.board || b.board,
    turns: a.turns || b.turns,
    chat: a.chat || b.chat,
  };
}

export function isNothingWant(want: LoadWant): boolean {
  return !want.state && !want.approvals && !want.board && !want.turns && !want.chat;
}

/** True when the want needs the full read (the expensive board and turns). */
export function isFullWant(want: LoadWant): boolean {
  return want.board || want.turns;
}

/** True when a want cannot wait for the coalesce window (a person may be looking right now). */
export function isUrgentWant(want: LoadWant): boolean {
  return want.approvals || isFullWant(want);
}

/** Replace the fields of `have` with the fields `need` asks for (for a completeness check). */
export function wantCovers(have: LoadWant, need: LoadWant): boolean {
  return (
    (!need.state || have.state) &&
    (!need.approvals || have.approvals) &&
    (!need.board || have.board) &&
    (!need.turns || have.turns) &&
    (!need.chat || have.chat)
  );
}

/* ------------------------------------------------------------------------- */
/* Which read a live notice asks for                                        */
/* ------------------------------------------------------------------------- */

/** A live notice as it reaches the run's handler: its topic and its payload. */
export interface LiveNotice {
  type: string;
  data: unknown;
}

/** The task status that means a person has something to decide. */
const AWAITING_HUMAN = "awaiting_human";

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

/**
 * The read want one live notice asks for, or `NOTHING_WANT` when it moves
 * nothing the run reads.
 *
 * `previousTask` is the task as the hook already knew it BEFORE this notice
 * (looked up by id in the board on screen), and `duplicate` says the
 * message's id was already seen (the cursor discards it).
 *
 * The rules, and the server code each one answers:
 *
 * - `pwnagent.message` with `payload.approval_id`: `APPROVALS_WANT`, at once
 *   and even for a duplicate id. `turn._apply_result` creates the approval
 *   through `hunt.create_approval` and posts this question — NO hunt event is
 *   published for it, so this notice is the only fast signal that an approval
 *   exists.
 * - `pwnagent.message` with `payload.brake`: `CHEAP_WANT` (a brake question
 *   only moves the run's state).
 * - `pwnagent.board`: `APPROVALS_WANT` when the task is in `awaiting_human`
 *   and was not (entering, or a task the hook never saw), or when it WAS in
 *   `awaiting_human` and is not any more (leaving: an approval was decided or
 *   the task was resumed). Anything else is `CHEAP_WANT` — a burst of notices
 *   of a task that stays in `awaiting_human` changes nothing and must not
 *   re-read the approvals list every time.
 * - `pwnagent.turn`: `CHEAP_WANT` (a turn starting or ending moves the
 *   orchestrator's state).
 * - `pwnagent.presence`: `CHEAP_WANT`.
 * - a system `hunt.event` (`isSystemEventType`): `APPROVALS_WANT`.
 * - anything else: `NOTHING_WANT`.
 *
 * No notice ever asks for the board or turns read (the expensive pair).
 */
export function wantForNotice(
  notice: LiveNotice,
  previousTask: { status: string } | undefined,
  duplicate = false,
): LoadWant {
  const data = asRecord(notice.data);
  if (data === null) return NOTHING_WANT;
  switch (notice.type) {
    case "pwnagent.message": {
      const payload = asRecord(data.payload);
      if (payload === null) return CHEAP_WANT;
      if (payload.approval_id !== undefined && payload.approval_id !== null) return APPROVALS_WANT;
      return CHEAP_WANT;
    }
    case "pwnagent.board": {
      const now = data.status === AWAITING_HUMAN;
      const before = previousTask !== undefined && previousTask.status === AWAITING_HUMAN;
      return now !== before ? APPROVALS_WANT : CHEAP_WANT;
    }
    case "pwnagent.turn":
    case "pwnagent.presence":
      return CHEAP_WANT;
    case "hunt.event":
      return isSystemEventType(
        typeof data.event_type === "string" ? data.event_type : "",
      )
        ? APPROVALS_WANT
        : NOTHING_WANT;
    default:
      return NOTHING_WANT;
  }
}

/**
 * One read the owner must perform; `epoch` is the scheduler's epoch when it
 * started.
 */
export interface SchedulerRun {
  want: LoadWant;
  epoch: number;
  /**
   * How many waiters had been queued when this read was handed out. A waiter
   * that arrived later (during this read) must wait for the next read: this
   * one's answer was already on the wire when it asked.
   */
  waitersBefore: number;
}

export interface SchedulerOptions {
  /**
   * Coalesce window for a cheap notice, in ms: notices inside it become one
   * read. A full read or an approvals notice starts without waiting.
   */
  delayMs?: number;
  /** Injected for the tests. */
  setTimeout?: (cb: () => void, ms: number) => unknown;
  clearTimeout?: (handle: unknown) => void;
}

/**
 * One-at-a-time scheduler for the run's reads.
 *
 * - `request(want)` merges the want into the pending slot (it never starts a
 *   read). While a read is running the want just stays pending (nothing is
 *   lost). Idle, an urgent want lifts the window so `take()` hands it back at
 *   once; a cheap want arms the coalesce window so a burst of notices becomes
 *   one read.
 * - `take()` hands back a ready want (an urgent one, or a cheap one whose
 *   window has passed); `takeReady()` is what the timer's `onWake` calls.
 * - `finish()` marks the current read done and hands back the pending want
 *   the same way (urgent at once, cheap after the window).
 * - `cancel()` drops everything and bumps the epoch: a read started before it
 *   is stale and its answer must not be applied.
 */
export class LoadScheduler {
  private pending: LoadWant = NOTHING_WANT;
  private running = false;
  private timer: unknown = null;
  private currentEpoch = 0;
  private queuedWaiters = 0;
  private readonly delayMs: number;
  private readonly setT: (cb: () => void, ms: number) => unknown;
  private readonly clearT: (handle: unknown) => void;

  /** Called when the coalesce timer fires: the owner must `take()`. */
  onWake: (() => void) | null = null;

  constructor(options: SchedulerOptions = {}) {
    this.delayMs = options.delayMs ?? 1000;
    this.setT = options.setTimeout ?? ((cb, ms) => setTimeout(cb, ms));
    this.clearT = options.clearTimeout ?? ((h) => clearTimeout(h as ReturnType<typeof setTimeout>));
  }

  /** Live epoch: bumps on `cancel()`. A run from an older epoch is stale. */
  get epoch(): number {
    return this.currentEpoch;
  }

  get hasPending(): boolean {
    return !isNothingWant(this.pending);
  }

  get isRunning(): boolean {
    return this.running;
  }

  /**
   * Merge a want into the pending slot. A cheap want arms the coalesce window
   * when the scheduler is idle; an urgent want (full or approvals) lifts the
   * window so `take()` hands it back at once. It never starts a read by
   * itself: the owner calls `take()`.
   */
  request(want: LoadWant): void {
    if (isNothingWant(want)) return;
    this.pending = mergeWant(this.pending, want);
    if (this.running) return;
    if (this.timer !== null) {
      if (!isUrgentWant(want)) return;
      this.clearTimer();
    }
    if (isUrgentWant(this.pending) || this.delayMs <= 0) return; // take() starts at once
    this.armTimer();
  }

  /**
   * Hand back the want to read NOW, or null when nothing is ready: empty, a
   * read already running, or the coalesce window of a cheap want has not
   * passed (the owner re-checks when `onWake` fires).
   */
  take(): SchedulerRun | null {
    if (this.running || isNothingWant(this.pending)) {
      this.clearTimer();
      return null;
    }
    if (!isUrgentWant(this.pending) && this.timer !== null) return null; // waiting for the window
    return this.start();
  }

  /**
   * The coalesce timer fired: the cheap want is now ready. Returns the run
   * to start, or null when something is already running / nothing pending.
   */
  takeReady(): SchedulerRun | null {
    if (this.running || isNothingWant(this.pending)) return null;
    return this.start();
  }

  /** Mark the current read done; returns the next run to start or null (timer armed). */
  finish(): SchedulerRun | null {
    this.running = false;
    if (isNothingWant(this.pending)) return null;
    if (isUrgentWant(this.pending)) return this.start();
    this.armTimer();
    return null;
  }

  /** Drop the pending want and the timer, and mark the current read stale. */
  cancel(): void {
    this.currentEpoch += 1;
    this.pending = NOTHING_WANT;
    this.running = false;
    this.clearTimer();
  }

  private start(): SchedulerRun | null {
    this.clearTimer();
    if (this.running || isNothingWant(this.pending)) return null;
    const want = this.pending;
    this.pending = NOTHING_WANT;
    this.running = true;
    return { want, epoch: this.currentEpoch, waitersBefore: this.waiterCount };
  }

  /**
   * How many waiters the owner has queued right now. The scheduler does not
   * own them; it only records the count so a read can tell which waiters
   * existed before it started (see `SchedulerRun.waitersBefore`).
   */
  get waiterCount(): number {
    return this.queuedWaiters;
  }

  set waiterCount(n: number) {
    this.queuedWaiters = Math.max(0, n);
  }

  private armTimer(): void {
    if (this.delayMs <= 0) return;
    if (this.timer !== null) return;
    this.timer = this.setT(() => {
      this.timer = null;
      this.onWake?.();
    }, this.delayMs);
  }

  private clearTimer(): void {
    if (this.timer !== null) {
      this.clearT(this.timer);
      this.timer = null;
    }
  }
}
