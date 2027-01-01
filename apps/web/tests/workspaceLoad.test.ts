/**
 * Tests for the Workspace's read scheduler (`workspaceLoad.ts`).
 *
 * The rules come from the page's requirements: a notice only asks for what
 * it can change (a live board/presence notice re-reads the run's state; a
 * system hunt.event also re-reads approvals; the full board/turns read is
 * reserved for mount, reconnect, the 30 s relay and a person's action), at
 * most ONE read runs at a time with at most one pending that starts when the
 * current one ends, a want that arrives during a read is never lost, and
 * `cancel()` makes every read started before it stale.
 *
 * Expected values come from those rules, never from the implementation.
 * Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  APPROVALS_WANT,
  CHEAP_WANT,
  FULL_WANT,
  LoadScheduler,
  NOTHING_WANT,
  isFullWant,
  isNothingWant,
  isUrgentWant,
  mergeWant,
  wantForNotice,
  type LoadWant,
} from "../src/components/agents/workspaceLoad.ts";
import { resolveReadWaiters } from "../src/components/agents/runRules.ts";

function scheduler(delayMs = 150) {
  const timers: Array<{ cb: () => void; at: number; fired: boolean }> = [];
  let now = 0;
  const sched = new LoadScheduler({
    delayMs,
    setTimeout: (cb, ms) => {
      const timer = { cb, at: now + ms, fired: false };
      timers.push(timer);
      return timer;
    },
    clearTimeout: (handle) => {
      (handle as { fired: boolean }).fired = true;
    },
  });
  const advance = (ms: number): void => {
    now += ms;
    for (const timer of timers) {
      if (!timer.fired && timer.at <= now) {
        timer.fired = true;
        timer.cb();
      }
    }
  };
  return { sched, advance, timers, now: () => now };
}

test("a board notice only asks for the run state (cheap), never the board or turns", () => {
  assert.deepEqual(CHEAP_WANT, {
    state: true,
    approvals: false,
    board: false,
    turns: false,
    chat: false,
  });
  assert.deepEqual([isFullWant(CHEAP_WANT), isUrgentWant(CHEAP_WANT)], [false, false]);
});

test("a system hunt.event asks for approvals plus state (an approval must not hide behind a cheap notice)", () => {
  assert.deepEqual(APPROVALS_WANT, {
    state: true,
    approvals: true,
    board: false,
    turns: false,
    chat: false,
  });
  assert.deepEqual([isFullWant(APPROVALS_WANT), isUrgentWant(APPROVALS_WANT)], [false, true]);
});

test("an approval_handed_over hunt.event asks for APPROVALS_WANT", () => {
  // The server emits this event when a request the orchestrator was deciding
  // is handed back to the person (`HuntService.hand_over_approval`), with
  // `{approval_id, decider: "person", decider_reason}`. Without it the view
  // re-reads approvals only on the 30 s relay.
  const got = wantForNotice(
    {
      type: "hunt.event",
      data: {
        run_id: "run-1",
        event_type: "approval_handed_over",
        payload: { approval_id: 7, decider: "person", decider_reason: "takes over" },
      },
    },
    undefined,
  );
  assert.deepEqual(got, APPROVALS_WANT);
});

test("the full read is state, approvals, board, turns and chat catch-up", () => {
  assert.deepEqual(FULL_WANT, {
    state: true,
    approvals: true,
    board: true,
    turns: true,
    chat: true,
  });
  assert.deepEqual([isFullWant(FULL_WANT), isUrgentWant(FULL_WANT)], [true, true]);
});

test("merging wants ORs every source and leaves nothing empty", () => {
  assert.deepEqual(mergeWant(CHEAP_WANT, APPROVALS_WANT), APPROVALS_WANT);
  assert.deepEqual(mergeWant(CHEAP_WANT, CHEAP_WANT), CHEAP_WANT);
  assert.deepEqual(mergeWant(CHEAP_WANT, FULL_WANT), FULL_WANT);
  assert.deepEqual(mergeWant(NOTHING_WANT, CHEAP_WANT), CHEAP_WANT);
  assert.equal(isNothingWant(NOTHING_WANT), true);
  assert.equal(isNothingWant(mergeWant(NOTHING_WANT, NOTHING_WANT)), true);
});

test("two cheap notices inside the coalesce window become one read", () => {
  const { sched, advance } = scheduler(150);
  sched.request(CHEAP_WANT);
  assert.equal(sched.take(), null); // the window is still armed
  sched.request(CHEAP_WANT);
  assert.equal(sched.take(), null);
  advance(100);
  sched.request(CHEAP_WANT); // a third notice inside the same window
  assert.equal(sched.take(), null);
  advance(50); // 150 ms after the first, 50 ms after the last still armed
  // The timer fires and the owner asks with takeReady()
  assert.equal(sched.takeReady()?.want.state, true);
});

test("one timer expiry hands back exactly one run with the coalesced want", () => {
  const { sched, advance } = scheduler(150);
  sched.request(CHEAP_WANT);
  sched.request(CHEAP_WANT);
  advance(150);
  const run = sched.takeReady();
  assert.deepEqual(run !== null ? run.want : null, CHEAP_WANT);
  assert.equal(sched.takeReady(), null); // nothing left pending
});

test("an urgent want skips the coalesce window", () => {
  const { sched } = scheduler(150);
  sched.request(APPROVALS_WANT);
  assert.deepEqual(sched.take()?.want, APPROVALS_WANT);
});

test("a full want skips the coalesce window and merges what was pending", () => {
  const { sched } = scheduler(150);
  sched.request(CHEAP_WANT);
  sched.request(FULL_WANT);
  assert.deepEqual(sched.take()?.want, FULL_WANT);
});

test("at most one read at a time: a want during a read stays pending and runs after finish()", () => {
  const { sched } = scheduler(0);
  sched.request(FULL_WANT);
  const first = sched.take();
  assert.ok(first !== null);
  // A notice arrives while the read is in flight.
  sched.request(APPROVALS_WANT);
  assert.equal(sched.take(), null); // still running: nothing new starts
  assert.equal(sched.isRunning, true);
  // The read finishes and the pending want comes back.
  const next = sched.finish();
  assert.deepEqual(next !== null ? next.want : null, APPROVALS_WANT);
  assert.equal(sched.isRunning, true);
});

test("a notice during a read is never lost, even when several arrive", () => {
  const { sched } = scheduler(0);
  sched.request(FULL_WANT);
  sched.take();
  sched.request(CHEAP_WANT);
  sched.request(APPROVALS_WANT);
  const next = sched.finish();
  assert.deepEqual(next, { want: APPROVALS_WANT, epoch: 0, waitersBefore: 0 });
});

test("with the coalesce window armed, a cheap pending want waits for the timer after finish()", () => {
  const { sched, advance } = scheduler(150);
  // A cheap read is in flight (window already passed).
  sched.request(CHEAP_WANT);
  advance(150);
  sched.takeReady();
  // A second notice arrives during the read.
  sched.request(CHEAP_WANT);
  assert.equal(sched.finish(), null); // the window is armed again
  assert.equal(sched.take(), null);
  advance(150);
  assert.deepEqual(sched.takeReady()?.want, CHEAP_WANT);
});

test("cancel() drops the pending want and bumps the epoch so an in-flight read is stale", () => {
  const { sched } = scheduler(0);
  sched.request(FULL_WANT);
  const stale = sched.take();
  assert.ok(stale !== null);
  sched.cancel();
  assert.equal(sched.epoch, stale!.epoch + 1);
  assert.equal(sched.isRunning, false);
  assert.equal(sched.hasPending, false);
  sched.request(APPROVALS_WANT);
  const fresh = sched.take();
  assert.equal(fresh?.epoch, stale!.epoch + 1);
  assert.notEqual(fresh?.epoch, stale!.epoch);
});

test("cancel() clears the armed screenshot timer: a cancelled cheap want never wakes the owner", () => {
  const { sched, advance } = scheduler(150);
  sched.request(CHEAP_WANT);
  sched.cancel();
  let woke = 0;
  sched.onWake = () => {
    woke += 1;
  };
  advance(1000);
  assert.equal(woke, 0);
  assert.equal(sched.takeReady(), null);
});

test("the timer fires onWake and the click-started want is ready then", () => {
  const { sched, advance } = scheduler(150);
  let woke = 0;
  sched.onWake = () => {
    woke += 1;
  };
  sched.request(CHEAP_WANT);
  advance(149);
  assert.equal(woke, 0);
  advance(1);
  assert.equal(woke, 1);
});

test("a cheap request after a pending one keeps the original window", () => {
  const { sched, advance } = scheduler(150);
  sched.request(CHEAP_WANT);
  advance(100);
  sched.request(CHEAP_WANT); // the timer is already armed; the window is not pushed
  advance(50);
  assert.deepEqual(sched.takeReady()?.want, CHEAP_WANT);
});

test("a want is never dropped when it merges into a waiting one", () => {
  const { sched, advance } = scheduler(150);
  sched.request(CHEAP_WANT);
  sched.request({ ...CHEAP_WANT, chat: true });
  advance(150);
  const run = sched.takeReady();
  assert.deepEqual(run?.want, {
    state: true,
    approvals: false,
    board: false,
    turns: false,
    chat: true,
  });
});

test("finish() with nothing pending returns null and leaves the scheduler idle", () => {
  const { sched } = scheduler(0);
  sched.request(APPROVALS_WANT);
  sched.take();
  assert.equal(sched.finish(), null);
  assert.equal(sched.isRunning, false);
  assert.equal(sched.hasPending, false);
});

test("every run handed out carries the epoch current at its start", () => {
  const { sched } = scheduler(0);
  sched.request(CHEAP_WANT);
  const first = sched.take();
  assert.deepEqual(first, { want: CHEAP_WANT, epoch: 0, waitersBefore: 0 });
  sched.finish();
  sched.request(APPROVALS_WANT);
  const second = sched.take();
  assert.deepEqual(second, { want: APPROVALS_WANT, epoch: 0, waitersBefore: 0 });
  sched.cancel();
  sched.request(APPROVALS_WANT);
  assert.deepEqual(sched.take(), { want: APPROVALS_WANT, epoch: 1, waitersBefore: 0 });
});

test("take() does not hand back a cheap want while the window is armed", () => {
  const { sched, advance } = scheduler(150);
  sched.request(CHEAP_WANT);
  assert.equal(sched.take(), null);
  assert.equal(sched.isRunning, false);
  advance(150);
  assert.ok(sched.takeReady() !== null);
});

test("a type-guard sanity: the want shape has all five sources", () => {
  const want: LoadWant = { state: true, approvals: true, board: true, turns: true, chat: true };
  assert.deepEqual(Object.keys(want).sort(), ["approvals", "board", "chat", "state", "turns"]);
});

/* ------------------------------------------------------------------------- */
/* Waiters: a read resolves only those already waiting when it started       */
/* ------------------------------------------------------------------------- */

test("a read records how many waiters existed when it was handed out", () => {
  const sched = new LoadScheduler({ delayMs: 0 });
  sched.waiterCount = 1; // one await already queued
  sched.request(FULL_WANT);
  const first = sched.take();
  assert.deepEqual(first, { want: FULL_WANT, epoch: 0, waitersBefore: 1 });
  // A second request arrives during the read: the next run records the new count.
  sched.waiterCount = 2;
  sched.request(FULL_WANT);
  const second = sched.finish();
  assert.deepEqual(second, { want: FULL_WANT, epoch: 0, waitersBefore: 2 });
});

test("resolveReadWaiters resolves only the waiters that existed when the read started", () => {
  let resolved: number[] = [];
  const waiters = [
    { want: FULL_WANT, resolve: () => resolved.push(0) },
    { want: FULL_WANT, resolve: () => resolved.push(1) },
    { want: APPROVALS_WANT, resolve: () => resolved.push(2) },
  ];
  // The read was handed out when only waiter 0 existed.
  resolveReadWaiters(
    waiters,
    { ask: FULL_WANT, answered: FULL_WANT, waitersBefore: 1, epoch: 0 },
    0,
  );
  assert.deepEqual(resolved, [0]);
  assert.deepEqual(
    waiters.map((w) => w.want),
    [FULL_WANT, APPROVALS_WANT],
  );
});

test("a waiter asking for more than the read covered stays waiting for the next read", () => {
  const resolved: number[] = [];
  const waiters = [
    { want: CHEAP_WANT, resolve: () => resolved.push(0) },
    { want: FULL_WANT, resolve: () => resolved.push(1) },
  ];
  // A cheap read (state only) answers waiter 0 but not the FULL_WANT one.
  resolveReadWaiters(waiters, { ask: CHEAP_WANT, answered: CHEAP_WANT, waitersBefore: 2, epoch: 0 }, 0);
  assert.deepEqual(resolved, [0]);
  assert.deepEqual(waiters.map((w) => w.want), [FULL_WANT]);
});

test("a read from a cancelled epoch resolves nobody: the new run's waiters stay queued", () => {
  const resolved: number[] = [];
  const waiters = [{ want: FULL_WANT, resolve: () => resolved.push(0) }];
  // The read started in epoch 0; the run was switched (live epoch is 1).
  resolveReadWaiters(waiters, { ask: FULL_WANT, answered: FULL_WANT, waitersBefore: 1, epoch: 0 }, 1);
  assert.deepEqual(resolved, []);
  assert.equal(waiters.length, 1);
});

test("a failed read still resolves the waiters it covered (an await never hangs)", () => {
  const resolved: number[] = [];
  const waiters = [{ want: APPROVALS_WANT, resolve: () => resolved.push(0) }];
  // The read asked for approvals+state and failed: `answered` is empty.
  resolveReadWaiters(
    waiters,
    { ask: APPROVALS_WANT, answered: NOTHING_WANT, waitersBefore: 1, epoch: 0 },
    0,
  );
  assert.deepEqual(resolved, [0]);
  assert.equal(waiters.length, 0);
});

/* ------------------------------------------------------------------------- */
/* The 1000 ms coalesce window                                                */
/* ------------------------------------------------------------------------- */

test("the coalesce window is 1000 ms: two cheap notices 500 ms apart become one read", () => {
  const { sched, advance } = scheduler(1000);
  sched.request(CHEAP_WANT);
  advance(500);
  sched.request(CHEAP_WANT);
  assert.equal(sched.take(), null);
  advance(499);
  assert.equal(sched.take(), null);
  advance(1);
  assert.deepEqual(sched.takeReady()?.want, CHEAP_WANT);
});

test("approvals and the full read still skip the 1000 ms window", () => {
  const { sched } = scheduler(1000);
  sched.request(APPROVALS_WANT);
  assert.deepEqual(sched.take()?.want, APPROVALS_WANT);
});

test("the scheduler default window is 1000 ms", () => {
  const timers: number[] = [];
  const sched = new LoadScheduler({
    setTimeout: (_cb, ms) => {
      timers.push(ms);
      return 1;
    },
    clearTimeout: () => {},
  });
  sched.request(CHEAP_WANT);
  assert.deepEqual(timers, [1000]);
});
