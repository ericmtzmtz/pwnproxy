import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import {
  getPwnAgentState,
  listPwnAgentBoard,
  listPwnAgentChat,
  listPwnAgentTurns,
} from "@/api/pwnagent/calls";
import type {
  PwnAgentMessage,
  PwnAgentRunItem,
  PwnAgentState,
  PwnAgentTask,
  PwnAgentTurn,
} from "@/api/pwnagent/types";
import { listHuntApprovals } from "@/api/hunt/calls";
import type { HuntApprovalItem, HuntEvent } from "@/api/hunt/types";
import type { WsMessage } from "@/hooks/useWebSocket";
import { decideCursorStep, errorMessage } from "./agentsState";
import {
  mergePwnAgentMessages,
  mergePwnAgentTasks,
  mergePwnAgentTurns,
  reconcileHuntApprovals,
  sameJsonValue,
} from "./pwnagentState";
import { settleTaskOverPreview, settleWholeTask } from "./summaryPreview";
import {
  APPROVALS_WANT,
  CHEAP_WANT,
  FULL_WANT,
  LoadScheduler,
  NOTHING_WANT,
  isNothingWant,
  wantForNotice,
  type LoadWant,
  type LiveNotice,
  type SchedulerRun,
} from "./workspaceLoad";
import {
  LiveMarks,
  applyReadWithLive,
  failedAfterAttempt,
  hasFailedSources,
  noFailedSources,
  resolveReadWaiters,
  type FailedSources,
  type ReadWaiter,
} from "./runRules";

const CHAT_PAGE_SIZE = 200;
const RELAY_MS = 30_000;
/**
 * Coalesce window for the cheap (state-only) read a live board/turn/presence
 * notice asks for: notices inside 1 s become one read. An approvals notice
 * (a question carrying `payload.approval_id`, a board task entering or
 * leaving `awaiting_human`, a system `hunt.event`) and a full read never wait
 * for it.
 */
const COALESCE_MS = 1000;
/**
 * How often a run the server reports as `pausing` (accepted, its turn not cut
 * yet) re-reads its own state: the server announces no event for a person's
 * pause (`docs/api.md` "Pause and resume"), so the page learns that the cut
 * landed (`paused`) by asking. Only while `pausing`: every other state has
 * its own relay and its live notices.
 */
export const PAUSING_POLL_MS = 3000;

/** What an external run can read: approvals only (never a board, turns or state). */
const APPROVALS_ONLY_WANT: LoadWant = {
  state: false,
  approvals: true,
  board: false,
  turns: false,
  chat: false,
};

/** Live topics on the shared `hunt:<session>` room (D14). */
const PWNAGENT_TOPICS = new Set([
  "pwnagent.message",
  "pwnagent.board",
  "pwnagent.turn",
  "pwnagent.presence",
]);

export type RegisterWsHandler = (handler: (msg: WsMessage) => void) => () => void;

export interface UseWorkspaceRunOptions {
  sessionName: string;
  runId: string;
  /** PwnAgent-origin run: has chat, board, turns and state. External runs only read approvals. */
  enabled: boolean;
  terminal: boolean;
  registerWsHandler: RegisterWsHandler;
}

export interface WorkspaceRunState {
  state: PwnAgentState | null;
  messages: PwnAgentMessage[];
  tasks: PwnAgentTask[];
  turns: PwnAgentTurn[];
  approvals: HuntApprovalItem[];
  loading: boolean;
  /** Run read failure (state, board, turns, approvals). */
  error: string | null;
  /** Conversation read failure; cleared only by a successful chat catch-up. */
  chatError: string | null;
  retry: () => Promise<void>;
  retryChat: () => Promise<void>;
  refresh: () => Promise<void>;
  /**
   * Settle a run answer a person's action produced (`pause`/`resume` answer
   * `{run}`): its `autonomy` and status replace the state's run at once, so
   * the buttons change on the action's own answer and never wait for a read
   * that may have been asked before it. Only for the run on screen: an answer
   * of another run is dropped.
   */
  applyRun: (run: PwnAgentRunItem) => void;
  applyMessage: (message: PwnAgentMessage) => void;
  applyTurn: (turn: PwnAgentTurn) => void;
  applyTask: (task: PwnAgentTask) => void;
  /**
   * Settle a task fetched complete through `GET /board/{task_id}` into the
   * same board the preview list feeds. Only merges into the row of the task
   * that is there; a task the preview list never carried is not added (the
   * board stays the preview list's list).
   */
  applyTaskDetail: (task: PwnAgentTask) => void;
}

function sessionMatches(msg: WsMessage, data: Record<string, unknown>, sessionName: string): boolean {
  const msgSession = typeof msg.session_id === "string" ? msg.session_id : null;
  if (msgSession !== null && msgSession !== "" && msgSession !== sessionName) return false;
  const dataSession = typeof data.session_id === "string" ? data.session_id : null;
  if (dataSession !== null && dataSession !== "" && dataSession !== sessionName) return false;
  return true;
}

/**
 * Single data owner of one run for the Workspace view: state, chat cursor,
 * board, turns and approvals, with the D5 catch-up loop, the 30 s relay
 * while the run is live, and live notices on `hunt:<session>`.
 *
 * Every live notice asks for a READ WANT (see `workspaceLoad.ts` and
 * `wantForNotice` there) instead of re-reading everything: a board, turn or
 * presence notice only re-reads the run's state (cheap: the live task itself
 * is merged straight into the board) — EXCEPT a board task entering or leaving
 * `awaiting_human`, and a question carrying `payload.approval_id`, which also
 * re-read state + approvals at once (that is how an approval reaches the page:
 * `turn._apply_result` creates the approval through `hunt.create_approval`
 * and publishes NO hunt event — the question and the `awaiting_human` patch
 * are the signal). A system `hunt.event` also re-reads state and approvals.
 * The full read (state + board + turns + approvals + chat catch-up) happens on
 * mount, on a reconnect, on the 30 s relay and after a person's own action
 * (`refresh`). The board read asks `summary=preview` (contract v1): each row
 * carries a 300-character `summary` and `summary_truncated`. A live
 * `pwnagent.board` notice carries the whole row and replaces the preview, and
 * a relay's preview never downgrades a row already held complete for the same
 * result (`settleTaskOverPreview`); the opened task's whole text is read
 * through `applyTaskDetail`. The scheduler runs at most ONE read at a time with at most one
 * pending that starts when the current one ends; a notice arriving during a
 * read is never lost. Cheap notices wait up to 1 s so a burst becomes a single
 * read.
 *
 * A read is an answer about the run as it was when the server built it. A row
 * merged live while a read of its source is in flight (a `pwnagent.board` or
 * `pwnagent.turn` notice, or `applyTask`/`applyTurn`) is marked and WINS over
 * that answer; a row created live that the answer does not carry is kept, and
 * a row absent from the answer that was never seen live during the read is a
 * real deletion (see `runRules.ts`). The same goes for the run itself: a
 * person's action answered (`applyRun`, bumping the action counter) to a read
 * that started before it keeps the `run` on screen — the rest of the read is
 * applied — so the controls never step back to the state the action left.
 *
 * A failed source is remembered until a later read of THAT source succeeds:
 * a good cheap `state` read never clears the banner left by a failed board,
 * and the banner goes away only when every failed source was read again.
 * `Promise.allSettled` applies the good answers of a partially failed read.
 *
 * Every answer is checked against the run and the scheduler epoch that asked
 * for it, so an answer that lands after switching runs (or unmounting) is
 * discarded and never overwrites newer data. A waiter only resolves when the
 * read that answered it had already started before it asked (`waitersBefore`);
 * a read from a cancelled epoch resolves nobody.
 *
 * A live message whose id skips past the cursor never advances it: the
 * message is painted and the hole is filled by a catch-up read. Chat catch-up
 * is flight-controlled on its own and never blocks the scheduler's turn: a
 * slow chat cannot delay approvals or state. Run errors and chat errors are
 * tracked apart and each one clears only on its own success.
 */
export function useWorkspaceRun(opts: UseWorkspaceRunOptions): WorkspaceRunState {
  const { sessionName, runId, enabled, terminal, registerWsHandler } = opts;
  const [state, setState] = useState<PwnAgentState | null>(null);
  const [messages, setMessages] = useState<PwnAgentMessage[]>([]);
  const [tasks, setTasks] = useState<PwnAgentTask[]>([]);
  const [turns, setTurns] = useState<PwnAgentTurn[]>([]);
  const [approvals, setApprovals] = useState<HuntApprovalItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [chatError, setChatError] = useState<string | null>(null);

  const runIdRef = useRef(runId);
  runIdRef.current = runId;
  const enabledRef = useRef(enabled);
  enabledRef.current = enabled;
  const cursorRef = useRef(0);
  const chatFlightRef = useRef(false);
  const chatPendingRef = useRef(false);
  const activeRef = useRef(false);
  activeRef.current = !terminal;
  const registerRef = useRef(registerWsHandler);
  registerRef.current = registerWsHandler;

  // The scheduler lives for the whole mount of this hook (one per run).
  const schedRef = useRef<LoadScheduler | null>(null);
  if (schedRef.current === null) {
    schedRef.current = new LoadScheduler({ delayMs: COALESCE_MS });
  }
  /** True while a read is in flight: the pump is the only one who starts reads. */
  const pumpingRef = useRef(false);
  const waitersRef = useRef<ReadWaiter[]>([]);
  /** Set on unmount: nothing is fetched or applied afterwards. */
  const deadRef = useRef(false);
  /** Sources whose last read failed, waiting for a good read of each. */
  const failedRef = useRef<FailedSources>(noFailedSources());
  /** Last run-error text, kept while a later source failure has no message of its own. */
  const lastErrorRef = useRef<string | null>(null);
  /**
   * Rows merged live while a read of their source is in flight (board by task
   * id, turns by turn id): they win over that read's answer. Emptied when a
   * read of that source starts.
   */
  const liveTasksRef = useRef(new LiveMarks<PwnAgentTask>());
  const liveTurnsRef = useRef(new LiveMarks<PwnAgentTurn>());
  /**
   * Board tasks as this run last knew them: the previous state of a
   * `pwnagent.board` notice, read by `wantForNotice` OUTSIDE any `setState`
   * updater (an updater must stay pure). Kept in sync at the one place the
   * board changes: `tasksRef.current = next` inside every `setTasks` call.
   */
  const tasksRef = useRef<PwnAgentTask[]>([]);
  /**
   * Counts a person's own actions that carried a `run` answer (`applyRun`): a
   * state read records it when the read STARTS and, when the read lands after
   * an action answered, the read's `run` is older than that answer. The read
   * still applies everything else (participants, counts), never its `run`: it
   * keeps the `run` on screen so the button never steps back to the state of a
   * request that already ended.
   */
  const actionSeqRef = useRef(0);

  // Keep the scheduler's waiter count in sync with the queue so a run can
  // record how many waiters existed when it was handed out.
  const syncWaiterCount = useCallback((): void => {
    (schedRef.current as LoadScheduler).waiterCount = waitersRef.current.length;
  }, []);

  /**
   * Catch-up by cursor: page the chat from the highest id seen. A call
   * made while another catch-up is in flight is remembered and runs once
   * more after it finishes. Never throws and never blocks the scheduler.
   */
  const catchUpChat = useCallback(async (): Promise<void> => {
    if (!enabled) return;
    if (chatFlightRef.current) {
      chatPendingRef.current = true;
      return;
    }
    chatFlightRef.current = true;
    try {
      do {
        chatPendingRef.current = false;
        const snapshot = runIdRef.current;
        try {
          for (;;) {
            const page = await listPwnAgentChat({
              afterId: cursorRef.current,
              limit: CHAT_PAGE_SIZE,
              runId: snapshot,
            });
            if (runIdRef.current !== snapshot) return;
            if (page.data.length > 0) {
              setMessages((prev) => mergePwnAgentMessages(prev, page.data));
              cursorRef.current = Math.max(cursorRef.current, page.data[page.data.length - 1].id);
            }
            if (page.data.length < CHAT_PAGE_SIZE) break;
          }
          if (runIdRef.current === snapshot) setChatError(null);
        } catch (err) {
          if (runIdRef.current === snapshot) {
            setChatError(errorMessage(err, "Failed to load the conversation."));
          }
          return;
        }
        if (runIdRef.current !== snapshot) return;
      } while (chatPendingRef.current);
    } finally {
      chatFlightRef.current = false;
    }
  }, [enabled]);

  /**
   * Perform ONE read, applying each answer only if the run and the scheduler
   * epoch are still the ones that asked for it. Never throws: a failure is
   * reported through the error state and the pump still moves on. Chat
   * catch-up is kicked off without awaiting it: it has its own flight control
   * and must not hold the scheduler's turn (a slow chat cannot delay
   * approvals or state).
   */
  const perform = useCallback(
    async (run: SchedulerRun): Promise<void> => {
      const want = run.want;
      const snapshot = runIdRef.current;
      const sched = schedRef.current as LoadScheduler;
      const live = (): boolean => runIdRef.current === snapshot && sched.epoch === run.epoch;
      // The person's actions already answered when this read STARTED: the
      // answer's `run` is older than any of them, so its `run` is dropped on
      // landing (see `applyRun`).
      const actionAtStart = actionSeqRef.current;

      // A read of a source empties its live marks: anything merged from now on
      // is newer than this answer and will be recorded again.
      if (want.board) liveTasksRef.current.clear();
      if (want.turns) liveTurnsRef.current.clear();

      // Chat catch-up runs alongside the read, on its own flight control.
      // It answers nobody's `await` and never blocks the scheduler turn.
      if (want.chat && enabledRef.current) {
        void catchUpChat();
      }

      try {
        if (!enabledRef.current) {
          // External run: only its approvals are read (never a board or state).
          if (want.approvals || want.state) {
            let ok = false;
            let message: string | null = null;
            try {
              const approvalsRes = await listHuntApprovals(snapshot);
              if (!live()) return;
              setApprovals((prev) => reconcileHuntApprovals(prev, approvalsRes.approvals));
              ok = true;
            } catch (err) {
              message = errorMessage(err, "Failed to load the run.");
            }
            if (!ok && message !== null) lastErrorRef.current = message;
            // An external run only ever reads approvals; a state want there
            // reads approvals too, so approvals is the source this attempt covers.
            const asked: LoadWant = { ...APPROVALS_ONLY_WANT };
            failedRef.current = failedAfterAttempt(failedRef.current, asked, {
              ok: { ...noFailedSources(), approvals: ok },
              failed: { ...noFailedSources(), approvals: !ok },
            });
            if (live()) {
              setError(hasFailedSources(failedRef.current) ? (lastErrorRef.current ?? message) : null);
            }
            resolveReadWaiters(
              waitersRef.current,
              { ask: want, answered: want, waitersBefore: run.waitersBefore, epoch: run.epoch },
              sched.epoch,
            );
          }
          return;
        }

        const [stateR, approvalsR, boardR, turnsR] = await Promise.allSettled([
          want.state ? getPwnAgentState(snapshot) : Promise.resolve(null),
          want.approvals ? listHuntApprovals(snapshot) : Promise.resolve(null),
          want.board
            ? listPwnAgentBoard({ runId: snapshot, summary: "preview" })
            : Promise.resolve(null),
          want.turns ? listPwnAgentTurns(snapshot) : Promise.resolve(null),
        ]);
        if (!live()) return;

        const failed: FailedSources = { ...noFailedSources() };
        const ok: FailedSources = { ...noFailedSources() };
        let message: string | null = null;
        const noteError = (err: unknown): void => {
          if (message === null) message = errorMessage(err, "Failed to load the run.");
        };

        if (want.state) {
          if (stateR.status === "fulfilled" && stateR.value !== null) {
            const stateRes = stateR.value;
            // A read that started before an answered action is older than the
            // action's own `run` answer: keep the `run` on screen (the answer)
            // and take the rest of the read (participants, counts...). A read
            // that started after the answer is newer and replaces it whole.
            const staleRun = actionSeqRef.current !== actionAtStart;
            setState((prev) => {
              if (prev === null) return stateRes;
              if (staleRun) {
                const next = { ...stateRes, run: prev.run };
                return sameJsonValue(prev, next) ? prev : next;
              }
              return sameJsonValue(prev, stateRes) ? prev : stateRes;
            });
            ok.state = true;
          } else if (stateR.status === "rejected") {
            failed.state = true;
            noteError(stateR.reason);
          } else {
            ok.state = true;
          }
        }
        if (want.approvals) {
          if (approvalsR.status === "fulfilled" && approvalsR.value !== null) {
            const approvalsRes = approvalsR.value;
            setApprovals((prev) => reconcileHuntApprovals(prev, approvalsRes.approvals));
            ok.approvals = true;
          } else if (approvalsR.status === "rejected") {
            failed.approvals = true;
            noteError(approvalsR.reason);
          } else {
            ok.approvals = true;
          }
        }
        if (want.board) {
          if (boardR.status === "fulfilled" && boardR.value !== null) {
            const boardRes = boardR.value;
            // Rows merged live during the read win over the answer; a live row
            // the answer does not carry is kept; the rest follows the answer.
            // A preview answer never replaces a row already held complete for
            // the same result (`settleTaskOverPreview`).
            const next = applyReadWithLive(
              tasksRef.current,
              boardRes.data,
              liveTasksRef.current,
              (t) => t.id,
              settleTaskOverPreview,
            );
            tasksRef.current = next;
            setTasks(next);
            ok.board = true;
          } else if (boardR.status === "rejected") {
            failed.board = true;
            noteError(boardR.reason);
          } else {
            ok.board = true;
          }
        }
        if (want.turns) {
          if (turnsR.status === "fulfilled" && turnsR.value !== null) {
            const turnsRes = turnsR.value;
            setTurns((prev) =>
              applyReadWithLive(prev, turnsRes.data, liveTurnsRef.current, (t) => t.id),
            );
            ok.turns = true;
          } else if (turnsR.status === "rejected") {
            failed.turns = true;
            noteError(turnsR.reason);
          } else {
            ok.turns = true;
          }
        }

        if (message !== null) lastErrorRef.current = message;
        failedRef.current = failedAfterAttempt(failedRef.current, want, { ok, failed });
        setError(hasFailedSources(failedRef.current) ? (lastErrorRef.current ?? message) : null);

        resolveReadWaiters(
          waitersRef.current,
          {
            ask: want,
            // A failed read still answers what it was asked for: an await
            // never hangs (see `resolveReadWaiters`).
            answered: want,
            waitersBefore: run.waitersBefore,
            epoch: run.epoch,
          },
          sched.epoch,
        );
      } catch (err) {
        const text = errorMessage(err, "Failed to load the run.");
        lastErrorRef.current = text;
        if (live()) setError(text);
        resolveReadWaiters(
          waitersRef.current,
          { ask: want, answered: want, waitersBefore: run.waitersBefore, epoch: run.epoch },
          sched.epoch,
        );
      }
    },
    [catchUpChat],
  );

  /**
   * Start the pump when it is not already running and the scheduler has a
   * run to hand back. `ready` is true when a coalesce timer just fired (a
   * cheap want is ready); a plain enqueue asks for an urgent one only.
   */
  const wake = useCallback(
    (ready: boolean): void => {
      if (deadRef.current || pumpingRef.current) return;
      const sched = schedRef.current as LoadScheduler;
      syncWaiterCount();
      const run = ready ? sched.takeReady() : sched.take();
      if (run === null) return;
      pumpingRef.current = true;
      void (async () => {
        try {
          let current: SchedulerRun | null = run;
          while (current !== null && !deadRef.current) {
            await perform(current);
            syncWaiterCount();
            current = sched.finish();
          }
        } finally {
          pumpingRef.current = false;
          if (deadRef.current) sched.cancel();
        }
      })();
    },
    [perform, syncWaiterCount],
  );

  /**
   * Queue a read want. Returns a promise that resolves when a read covering
   * `want` has completed (or the run changed / the hook unmounted: then the
   * waiter is dropped and the promise resolves without touching anything).
   */
  const enqueue = useCallback(
    (want: LoadWant): Promise<void> => {
      const sched = schedRef.current as LoadScheduler;
      if (deadRef.current) return Promise.resolve();
      return new Promise<void>((resolve) => {
        waitersRef.current.push({ want, resolve });
        syncWaiterCount();
        sched.request(want);
        wake(false);
      });
    },
    [syncWaiterCount, wake],
  );

  // The scheduler calls the wake callback when its coalesce timer fires.
  useEffect(() => {
    const sched = schedRef.current as LoadScheduler;
    sched.onWake = () => wake(true);
    return () => {
      sched.onWake = null;
    };
  }, [wake]);

  // Mount: first load (loading gate), then the run's own data.
  useEffect(() => {
    deadRef.current = false;
    runIdRef.current = runId;
    cursorRef.current = 0;
    chatFlightRef.current = false;
    chatPendingRef.current = false;
    failedRef.current = noFailedSources();
    liveTasksRef.current.clear();
    liveTurnsRef.current.clear();
    tasksRef.current = [];
    setLoading(true);
    void (async () => {
      await enqueue(FULL_WANT);
      if (runIdRef.current === runId) setLoading(false);
    })();
    return () => {
      // Switching runs / unmounting: drop the pending want, bump the epoch
      // (an in-flight answer of this run is now stale) and resolve the
      // awaits so nobody hangs.
      deadRef.current = true;
      const sched = schedRef.current as LoadScheduler;
      sched.cancel();
      const waiters = waitersRef.current;
      waitersRef.current = [];
      syncWaiterCount();
      for (const waiter of waiters) waiter.resolve();
    };
  }, [runId, enqueue, syncWaiterCount]);

  // D5-style relay: full re-read plus chat catch-up every 30 s while the run is live.
  useEffect(() => {
    if (terminal) return;
    const timer = window.setInterval(() => {
      if (!activeRef.current) return;
      void enqueue(FULL_WANT);
    }, RELAY_MS);
    return () => window.clearInterval(timer);
  }, [terminal, enqueue]);

  // `pausing` -> `paused` without a server notice: a person's pause emits no
  // event (`docs/api.md` "Pause and resume"), so while the server says the run
  // is cutting its turn, the run's STATE is re-read every 3 s (a cheap read:
  // `CHEAP_WANT`, state only) until the answer says anything else. No overlap:
  // one read in flight at a time (the next tick is skipped while the previous
  // enqueue has not settled) and only with the tab visible (a hidden tab
  // skips the tick). Leaving `pausing`, switching runs or unmounting stops
  // it: the interval is cleared and any answer in flight is dropped by the
  // run/epoch check of the read itself.
  //
  // Every OTHER state has NO poll here: a running/waiting run keeps its 30 s
  // relay and its live notices, and a paused/closed run is only re-read by a
  // person's action or a notice.
  const pausing = !terminal && !!(state?.run.autonomy?.state === "pausing");
  useEffect(() => {
    if (!pausing) return;
    const snapshot = runId;
    let inFlight = false;
    let cancelled = false;
    const timer = window.setInterval(() => {
      if (cancelled || inFlight) return;
      if (runIdRef.current !== snapshot) return;
      if (deadRef.current) return;
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      inFlight = true;
      void enqueue(CHEAP_WANT).finally(() => {
        inFlight = false;
      });
    }, PAUSING_POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [pausing, runId, enqueue]);

  // Live notices ride the shared room `hunt:<session>`; filter by topic,
  // by this page's session and by the run on screen. The read each notice
  // asks for is `wantForNotice` (see `workspaceLoad.ts`): an approval asked
  // for or decided reaches the page as a `pwnagent.message` carrying
  // `payload.approval_id` and a `pwnagent.board` in `awaiting_human` — NOT
  // only as a system `hunt.event`.
  useEffect(() => {
    const handler = (msg: WsMessage): void => {
      const raw = msg.data;
      if (msg.type === "hunt.event") {
        if (!raw || typeof raw !== "object") return;
        const data = raw as unknown as HuntEvent;
        if (!sessionMatches(msg, data as unknown as Record<string, unknown>, sessionName)) return;
        if (typeof data.run_id !== "string" || data.run_id !== runIdRef.current) return;
        const want = wantForNotice({ type: msg.type, data }, undefined);
        if (!isNothingWant(want)) void enqueue(want);
        return;
      }
      if (!enabled || !PWNAGENT_TOPICS.has(msg.type)) return;
      if (!raw || typeof raw !== "object") return;
      const data = raw as Record<string, unknown>;
      if (!sessionMatches(msg, data, sessionName)) return;
      const dataRunId = typeof data.run_id === "string" ? data.run_id : null;
      if (dataRunId !== null && dataRunId !== runIdRef.current) return;

      if (msg.type === "pwnagent.message") {
        const message = data as unknown as PwnAgentMessage;
        if (typeof message.id !== "number") return;
        const step = decideCursorStep(cursorRef.current, message.id);
        // An approval question asks for the approvals list even when the
        // cursor has already seen its id (the cursor only discards the chat
        // merge, never the read).
        const want = wantForNotice({ type: msg.type, data }, undefined, step.duplicate);
        if (step.duplicate) {
          void enqueue(want);
          return;
        }
        setMessages((prev) => mergePwnAgentMessages(prev, [message]));
        if (step.advanceTo !== null) cursorRef.current = step.advanceTo;
        if (step.catchUp) void catchUpChat();
        void enqueue(want);
      } else if (msg.type === "pwnagent.board") {
        const task = data as unknown as PwnAgentTask;
        if (typeof task.id !== "string") return;
        // The previous state of this task comes from the board as the hook
        // last knew it (the ref, never inside a setState updater).
        const previousTask = tasksRef.current.find((row) => row.id === task.id);
        const want = wantForNotice({ type: msg.type, data }, previousTask);
        // Record the live row so an in-flight board read cannot put it back
        // to its old content (or drop it when the read's answer is older).
        liveTasksRef.current.mark(task.id, task);
        const next = mergePwnAgentTasks(tasksRef.current, [task]);
        tasksRef.current = next;
        setTasks(next);
        void enqueue(want);
      } else if (msg.type === "pwnagent.turn") {
        const turn = data as unknown as PwnAgentTurn;
        if (typeof turn.id !== "number") return;
        liveTurnsRef.current.mark(turn.id, turn);
        setTurns((prev) => mergePwnAgentTurns(prev, [turn]));
        // A turn starting or ending moves the orchestrator's state.
        void enqueue(wantForNotice({ type: msg.type, data }, undefined));
      } else if (msg.type === "pwnagent.presence") {
        void enqueue(wantForNotice({ type: msg.type, data }, undefined));
      }
    };
    return registerRef.current(handler);
  }, [enabled, sessionName, catchUpChat, enqueue]);

  // Each error clears only on its own success: the run retry re-reads the
  // run (and the conversation through the catch-up, which owns chatError),
  // and the chat retry leaves the message up until a catch-up succeeds.
  const retry = useCallback(async (): Promise<void> => {
    lastErrorRef.current = null;
    setError(null);
    setLoading(true);
    await enqueue(FULL_WANT);
    setLoading(false);
  }, [enqueue]);

  const retryChat = useCallback(async (): Promise<void> => {
    await catchUpChat();
  }, [catchUpChat]);

  const refresh = useCallback(async (): Promise<void> => {
    await enqueue(FULL_WANT);
  }, [enqueue]);

  /**
   * Apply the run a pause/resume answered: it replaces the `run` of the state
   * this page holds (an answer is about the run as it is now, and it is
   * newer than any read that started before the action). A state that never
   * arrived yet is left alone: the next read brings it. The run id is checked
   * against the one on screen, so a late answer of another run is dropped;
   * the `run` object keeps the same identity when nothing changed.
   *
   * Every applied answer bumps the action counter: a read that started before
   * it (recorded at its start in `perform`) lands with an older `run` and
   * keeps the one on screen instead of putting it back.
   */
  const applyRun = useCallback((run: PwnAgentRunItem): void => {
    if (run.id !== runIdRef.current) return;
    actionSeqRef.current += 1;
    setState((prev) => {
      if (prev === null) return prev;
      if (sameJsonValue(prev.run, run)) return prev;
      return { ...prev, run };
    });
  }, []);

  const applyMessage = useCallback(
    (message: PwnAgentMessage): void => {
      const step = decideCursorStep(cursorRef.current, message.id);
      setMessages((prev) => mergePwnAgentMessages(prev, [message]));
      if (step.advanceTo !== null) cursorRef.current = step.advanceTo;
      // A hole (the server assigned ids the UI never saw) keeps the cursor
      // where it is and reads the missing messages instead of skipping them.
      if (step.catchUp) void catchUpChat();
    },
    [catchUpChat],
  );

  const applyTurn = useCallback((turn: PwnAgentTurn): void => {
    // Recorded like a live turn notice: a turns read already in flight must
    // not overwrite the row this action just produced.
    liveTurnsRef.current.mark(turn.id, turn);
    setTurns((prev) => mergePwnAgentTurns(prev, [turn]));
  }, []);

  const applyTask = useCallback((task: PwnAgentTask): void => {
    liveTasksRef.current.mark(task.id, task);
    const next = mergePwnAgentTasks(tasksRef.current, [task]);
    tasksRef.current = next;
    setTasks(next);
  }, []);

  /**
   * A task read complete from `GET /board/{task_id}`: it is newer than any
   * preview list already on the wire, so it is marked live (a read in flight
   * cannot put the cut text back) and merged over the row of the same id.
   * A task the board does not carry is not added: the board on screen stays
   * the preview list's list. The row is the whole task the panel shows, so
   * the detail replaces it (`settleTaskOverPreview`, never downgraded by a
   * later preview of the same result).
   */
  const applyTaskDetail = useCallback((task: PwnAgentTask): void => {
    const held = tasksRef.current.find((row) => row.id === task.id);
    if (held === undefined) return;
    // A live notice that landed while this read was on the wire may be NEWER
    // than the answer: the newer update stamp wins (a late read never puts an
    // older whole row back over a fresher one).
    const settled = settleWholeTask(held, task);
    liveTasksRef.current.mark(task.id, settled);
    const next = mergePwnAgentTasks(tasksRef.current, [settled]);
    tasksRef.current = next;
    setTasks(next);
  }, []);

  return {
    state,
    messages,
    tasks,
    turns,
    approvals,
    loading,
    error,
    chatError,
    retry,
    retryChat,
    refresh,
    applyRun,
    applyMessage,
    applyTurn,
    applyTask,
    applyTaskDetail,
  };
}
