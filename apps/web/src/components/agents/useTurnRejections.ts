import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { listHuntEvents } from "@/api/hunt/calls";
import type { HuntEvent } from "@/api/hunt/types";
import type { WsMessage } from "@/hooks/useWebSocket";
import { type RegisterWsHandler } from "./useWorkspaceRun";
import { groupByTurn, mergeRejections, parseRejection, type TurnRejection } from "./turnRejections";

/** Page size of the event read; the server caps it at 500. */
const EVENTS_PAGE_SIZE = 500;

export interface UseTurnRejectionsOptions {
  sessionName: string;
  runId: string;
  registerWsHandler: RegisterWsHandler;
  /**
   * Stable key built from the turns list (ids and states, never the array
   * itself). When it changes the hook re-reads from its cursor: a refused
   * action published while the socket was down is only in the history.
   */
  turnsKey: string;
}

export interface TurnRejectionsState {
  /** Refused actions grouped by turn id; turns without one are absent. */
  byTurn: Map<number, TurnRejection[]>;
  /** True when the read failed: the turns list still renders, with Retry. */
  failed: boolean;
  /** Try the read again after a failure. */
  retry: () => void;
}

/**
 * Rejected orchestrator actions of one run, read from `GET /hunt/events`
 * and kept current from the live `hunt.event` notices of the shared room
 * `hunt:<session>`.
 *
 * Mounted only while the panel that shows them is open. The hook keeps ONLY
 * parsed refusals (`TurnRejection[]`), never the raw events: each page and
 * each notice is parsed on arrival by `parseRejection`, and a page or notice
 * that brings no new refusal leaves the state untouched (same reference, no
 * render).
 *
 * Reads: the first read starts at cursor 0 and pages until a short page or a
 * cursor that does not move. A re-read (the turns list moved — `turnsKey` — or
 * a Retry) continues from the cursor already reached and merges; the list on
 * screen is never cleared by a re-read, only by switching runs, which resets
 * the cursor to 0 and bumps the epoch. One read is in flight at a time; a
 * re-read asked while one is running becomes a single pending read that runs
 * when it ends, however many were asked meanwhile. A run change is not
 * deferred: it starts at once under the new epoch and the answer of the old
 * read is dropped. A live notice adds its refusal at once and never moves the
 * read cursor.
 *
 * Unmounting bumps the epoch too, so every awaited answer checks its epoch and
 * a page of a run or a panel the workspace left behind paints nothing.
 */
export function useTurnRejections(opts: UseTurnRejectionsOptions): TurnRejectionsState {
  const { sessionName, runId, registerWsHandler, turnsKey } = opts;
  const [rejections, setRejections] = useState<TurnRejection[]>([]);
  const [failed, setFailed] = useState(false);
  // Bumped on every run change and on unmount: an awaited page whose epoch no
  // longer matches belongs to a run the page moved past.
  const epochRef = useRef(0);
  const cursorRef = useRef(0);
  const inFlightRef = useRef(false);
  const pendingRef = useRef(false);
  const sessionRef = useRef(sessionName);
  sessionRef.current = sessionName;
  const runIdRef = useRef(runId);
  runIdRef.current = runId;
  const registerRef = useRef(registerWsHandler);
  registerRef.current = registerWsHandler;

  /**
   * Read pages from the cursor until the end of the history. `reset` is only
   * true for the first read of a run (start at 0, clear what is shown); a
   * re-read merges and never empties. One read in flight at a time: a re-read
   * asked meanwhile marks a single pending read (a run change is not deferred
   * — it starts at once under a new epoch and the old read's answer is dropped).
   */
  const load = useCallback(async (targetRunId: string, reset: boolean): Promise<void> => {
    if (!reset && inFlightRef.current) {
      pendingRef.current = true;
      return;
    }
    // A run change abandons the read in flight: its epoch no longer matches,
    // so its answer paints nothing, and it must not block the new run.
    if (reset) {
      pendingRef.current = false;
      inFlightRef.current = false;
      cursorRef.current = 0;
      setRejections([]);
    }
    inFlightRef.current = true;
    const epoch = epochRef.current;
    setFailed(false);
    try {
      for (;;) {
        const page = await listHuntEvents({
          runId: targetRunId,
          afterId: cursorRef.current,
          limit: EVENTS_PAGE_SIZE,
        });
        if (epochRef.current !== epoch) return;
        // The route is asked for `run_id`, but a row that names another run
        // is parsed with that run id and dropped: the list never shows a
        // refusal of a run that is not on screen.
        const parsed: TurnRejection[] = [];
        for (const event of page.events) {
          const rejection = parseRejection(event, targetRunId);
          if (rejection !== null) parsed.push(rejection);
        }
        if (parsed.length > 0) {
          setRejections((prev) => mergeRejections(prev, parsed));
        }
        const next = page.next_after_id;
        // A cursor that does not move (or repeats) ends the read: looping on
        // it would ask for the same page forever.
        if (typeof next !== "number" || next <= cursorRef.current) break;
        cursorRef.current = next;
        if (page.events.length < EVENTS_PAGE_SIZE) break;
      }
    } catch {
      if (epochRef.current === epoch) setFailed(true);
    } finally {
      // Only the read that still owns the flight clears it: a run change has
      // already handed the flight to the new run's read.
      if (epochRef.current === epoch) {
        inFlightRef.current = false;
        if (pendingRef.current) {
          pendingRef.current = false;
          void load(targetRunId, false);
        }
      }
    }
  }, []);

  // First read of a run from cursor 0 when the panel opens and whenever the
  // run changes; cleanup bumps the epoch so the answer of a run that is gone
  // paints nothing.
  useEffect(() => {
    void load(runId, true);
    return () => {
      epochRef.current += 1;
    };
  }, [runId, load]);

  // The turns list moved (a turn started, ended or changed state): re-read
  // from the cursor for what was published while the socket was down. The
  // first key is the one the mount read already covered.
  const turnsKeyRef = useRef(turnsKey);
  useEffect(() => {
    if (turnsKeyRef.current === turnsKey) return;
    turnsKeyRef.current = turnsKey;
    void load(runIdRef.current, false);
  }, [turnsKey, load]);

  // Live notices on the shared room `hunt:<session>`: same filter by type, by
  // session and by run as `useActivityEvents`. Only refusals are kept, parsed
  // here; a notice never moves the read cursor.
  useEffect(() => {
    const handler = (msg: WsMessage): void => {
      if (msg.type !== "hunt.event") return;
      const msgSession = typeof msg.session_id === "string" ? msg.session_id : null;
      if (msgSession !== null && msgSession !== "" && msgSession !== sessionRef.current) return;
      const raw = msg.data;
      if (!raw || typeof raw !== "object") return;
      const data = raw as HuntEvent & { session_id?: unknown };
      if (
        typeof data.session_id === "string" &&
        data.session_id !== "" &&
        data.session_id !== sessionRef.current
      ) {
        return;
      }
      if (typeof data.id !== "number" || typeof data.run_id !== "string") return;
      if (data.run_id !== runIdRef.current) return;
      const rejection = parseRejection(data, data.run_id);
      if (rejection === null) return;
      setRejections((prev) => mergeRejections(prev, [rejection]));
    };
    return registerRef.current(handler);
  }, []);

  const byTurn = useMemo(() => groupByTurn(rejections), [rejections]);

  const retry = useCallback((): void => {
    void load(runIdRef.current, false);
  }, [load]);

  return { byTurn, failed, retry };
}
