import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import {
  getHuntBudget,
  listHuntApprovals,
  listHuntCandidates,
  listHuntEvents,
} from "@/api/hunt/calls";
import type {
  HuntApprovalItem,
  HuntBudgetResponse,
  HuntCandidateItem,
  HuntEvent,
} from "@/api/hunt/types";
import type { WsMessage } from "@/hooks/useWebSocket";
import { decideCursorStep, errorMessage, isSystemEventType } from "./agentsState";
import { mergeHuntEvents } from "./huntState";
import type { RegisterWsHandler } from "./useWorkspaceRun";

const EVENTS_PAGE_SIZE = 500;
const RELAY_MS = 30_000;

export interface ActivityDetails {
  runId: string;
  candidates: HuntCandidateItem[];
  approvals: HuntApprovalItem[];
  budget: HuntBudgetResponse | null;
}

export interface UseActivityEventsOptions {
  sessionName: string;
  runId: string;
  hasActiveRuns: boolean;
  registerWsHandler: RegisterWsHandler;
}

export interface ActivityEventsState {
  events: HuntEvent[];
  /** Details of the run on screen, or null while switching/loading. */
  details: ActivityDetails | null;
  loading: boolean;
  detailsLoading: boolean;
  error: string | null;
  retry: () => Promise<void>;
}

/**
 * Single data owner of the Activity view: the session-wide event cursor
 * (D5 catch-up from 0 and gap re-reads) plus the selected run's
 * candidates, approvals and budget. Details are tagged with the run they
 * belong to and only painted when that run is on screen, so switching
 * runs clears them at once and late answers are discarded. Read-only:
 * nothing here writes.
 */
export function useActivityEvents(opts: UseActivityEventsOptions): ActivityEventsState {
  const { sessionName, runId, hasActiveRuns, registerWsHandler } = opts;
  const [events, setEvents] = useState<HuntEvent[]>([]);
  const [details, setDetails] = useState<ActivityDetails | null>(null);
  const [loading, setLoading] = useState(true);
  const [detailsLoading, setDetailsLoading] = useState(true);
  const [eventsError, setEventsError] = useState<string | null>(null);
  const [detailsError, setDetailsError] = useState<string | null>(null);

  const runIdRef = useRef(runId);
  runIdRef.current = runId;
  const sessionRef = useRef(sessionName);
  sessionRef.current = sessionName;
  const cursorRef = useRef(0);
  const eventFlightRef = useRef(false);
  const eventPendingRef = useRef(false);
  const registerRef = useRef(registerWsHandler);
  registerRef.current = registerWsHandler;

  /**
   * Catch-up by cursor: page the session events from the highest id seen.
   * A notice that arrives while a catch-up is in flight marks the hole as
   * pending and the catch-up runs once more when it lands.
   */
  const catchUpEvents = useCallback(async (): Promise<void> => {
    if (eventFlightRef.current) {
      eventPendingRef.current = true;
      return;
    }
    eventFlightRef.current = true;
    try {
      do {
        eventPendingRef.current = false;
        const snapshot = sessionRef.current;
        try {
          for (;;) {
            const page = await listHuntEvents({
              afterId: cursorRef.current,
              limit: EVENTS_PAGE_SIZE,
            });
            if (sessionRef.current !== snapshot) return;
            if (page.events.length > 0) {
              setEvents((prev) => mergeHuntEvents(prev, page.events));
            }
            cursorRef.current = page.next_after_id;
            if (page.events.length < EVENTS_PAGE_SIZE) break;
          }
          if (sessionRef.current === snapshot) setEventsError(null);
        } catch (err) {
          if (sessionRef.current === snapshot) {
            setEventsError(errorMessage(err, "Failed to load run events."));
          }
          return;
        }
        if (sessionRef.current !== snapshot) return;
      } while (eventPendingRef.current);
    } finally {
      eventFlightRef.current = false;
    }
  }, []);

  const loadDetails = useCallback(async (targetRunId: string): Promise<void> => {
    setDetailsLoading(true);
    try {
      const [candidateRes, approvalRes, budgetRes] = await Promise.all([
        listHuntCandidates(targetRunId),
        listHuntApprovals(targetRunId),
        getHuntBudget(targetRunId),
      ]);
      if (runIdRef.current !== targetRunId) return;
      setDetails({
        runId: targetRunId,
        candidates: candidateRes.candidates,
        approvals: approvalRes.approvals,
        budget: budgetRes,
      });
      setDetailsError(null);
    } catch (err) {
      if (runIdRef.current === targetRunId) {
        setDetailsError(errorMessage(err, "Failed to load run details."));
      }
    } finally {
      if (runIdRef.current === targetRunId) setDetailsLoading(false);
    }
  }, []);

  // Mount (the view itself is mounted only while Activity is the active
  // tab): events from cursor 0 and the selected run's details.
  useEffect(() => {
    void (async () => {
      await catchUpEvents();
      setLoading(false);
    })();
  }, [catchUpEvents]);

  // A different selected run clears the old details (tagged by run id) and
  // paints its own.
  useEffect(() => {
    runIdRef.current = runId;
    void loadDetails(runId);
  }, [runId, loadDetails]);

  // D5 relay: re-read by cursor every 30 s while some run is live.
  useEffect(() => {
    if (!hasActiveRuns) return;
    const timer = window.setInterval(() => {
      void catchUpEvents();
      void loadDetails(runIdRef.current);
    }, RELAY_MS);
    return () => window.clearInterval(timer);
  }, [hasActiveRuns, catchUpEvents, loadDetails]);

  // Live notices on the shared room `hunt:<session>`: filter by type, by
  // session, then by cursor; a gap re-reads from the cursor.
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
      const step = decideCursorStep(cursorRef.current, data.id);
      if (step.duplicate) return; // already seen (D5)
      setEvents((prev) => mergeHuntEvents(prev, [data]));
      if (step.advanceTo !== null) cursorRef.current = step.advanceTo;
      if (step.catchUp) {
        // A hole may be legitimate (other runs share the cursor):
        // re-reading from the cursor is harmless.
        void catchUpEvents();
      }
      if (isSystemEventType(data.event_type) && data.run_id === runIdRef.current) {
        void loadDetails(data.run_id);
      }
    };
    return registerRef.current(handler);
  }, [catchUpEvents, loadDetails]);

  const retry = useCallback(async (): Promise<void> => {
    setEventsError(null);
    setDetailsError(null);
    setLoading(true);
    await Promise.all([catchUpEvents(), loadDetails(runIdRef.current)]);
    setLoading(false);
  }, [catchUpEvents, loadDetails]);

  return {
    events,
    details: details && details.runId === runId ? details : null,
    loading,
    detailsLoading,
    error: eventsError ?? detailsError,
    retry,
  };
}
