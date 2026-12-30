import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { listHuntRuns } from "@/api/hunt/calls";
import type { HuntRunItem } from "@/api/hunt/types";
import { errorMessage } from "./agentsState";

export interface AgentRunsState {
  runs: HuntRunItem[];
  loading: boolean;
  error: string | null;
  /** Direct re-read (after a mutation); await it for fresh data. */
  reload: () => Promise<void>;
  /**
   * Burst-safe re-read for live notices: at most one request in flight,
   * one follow-up when more notices arrived while it was running.
   */
  reloadCoalesced: () => Promise<void>;
}

/**
 * The one owner of the session's run list (`GET /hunt/runs`, newest
 * first). A failed read keeps the runs already on screen and exposes the
 * message for a Retry; a later reload clears it.
 */
export function useAgentRuns(sessionName: string): AgentRunsState {
  const [runs, setRuns] = useState<HuntRunItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const seqRef = useRef(0);
  const sessionRef = useRef(sessionName);
  sessionRef.current = sessionName;
  const flightRef = useRef(false);
  const queuedRef = useRef(false);

  const reload = useCallback(async (): Promise<void> => {
    const seq = ++seqRef.current;
    try {
      const res = await listHuntRuns({ limit: 50 });
      if (seq !== seqRef.current) return;
      setRuns(res.runs);
      setError(null);
    } catch (err) {
      if (seq !== seqRef.current) return;
      setError(errorMessage(err, "Failed to load agent runs."));
    } finally {
      if (seq === seqRef.current) setLoading(false);
    }
  }, []);

  const reloadCoalesced = useCallback(async (): Promise<void> => {
    if (flightRef.current) {
      queuedRef.current = true;
      return;
    }
    flightRef.current = true;
    try {
      do {
        queuedRef.current = false;
        await reload();
      } while (queuedRef.current);
    } finally {
      flightRef.current = false;
    }
  }, [reload]);

  useEffect(() => {
    void reload();
  }, [reload, sessionName]);

  return { runs, loading, error, reload, reloadCoalesced };
}
