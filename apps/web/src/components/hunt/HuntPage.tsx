/** @jsxImportSource preact */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { wsUrl } from "@/api/client";
import { useWebSocket } from "@/hooks/useWebSocket";
import { listSessions } from "@/api/session/calls";
import {
  getHuntBudget,
  listHuntApprovals,
  listHuntCandidates,
  listHuntEvents,
  listHuntRuns,
} from "@/api/hunt/calls";
import type {
  HuntApprovalItem,
  HuntBudgetResponse,
  HuntCandidateItem,
  HuntEndpoint,
  HuntEvent,
  HuntRunItem,
} from "@/api/hunt/types";
import { formatTimestamp } from "@/utils/formatTimestamp";
import {
  formatHuntEventLine,
  hasHuntEventGap,
  isTerminalHuntRunStatus,
  mergeHuntEvents,
  summarizeHuntEventsByRoleAndHost,
} from "./huntState";

const EVENTS_PAGE_SIZE = 500;
const VISIBLE_EVENTS = 50;
const RELAY_MS = 30_000;

/** Server-reserved event types (D5): on any of these the run views reload. */
const SYSTEM_EVENT_TYPES = new Set([
  "awaiting_approval",
  "approval_decided",
  "chain_proposed",
  "chain_updated",
  "run_closed",
  "run_abandoned",
]);

function endpointText(endpoint: HuntEndpoint): string {
  return `${endpoint.method} ${endpoint.host}${endpoint.route_template}`;
}

function errorText(err: unknown): string {
  return err instanceof Error && err.message ? err.message : "Failed to load hunt activity.";
}

/**
 * Read-only monitoring view of the hunt runs of the active session
 * (D11): run state per role and host, latest events, chain
 * candidates and pending approvals. Nothing here decides an
 * approval — that route needs the `full` scope on purpose and stays
 * out of this page.
 */
export function HuntPage() {
  const [runs, setRuns] = useState<HuntRunItem[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [events, setEvents] = useState<HuntEvent[]>([]);
  const [candidates, setCandidates] = useState<HuntCandidateItem[]>([]);
  const [approvals, setApprovals] = useState<HuntApprovalItem[]>([]);
  const [budget, setBudget] = useState<HuntBudgetResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // This page's session (the active session's NAME — hunt events carry
  // it as `session_id`): an event naming another session is not ours.
  // Copied from CartographerPage: filled from listSessions() on mount
  // with the active session, compared against the incoming message.
  const pageSessionNameRef = useRef<string | null>(null);
  // Highest session event id seen so far: the catch-up cursor (D5).
  const cursorRef = useRef(0);
  const selectedRunIdRef = useRef<string | null>(null);
  const hasActiveRunRef = useRef(false);
  const catchUpInFlightRef = useRef(false);

  const selectedRun = runs.find((run) => run.id === selectedRunId) ?? null;
  const roleHostRows = useMemo(
    () => (selectedRunId ? summarizeHuntEventsByRoleAndHost(events, selectedRunId) : []),
    [events, selectedRunId],
  );
  const runEvents = useMemo(
    () =>
      (selectedRunId
        ? events.filter((event) => event.run_id === selectedRunId)
        : []
      )
        .slice(-VISIBLE_EVENTS)
        .reverse(),
    [events, selectedRunId],
  );
  const pendingApprovals = approvals.filter((approval) => approval.status === "pending");

  const loadRunDetails = useCallback(async (runId: string) => {
    const [candidateRes, approvalRes, budgetRes] = await Promise.all([
      listHuntCandidates(runId).catch(() => null),
      listHuntApprovals(runId).catch(() => null),
      getHuntBudget(runId).catch(() => null),
    ]);
    // A run closed mid-flight must not paint another run's details.
    if (selectedRunIdRef.current !== runId) return;
    if (candidateRes) setCandidates(candidateRes.candidates);
    if (approvalRes) setApprovals(approvalRes.approvals);
    if (budgetRes) setBudget(budgetRes);
  }, []);

  const refreshRuns = useCallback(async (): Promise<void> => {
    const res = await listHuntRuns({ limit: 50 });
    setRuns(res.runs);
    hasActiveRunRef.current = res.runs.some((run) => !isTerminalHuntRunStatus(run.status));
    const current = selectedRunIdRef.current;
    if (!current || !res.runs.some((run) => run.id === current)) {
      // Prefer the live run (running, then awaiting approval); the
      // list is newest-first, so the fallback is the newest run.
      const preferred =
        res.runs.find((run) => run.status === "running") ??
        res.runs.find((run) => run.status === "awaiting_approval") ??
        res.runs[0] ??
        null;
      selectedRunIdRef.current = preferred?.id ?? null;
      setSelectedRunId(preferred?.id ?? null);
    }
  }, []);

  /**
   * Catch-up by cursor (D5): page the session-wide event list from
   * the highest id seen until a short page says the tail is reached.
   * Overlapping calls (gap notice + 30 s relay) share one flight.
   */
  const catchUpEvents = useCallback(async (): Promise<void> => {
    if (catchUpInFlightRef.current) return;
    catchUpInFlightRef.current = true;
    try {
      for (;;) {
        const page = await listHuntEvents({
          afterId: cursorRef.current,
          limit: EVENTS_PAGE_SIZE,
        });
        if (page.events.length > 0) {
          setEvents((prev) => mergeHuntEvents(prev, page.events));
          cursorRef.current = page.next_after_id;
        } else {
          cursorRef.current = page.next_after_id;
        }
        if (page.events.length < EVENTS_PAGE_SIZE) break;
      }
    } catch {
      // Keep what is on screen; the 30 s relay retries while a run
      // is active, and the next live notice re-reads as well.
    } finally {
      catchUpInFlightRef.current = false;
    }
  }, []);

  const refreshRunView = useCallback(async (): Promise<void> => {
    await refreshRuns().catch(() => {});
    const runId = selectedRunIdRef.current;
    if (runId) await loadRunDetails(runId);
  }, [loadRunDetails, refreshRuns]);

  // Mount: this page's session name (the CartographerPage pattern),
  // then runs + the full cursor catch-up from 0 (D5 rule "al montar").
  useEffect(() => {
    listSessions()
      .then((sessions) => {
        const active = sessions.find((session) => session.active);
        pageSessionNameRef.current = active?.name ?? null;
      })
      .catch(() => {});
    void (async () => {
      try {
        await catchUpEvents();
        await refreshRuns();
        const runId = selectedRunIdRef.current;
        if (runId) await loadRunDetails(runId);
        setError(null);
      } catch (err) {
        setError(errorText(err));
      } finally {
        setLoading(false);
      }
    })();
  }, [catchUpEvents, loadRunDetails, refreshRuns]);

  // A different selected run paints its own candidates/approvals/budget.
  useEffect(() => {
    selectedRunIdRef.current = selectedRunId;
    if (selectedRunId) void loadRunDetails(selectedRunId);
  }, [selectedRunId, loadRunDetails]);

  // D5 relay: re-read by cursor every 30 s, only while some run of
  // the session is non-terminal (covers a lost last notice).
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (!hasActiveRunRef.current) return;
      void catchUpEvents();
      void refreshRunView();
    }, RELAY_MS);
    return () => window.clearInterval(timer);
  }, [catchUpEvents, refreshRunView]);

  // Live notices ride the global stream (no page uses /ws/rooms yet):
  // filter by type, then by this page's session, then by cursor.
  const { connected } = useWebSocket({
    url: wsUrl("/ws/events"),
    onMessage: (msg) => {
      if (msg.type !== "hunt.event") return;
      const sessionId = typeof msg.session_id === "string" ? msg.session_id : null;
      if (
        sessionId !== null &&
        sessionId !== "" &&
        pageSessionNameRef.current !== null &&
        sessionId !== pageSessionNameRef.current
      ) {
        return;
      }
      const raw = msg.data;
      if (!raw || typeof raw !== "object") return;
      const data = raw as HuntEvent;
      // The payload copy inside `data` names its session too.
      const dataSessionId = (data as { session_id?: unknown }).session_id;
      if (
        typeof dataSessionId === "string" &&
        dataSessionId !== "" &&
        pageSessionNameRef.current !== null &&
        dataSessionId !== pageSessionNameRef.current
      ) {
        return;
      }
      if (typeof data.id !== "number" || typeof data.run_id !== "string") return;
      if (data.id <= cursorRef.current) return; // already seen: ignore (D5)
      if (hasHuntEventGap(cursorRef.current, data.id)) {
        // A hole may be legitimate (other runs share the cursor):
        // re-reading from the cursor is harmless.
        void catchUpEvents();
      } else {
        cursorRef.current = data.id;
        setEvents((prev) => mergeHuntEvents(prev, [data]));
      }
      // System announcements (awaiting approval, a decision, a chain
      // change, a close) move the run views; plain progress is
      // already painted from the merged event above.
      if (SYSTEM_EVENT_TYPES.has(data.event_type)) {
        void refreshRunView();
      }
    },
  });

  return (
    <div>
      <div class="mb-6 flex items-center justify-between">
        <div>
          <h1 class="text-xl font-bold text-neutral-50">Hunt activity</h1>
          <p class="mt-0.5 text-sm text-neutral-400">
            Agent runs in this session — read-only monitoring
          </p>
        </div>
        <span class="flex items-center gap-1.5 text-xs text-neutral-400">
          <span
            class={`inline-flex h-2 w-2 rounded-full ${connected ? "bg-success-500" : "bg-yellow-500"}`}
          />
          {connected ? "Live" : "Reconnecting…"}
        </span>
      </div>

      {error !== null && (
        <p role="alert" class="mb-4 rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3 text-sm text-danger-300">
          {error}
        </p>
      )}

      {loading ? (
        <p class="text-sm text-neutral-400">Loading hunt activity…</p>
      ) : runs.length === 0 ? (
        <p class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-6 text-sm text-neutral-400">
          No hunt runs in this session yet.
        </p>
      ) : (
        <div class="grid gap-4 lg:grid-cols-[280px_1fr]">
          <section aria-label="Hunt runs" class="space-y-2">
            {runs.map((run) => (
              <button
                key={run.id}
                type="button"
                aria-pressed={run.id === selectedRunId}
                onClick={() => setSelectedRunId(run.id)}
                class={`block w-full rounded-lg border px-3 py-2 text-left ${
                  run.id === selectedRunId
                    ? "border-primary-600 bg-primary-800/20"
                    : "border-neutral-800 bg-neutral-900 hover:bg-neutral-800"
                }`}
              >
                <span class="block truncate text-sm font-medium text-neutral-100">{run.id}</span>
                <span class="mt-0.5 block text-xs text-neutral-400">
                  {run.status} · started {formatTimestamp(run.started_at)}
                </span>
                {run.summary && (
                  <span class="mt-1 block text-xs text-neutral-300">{run.summary}</span>
                )}
              </button>
            ))}
          </section>

          <div class="space-y-4">
            {selectedRun && (
              <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
                <h2 class="text-sm font-medium text-neutral-50">
                  Run {selectedRun.id} — {selectedRun.status}
                </h2>
                <p class="mt-1 text-xs text-neutral-400">
                  Started {formatTimestamp(selectedRun.started_at)}
                  {selectedRun.ended_at &&
                    ` · ended ${formatTimestamp(selectedRun.ended_at)}`}
                  {selectedRun.host_request_budget !== null &&
                    ` · declared host budget ${selectedRun.host_request_budget}`}
                </p>
                {selectedRun.summary && (
                  <p class="mt-2 text-sm text-neutral-300">{selectedRun.summary}</p>
                )}
                {selectedRun.model_policy && (
                  <p class="mt-2 break-all text-xs text-neutral-400">
                    model_policy: {JSON.stringify(selectedRun.model_policy)}
                  </p>
                )}
              </section>
            )}

            <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
              <h2 class="text-sm font-medium text-neutral-50">State by role and host</h2>
              {roleHostRows.length === 0 ? (
                <p class="mt-2 text-sm text-neutral-400">No events for this run yet.</p>
              ) : (
                <table class="mt-2 w-full text-left text-sm">
                  <caption class="sr-only">Events and declared requests per agent role and target host</caption>
                  <thead>
                    <tr class="text-xs text-neutral-400">
                      <th scope="col" class="py-1 pr-3 font-medium">Role</th>
                      <th scope="col" class="py-1 pr-3 font-medium">Host</th>
                      <th scope="col" class="py-1 pr-3 font-medium">Events</th>
                      <th scope="col" class="py-1 pr-3 font-medium">Requests</th>
                      <th scope="col" class="py-1 font-medium">Last event</th>
                    </tr>
                  </thead>
                  <tbody>
                    {roleHostRows.map((row) => (
                      <tr key={`${row.role}/${row.host}`} class="border-t border-neutral-800 text-neutral-200">
                        <td class="py-1 pr-3">{row.role}</td>
                        <td class="py-1 pr-3">{row.host}</td>
                        <td class="py-1 pr-3">{row.events}</td>
                        <td class="py-1 pr-3">{row.requests}</td>
                        <td class="py-1">
                          {row.lastEventType} · {formatTimestamp(row.lastTs)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              {budget && (
                <div class="mt-3 border-t border-neutral-800 pt-3">
                  <p class="text-xs text-neutral-400">
                    Declared budget:{" "}
                    {budget.budget !== null ? `${budget.budget} requests per host` : "no ceiling declared"}
                    {" · "}total spent {budget.total_spent}
                  </p>
                  <ul class="mt-1 space-y-0.5 text-sm text-neutral-300">
                    {budget.hosts.map((host) => (
                      <li key={host.host}>
                        {host.host}: {host.spent}
                        {host.over_budget && (
                          <span class="ml-2 rounded bg-danger-900/40 px-1.5 py-0.5 text-xs text-danger-300">
                            over budget
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </section>

            <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
              <h2 class="text-sm font-medium text-neutral-50">Pending approvals</h2>
              <p class="mt-1 text-xs text-neutral-400">
                Read-only here: approvals are decided outside this view.
              </p>
              {pendingApprovals.length === 0 ? (
                <p class="mt-2 text-sm text-neutral-400">None pending.</p>
              ) : (
                <ul class="mt-2 space-y-2">
                  {pendingApprovals.map((approval) => (
                    <li key={approval.id} class="rounded-md border border-neutral-800 px-3 py-2 text-sm text-neutral-200">
                      <p>
                        <span class="font-medium">{endpointText(approval.action)}</span>
                        {" · "}requested {formatTimestamp(approval.requested_at)}
                      </p>
                      <p class="mt-0.5 text-neutral-300">{approval.action.reason}</p>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
              <h2 class="text-sm font-medium text-neutral-50">Chain candidates</h2>
              {candidates.length === 0 ? (
                <p class="mt-2 text-sm text-neutral-400">No candidates for this run.</p>
              ) : (
                <ul class="mt-2 space-y-2">
                  {candidates.map((candidate) => (
                    <li key={candidate.id} class="rounded-md border border-neutral-800 px-3 py-2 text-sm text-neutral-200">
                      <p>
                        <span class="font-medium">{candidate.status}</span>
                        {" · shared key "}
                        {candidate.shared_key}
                      </p>
                      <p class="mt-0.5 text-neutral-300">
                        write {endpointText(candidate.write_endpoint)}
                        {" · read "}
                        {endpointText(candidate.read_endpoint)}
                      </p>
                      <p class="mt-0.5 text-neutral-300">{candidate.hypothesis}</p>
                      <p class="mt-0.5 text-xs text-neutral-400">
                        updated {formatTimestamp(candidate.updated_at)}
                        {candidate.evidence_flow_ids.length > 0 &&
                          ` · evidence flows ${candidate.evidence_flow_ids.join(", ")}`}
                        {candidate.outcome_finding_id &&
                          ` · outcome finding ${candidate.outcome_finding_id}`}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
              <h2 class="text-sm font-medium text-neutral-50">Latest events</h2>
              {runEvents.length === 0 ? (
                <p class="mt-2 text-sm text-neutral-400">No events for this run yet.</p>
              ) : (
                <ul class="mt-2 space-y-1.5">
                  {/* renders via JSX text interpolation only — never the raw inner-HTML JSX prop (the architecture guard flags even this word in a comment); see test huntEventText.test.ts for the <script> case */}
                  {runEvents.map((event) => (
                    <li key={event.id} class="rounded-md border border-neutral-800 px-3 py-1.5">
                      <p class="break-all text-xs text-neutral-300">{formatHuntEventLine(event)}</p>
                      <p class="mt-0.5 text-[11px] text-neutral-500">{formatTimestamp(event.ts)}</p>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
