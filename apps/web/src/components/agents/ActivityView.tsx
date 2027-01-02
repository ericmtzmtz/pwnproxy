/** @jsxImportSource preact */
import { useEffect, useMemo, useState } from "preact/hooks";
import type { HuntEvent, HuntRunItem } from "@/api/hunt/types";
import { formatDateTimeShort } from "@/utils/formatTimestamp";
import {
  budgetPercent,
  buildAgentsQuery,
  candidateStatusLabel,
  endpointSummary,
  eventTypeLabel,
  eventsLabel,
  formatHostBudget,
  isOverBudget,
  requestsLabel,
  roleLabel,
  runOriginLabel,
  runStatusLabel,
  runTitle,
} from "./agentsState";
import { BTN, LINK_BTN, PANEL_CLS, SELECT_CLS } from "./agentsUi";
import {
  formatHuntEventPayload,
  selfCleanupNote,
  summarizeHuntEventsByRoleAndHost,
} from "./huntState";
import { approvalWaitsForYou } from "./asks";
import { useActivityEvents } from "./useActivityEvents";
import type { RegisterWsHandler } from "./useWorkspaceRun";

const NO_HOST = "__none__";

export interface ActivityViewProps {
  sessionName: string;
  runId: string;
  run: HuntRunItem;
  hasActiveRuns: boolean;
  registerWsHandler: RegisterWsHandler;
  onOpenWorkspace: () => void;
}

/**
 * Strictly read-only monitor of one run: the event timeline (with local
 * role and host filters, «Payload» at the right of each line and the full
 * payload plus the model inside a `<details>`), state per role and host,
 * request budget per host (requests, never money) and chain candidates. A
 * pending approval is a notice with a link to the Workspace only — no
 * write control of any kind lives here. The page itself never scrolls:
 * the timeline and the right column scroll inside their own panes.
 */
export function ActivityView({
  sessionName,
  runId,
  run,
  hasActiveRuns,
  registerWsHandler,
  onOpenWorkspace,
}: ActivityViewProps) {
  const act = useActivityEvents({ sessionName, runId, hasActiveRuns, registerWsHandler });
  const [roleFilter, setRoleFilter] = useState("");
  const [hostFilter, setHostFilter] = useState("");

  useEffect(() => {
    setRoleFilter("");
    setHostFilter("");
  }, [runId]);

  const runEvents = useMemo(
    () => act.events.filter((event) => event.run_id === runId),
    [act.events, runId],
  );
  const roles = useMemo(() => [...new Set(runEvents.map((event) => event.role))], [runEvents]);
  const hosts = useMemo(() => {
    const set = new Set<string | null>();
    for (const event of runEvents) set.add(event.target_host ?? null);
    return [...set];
  }, [runEvents]);

  const filteredEvents = useMemo(() => {
    const filtered = runEvents.filter((event) => {
      if (roleFilter !== "" && event.role !== roleFilter) return false;
      if (hostFilter !== "") {
        const host = event.target_host ?? NO_HOST;
        if (host !== hostFilter) return false;
      }
      return true;
    });
    return filtered.reverse();
  }, [runEvents, roleFilter, hostFilter]);

  const roleHostRows = useMemo(
    () => summarizeHuntEventsByRoleAndHost(act.events, runId),
    [act.events, runId],
  );

  const details = act.details;
  // Same rule as the Workspace count/notice (`approvalWaitsForYou`): an
  // orchestrator's pending request is not this page's to review, so it never
  // brings up «Approval pending … Review in Workspace».
  const pendingApprovals = (details?.approvals ?? []).filter((approval) =>
    approvalWaitsForYou(approval),
  );
  const budget = details?.budget ?? null;
  const candidates = details?.candidates ?? [];
  const detailsPending = details === null && act.error === null;

  const workspaceHref = `/agents${buildAgentsQuery({ view: "workspace", run: runId })}`;

  const renderEventLine = (event: HuntEvent) => {
    // A cleanup the server let through without asking reads as that, not as
    // one more «Progress»: the warning note takes the event type's place (the
    // payload block still shows the raw payload, uuid included).
    const cleanupNote = selfCleanupNote(event);
    return (
      <div class="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-2 gap-y-0.5">
        <span class="flex-none text-[11px] text-muted-500">{formatDateTimeShort(event.ts)}</span>
        <span class="font-medium text-neutral-100">{roleLabel(event.role)}</span>
        {cleanupNote !== null ? (
          <span class="text-warning-200">{cleanupNote}</span>
        ) : (
          <span class="text-neutral-200">{eventTypeLabel(event.event_type)}</span>
        )}
        {event.target_host && (
          <span class="break-all text-neutral-300">{event.target_host}</span>
        )}
        {event.request_count > 0 && (
          <span class="text-neutral-400">{requestsLabel(event.request_count)}</span>
        )}
      </div>
    );
  };

  return (
    <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
      {pendingApprovals.length > 0 && (
        <div
          role="status"
          class="mx-3 mt-3 flex flex-none flex-wrap items-center gap-2 rounded-lg border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-neutral-100"
        >
          <span class="font-medium">Approval pending for {runTitle(run, formatDateTimeShort)}.</span>
          <a
            href={workspaceHref}
            class={LINK_BTN}
            onClick={(event) => {
              if (
                event.button === 0 &&
                !event.metaKey &&
                !event.ctrlKey &&
                !event.shiftKey &&
                !event.altKey
              ) {
                event.preventDefault();
                onOpenWorkspace();
              }
            }}
          >
            Review in Workspace
          </a>
        </div>
      )}

      {act.error !== null && (
        <div
          role="alert"
          class="mx-3 mt-3 flex flex-none flex-wrap items-center gap-2 rounded-lg border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
        >
          <span class="min-w-0 flex-1 break-words">{act.error}</span>
          <button type="button" class={BTN} onClick={() => void act.retry()}>
            Retry
          </button>
        </div>
      )}

      <div class="grid min-h-0 flex-1 gap-3 overflow-hidden p-3 lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
        <section class={`${PANEL_CLS} flex min-h-0 min-w-0 flex-col`} aria-label="Event timeline">
          <div class="flex flex-none flex-wrap items-baseline gap-x-2 gap-y-1">
            <h2 class="text-sm font-medium text-neutral-50">Event timeline</h2>
            <span class="text-xs text-neutral-400">
              {runStatusLabel(run.status)} · {runOriginLabel(run.origin)} · started{" "}
              {formatDateTimeShort(run.started_at)}
            </span>
          </div>
          {run.summary && <p class="mt-1 flex-none break-words text-xs text-neutral-300">{run.summary}</p>}
          <div class="mt-2 flex flex-none flex-wrap items-end gap-2">
            <label class="text-xs text-neutral-400" for="agents-filter-role">
              Role
              <select
                id="agents-filter-role"
                value={roleFilter}
                onInput={(event) => setRoleFilter(event.currentTarget.value)}
                class={`${SELECT_CLS} mt-1 block w-40`}
              >
                <option value="">All roles</option>
                {roles.map((role) => (
                  <option key={role} value={role}>
                    {roleLabel(role)}
                  </option>
                ))}
              </select>
            </label>
            <label class="text-xs text-neutral-400" for="agents-filter-host">
              Host
              <select
                id="agents-filter-host"
                value={hostFilter}
                onInput={(event) => setHostFilter(event.currentTarget.value)}
                class={`${SELECT_CLS} mt-1 block w-48`}
              >
                <option value="">All hosts</option>
                {hosts.map((host) => (
                  <option key={host ?? NO_HOST} value={host ?? NO_HOST}>
                    {host ?? "No host"}
                  </option>
                ))}
              </select>
            </label>
            <span class="ml-auto text-xs text-neutral-400">
              {filteredEvents.length} of {runEvents.length} events
            </span>
          </div>

          {act.loading && runEvents.length === 0 ? (
            <p class="mt-2 text-sm text-neutral-400">Loading events…</p>
          ) : filteredEvents.length === 0 ? (
            <p class="mt-2 text-sm text-neutral-400">
              {runEvents.length === 0
                ? "No events for this run yet."
                : "No events match these filters."}
            </p>
          ) : (
            <ul class="mt-2 min-h-0 flex-1 overflow-y-auto rounded-md border border-neutral-800">
              {filteredEvents.map((event) => {
                const payload = formatHuntEventPayload(event);
                const hasDetail = payload !== null || Boolean(event.model_used);
                return (
                  <li
                    key={event.id}
                    class="border-b border-neutral-800 px-2.5 py-1.5 text-xs last:border-b-0"
                  >
                    {hasDetail ? (
                      <details>
                        <summary class="flex cursor-pointer list-none items-baseline gap-2 outline-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400">
                          {renderEventLine(event)}
                          <span class="ml-auto flex-none text-primary-300">
                            {payload !== null ? "Payload" : "Details"}
                          </span>
                        </summary>
                        {payload !== null && (
                          <pre class="mt-1 whitespace-pre-wrap break-all rounded bg-neutral-950 p-2 text-[11px] text-neutral-300">
                            {payload}
                          </pre>
                        )}
                        {event.model_used && (
                          <p class="mt-1 break-all text-[11px] text-neutral-400">
                            Model: {event.model_used}
                          </p>
                        )}
                      </details>
                    ) : (
                      renderEventLine(event)
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <div class="min-h-0 min-w-0 space-y-3 overflow-y-auto">
          <section class={PANEL_CLS} aria-label="State by role and host">
            <h2 class="text-sm font-medium text-neutral-50">State by role and host</h2>
            {roleHostRows.length === 0 ? (
              <p class="mt-2 text-sm text-neutral-400">No events for this run yet.</p>
            ) : (
              <ul class="mt-2 space-y-1.5">
                {roleHostRows.map((row) => (
                  <li
                    key={`${row.role}/${row.host}`}
                    class="rounded-md border border-neutral-800 px-2.5 py-1.5 text-xs"
                  >
                    <div class="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                      <span class="font-medium text-neutral-100">{roleLabel(row.role)}</span>
                      <span class="min-w-0 break-all text-neutral-400">
                        {row.host === "—" ? "No host" : row.host}
                      </span>
                      <span class="ml-auto text-neutral-300">
                        {eventsLabel(row.events)} · {requestsLabel(row.requests)}
                      </span>
                    </div>
                    <p class="mt-0.5 text-[11px] text-neutral-400">
                      Last: {eventTypeLabel(row.lastEventType)} ·{" "}
                      {formatDateTimeShort(row.lastTs)}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section class={PANEL_CLS} aria-label="Request budget by host">
            <h2 class="text-sm font-medium text-neutral-50">Request budget by host</h2>
            <p class="mt-1 text-xs text-neutral-400">
              Declared by agents, not measured by the proxy.
            </p>
            {detailsPending ? (
              <p class="mt-2 text-sm text-neutral-400">Loading budget…</p>
            ) : budget === null ? (
              <p class="mt-2 text-sm text-neutral-400">No data</p>
            ) : (
              <>
                <p class="mt-2 text-xs text-neutral-300">
                  {budget.budget !== null
                    ? `Declared limit: ${requestsLabel(budget.budget)} per host`
                    : "No limit declared"}
                  {" · "}
                  {requestsLabel(budget.total_spent)} sent in total
                </p>
                {budget.hosts.length === 0 ? (
                  <p class="mt-2 text-sm text-neutral-400">No host requests recorded yet.</p>
                ) : (
                  <ul class="mt-2 space-y-2">
                    {budget.hosts.map((host) => {
                      const over = host.over_budget || isOverBudget(host.spent, budget.budget);
                      const pct = budgetPercent(host.spent, budget.budget);
                      return (
                        <li key={host.host} class="text-xs">
                          <div class="flex flex-wrap items-center gap-2">
                            <span class="min-w-0 break-all font-medium text-neutral-200">
                              {host.host}
                            </span>
                            {over && (
                              <span class="rounded bg-danger-900/40 px-1.5 py-0.5 text-[11px] font-medium text-danger-300">
                                Over budget
                              </span>
                            )}
                            <span class="ml-auto text-neutral-300">
                              {formatHostBudget(host.spent, budget.budget)}
                            </span>
                          </div>
                          {budget.budget !== null && (
                            <div
                              class="mt-1 h-2 overflow-hidden rounded bg-neutral-800"
                              aria-hidden="true"
                            >
                              <div
                                class={over ? "h-full bg-danger-500" : "h-full bg-primary-500"}
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </>
            )}
          </section>

          <section class={PANEL_CLS} aria-label="Chain candidates">
            <h2 class="text-sm font-medium text-neutral-50">Chain candidates</h2>
            {detailsPending ? (
              <p class="mt-2 text-sm text-neutral-400">Loading candidates…</p>
            ) : candidates.length === 0 ? (
              <p class="mt-2 text-sm text-neutral-400">No chain candidates for this run.</p>
            ) : (
              <ul class="mt-2 space-y-2">
                {candidates.map((candidate) => (
                  <li
                    key={candidate.id}
                    class="rounded-md border border-neutral-800 px-2.5 py-2 text-xs"
                  >
                    <div class="flex flex-wrap items-center gap-2">
                      <span class="font-medium text-neutral-100">
                        {candidateStatusLabel(candidate.status)}
                      </span>
                      <span class="break-all text-neutral-400">
                        Shared key {candidate.shared_key || "No data"}
                      </span>
                    </div>
                    <p class="mt-1 break-words text-neutral-300">
                      Write {endpointSummary(candidate.write_endpoint)} → read{" "}
                      {endpointSummary(candidate.read_endpoint)}
                    </p>
                    {candidate.hypothesis && (
                      <p class="mt-1 break-words text-neutral-300">{candidate.hypothesis}</p>
                    )}
                    <p class="mt-1 text-[11px] text-neutral-400">
                      Updated {formatDateTimeShort(candidate.updated_at)}
                      {candidate.evidence_flow_ids.length > 0 &&
                        ` · Evidence flows ${candidate.evidence_flow_ids.join(", ")}`}
                      {candidate.outcome_finding_id &&
                        ` · Finding #${candidate.outcome_finding_id}`}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
