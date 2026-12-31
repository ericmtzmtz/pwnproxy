/** @jsxImportSource preact */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { listSessions } from "@/api/session/calls";
import type { HuntEvent } from "@/api/hunt/types";
import { formatDateTimeShort } from "@/utils/formatTimestamp";
import { ActivityView } from "./ActivityView";
import { NewRunDialog } from "./NewRunDialog";
import { StatusRegions } from "./StatusRegions";
import { WorkspaceView } from "./WorkspaceView";
import { useAgentRuns } from "./useAgentRuns";
import { useAgentsSocket } from "./useAgentsSocket";
import {
  activeBlockingRun,
  buildAgentsQuery,
  defaultViewForRun,
  emptyRunsAction,
  errorMessage,
  isSystemEventType,
  isTerminalRunStatus,
  nextAgentsQuery,
  parseAgentsQuery,
  resolveRunId,
  runNotFoundNotice,
  runOptionLabel,
  type AgentsLayout,
  type AgentsQuery,
  type AgentsView,
} from "./agentsState";
import { BTN, BTN_PRIMARY, SELECT_CLS, SEG_OFF, SEG_ON } from "./agentsUi";

const RELAY_MS = 30_000;

const TABS: ReadonlyArray<{ id: AgentsView; label: string }> = [
  { id: "workspace", label: "Workspace" },
  { id: "activity", label: "Activity" },
];

interface SessionState {
  phase: "loading" | "ready" | "error";
  name: string | null;
  error: string | null;
}

/**
 * Agents section: one island for the Workspace (interactive) and
 * Activity (read-only monitor) views, sharing a one-line header with the
 * section title and the run selector. URL state is
 * `?view=workspace|activity&run=<id>`: run and view changes push history
 * entries so Back walks the walk, and a shareable link reopens the same
 * run and view.
 */
export function AgentsPage() {
  const [session, setSession] = useState<SessionState>({
    phase: "loading",
    name: null,
    error: null,
  });

  const loadSession = useCallback(async (): Promise<void> => {
    setSession({ phase: "loading", name: null, error: null });
    try {
      const sessions = await listSessions();
      const active = sessions.find((item) => item.active);
      setSession({ phase: "ready", name: active?.name ?? null, error: null });
    } catch (err) {
      setSession({
        phase: "error",
        name: null,
        error: errorMessage(err, "Failed to load sessions."),
      });
    }
  }, []);

  useEffect(() => {
    void loadSession();
  }, [loadSession]);

  if (session.phase === "loading") {
    return (
      <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
        <header class="flex h-12 flex-none items-center gap-2 border-b border-neutral-800 bg-neutral-900 px-3">
          <h1 class="flex-none text-sm font-semibold text-neutral-50">Agents</h1>
        </header>
        <p class="p-4 text-sm text-neutral-400">Loading agents…</p>
      </div>
    );
  }
  if (session.phase === "error") {
    return (
      <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
        <header class="flex h-12 flex-none items-center gap-2 border-b border-neutral-800 bg-neutral-900 px-3">
          <h1 class="flex-none text-sm font-semibold text-neutral-50">Agents</h1>
        </header>
        <div
          role="alert"
          class="m-4 flex flex-wrap items-center gap-2 rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3 text-sm text-danger-300"
        >
          <span class="min-w-0 flex-1 break-words">{session.error}</span>
          <button type="button" class={BTN} onClick={() => void loadSession()}>
            Retry
          </button>
        </div>
      </div>
    );
  }
  if (session.name === null) {
    return (
      <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
        <header class="flex h-12 flex-none items-center gap-2 border-b border-neutral-800 bg-neutral-900 px-3">
          <h1 class="flex-none text-sm font-semibold text-neutral-50">Agents</h1>
        </header>
        <p class="m-4 max-w-lg rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-6 text-sm text-neutral-400">
          No active session. Agent runs live inside a session — pick or create one from the sidebar
          first.
        </p>
      </div>
    );
  }
  return <AgentsLive sessionName={session.name} />;
}

function AgentsLive({ sessionName }: { sessionName: string }) {
  const {
    runs,
    loading: runsLoading,
    error: runsError,
    reload,
    reloadCoalesced,
  } = useAgentRuns(sessionName);
  const { connected, subscribe } = useAgentsSocket(sessionName);

  const [query, setQuery] = useState<AgentsQuery>({ view: null, run: null, layout: null });
  const [hydrated, setHydrated] = useState(false);
  const queryRef = useRef(query);
  queryRef.current = query;
  const runsRef = useRef(runs);
  runsRef.current = runs;

  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [newRunOpen, setNewRunOpen] = useState(false);

  const notify = useCallback((message: string) => {
    setError(null);
    setNotice(message);
  }, []);
  const fail = useCallback((message: string) => {
    setNotice(null);
    setError(message);
  }, []);
  const clearStatus = useCallback(() => {
    setNotice(null);
    setError(null);
  }, []);

  // URL state: read `?view` and `?run` on mount, follow the browser's
  // Back/Forward through popstate.
  useEffect(() => {
    setQuery(parseAgentsQuery(window.location.search));
    setHydrated(true);
    const onPop = () => {
      const next = parseAgentsQuery(window.location.search);
      queryRef.current = next;
      setQuery(next);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const selectedRunId = resolveRunId(runs, query.run);
  const selectedRun = useMemo(
    () => runs.find((run) => run.id === selectedRunId) ?? null,
    [runs, selectedRunId],
  );
  // PwnAgent runs open on the board; an external run has no board here, so it
  // still opens in Activity unless a view is pinned in the URL. `?view=activity`
  // keeps working for any run.
  const view: AgentsView =
    query.view ?? (selectedRun ? defaultViewForRun(selectedRun.origin) : "workspace");
  const layout: AgentsLayout = query.layout ?? "board";
  const hasActiveRuns = useMemo(
    () => runs.some((run) => !isTerminalRunStatus(run.status)),
    [runs],
  );
  const activeRun = useMemo(() => {
    const blocking = activeBlockingRun(runs);
    return blocking ? runs.find((run) => run.id === blocking.id) ?? null : null;
  }, [runs]);

  const navigate = useCallback(
    (patch: { view?: AgentsView | null; run?: string | null; layout?: AgentsLayout | null }): void => {
      const next = nextAgentsQuery(queryRef.current, patch);
      queryRef.current = next;
      setQuery(next);
      const target = `${window.location.pathname}${buildAgentsQuery(next)}${window.location.hash}`;
      // Spread the ClientRouter's history state (index, sequence, scroll):
      // a bare `{}` leaves the entry without its index, and back/forward then
      // breaks the router. Keeping the index makes the entry a router entry
      // too, so Back/Forward across views still swaps pages and re-reads `?view`.
      window.history.pushState({ ...(window.history.state ?? {}) }, "", target);
    },
    [],
  );

  // Keep the resolved run in the URL once the list is known: this is
  // normalization, not a navigation step. A `?run=` that is not in the
  // list is reported instead of silently swapping to another run.
  useEffect(() => {
    if (!hydrated || runsLoading) return;
    if (query.run !== selectedRunId) {
      if (query.run !== null && selectedRun !== null) {
        notify(runNotFoundNotice(selectedRun, formatDateTimeShort));
      }
      const next: AgentsQuery = { view: query.view, run: selectedRunId, layout: query.layout };
      queryRef.current = next;
      setQuery(next);
    }
  }, [hydrated, runsLoading, query.run, query.view, query.layout, selectedRunId, selectedRun, notify]);

  useEffect(() => {
    if (!hydrated || runsLoading) return;
    const expected = `${window.location.pathname}${buildAgentsQuery({
      view: query.view,
      layout: query.layout,
      run: selectedRunId,
    })}`;
    const current = `${window.location.pathname}${window.location.search}`;
    if (expected !== current) {
      // Preserve the router's history state; see the push above.
      window.history.replaceState(
        { ...(window.history.state ?? {}) },
        "",
        `${expected}${window.location.hash}`,
      );
    }
  }, [hydrated, runsLoading, query.view, query.layout, selectedRunId]);

  // Every system announcement (approval requested/decided, chain change,
  // run closed/abandoned) can move a run's status in the selector, and a
  // run an external client just opened is announced by its own events —
  // an unknown run id reloads the list (one request in flight per burst).
  useEffect(() => {
    return subscribe((msg) => {
      if (msg.type !== "hunt.event") return;
      const msgSession = typeof msg.session_id === "string" ? msg.session_id : null;
      if (msgSession !== null && msgSession !== "" && msgSession !== sessionName) return;
      const raw = msg.data;
      if (!raw || typeof raw !== "object") return;
      const data = raw as HuntEvent & { session_id?: unknown };
      if (
        typeof data.session_id === "string" &&
        data.session_id !== "" &&
        data.session_id !== sessionName
      ) {
        return;
      }
      if (
        typeof data.run_id === "string" &&
        data.run_id !== "" &&
        !runsRef.current.some((run) => run.id === data.run_id)
      ) {
        void reloadCoalesced();
        return;
      }
      if (typeof data.event_type === "string" && isSystemEventType(data.event_type)) {
        void reloadCoalesced();
      }
    });
  }, [subscribe, sessionName, reloadCoalesced]);

  // Relay for the run list while some run is live (covers a lost notice).
  useEffect(() => {
    if (!hasActiveRuns) return;
    const timer = window.setInterval(() => {
      void reload();
    }, RELAY_MS);
    return () => window.clearInterval(timer);
  }, [hasActiveRuns, reload]);

  const onSelectView = useCallback(
    (next: AgentsView): void => {
      clearStatus();
      navigate({ view: next });
    },
    [clearStatus, navigate],
  );

  const onOpenActivity = useCallback((): void => {
    clearStatus();
    navigate({ view: "activity" });
  }, [clearStatus, navigate]);

  const onOpenWorkspace = useCallback((): void => {
    clearStatus();
    navigate({ view: "workspace" });
  }, [clearStatus, navigate]);

  const onStarted = useCallback(
    async (runId: string): Promise<void> => {
      clearStatus();
      await reload();
      navigate({ run: runId, view: null });
    },
    [clearStatus, reload, navigate],
  );

  const onOpenActive = useCallback(
    (runId: string): void => {
      clearStatus();
      navigate({ run: runId, view: null });
    },
    [clearStatus, navigate],
  );

  const openNewRun = useCallback((): void => {
    clearStatus();
    setNewRunOpen(true);
  }, [clearStatus]);

  return (
    <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
      <header class="flex h-12 flex-none items-center gap-2 border-b border-neutral-800 bg-neutral-900 px-3">
        <h1 class="flex-none text-sm font-semibold text-neutral-50">Agents</h1>
        <label class="sr-only" for="agents-run-select">
          Run
        </label>
        <select
          id="agents-run-select"
          value={selectedRunId ?? ""}
          disabled={runs.length === 0}
          onInput={(event) => {
            clearStatus();
            navigate({ run: event.currentTarget.value || null });
          }}
          class={`${SELECT_CLS} h-8 min-w-[180px] max-w-[260px] truncate font-semibold`}
        >
          {runs.length === 0 ? (
            <option value="">{runsLoading ? "Loading runs…" : "No runs yet"}</option>
          ) : (
            runs.map((run) => (
              <option key={run.id} value={run.id}>
                {runOptionLabel(run, formatDateTimeShort)}
              </option>
            ))
          )}
        </select>

        <span
          role="status"
          aria-live="polite"
          class="flex flex-none items-center gap-1.5 text-xs font-medium text-neutral-300"
        >
          <span
            class={`inline-flex h-2 w-2 rounded-full ${connected ? "bg-success-500" : "bg-yellow-500"}`}
            aria-hidden="true"
          />
          {connected ? "Live" : "Reconnecting…"}
        </span>

        <div class="ml-auto flex flex-none items-center gap-2">
          <div
            role="tablist"
            aria-label="Agent view"
            class="flex overflow-hidden rounded-md border border-neutral-700"
          >
            {TABS.map((tab) => {
              const active = view === tab.id;
              return (
                <button
                  key={tab.id}
                  id={`agents-tab-${tab.id}`}
                  type="button"
                  role="tab"
                  aria-selected={active ? "true" : "false"}
                  aria-controls={active ? `agents-panel-${tab.id}` : undefined}
                  tabIndex={active ? 0 : -1}
                  onClick={() => onSelectView(tab.id)}
                  onKeyDown={(event) => {
                    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
                    event.preventDefault();
                    const other: AgentsView = tab.id === "workspace" ? "activity" : "workspace";
                    onSelectView(other);
                    document.getElementById(`agents-tab-${other}`)?.focus();
                  }}
                  class={active ? SEG_ON : SEG_OFF}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
          <a href="/agents/roles" class={`${BTN} flex-none`}>
            Roles
          </a>
          <button type="button" class={`${BTN_PRIMARY} flex-none`} onClick={openNewRun}>
            New run
          </button>
        </div>
      </header>

      <StatusRegions notice={notice} error={error} />

      {runs.length === 0 ? (
        runsLoading ? (
          <p class="p-4 text-sm text-neutral-400">Loading agent runs…</p>
        ) : runsError !== null ? (
          <div class="m-4 rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3 text-sm text-danger-300">
            <p class="break-words">{runsError}</p>
            <button type="button" class={`${BTN} mt-2`} onClick={() => void reload()}>
              Retry
            </button>
          </div>
        ) : (
          <EmptyRuns view={view} onNewRun={openNewRun} onOpenWorkspace={onOpenWorkspace} />
        )
      ) : (
        <div
          id={`agents-panel-${view}`}
          role="tabpanel"
          aria-labelledby={`agents-tab-${view}`}
          class="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          {runsError !== null && (
            <div
              role="alert"
              class="flex flex-none flex-wrap items-center gap-2 border-b border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
            >
              <span class="min-w-0 flex-1 break-words">{runsError}</span>
              <button type="button" class={BTN} onClick={() => void reload()}>
                Retry
              </button>
            </div>
          )}
          {selectedRun === null || selectedRunId === null ? (
            <p class="p-4 text-sm text-neutral-400">No run selected.</p>
          ) : view === "workspace" ? (
            <WorkspaceView
              key={selectedRunId}
              sessionName={sessionName}
              runId={selectedRunId}
              run={selectedRun}
              registerWsHandler={subscribe}
              connected={connected}
              onRunsChanged={reload}
              onOpenActivity={onOpenActivity}
              notify={notify}
              fail={fail}
              clearStatus={clearStatus}
              layout={layout}
              onLayoutChange={(next) => navigate({ layout: next })}
              onNewRun={openNewRun}
            />
          ) : (
            <ActivityView
              sessionName={sessionName}
              runId={selectedRunId}
              run={selectedRun}
              hasActiveRuns={hasActiveRuns}
              registerWsHandler={subscribe}
              onOpenWorkspace={onOpenWorkspace}
            />
          )}
        </div>
      )}

      <NewRunDialog
        open={newRunOpen}
        onClose={() => setNewRunOpen(false)}
        activeRun={activeRun}
        onStarted={onStarted}
        onOpenActive={onOpenActive}
        onReloadRuns={reload}
        notify={notify}
      />
    </div>
  );
}

function EmptyRuns({
  view,
  onNewRun,
  onOpenWorkspace,
}: {
  view: AgentsView;
  onNewRun: () => void;
  onOpenWorkspace: () => void;
}) {
  const action = emptyRunsAction(view);
  if (action === "open-workspace") {
    // Activity is a read-only monitor: nothing to start here. The one next
    // step is the Workspace, where a run begins (New run lives there).
    return (
      <div class="flex min-h-0 flex-1 items-center justify-center overflow-y-auto p-6">
        <div class="max-w-md rounded-lg border border-dashed border-neutral-800 bg-neutral-900 px-5 py-6 text-center">
          <h2 class="text-base font-semibold text-neutral-50">No activity to monitor yet</h2>
          <p class="mt-1 text-sm text-neutral-400">
            This view lists the events of a run. Open the Workspace to start a run and its
            activity will appear here.
          </p>
          <button type="button" class={`${BTN} mt-4`} onClick={onOpenWorkspace}>
            Open Workspace
          </button>
        </div>
      </div>
    );
  }
  return (
    <div class="flex min-h-0 flex-1 items-center justify-center overflow-y-auto p-6">
      <div class="max-w-md rounded-lg border border-dashed border-neutral-800 bg-neutral-900 px-5 py-6 text-center">
        <h2 class="text-base font-semibold text-neutral-50">No agent runs in this session yet</h2>
        <p class="mt-1 text-sm text-neutral-400">
          Start a run to open the Workspace: chat with the agent, follow its task board and approve
          its requests. External runs appear here for read-only monitoring.
        </p>
        <button type="button" class={`${BTN_PRIMARY} mt-4`} onClick={onNewRun}>
          New run
        </button>
      </div>
    </div>
  );
}
