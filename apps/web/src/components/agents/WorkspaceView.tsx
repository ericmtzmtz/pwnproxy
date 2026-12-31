/** @jsxImportSource preact */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { listAgents } from "@/api/agents/calls";
import { decideHuntApproval, getHuntBudget, listHuntCandidates } from "@/api/hunt/calls";
import type { HuntApprovalItem, HuntCandidateItem, HuntRunItem } from "@/api/hunt/types";
import type { WsMessage } from "@/hooks/useWebSocket";
import {
  createPwnAgentParticipant,
  createPwnAgentTask,
  enqueuePwnAgentTurn,
  patchPwnAgentTask,
  postPwnAgentChat,
  stopPwnAgentRun,
} from "@/api/pwnagent/calls";
import type { PwnAgentTask, PwnAgentTaskStatus } from "@/api/pwnagent/types";
import { formatDateTimeShort } from "@/utils/formatTimestamp";
import { ActivityView } from "./ActivityView";
import { AddTaskDialog, type AddTaskInput } from "./AddTaskDialog";
import { BottomDrawer } from "./BottomDrawer";
import { ChatPanel } from "./ChatPanel";
import { EndRunDialog } from "./EndRunDialog";
import { FindingsStrip } from "./FindingsStrip";
import { OrchestratorStrip } from "./OrchestratorStrip";
import { ParticipantsTurns, TaskDetail } from "./RightPanel";
import { RunBand } from "./RunBand";
import { TaskBoard, type BoardGroupMode } from "./TaskBoard";
import { TaskGraph } from "./TaskGraph";
import { TurnDialog } from "./TurnDialog";
import {
  chatComposerState,
  effectiveRunStatus,
  endpointSummary,
  errorMessage,
  formatStopResult,
  isTerminalRunStatus,
  normalizeRunOrigin,
  participantCapLabel,
  runStatusLabel,
  runTitle,
  taskStatusLabel,
  workspaceCapabilities,
} from "./agentsState";
import { BTN, BTN_DANGER, LINK_BTN, SEG_OFF, SEG_ON } from "./agentsUi";
import {
  TASK_MOVE_OPTIONS,
  areaOf,
  countTasks,
  footerCounts,
  specialistName,
  type RoleNameMap,
} from "./boardModel";
import { useWorkspaceRun, type RegisterWsHandler } from "./useWorkspaceRun";

/** Board (task by task) or Graph (who takes part, what came from what). */
export type WorkspaceLayout = "board" | "graph";

const LAYOUTS: ReadonlyArray<{ id: WorkspaceLayout; label: string }> = [
  { id: "board", label: "Board" },
  { id: "graph", label: "Graph" },
];

/** Events that can change the candidate list or the request budget. */
function affectsFindings(msg: WsMessage): boolean {
  if (msg.type !== "hunt.event") return false;
  const raw = msg.data;
  if (!raw || typeof raw !== "object") return false;
  const eventType = (raw as { event_type?: unknown }).event_type;
  if (typeof eventType !== "string") return false;
  return (
    eventType === "finding_candidate" ||
    eventType === "budget_spent" ||
    eventType === "awaiting_approval" ||
    eventType === "approval_decided" ||
    eventType === "chain_proposed" ||
    eventType === "chain_updated" ||
    eventType === "run_closed" ||
    eventType === "run_abandoned"
  );
}

export interface WorkspaceViewProps {
  sessionName: string;
  runId: string;
  run: HuntRunItem;
  registerWsHandler: RegisterWsHandler;
  /** The shared room socket is connected: a reconnect re-reads run and findings. */
  connected: boolean;
  onRunsChanged: () => void | Promise<void>;
  onOpenActivity: () => void;
  notify: (message: string) => void;
  fail: (message: string) => void;
  clearStatus: () => void;
  /** Which central layout is on screen, owned by the page (URL `?layout=`). */
  layout: WorkspaceLayout;
  onLayoutChange: (layout: WorkspaceLayout) => void;
  /** Open the page's New run dialog (the chat's ending note offers it). */
  onNewRun: () => void;
}

/**
 * Interactive run view, laid out around the task board: the band on top
 * says what is going on now (headline derived from the active tasks, or from
 * the orchestrator's turn when there is none), the ORDER of the middle is a
 * Board (task by task, grouped by area of work or by agent) or a Graph (who
 * takes part in each area of work, and what came from what), the conversation
 * (collapsible) or the selected task detail sits on the right, and the
 * findings strip and a hidden drawer (full task list + Activity) close the
 * page.
 *
 * Both layouts share the band, the orchestrator strip, the chat, the findings
 * strip, the drawer and ONE selection: `openTask` is the single function every
 * path (board card, graph node, drawer row, the band's waiting button and the
 * orchestrator's Detail) goes through, so a click never lands on a closed or
 * unrelated panel.
 *
 * PwnAgent runs get everything; external and unknown-origin runs only get
 * the band and their approvals (approvals stay decidable while the run is
 * live), which is also where their Activity view opens.
 */
export function WorkspaceView({
  sessionName,
  runId,
  run,
  registerWsHandler,
  connected,
  onRunsChanged,
  onOpenActivity,
  notify,
  fail,
  clearStatus,
  layout,
  onLayoutChange,
  onNewRun,
}: WorkspaceViewProps) {
  const pwnagent = normalizeRunOrigin(run.origin) === "pwnagent";
  const ws = useWorkspaceRun({
    sessionName,
    runId,
    enabled: pwnagent,
    terminal: isTerminalRunStatus(run.status),
    registerWsHandler,
  });
  const effectiveStatus = effectiveRunStatus(run.status, ws.state?.run.status);
  const caps = workspaceCapabilities(run.origin, effectiveStatus);
  const terminal = caps.terminal;

  // Selection and layout: owned here so the board, the graph, the drawer and
  // the band all share one selection and one open/close rule.
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [mode, setMode] = useState<BoardGroupMode>("area");
  const [revealSelection, setRevealSelection] = useState(0);
  const [chatCollapsed, setChatCollapsed] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [peopleOpen, setPeopleOpen] = useState(false);
  const [candidates, setCandidates] = useState<HuntCandidateItem[]>([]);
  const [candidatesLoading, setCandidatesLoading] = useState(false);
  const [candidatesError, setCandidatesError] = useState<string | null>(null);
  // Requests sent in this run, from the run's budget (declared by agents, not
  // measured by the proxy); null until known -> the band reads "No data".
  const [totalRequests, setTotalRequests] = useState<number | null>(null);

  const [participantId, setParticipantId] = useState("");
  const [newParticipantName, setNewParticipantName] = useState("");
  const [addingParticipant, setAddingParticipant] = useState(false);

  const [postingChat, setPostingChat] = useState(false);
  const [stopping, setStopping] = useState(false);

  const [decidingId, setDecidingId] = useState<number | null>(null);
  const [decisionReasons, setDecisionReasons] = useState<Record<number, string>>({});

  const [roleKeys, setRoleKeys] = useState<string[]>([]);
  const [roleNames, setRoleNames] = useState<RoleNameMap>({});
  const [taskOpen, setTaskOpen] = useState(false);
  const [turnOpen, setTurnOpen] = useState(false);
  const [endOpen, setEndOpen] = useState(false);

  const pendingApprovals = useMemo(
    () => ws.approvals.filter((approval) => approval.status === "pending"),
    [ws.approvals],
  );
  const title = runTitle(run, formatDateTimeShort);
  const selectedTask = useMemo(
    () => ws.tasks.find((task) => task.id === selectedTaskId) ?? null,
    [ws.tasks, selectedTaskId],
  );
  const counts = useMemo(() => countTasks(ws.tasks), [ws.tasks]);

  /**
   * ONE selection/open rule used by every path: picking a task (board card,
   * graph node, drawer row, band button) selects it, closes the turns view
   * and — critical — opens the conversation panel when it was collapsed, so a
   * click can never select a task that stays hidden behind the collapsed rail.
   */
  const openTask = useCallback((taskId: string | null): void => {
    setSelectedTaskId(taskId);
    setPeopleOpen(false);
    setChatCollapsed(false);
  }, []);

  /** The orchestrator's Detail: show participants & turns, opening the panel. */
  const openTurns = useCallback((): void => {
    setSelectedTaskId(null);
    setPeopleOpen(true);
    setChatCollapsed(false);
  }, []);

  // Announce a pending approval that arrives live through the always-mounted
  // `role="status"` region of the page (the banner itself mounts abruptly).
  // Approvals already pending on load are part of the page, not an arrival.
  const announcedApprovalsRef = useRef<Set<number>>(new Set());
  const approvalsSeededRef = useRef(false);
  useEffect(() => {
    if (ws.loading) return;
    if (!approvalsSeededRef.current) {
      approvalsSeededRef.current = true;
      for (const approval of pendingApprovals) announcedApprovalsRef.current.add(approval.id);
      return;
    }
    const fresh = pendingApprovals.filter(
      (approval) => !announcedApprovalsRef.current.has(approval.id),
    );
    if (fresh.length === 0) return;
    for (const approval of fresh) announcedApprovalsRef.current.add(approval.id);
    notify(`Approval needed: ${endpointSummary(fresh[0].action)}.`);
  }, [pendingApprovals, ws.loading, notify]);

  useEffect(() => {
    let cancelled = false;
    listAgents()
      .then((res) => {
        if (cancelled) return;
        setRoleKeys(res.data.map((agent) => agent.key));
        const names: Record<string, string> = {};
        for (const agent of res.data) {
          const name = (agent.name ?? "").trim();
          if (agent.key && name) names[agent.key] = name;
        }
        setRoleNames(names);
      })
      .catch(() => {
        if (cancelled) return;
        setRoleKeys([]);
        setRoleNames({});
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Chain candidates and request budget of this run (Findings strip + band).
  // Reload is driven by things that actually change them (a hunt event about
  // a candidate/budget/approval, a task closing, a turn ending) and grouped
  // with a short debounce, so a board notice alone never triggers two
  // requests or flips the strip to "loading". A failed reload keeps what was
  // on screen and says so; it never paints 0.
  const candidatesReload = useRef(0);
  const candidatesTimer = useRef<number | null>(null);
  const loadFindings = useCallback((): void => {
    if (!pwnagent) return;
    const seq = ++candidatesReload.current;
    Promise.all([
      listHuntCandidates(runId),
      getHuntBudget(runId).catch(() => null),
    ])
      .then(([res, budget]) => {
        if (seq !== candidatesReload.current) return;
        setCandidates(res.candidates);
        setCandidatesError(null);
        setCandidatesLoading(false);
        // A failed budget read (or no budget route on this server) keeps the
        // last number on screen instead of falling back to "No data".
        if (budget) setTotalRequests(budget.total_spent);
      })
      .catch((err) => {
        if (seq !== candidatesReload.current) return;
        // Keep the last good data on screen; only say the reload failed.
        setCandidatesError(errorMessage(err, "Failed to load candidates."));
        setCandidatesLoading(false);
      });
  }, [pwnagent, runId]);

  const scheduleFindings = useCallback((): void => {
    if (!pwnagent) return;
    if (candidatesTimer.current !== null) return;
    candidatesTimer.current = window.setTimeout(() => {
      candidatesTimer.current = null;
      loadFindings();
    }, 250);
  }, [pwnagent, loadFindings]);

  // First load of the findings for this run (and again whenever the run or
  // the origin changes): a fresh run starts its own strip.
  useEffect(() => {
    if (!pwnagent) {
      setCandidates([]);
      setCandidatesLoading(false);
      setCandidatesError(null);
      setTotalRequests(null);
      return;
    }
    candidatesReload.current += 1;
    setCandidates([]);
    setTotalRequests(null);
    setCandidatesError(null);
    setCandidatesLoading(true);
    loadFindings();
    return () => {
      candidatesReload.current += 1;
      if (candidatesTimer.current !== null) {
        window.clearTimeout(candidatesTimer.current);
        candidatesTimer.current = null;
      }
    };
  }, [pwnagent, runId, loadFindings]);

  // Relevant WS events: a hunt event about candidates/budget/approvals, or a
  // turn finishing; schedule one grouped reload (never one per board notice).
  const taskSignature = useMemo(
    () =>
      ws.tasks
        .map((t) => `${t.id}:${t.status}:${t.closed_at ?? ""}`)
        .sort()
        .join("|"),
    [ws.tasks],
  );
  const lastSignatureRef = useRef<string>("");
  useEffect(() => {
    if (lastSignatureRef.current === "") {
      lastSignatureRef.current = taskSignature;
      return;
    }
    if (lastSignatureRef.current === taskSignature) return;
    lastSignatureRef.current = taskSignature;
    scheduleFindings();
  }, [taskSignature, scheduleFindings]);

  const lastTurnStateRef = useRef<string>("");
  useEffect(() => {
    const last = ws.turns.length > 0 ? ws.turns[ws.turns.length - 1] : null;
    const state = last ? `${last.id}:${last.state}` : "";
    if (lastTurnStateRef.current === state) return;
    const had = lastTurnStateRef.current !== "";
    lastTurnStateRef.current = state;
    if (had) scheduleFindings();
  }, [ws.turns, scheduleFindings]);

  // A reconnect (or a full page reload that starts cold) missed whatever
  // happened while the socket was down: re-read the run and its findings so
  // the board, the tasks and the strip never sit on stale data.
  const wasConnectedRef = useRef<boolean>(connected);
  useEffect(() => {
    if (connected === wasConnectedRef.current) return;
    wasConnectedRef.current = connected;
    if (!connected) return;
    void ws.refresh();
    scheduleFindings();
  }, [connected, ws, scheduleFindings]);

  useEffect(() => {
    return registerWsHandler((msg) => {
      if (!affectsFindings(msg)) return;
      const raw = msg.data as { run_id?: unknown; session_id?: unknown } | null;
      if (raw && typeof raw.run_id === "string" && raw.run_id !== "" && raw.run_id !== runId) return;
      scheduleFindings();
    });
  }, [registerWsHandler, runId, scheduleFindings]);

  const onPostChat = async (text: string, replyToId: number | null): Promise<string | null> => {
    if (postingChat) return "Sending…";
    setPostingChat(true);
    clearStatus();
    try {
      const res = await postPwnAgentChat(
        {
          text,
          run_id: runId,
          ...(replyToId !== null ? { in_reply_to: replyToId } : {}),
        },
        participantId || undefined,
      );
      ws.applyMessage(res.message);
      ws.applyTurn(res.turn);
      return null;
    } catch (err) {
      const message = errorMessage(err, "Failed to post the message.");
      fail(message);
      return message;
    } finally {
      setPostingChat(false);
    }
  };

  const submitTurn = async (reason: string): Promise<string | null> => {
    try {
      const res = await enqueuePwnAgentTurn(
        {
          run_id: runId,
          ...(reason ? { reason } : {}),
        },
        participantId || undefined,
      );
      ws.applyTurn(res.turn);
      notify("Turn queued.");
      void ws.refresh();
      return null;
    } catch (err) {
      return errorMessage(err, "Failed to enqueue a turn.");
    }
  };

  const onStop = async (): Promise<void> => {
    if (stopping) return;
    setStopping(true);
    clearStatus();
    try {
      const result = await stopPwnAgentRun(runId);
      notify(formatStopResult(result));
      await ws.refresh();
      await onRunsChanged();
    } catch (err) {
      fail(errorMessage(err, "Failed to stop the run."));
    } finally {
      setStopping(false);
    }
  };

  const onDecide = async (
    approval: HuntApprovalItem,
    decision: "approved" | "rejected",
  ): Promise<void> => {
    setDecidingId(approval.id);
    clearStatus();
    try {
      const reason = decisionReasons[approval.id]?.trim() || undefined;
      await decideHuntApproval(approval.id, decision, reason);
      notify(decision === "approved" ? "Approval granted." : "Approval rejected.");
      await ws.refresh();
      await onRunsChanged();
    } catch (err) {
      fail(errorMessage(err, "Failed to decide the approval."));
    } finally {
      setDecidingId(null);
    }
  };

  const onAddParticipant = async (name: string): Promise<string | null> => {
    if (addingParticipant) return "Adding…";
    setAddingParticipant(true);
    clearStatus();
    try {
      const created = await createPwnAgentParticipant(name);
      setParticipantId(created.id);
      notify(`Participant ${created.name} joined (${participantCapLabel(created.cap)}).`);
      await ws.refresh();
      return null;
    } catch (err) {
      const message = errorMessage(err, "Failed to add the participant.");
      fail(message);
      return message;
    } finally {
      setAddingParticipant(false);
    }
  };

  const submitTask = async (input: AddTaskInput): Promise<string | null> => {
    try {
      const created = await createPwnAgentTask(
        { ...input, run_id: runId },
        participantId || undefined,
      );
      ws.applyTask(created);
      notify(`Task added to ${taskStatusLabel(created.status)}.`);
      void ws.refresh();
      return null;
    } catch (err) {
      return errorMessage(err, "Failed to create the task.");
    }
  };

  const onPatchTaskStatus = async (task: PwnAgentTask, status: string): Promise<void> => {
    clearStatus();
    try {
      const updated = await patchPwnAgentTask(
        task.id,
        { status: status as PwnAgentTaskStatus },
        participantId || undefined,
      );
      ws.applyTask(updated);
      await ws.refresh();
    } catch (err) {
      fail(errorMessage(err, "Failed to move the task."));
      await ws.refresh();
    }
  };

  const handleClosed = async (closed: HuntRunItem): Promise<void> => {
    notify(`Run ended as ${runStatusLabel(closed.status)}.`);
    await ws.refresh();
    await onRunsChanged();
  };

  const activityHref = `/agents?view=activity&run=${encodeURIComponent(runId)}`;

  const onBandShown = !pwnagent || ws.error === null;
  const drawerPanel = (
    <BottomDrawer
      tasks={ws.tasks}
      selectedTaskId={selectedTaskId}
      onSelectTask={(taskId) => {
        openTask(taskId);
        setDrawerOpen(false);
      }}
      roleNames={roleNames}
      onClose={() => setDrawerOpen(false)}
      activity={
        <ActivityView
          sessionName={sessionName}
          runId={runId}
          run={run}
          hasActiveRuns={!terminal}
          registerWsHandler={registerWsHandler}
          onOpenWorkspace={() => setDrawerOpen(false)}
        />
      }
    />
  );

  return (
    <div class="relative flex min-h-0 flex-1 flex-col overflow-hidden">
      {onBandShown && (
        <RunBand
          run={run}
          runStatus={effectiveStatus}
          tasks={ws.tasks}
          turns={ws.turns}
          loading={ws.loading}
          terminal={terminal}
          pwnagent={pwnagent}
          totalRequests={totalRequests}
          pendingApprovals={pendingApprovals}
          canDecideApprovals={caps.canDecideApprovals}
          decidingId={decidingId}
          decisionReasons={decisionReasons}
          onReasonChange={(approvalId, value) =>
            setDecisionReasons((prev) => ({ ...prev, [approvalId]: value }))
          }
          onDecide={(approval, decision) => void onDecide(approval, decision)}
          onOpenWaitingTask={(taskId) => openTask(taskId)}
        />
      )}

      {caps.notice !== null && (
        <div
          role="note"
          class="mx-3 mt-2 flex flex-none flex-wrap items-center gap-2 rounded-lg border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-neutral-100"
        >
          <span class="font-medium">{caps.notice}</span>
          <a
            href={activityHref}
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
                onOpenActivity();
              }
            }}
          >
            Open Activity
          </a>
        </div>
      )}

      {ws.error !== null && (
        <div
          id="agents-run-error"
          role="alert"
          class="mx-3 mt-2 flex flex-none flex-wrap items-center gap-2 rounded-lg border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
        >
          <span class="min-w-0 flex-1 break-words">{ws.error}</span>
          <button type="button" class={BTN} onClick={() => void ws.retry()}>
            Retry
          </button>
        </div>
      )}

      {ws.chatError !== null && (
        <div
          id="agents-chat-error"
          role="alert"
          class="mx-3 mt-2 flex flex-none flex-wrap items-center gap-2 rounded-lg border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
        >
          <span class="min-w-0 flex-1 break-words">{ws.chatError}</span>
          <button type="button" class={BTN} onClick={() => void ws.retryChat()}>
            Retry
          </button>
        </div>
      )}

      {!pwnagent ? (
        <>
          <div class="min-h-0 flex-1 overflow-y-auto p-3">
            <section class="rounded-lg border border-neutral-800 bg-neutral-900 p-3">
              <h2 class="text-sm font-medium text-neutral-50">{title}</h2>
              <p class="mt-0.5 text-xs text-neutral-400">
                {runStatusLabel(effectiveStatus)} · started {formatDateTimeShort(run.started_at)}
                {run.ended_at && ` · ended ${formatDateTimeShort(run.ended_at)}`}
              </p>
              <p class="mt-2 text-xs text-neutral-400">
                {caps.terminal
                  ? "This run is closed: no further writes are accepted."
                  : "Monitoring only: the agent client that owns this run drives it, and its conversation and board are not shown here."}
              </p>
              <button type="button" class={`${BTN} mt-2`} onClick={() => setDrawerOpen(true)}>
                Open Activity
              </button>
            </section>
          </div>
          {drawerOpen && drawerPanel}
        </>
      ) : ws.loading && ws.state === null && ws.error === null ? (
        <p class="p-4 text-sm text-neutral-400">Loading run…</p>
      ) : (
        <>
          <OrchestratorStrip
            turns={ws.turns}
            runStatus={effectiveStatus}
            approvesPending={pendingApprovals.length}
            terminal={terminal}
            onOpenDetail={openTurns}
          />

          <div class="relative flex min-h-0 flex-1 flex-col overflow-hidden lg:flex-row">
            <div class="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
              <div class="flex flex-none items-center gap-2 border-b border-neutral-800 px-3 py-1.5">
                <div
                  role="group"
                  aria-label="Workspace layout"
                  class="flex flex-none overflow-hidden rounded-md border border-neutral-700"
                >
                  {LAYOUTS.map((option) => {
                    const active = layout === option.id;
                    return (
                      <button
                        key={option.id}
                        id={`agents-layout-${option.id}`}
                        type="button"
                        aria-pressed={active ? "true" : "false"}
                        onClick={() => onLayoutChange(option.id)}
                        class={active ? SEG_ON : SEG_OFF}
                      >
                        {option.label}
                      </button>
                    );
                  })}
                </div>
                <span class="min-w-0 flex-1 truncate text-[11px] text-muted-500">
                  {layout === "board"
                    ? `Grouped by ${mode === "area" ? "area of work" : "agent"}`
                    : "Areas, specialists and what came from what"}
                </span>
                {layout === "board" ? (
                  <div class="flex flex-none items-center gap-2">
                    <div
                      role="tablist"
                      aria-label="Group tasks by"
                      class="flex overflow-hidden rounded-md border border-neutral-700"
                    >
                      {(["area", "agent"] as const).map((option) => {
                        const active = mode === option;
                        return (
                          <button
                            key={option}
                            id={`agents-board-mode-${option}`}
                            type="button"
                            role="tab"
                            aria-selected={active ? "true" : "false"}
                            tabIndex={active ? 0 : -1}
                            onClick={() => setMode(option)}
                            onKeyDown={(event) => {
                              if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
                              event.preventDefault();
                              const other = option === "area" ? "agent" : "area";
                              setMode(other);
                              document.getElementById(`agents-board-mode-${other}`)?.focus();
                            }}
                            class={active ? SEG_ON : SEG_OFF}
                          >
                            {option === "area" ? "Area" : "Agent"}
                          </button>
                        );
                      })}
                    </div>
                    {caps.canAddTask && (
                      <button type="button" class={BTN} onClick={() => setTaskOpen(true)}>
                        Add task
                      </button>
                    )}
                  </div>
                ) : (
                  <span class="flex-none text-[11px] text-muted-500">
                    {ws.tasks.length} {ws.tasks.length === 1 ? "task" : "tasks"}
                  </span>
                )}
              </div>
              {layout === "board" ? (
                <TaskBoard
                  tasks={ws.tasks}
                  mode={mode}
                  selectedTaskId={selectedTaskId}
                  onSelectTask={openTask}
                  live={!terminal}
                  roleNames={roleNames}
                  loading={ws.loading && ws.state === null}
                />
              ) : (
                <TaskGraph
                  tasks={ws.tasks}
                  selectedTaskId={selectedTaskId}
                  onSelectTask={openTask}
                  revealSelection={revealSelection}
                  roleNames={roleNames}
                  loading={ws.loading && ws.state === null}
                  runId={run.id}
                />
              )}
            </div>

            <aside
              aria-label={selectedTask || peopleOpen ? "Task detail and turns" : "Conversation"}
              class={`flex min-h-0 min-w-0 flex-none flex-col border-t border-neutral-800 bg-neutral-950 lg:border-l lg:border-t-0 lg:transition-[width] lg:duration-150 motion-reduce:transition-none ${
                chatCollapsed ? "lg:w-9" : "lg:w-[22rem] xl:w-[26rem]"
              }`}
            >
              {chatCollapsed ? (
                <div class="flex flex-none flex-col items-center gap-2 py-2">
                  <button
                    type="button"
                    class={`${BTN} px-1.5`}
                    aria-label="Open conversation"
                    aria-expanded="false"
                    onClick={() => setChatCollapsed(false)}
                  >
                    ‹
                  </button>
                  <span
                    class="text-[11px] font-medium text-neutral-400 [writing-mode:vertical-rl]"
                  >
                    Conversation
                  </span>
                </div>
              ) : (
                <>
                  <div class="flex flex-none items-center gap-2 border-b border-neutral-800 bg-neutral-900 px-3 py-1.5">
                    <h2 class="min-w-0 flex-1 truncate text-xs font-semibold text-neutral-50">
                      {selectedTask
                        ? "Task detail"
                        : peopleOpen
                          ? "Participants & turns"
                          : "Conversation"}
                    </h2>
                    {selectedTask && (
                      <button
                        type="button"
                        class={BTN}
                        onClick={() => setSelectedTaskId(null)}
                      >
                        ← Back to chat
                      </button>
                    )}
                    {!selectedTask && peopleOpen && (
                      <button type="button" class={BTN} onClick={() => setPeopleOpen(false)}>
                        Close
                      </button>
                    )}
                    <button
                      type="button"
                      class={BTN}
                      aria-label="Collapse conversation"
                      aria-expanded="true"
                      onClick={() => setChatCollapsed(true)}
                    >
                      ›
                    </button>
                  </div>
                  {/* The chat stays mounted (hidden) while a task detail or the
                      turns list is on screen: draft and scroll survive. */}
                  <div
                    class={`flex min-h-0 flex-1 flex-col overflow-hidden ${
                      selectedTask || peopleOpen ? "hidden" : ""
                    }`}
                  >
                    <ChatPanel
                      messages={ws.messages}
                      composer={chatComposerState(run.origin, effectiveStatus)}
                      posting={postingChat}
                      onSend={onPostChat}
                      onNewRun={onNewRun}
                      participants={ws.state?.participants ?? []}
                      participantId={participantId}
                      onParticipantChange={setParticipantId}
                      canAddParticipant={caps.canAddParticipant}
                      onAddParticipant={onAddParticipant}
                      addingParticipant={addingParticipant}
                    />
                  </div>
                  {selectedTask && (
                    <TaskDetail
                      task={selectedTask}
                      canEditBoard={caps.canEditBoard}
                      areaLabel={areaOf(selectedTask.role).label}
                      specialist={specialistName(selectedTask.role, roleNames)}
                      onPatchStatus={(task, status) => void onPatchTaskStatus(task, status)}
                      moveOptions={TASK_MOVE_OPTIONS}
                      layout={layout}
                      onShowIn={(next) => {
                        onLayoutChange(next);
                        setRevealSelection((n) => n + 1);
                      }}
                    />
                  )}
                  {!selectedTask && peopleOpen && (
                    <ParticipantsTurns
                      turns={ws.turns}
                      participants={ws.state?.participants ?? []}
                      canAddParticipant={caps.canAddParticipant}
                      addingParticipant={addingParticipant}
                      onAddParticipant={onAddParticipant}
                      newParticipantName={newParticipantName}
                      onNewParticipantName={setNewParticipantName}
                    />
                  )}
                </>
              )}
            </aside>

            {/* The drawer overlays the central zone (board or graph + chat +
                detail) and never pushes or hides them: it is absolute inside
                this wrapper, which ends where the findings strip begins. */}
            {drawerOpen && drawerPanel}
          </div>

          <FindingsStrip
            candidates={candidates}
            loading={candidatesLoading}
            error={candidatesError}
            tasks={ws.tasks}
            closed={terminal}
          />

          <div class="flex flex-none items-center gap-3 border-t border-neutral-800 bg-neutral-900 px-3 py-1">
            <span class="min-w-0 flex-1 truncate text-[11px] text-muted-500">
              {footerCounts(counts)}
            </span>
            <button
              type="button"
              class={BTN}
              aria-expanded={drawerOpen ? "true" : "false"}
              aria-controls="agents-bottom-drawer"
              onClick={() => setDrawerOpen((open) => !open)}
            >
              {drawerOpen ? "Hide tasks & activity" : "Tasks & activity"}
            </button>
            {caps.canRunTurn && (
              <button type="button" class={BTN} onClick={() => setTurnOpen(true)}>
                Run a turn
              </button>
            )}
            {caps.canStop && (
              <button type="button" class={BTN} disabled={stopping} onClick={() => void onStop()}>
                {stopping ? "Stopping…" : "Stop"}
              </button>
            )}
            {caps.canEndRun && (
              <button type="button" class={BTN_DANGER} onClick={() => setEndOpen(true)}>
                End run
              </button>
            )}
            {caps.terminal && (
              <span class="flex-none text-[11px] text-neutral-400">Run ended — read-only.</span>
            )}
          </div>
        </>
      )}

      <AddTaskDialog
        open={taskOpen}
        onClose={() => setTaskOpen(false)}
        roleKeys={roleKeys}
        submit={submitTask}
      />
      <TurnDialog open={turnOpen} onClose={() => setTurnOpen(false)} submit={submitTurn} />
      <EndRunDialog
        open={endOpen}
        runId={runId}
        runTitleText={title}
        onClose={() => setEndOpen(false)}
        onClosed={handleClosed}
      />
      <p class="sr-only" aria-live="polite">
        {selectedTask ? `Selected task ${selectedTask.title}` : ""}
      </p>
    </div>
  );
}
