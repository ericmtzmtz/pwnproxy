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
  pausePwnAgentRun,
  postPwnAgentChat,
  redispatchPwnAgentTask,
  resumePwnAgentRun,
} from "@/api/pwnagent/calls";
import type { PwnAgentRunItem, PwnAgentTask, PwnAgentTaskStatus } from "@/api/pwnagent/types";
import { formatDateTimeShort } from "@/utils/formatTimestamp";
import { ActivityView } from "./ActivityView";
import { AddTaskDialog, type AddTaskInput } from "./AddTaskDialog";
import { AskModal } from "./AskModal";
import { AskNotice } from "./AskNotice";
import { BottomDrawer } from "./BottomDrawer";
import { ChatPanel } from "./ChatPanel";
import { EndRunDialog } from "./EndRunDialog";
import { FindingsStrip } from "./FindingsStrip";
import { OrchestratorLine } from "./OrchestratorStrip";
import { ParticipantsTurns, TaskDetail } from "./RightPanel";
import { RunInsights } from "./RunInsights";
import { RunLimitsDialog } from "./RunLimitsDialog";
import { changeLimitsVisibility, dialogCloseFocusTarget } from "./runChangeModel";
import { StatusRegions } from "./StatusRegions";
import { RunControls } from "./RunControls";
import { runControlError, runControlView } from "./runControl";
import { runStateView, type RunStateView } from "./runState";
import { useElementBox } from "./useObstacleEndPadding";
import { TaskBoard, type BoardGroupMode } from "./TaskBoard";
import { TaskGraph } from "./TaskGraph";
import { TurnDialog } from "./TurnDialog";
import {
  approvalAskId,
  approvalDecidable,
  approvalWaitsForYou,
  askDeparture,
  askId,
  buildAsks,
  departureLatchAfter,
  questionAskId,
  resolveQuestionLink,
  selectionIndex,
  type QuestionAsk,
  type ShownAsks,
} from "./asks";
import {
  chatComposerState,
  effectiveRunStatus,
  errorMessage,
  isTerminalRunStatus,
  normalizeRunOrigin,
  participantCapLabel,
  runStatusLabel,
  runTitle,
  taskStatusLabel,
  workspaceCapabilities,
  workspaceNotice,
} from "./agentsState";
import { BTN, BTN_DANGER, SEG_OFF, SEG_ON } from "./agentsUi";
import {
  TASK_MOVE_OPTIONS,
  areaOf,
  specialistName,
  type RoleNameMap,
} from "./boardModel";
import { discardPatchBody } from "./taskReviewModel";
import {
  REDISPATCH_DONE_NOTICE,
  createRedispatchGuard,
  redispatchErrorMessage,
} from "./redispatchState";
import { useTaskDetail } from "./useTaskDetail";
import { useWorkspaceRun, type RegisterWsHandler } from "./useWorkspaceRun";

/** Board (task by task) or Graph (who takes part, what came from what). */
export type WorkspaceLayout = "board" | "graph";

/**
 * Whether the conversation was collapsed: remembered across visits (per
 * browser, not per run — the person wants the room, not one run's room).
 * Storage can throw (private mode, quota): collapse works either way.
 */
const CHAT_COLLAPSED_KEY = "agents-chat-collapsed";

export function readChatCollapsed(): boolean {
  try {
    return window.localStorage.getItem(CHAT_COLLAPSED_KEY) === "1";
  } catch {
    return false;
  }
}

export function writeChatCollapsed(collapsed: boolean): void {
  try {
    if (collapsed) window.localStorage.setItem(CHAT_COLLAPSED_KEY, "1");
    else window.localStorage.removeItem(CHAT_COLLAPSED_KEY);
  } catch {
    // Storage unavailable: the toggle still works for this visit.
  }
}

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
    eventType === "approval_handed_over" ||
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
  notify: (message: string) => void;
  fail: (message: string) => void;
  clearStatus: () => void;
  /** Which central layout is on screen, owned by the page (URL `?layout=`). */
  layout: WorkspaceLayout;
  onLayoutChange: (layout: WorkspaceLayout) => void;
  /** Open the page's New run dialog (the chat's ending note offers it). */
  onNewRun: () => void;
  /**
   * Go to another run of the session: the "Open that run" button a refused
   * resume offers (in the error box, and next to the blocking resume note).
   */
  onOpenRun: (runId: string) => void;
  /**
   * The run the page's runs list knows to hold the active slot (its one
   * `activeBlockingRun`), or null when none is known: with a blocked resume
   * (the server's `resume_blocked_reason`) it adds «Open that run» beside the
   * note. Never asked for here, and never a run on screen.
   */
  blockingRunId: string | null;
  /**
   * The compact run state (word, tone, detail, metrics) for the page header:
   * the workspace owns tasks, turns and approvals, so it derives it here and
   * sends it up (null when there is no run state to show yet).
   */
  onRunState: (state: RunStateView | null) => void;
  /** A request from the page's state dialog to open a task (new seq each time). */
  openTaskRequest?: { taskId: string; seq: number } | null;
  /** The page's notice and error, shown in the board's own stack while the workspace is on screen. */
  notice: string | null;
  error: string | null;
  onDismissNotice: () => void;
  onDismissError: () => void;
  /**
   * The failed-run notice key already closed by the person (owned by the page
   * so going to Activity and back does not bring a closed failure back) and
   * the setter to remember a new one.
   */
  failureClosedKey: string | null;
  onDismissFailure: (key: string | null) => void;
  /** The runs-list read failure the page paints in this workspace's stack (same row as the page's error). */
  runsError: string | null;
  onRetryRuns: () => void;
}

/**
 * Interactive run view, laid out around the task board: the state chip in the page header
 * says what is going on now (headline derived from the active tasks, or from
 * the orchestrator's turn when there is none), the ORDER of the middle is a
 * Board (task by task, grouped by area of work or by agent) or a Graph (who
 * takes part in each area of work, and what came from what), the conversation
 * (collapsible) or the selected task detail sits on the right, and the
 * findings strip and a hidden drawer (full task list + Activity) close the
 * page.
 *
 * Both layouts share the orchestrator line, the chat, the findings
 * strip, the drawer and ONE selection: `openTask` is the single function every
 * path (board card, graph node, drawer row, the notice's wait button and the
 * orchestrator's Detail) goes through, so a click never lands on a closed or
 * unrelated panel.
 *
 * PwnAgent runs get everything; external and unknown-origin runs only get
 * their approvals (approvals stay decidable while the run is
 * live), which is also where their Activity view opens.
 */
export function WorkspaceView({
  sessionName,
  runId,
  run,
  registerWsHandler,
  connected,
  onRunsChanged,
  notify,
  fail,
  clearStatus,
  layout,
  onLayoutChange,
  onNewRun,
  onOpenRun,
  blockingRunId,
  onRunState,
  openTaskRequest = null,
  notice,
  error,
  onDismissNotice,
  onDismissError,
  failureClosedKey,
  onDismissFailure,
  runsError,
  onRetryRuns,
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
  // The server's autonomy object, from the most recent answer about this run:
  // the state last read or the pause/resume answer applied to it (the page's
  // run row carries no autonomy). `null` means no pause controls at all
  // (older server, external run): nothing is derived from the tasks here.
  const autonomy = ws.state?.run.autonomy ?? null;
  const control = runControlView(autonomy);

  // Selection and layout: owned here so the board, the graph, the drawer and
  // the notice all share one selection and one open/close rule.
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [mode, setMode] = useState<BoardGroupMode>("area");
  const [revealSelection, setRevealSelection] = useState(0);
  const [chatCollapsed, setChatCollapsedState] = useState<boolean>(readChatCollapsed);
  const setChatCollapsed = useCallback((collapsed: boolean): void => {
    setChatCollapsedState(collapsed);
    writeChatCollapsed(collapsed);
  }, []);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [peopleOpen, setPeopleOpen] = useState(false);
  const [candidates, setCandidates] = useState<HuntCandidateItem[]>([]);
  const [candidatesLoading, setCandidatesLoading] = useState(false);
  const [candidatesError, setCandidatesError] = useState<string | null>(null);
  // Requests sent in this run, from the run's budget (declared by agents, not
  // measured by the proxy); null until known -> the chip reads "No data".
  const [totalRequests, setTotalRequests] = useState<number | null>(null);

  const [participantId, setParticipantId] = useState("");
  const [newParticipantName, setNewParticipantName] = useState("");
  const [addingParticipant, setAddingParticipant] = useState(false);

  const [postingChat, setPostingChat] = useState(false);
  // The run the server named when a resume was refused (`other_run_active`):
  // the error box offers to open it, and ONLY for the sentence that raised
  // it: a later error that replaced the box's text drops the button with it
  // (the box is the page's `error` prop, painted by `StatusRegions`). Cleared
  // by the next pause/continue and when the workspace unmounts.
  const [blockedByRun, setBlockedByRun] = useState<{ runId: string; text: string } | null>(null);
  // The workspace is alive: `AgentsPage` mounts this view with a key per run,
  // so switching runs UNMOUNTS it. A pause/resume answer that lands after that
  // must not notify, fail, open a run or refresh anything of the run on
  // screen (the hooks' own late-answer checks compare values of one closure
  // and cannot see the unmount).
  const aliveRef = useRef(true);
  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
    };
  }, []);
  // The run on screen, read AFTER an await (a closure's `runId` is the value
  // it started with, so comparing two of them never detects a switch).
  const runIdRef = useRef(runId);
  runIdRef.current = runId;

  const [decidingId, setDecidingId] = useState<number | null>(null);
  // Sync guard: a second click on Approve/Reject (double click, or the same
  // handler firing twice before React re-renders the disabled button) is
  // rejected here, not only by the `disabled` attribute.
  const decidingRef = useRef<Set<number>>(new Set());
  const answeringRef = useRef(false);
  const [decisionReasons, setDecisionReasons] = useState<Record<number, string>>({});
  // The floating notice's own state: WHICH ask it shows (by identity, not by
  // position — the list can change while the person is looking at it), the
  // last position it was at (fallback when the ask is gone), whether it is a
  // pill, whether the modal is open (ONLY a click opens it) and what went
  // wrong deciding (kept until the next try; the reason typed survives).
  const [selectedAskId, setSelectedAskId] = useState<string | null>(null);
  const [askIndex, setAskIndex] = useState(0);
  const [noticeMinimized, setNoticeMinimized] = useState(false);
  const [askModalOpen, setAskModalOpen] = useState(false);
  const [askActionError, setAskActionError] = useState<string | null>(null);
  // Question answer drafts, keyed by task id: kept across navigation and
  // modal close, cleared only when the answer is sent successfully.
  const [answerDrafts, setAnswerDrafts] = useState<Record<string, string>>({});
  // What the notice/modal were showing on the LAST render (ids of every ask,
  // whether the modal was open and on which ask): the one rule for an ask
  // that disappears (`askDeparture`) reads it to tell «decided elsewhere»
  // from one that was simply never on screen, or decided here.
  const shownAsksRef = useRef<ShownAsks | null>(null);
  // Selection the last departure fixed: the «decided/answered elsewhere» note
  // is latched to it (see `departureLatchAfter`).
  const noteSelectionAfterRef = useRef<string | null>(null);
  const [decidedElsewhere, setDecidedElsewhere] = useState<{
    approvalId: number;
    approval: HuntApprovalItem | null;
  } | null>(null);
  // A question the person was looking at that was answered elsewhere (its
  // task left `awaiting_human`, or a reply landed): the modal keeps the
  // question's text and says so, offering no text field.
  const [questionElsewhere, setQuestionElsewhere] = useState<{
    taskId: string;
    title: string;
    question: string;
  } | null>(null);
  // While the modal switches from one approval to another its decision
  // buttons are briefly disabled, so the second click of a double click can
  // never land on the next approval (`decidingId` alone only covers the
  // approval that is being decided). Set during RENDER (the new ask is
  // already disabled on its first paint) and cleared 700 ms after.
  const [switching, setSwitching] = useState(false);
  const lastSwitchedIdRef = useRef<string>("");
  const switchTimerRef = useRef<number | null>(null);

  const [roleKeys, setRoleKeys] = useState<string[]>([]);
  const [roleNames, setRoleNames] = useState<RoleNameMap>({});
  const [taskOpen, setTaskOpen] = useState(false);
  const [turnOpen, setTurnOpen] = useState(false);
  const [endOpen, setEndOpen] = useState(false);
  const [limitsOpen, setLimitsOpen] = useState(false);
  // The button follows the server's `autonomy`; the dialog stays MOUNTED while
  // it is open: a run that reaches a limit goes `pausing` while the person
  // types, and unmounting then would throw the draft away.
  const limitsView = changeLimitsVisibility(autonomy, limitsOpen);

  // Pending approvals THIS page waits for: the one shared rule
  // `approvalWaitsForYou` (decidable, or a person's decision this token
  // cannot make, shown read-only). An orchestrator's request is not this
  // page's «Waiting for you»: no count, no notice, no ask (`buildAsks` agrees,
  // and so does the Activity banner).
  const pendingApprovals = useMemo(
    () => ws.approvals.filter((approval) => approvalWaitsForYou(approval)),
    [ws.approvals],
  );
  // Everything the run waits on the person for: approvals first, then
  // questions. Approvals only when this page may decide them (a read-only or
  // external run keeps its current rules); questions only when the run can
  // take messages at all (chat composer state "compose": ours and live).
  const canAnswerQuestions = chatComposerState(run.origin, effectiveStatus).kind === "compose";
  const askMessages = useMemo(
    () =>
      ws.messages.map((m) => ({
        id: m.id,
        kind: m.kind,
        task_id: m.task_id,
        in_reply_to: m.in_reply_to,
        body: m.body,
        payload: m.payload as Record<string, unknown> | null,
      })),
    [ws.messages],
  );
  const asks = useMemo(
    () => buildAsks(ws.approvals, ws.tasks, caps.canDecideApprovals, canAnswerQuestions, askMessages),
    [ws.approvals, ws.tasks, caps.canDecideApprovals, canAnswerQuestions, askMessages],
  );
  const askCount = asks.all.length;
  // Selection is by IDENTITY: the ask on display is the one with
  // `selectedAskId`, wherever it moved in the list; arrivals or departures
  // elsewhere never change what the notice/modal show. Only when the
  // selected one is gone does the fallback slot (clamped) decide.
  const safeAskIndex = selectionIndex(asks, selectedAskId, askIndex);
  const selectedAsk = safeAskIndex >= 0 ? asks.all[safeAskIndex] : null;
  const shownAskId = selectedAsk !== null ? askId(selectedAsk) : "";
  const onIndexChange = useCallback(
    (next: number): void => {
      const ask = asks.all[next];
      if (ask === undefined) return;
      setSelectedAskId(askId(ask));
      setAskIndex(next);
      // Moving to another ask by hand drops a note about a departed one
      // (a "decided elsewhere" view belongs to the ask it was raised for).
      setDecidedElsewhere(null);
      setQuestionElsewhere(null);
    },
    [asks],
  );
  // Keep the selected id in sync when the person has not chosen one yet
  // (first render) so the first ask on screen is identified and stays put
  // when others arrive before it.
  useEffect(() => {
    if (selectedAskId === null && selectedAsk !== null) {
      setSelectedAskId(askId(selectedAsk));
    }
  }, [selectedAskId, selectedAsk]);
  // Switching to another approval (or question) disables its decision buttons
  // for 700 ms: a fast second click aimed at the old button can never land on
  // the new one. The flag is set DURING RENDER (the very first paint of the
  // new ask is already disabled — no window after paint) and cleared 700 ms
  // later by a timer.
  if (shownAskId !== "" && shownAskId !== lastSwitchedIdRef.current) {
    lastSwitchedIdRef.current = shownAskId;
    if (!switching) setSwitching(true);
  }
  useEffect(() => {
    if (!switching) return undefined;
    if (switchTimerRef.current !== null) window.clearTimeout(switchTimerRef.current);
    switchTimerRef.current = window.setTimeout(() => {
      switchTimerRef.current = null;
      setSwitching(false);
    }, 700);
    return () => {
      if (switchTimerRef.current !== null) {
        window.clearTimeout(switchTimerRef.current);
        switchTimerRef.current = null;
      }
    };
  }, [switching, shownAskId]);
  const title = runTitle(run, formatDateTimeShort);
  const selectedTask = useMemo(
    () => ws.tasks.find((task) => task.id === selectedTaskId) ?? null,
    [ws.tasks, selectedTaskId],
  );
  // Whole task of the opened one when the board row is a 300-character
  // preview (`summary_truncated`, contract v1): the preview paints at once
  // and the detail replaces it. A complete row asks nothing.
  const taskDetail = useTaskDetail({
    sessionName,
    runId,
    taskId: selectedTaskId,
    task: selectedTask,
    onWholeTask: ws.applyTaskDetail,
  });
  // Compact run state for the page header (word + tone + detail + metrics):
  // derived here because this view owns tasks, turns, approvals and the
  // request count; sent up once per change of the DATA. No clock here: the
  // time readouts are computed in the leaf that prints them (RunStateChip and
  // its dialog, RunStateMetrics), so a second passing never re-renders this
  // view, the board, the graph or the chat.
  const runState = useMemo(
    () =>
      runStateView({
        run,
        runStatus: effectiveStatus,
        tasks: ws.tasks,
        turns: ws.turns,
        loading: ws.loading,
        terminal,
        pwnagent,
        totalRequests,
        pendingApprovals,
        waitingForPerson: askCount,
        originNote: workspaceNotice(run.origin),
        formatDate: formatDateTimeShort,
        autonomy,
      }),
    [
      run,
      autonomy,
      effectiveStatus,
      ws.tasks,
      ws.turns,
      ws.loading,
      terminal,
      pwnagent,
      totalRequests,
      pendingApprovals,
      askCount,
    ],
  );
  useEffect(() => {
    onRunState(runState);
  }, [runState, onRunState]);

  // The "Open that run" hint is part of the error row a refused resume paints:
  // it is shown only while the row carries THAT sentence (see `noticesStack`),
  // and is dropped once the error is gone or another one replaced it (the
  // page's `error` prop is the box's text: `clearStatus` and a new `fail` both
  // change it).
  useEffect(() => {
    if (blockedByRun === null) return;
    if (error !== blockedByRun.text) setBlockedByRun(null);
  }, [error, blockedByRun]);

  /**
   * ONE selection/open rule used by every path: picking a task (board card,
   * graph node, drawer row, notice button) selects it, closes the turns view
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

  // The page's state dialog asked to open a task (the one waiting for the
  // person when no notice offers it): same ONE selection rule as any click.
  const lastOpenSeqRef = useRef(0);
  useEffect(() => {
    if (openTaskRequest === null || openTaskRequest.seq === lastOpenSeqRef.current) return;
    lastOpenSeqRef.current = openTaskRequest.seq;
    openTask(openTaskRequest.taskId);
  }, [openTaskRequest, openTask]);

  // A pending approval that ARRIVES is announced by the floating notice only
  // (its own title and count, one place on screen). If the notice is a pill
  // the count updates and the pill does NOT reopen: the person may be typing
  // in the chat and the notice never takes focus.
  //
  // Height of the bottom bars (findings strip + footer): the floating notice
  // and its pill are raised above them by measuring, never by a fixed number,
  // so they never cover the results strip nor the board's last card.
  const bottomBarRef = useRef<HTMLDivElement | null>(null);
  const bottomBarObserver = useRef<ResizeObserver | null>(null);
  const [bottomBarHeight, setBottomBarHeight] = useState(0);
  // Callback ref (not an effect): the bar is not in the DOM while the run is
  // loading, so a one-shot effect would measure nothing. Attaching the node
  // measures it then and keeps measuring on resize.
  const attachBottomBar = useCallback((node: HTMLDivElement | null): void => {
    bottomBarRef.current = node;
    if (bottomBarObserver.current !== null) {
      bottomBarObserver.current.disconnect();
      bottomBarObserver.current = null;
    }
    if (node === null) return;
    const measure = (): void =>
      setBottomBarHeight(Math.round(node.getBoundingClientRect().height));
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(node);
    bottomBarObserver.current = observer;
  }, []);
  const noticeBottomPx = bottomBarHeight + 8;
  // Focus after the «Change limits» dialog closes: only when focus was left on
  // nothing or on the body (the opener is gone, it went `pausing`, and
  // `useModalDialog` could not give it back). Focus anywhere else is never
  // moved. Runs once per close, never on mount (the dialog starts closed).
  // `bottomBarRef` is the foot bar of THIS view (findings strip + actions):
  // the fallback focus when the button that opened the dialog is gone.
  const wasLimitsOpenRef = useRef(false);
  useEffect(() => {
    const wasOpen = wasLimitsOpenRef.current;
    wasLimitsOpenRef.current = limitsOpen;
    if (!wasOpen || limitsOpen) return;
    const target = dialogCloseFocusTarget(document.activeElement, bottomBarRef.current);
    if (target !== null) target.focus();
  }, [limitsOpen]);
  // The approval notice's own element: the board and the graph measure its
  // REAL box to know where a column's content must keep a padding so the last
  // card can be scrolled above it (never a fixed number, never shrinking the
  // columns), and the toast stack reads its height to sit above it when the
  // board is too narrow for both.
  const [askNoticeEl, setAskNoticeEl] = useState<HTMLElement | null>(null);
  const [askBox, setAskBox] = useState<{ width: number; height: number }>({ width: 0, height: 0 });
  const onAskBox = useCallback((box: { width: number; height: number } | null): void => {
    setAskBox((prev) => {
      const next = box ?? { width: 0, height: 0 };
      return prev.width === next.width && prev.height === next.height ? prev : next;
    });
  }, []);
  const [overlayWidth, setOverlayWidth] = useState(0);
  const [toastWidth, setToastWidth] = useState(0);
  // The toast stack floats bottom-right of the board column (left of the
  // conversation, open or collapsed, above the bottom row). When the column
  // is too narrow to hold the stack beside the approval notice, the stack is
  // lifted above the notice instead of covering it.
  const toastLift =
    askBox.height > 0 &&
    toastWidth > 0 &&
    overlayWidth > 0 &&
    overlayWidth - 12 - toastWidth < 12 + askBox.width;
  const toastBottom = toastLift ? askBox.height + 16 : 8;

  // Every approval and question-task the page has SEEN, by id: an ask that
  // leaves the pending list has to keep its data for the «decided/answered
  // elsewhere» view. A list ref would not do: by the time the departure is
  // noticed, the list already holds the new data (the departed one is gone).
  const knownApprovalsRef = useRef<Map<number, HuntApprovalItem>>(new Map());
  useEffect(() => {
    for (const approval of ws.approvals) knownApprovalsRef.current.set(approval.id, approval);
  }, [ws.approvals]);
  // The approval the modal was last showing as an ask: if the server flips it
  // to `can_decide: false` while still pending, it leaves `asks` and the
  // modal keeps its fresh row read-only instead of claiming nothing waits.
  const modalApprovalIdRef = useRef<number | null>(null);
  if (askModalOpen && selectedAsk !== null && selectedAsk.kind === "approval") {
    modalApprovalIdRef.current = selectedAsk.approval.id;
  } else if (!askModalOpen) {
    modalApprovalIdRef.current = null;
  }
  const pendingReadOnly = useMemo(() => {
    const id = modalApprovalIdRef.current;
    if (!askModalOpen || id === null) return null;
    const row = ws.approvals.find((approval) => approval.id === id) ?? null;
    if (row === null) return null;
    return row.status === "pending" && !approvalDecidable(row) ? row : null;
  }, [askModalOpen, ws.approvals]);
  const knownQuestionsRef = useRef<Map<string, QuestionAsk>>(new Map());
  useEffect(() => {
    for (const question of asks.questions) knownQuestionsRef.current.set(question.taskId, question);
  }, [asks.questions]);
  // An ask that WAS on screen in the modal and has left the list without a
  // decision from here was decided elsewhere: the modal keeps the LAST DATA
  // it was showing (no Approve/Reject, only Close/Next). The snapshot of what
  // was shown is updated on EVERY render (modal open or not), so an ask that
  // left while the modal was closed is never mistaken for one that was being
  // looked at (`askDeparture` is the one rule, for approvals and questions).
  // The selection is fixed up the same way: it never names an ask that no
  // longer exists, so opening the modal later shows the ask the notice shows.
  useEffect(() => {
    if (ws.loading) return;
    const currentIds = asks.all.map(askId);
    const decidedHere =
      decidingId !== null
        ? approvalAskId(decidingId)
        : postingChat || answeringRef.current
          ? shownAskId !== "" && shownAskId.startsWith("q:")
            ? shownAskId
            : null
          : null;
    const res = askDeparture({
      previous: shownAsksRef.current,
      currentIds,
      selectedId: selectedAskId,
      shownId: shownAskId,
      modalOpen: askModalOpen,
      decidedHere,
    });
    shownAsksRef.current = res.next;
    if (res.selection !== selectedAskId) setSelectedAskId(res.selection);
    if (res.gone === null || res.gone.reason !== "elsewhere") return;
    const id = res.gone.id;
    // The note is latched to the selection the departure just fixed (the
    // next ask on display): it lives while the selection stays there and is
    // dropped by a person's own move (Next/Previous, reopen/close, decide,
    // answer) — never by the derived ask shown, which is the same rule in
    // `departureLatchAfter`.
    noteSelectionAfterRef.current = res.selection;
    if (id.startsWith("a:")) {
      const approvalId = Number(id.slice(2));
      const last = knownApprovalsRef.current.get(approvalId) ?? null;
      setDecidedElsewhere({ approvalId, approval: last });
      return;
    }
    if (id.startsWith("q:")) {
      const taskId = id.slice(2);
      const gone = knownQuestionsRef.current.get(taskId);
      if (gone === undefined) return;
      setQuestionElsewhere({
        taskId: gone.taskId,
        title: gone.task.title ?? "",
        question: gone.question,
      });
    }
  }, [
    asks,
    askModalOpen,
    shownAskId,
    selectedAskId,
    decidingId,
    postingChat,
    ws.loading,
  ]);
  // A «decided/answered elsewhere» note is latched to the selection the
  // departure left (`departureLatchAfter`): it survives the fix-up of the
  // selection, and a person's own move to another ask drops it.
  useEffect(() => {
    const latch = departureLatchAfter(
      decidedElsewhere !== null ? { note: decidedElsewhere, selectionAfter: noteSelectionAfterRef.current } : null,
      selectedAskId,
    );
    if (decidedElsewhere !== null && latch === null) setDecidedElsewhere(null);
    const qlatch = departureLatchAfter(
      questionElsewhere !== null ? { note: questionElsewhere, selectionAfter: noteSelectionAfterRef.current } : null,
      selectedAskId,
    );
    if (questionElsewhere !== null && qlatch === null) setQuestionElsewhere(null);
  }, [decidedElsewhere, questionElsewhere, selectedAskId]);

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

  // Chain candidates and request budget of this run (Findings strip + state chip).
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

  /**
   * Pause / Continue of this run. The server decides both: its `autonomy`
   * object is the only source of the buttons. The answer's `run` replaces the
   * one on screen at once (never waiting for a read that may have started
   * before the action), and the notice says the pause in the server's own
   * words (`state_label` when it names one, else the pause's `text`).
   *
   * A pause is reversible and keeps every task, so it asks for no dialog. A
   * failure shows the server's sentence in the workspace's error place; when
   * a resume is refused because another run holds the active slot
   * (`other_run_active`), that same place offers "Open that run".
   *
   * A late answer that lands after this workspace UNMOUNTED (the person
   * switched runs: the page mounts a new view per run) is dropped: it never
   * notifies, fails, refreshes or opens a run of the run on screen now.
   * `onRunsChanged` still runs: the runs list of the session really changed.
   * Both handlers catch their own failure (`fail`), so they never reject.
   *
   * Order: on a good answer the run is applied, notified and refreshed AT
   * ONCE (a slow runs list never leaves the button on «Pausing…»); the list
   * is told afterwards, without awaiting it and with its own rejection
   * swallowed, so a failing list is never reported as a failure of the pause.
   */
  const onPause = async (targetRunId: string): Promise<void> => {
    clearStatus();
    setBlockedByRun(null);
    try {
      const answer = await pausePwnAgentRun(targetRunId);
      if (aliveRef.current && answer.run.id === runIdRef.current) {
        ws.applyRun(answer.run);
        const shown = runControlView(answer.run.autonomy);
        notify(shown.label || shown.pauseText || "Run paused.");
        void ws.refresh();
      }
    } catch (err) {
      if (!aliveRef.current) return;
      const shown = runControlError(err);
      if (shown.otherRunId !== null) setBlockedByRun({ runId: shown.otherRunId, text: shown.text });
      fail(shown.text);
      return;
    }
    // The session's list of runs changed either way; it is told without
    // being awaited, so a slow or failing list never holds the button or
    // turns into a failure of the pause itself. Its own rejection is swallowed
    // here (the page reports its list failure itself).
    void Promise.resolve(onRunsChanged()).catch(() => {});
  };

  const onResume = async (targetRunId: string): Promise<void> => {
    clearStatus();
    setBlockedByRun(null);
    try {
      const answer = await resumePwnAgentRun(targetRunId);
      if (aliveRef.current && answer.run.id === runIdRef.current) {
        ws.applyRun(answer.run);
        notify(runControlView(answer.run.autonomy).label || "Run resumed.");
        void ws.refresh();
      }
    } catch (err) {
      if (!aliveRef.current) return;
      const shown = runControlError(err);
      if (shown.otherRunId !== null) setBlockedByRun({ runId: shown.otherRunId, text: shown.text });
      fail(shown.text);
      return;
    }
    void Promise.resolve(onRunsChanged()).catch(() => {});
  };

  /**
   * A saved limit change answered `{run}`: the same run applied, notified and
   * refreshed as a pause/resume, without ever waiting on the runs list. A
   * late answer of another run (switch, unmount) is dropped the same way.
   */
  const onLimitsSaved = (saved: PwnAgentRunItem, resumed: boolean): void => {
    if (!aliveRef.current || saved.id !== runIdRef.current) return;
    ws.applyRun(saved);
    notify(resumed ? "Limits saved. Run continued." : "Limits saved.");
    void ws.refresh();
    void Promise.resolve(onRunsChanged()).catch(() => {});
  };

  const onDecide = async (
    approval: HuntApprovalItem,
    decision: "approved" | "rejected",
  ): Promise<void> => {
    // Synchronous guard: while ANY decision is in flight every other decision
    // is rejected — also one for a different approval (double click, or a
    // click that lands before React re-rendered the disabled button) — not
    // only by the `disabled` attribute.
    if (decidingRef.current.size > 0) return;
    decidingRef.current.add(approval.id);
    setDecidingId(approval.id);
    clearStatus();
    setAskActionError(null);
    // A decision from here moves on from any note about a departed ask.
    setDecidedElsewhere(null);
    setQuestionElsewhere(null);
    try {
      const reason = decisionReasons[approval.id]?.trim() || undefined;
      await decideHuntApproval(approval.id, decision, reason);
      notify(decision === "approved" ? "Approval granted." : "Approval rejected.");
      await ws.refresh();
      await onRunsChanged();
    } catch (err) {
      const message = errorMessage(err, "Failed to decide the approval.");
      // Shown ONCE, in the notice and the modal (never repeated in the page's
      // StatusRegions); the reason typed stays put.
      setAskActionError(message);
    } finally {
      decidingRef.current.delete(approval.id);
      setDecidingId(null);
    }
  };

  // Answer a task waiting on the person: the SAME call the chat uses for a
  // reply (`post/page` chat with `in_reply_to`), only when the question
  // message can be told with certainty (see `resolveQuestionLink`). A second
  // answer while one is in flight (or before the button disables) is refused
  // by the sync ref.
  const onAnswer = async (
    taskId: string,
    text: string,
    replyToId: number | null,
  ): Promise<string | null> => {
    if (answeringRef.current || postingChat) return "Sending…";
    answeringRef.current = true;
    setPostingChat(true);
    clearStatus();
    setAskActionError(null);
    // An answer from here moves on from any note about a departed ask.
    setQuestionElsewhere(null);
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
      // Sent: the draft for this task is cleared (only on success).
      setAnswerDrafts((prev) => {
        if (!(taskId in prev)) return prev;
        const next = { ...prev };
        delete next[taskId];
        return next;
      });
      notify("Answer sent.");
      void ws.refresh();
      return null;
    } catch (err) {
      const message = errorMessage(err, "Failed to post the answer.");
      // Shown ONCE, in the modal (never repeated in the page's StatusRegions).
      setAskActionError(message);
      return message;
    } finally {
      answeringRef.current = false;
      setPostingChat(false);
    }
  };

  const chatMessages = useMemo(
    () =>
      ws.messages.map((m) => ({
        id: m.id,
        kind: m.kind,
        task_id: m.task_id,
        in_reply_to: m.in_reply_to,
        body: m.body,
        payload: m.payload as Record<string, unknown> | null,
      })),
    [ws.messages],
  );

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

  /**
   * Discard one task with an optional reason (contract section 3: `reason`
   * 1..500 chars, only with `status: "discarded"`, optional for a person).
   * A blank reason sends no `reason` key at all. Returns the server's detail
   * (or the fallback) instead of a toast so the dialog shows it beside the
   * kept draft; the board re-read still runs so the screen stays truthful.
   */
  const onDiscardTask = async (task: PwnAgentTask, reason: string): Promise<string | null> => {
    clearStatus();
    try {
      const updated = await patchPwnAgentTask(
        task.id,
        discardPatchBody(reason),
        participantId || undefined,
      );
      ws.applyTask(updated);
      await ws.refresh();
      return null;
    } catch (err) {
      await ws.refresh();
      return errorMessage(err, "Failed to discard the task.");
    }
  };

  // Relaunch of a blocked task (`POST /board/{id}/redispatch`, `docs/api.md`
  // "Relaunch a blocked task"): the same board row, now `proposed` with its
  // saved progress kept. `redispatchRef` is the synchronous guard: a double
  // click (two calls before the re-render) sends one request, not two. A reply
  // is applied only if it still belongs to the task and the run on screen —
  // a late answer of another task, another run, or an unmounted view is
  // dropped without touching the board or the notice stack.
  const redispatchRef = useRef(createRedispatchGuard());
  const [redispatching, setRedispatching] = useState<string | null>(null);
  // A switched run (or an unmounted view) closes any attempt still on the
  // wire: its late answer can no longer apply anywhere.
  useEffect(() => {
    redispatchRef.current.reset();
    setRedispatching(null);
  }, [runId]);
  useEffect(
    () => () => {
      redispatchRef.current.reset();
    },
    [],
  );
  const onRedispatchTask = async (task: PwnAgentTask): Promise<void> => {
    const guard = redispatchRef.current;
    const attempt = { taskId: task.id, runId: runIdRef.current };
    if (!guard.begin(attempt.taskId, attempt.runId)) return;
    clearStatus();
    setRedispatching(task.id);
    // A reply is the one this screen waits for only while the view is alive
    // AND the attempt is still the current one (same task, same run, not
    // closed or superseded): a late answer of another task or of a switched
    // run is dropped silently (no board write, no notice, no re-read).
    const stillMine = (): boolean =>
      aliveRef.current && guard.accepts(attempt, attempt.taskId, attempt.runId);
    try {
      const updated = await redispatchPwnAgentTask(task.id);
      if (!stillMine()) return;
      ws.applyTask(updated);
      notify(REDISPATCH_DONE_NOTICE);
      void ws.refresh();
    } catch (err) {
      if (!stillMine()) return;
      fail(redispatchErrorMessage(err, "Failed to relaunch the task."));
      void ws.refresh();
    } finally {
      guard.end(attempt.taskId, attempt.runId);
      if (aliveRef.current) {
        setRedispatching((pending) => (pending === task.id ? null : pending));
      }
    }
  };

  const handleClosed = async (closed: HuntRunItem): Promise<void> => {
    notify(`Run ended as ${runStatusLabel(closed.status)}.`);
    await ws.refresh();
    await onRunsChanged();
  };

  // The failed-run notice (the run's literal failure) lives in the ONE stack
  // at the bottom-right of the board, on top of the status regions. Closing
  // it is remembered by failure key in the PAGE (not here: this view unmounts
  // on a view switch, and a closed failure must never come back on Activity
  // and back). It is remembered per key, so another failure of another run
  // (or another text) still opens.
  const failure =
    runState.failure !== null && runState.failure.key !== failureClosedKey ? runState.failure : null;
  // The runs-list read failure (the page's error while some runs are already
  // on screen) floats in this same stack with its Retry instead of a band in
  // the flow: the board starts at the top, always.
  const noticesStack = (
    <StatusRegions
      notice={notice}
      error={error}
      onDismissNotice={onDismissNotice}
      onDismissError={onDismissError}
      bottom={toastBottom}
      onWidth={setToastWidth}
      noticeMs={undefined}
      errorAction={
        blockedByRun !== null && error === blockedByRun.text ? (
          <button
            type="button"
            data-open-run-notice="true"
            class="flex-none rounded border border-danger-700 px-1.5 py-0.5 text-[11px] font-medium text-danger-300 hover:bg-danger-900/30 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
            onClick={() => {
              const target = blockedByRun.runId;
              setBlockedByRun(null);
              clearStatus();
              onOpenRun(target);
            }}
          >
            Open that run
          </button>
        ) : undefined
      }
    >
      {runsError !== null && (
        <div
          role="alert"
          data-runs-error-notice="true"
          title={runsError}
          class="pointer-events-auto flex max-w-full items-start gap-2 rounded-lg border border-danger-800 bg-neutral-900 px-3 py-1.5 text-xs text-danger-300 shadow-lg"
        >
          <span class="line-clamp-3 min-w-0 break-words [overflow-wrap:anywhere]">{runsError}</span>
          <button
            type="button"
            onClick={onRetryRuns}
            class="flex-none rounded border border-danger-700 px-1.5 py-0.5 text-[11px] font-medium text-danger-300 hover:bg-danger-900/30 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
          >
            Retry
          </button>
        </div>
      )}
      {failure !== null && (
        <p
          role="alert"
          data-run-failed-notice="true"
          title={failure.text}
          class="pointer-events-auto flex max-w-full items-start gap-2 rounded-lg border border-danger-800 bg-neutral-900 px-3 py-1.5 text-xs text-danger-300 shadow-lg"
        >
          <span class="line-clamp-3 min-w-0 break-words [overflow-wrap:anywhere]">{failure.text}</span>
          <button
            type="button"
            aria-label="Close failure notice"
            onClick={() => onDismissFailure(failure.key)}
            class="flex-none rounded border border-danger-700 px-1.5 py-0.5 text-[11px] font-medium text-danger-300 hover:bg-danger-900/30 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
          >
            Close
          </button>
        </p>
      )}
    </StatusRegions>
  );
  const overlayRef = useElementBox<HTMLDivElement>((box) => {
    setOverlayWidth(box === null ? 0 : box.width);
  });

  const drawerPanel = (
    <BottomDrawer
      tasks={ws.tasks}
      paused={control.paused}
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
      coverage={<RunInsights runId={runId} roleNames={roleNames} />}
    />
  );

  return (
    <div class="relative flex min-h-0 flex-1 flex-col overflow-hidden">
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
        // A run this page does not drive: its status lives in the header chip
        // (and its dialog), its origin sentence where the chat box would be.
        // Nothing here is editable; Activity is one click away.
        <>
          <div class="relative flex min-h-0 flex-1 flex-col overflow-hidden">
            <div class="flex min-h-0 flex-1 items-center justify-center overflow-y-auto p-6">
              <div class="max-w-md rounded-lg border border-dashed border-neutral-800 bg-neutral-900 px-5 py-6 text-center">
                <p class="text-sm font-medium text-neutral-100">{caps.notice}</p>
                <p class="mt-1 text-xs text-neutral-400">
                  {caps.terminal
                    ? "This run is closed: no further writes are accepted."
                    : "Monitoring only: the agent client that owns this run drives it, and its conversation and board are not shown here."}
                </p>
                <button type="button" class={`${BTN} mt-4`} onClick={() => setDrawerOpen(true)}>
                  Open Activity
                </button>
              </div>
            </div>
            {/* The one stack of notices and errors: bottom-right of the area, above the bottom row. */}
            <div ref={overlayRef} class="pointer-events-none absolute inset-0">
              {noticesStack}
            </div>
            {drawerOpen && drawerPanel}
          </div>
        </>
      ) : ws.loading && ws.state === null && ws.error === null ? (
        <p class="p-4 text-sm text-neutral-400">Loading run…</p>
      ) : (
        <>
          <div class="relative flex min-h-0 flex-1 flex-col overflow-hidden lg:flex-row">
            <div class="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
              {/* Relative anchor for the notice/error stack: bottom-right of
                  the board column — left of the conversation (open or
                  collapsed), above the bottom row, never over the approval
                  notice (the stack lifts above it when they would overlap). */}
              <div class="relative flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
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
                {/* The orchestrator's state lives in the board's own toolbar
                    (one truncated line) instead of a strip of its own: the
                    detail (participants & turns) opens from «Detail». */}
                <OrchestratorLine
                  turns={ws.turns}
                  runStatus={effectiveStatus}
                  approvesPending={pendingApprovals.length}
                  terminal={terminal}
                  onOpenDetail={openTurns}
                  hideError={runState.failure !== null}
                />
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
                  paused={control.paused}
                  mode={mode}
                  selectedTaskId={selectedTaskId}
                  onSelectTask={openTask}
                  live={!terminal}
                  roleNames={roleNames}
                  loading={ws.loading && ws.state === null}
                  obstacle={askNoticeEl}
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
                  obstacle={askNoticeEl}
                />
              )}
              {/* The one stack of notices and errors (the failed-run notice +
                  the page's notice/error), absolute inside the board column:
                  it never covers the conversation nor the bottom row. */}
              <div ref={overlayRef} class="pointer-events-none absolute inset-0">
                {noticesStack}
              </div>
              </div>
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
                  <div
                    data-detail-header="true"
                    class="flex flex-none items-center gap-2 border-b border-neutral-800 bg-neutral-900 px-3 py-1.5"
                  >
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
                      tasks={ws.tasks}
                      runStatus={effectiveStatus}
                      paused={control.paused}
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
                      paused={control.paused}
                      canEditBoard={caps.canEditBoard}
                      areaLabel={areaOf(selectedTask.role).label}
                      specialist={specialistName(selectedTask.role, roleNames)}
                      onPatchStatus={(task, status) => void onPatchTaskStatus(task, status)}
                      onDiscard={onDiscardTask}
                      onRedispatch={onRedispatchTask}
                      redispatching={redispatching === selectedTask.id}
                      roleNames={roleNames}
                      participants={ws.state?.participants ?? []}
                      onOpenTask={openTask}
                      moveOptions={TASK_MOVE_OPTIONS}
                      layout={layout}
                      onShowIn={(next) => {
                        onLayoutChange(next);
                        setRevealSelection((n) => n + 1);
                      }}
                      detailLoad={taskDetail.state}
                      onRetryDetail={taskDetail.retry}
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
                      sessionName={sessionName}
                      runId={runId}
                      registerWsHandler={registerWsHandler}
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

          {/* One row at the foot: findings + tasks done + actions. The notice
              measures this bar's height so it floats above it, never over the
              results or the buttons. */}
          <div
            ref={attachBottomBar}
            data-foot-actions="true"
            class="flex flex-none flex-col"
          >
            <FindingsStrip
              candidates={candidates}
              loading={candidatesLoading}
              error={candidatesError}
              tasks={ws.tasks}
              closed={terminal}
            >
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
              <RunControls
                view={control}
                runId={runId}
                blockedRunId={
                  control.resumeNote !== null && blockingRunId !== null && blockingRunId !== runId
                    ? blockingRunId
                    : null
                }
                onOpenRun={onOpenRun}
                onPause={onPause}
                onResume={onResume}
              />
              {limitsView.showButton && (
                <button
                  type="button"
                  class={BTN}
                  data-change-limits="true"
                  aria-haspopup="dialog"
                  aria-expanded={limitsOpen ? "true" : "false"}
                  onClick={() => setLimitsOpen(true)}
                >
                  Change limits
                </button>
              )}
              {caps.canEndRun && (
                <button type="button" class={BTN_DANGER} onClick={() => setEndOpen(true)}>
                  End run
                </button>
              )}
            </FindingsStrip>
          </div>
        </>
      )}

      {/* The floating notice and its modal: fixed size, never in the flow,
          never focused, only a click opens the modal. Hidden while the
          AddTask/Turn/End dialogs are open so they never stack on a dialog. */}
      {!taskOpen && !turnOpen && !endOpen && !limitsOpen && (
        <AskNotice
          asks={asks}
          index={safeAskIndex}
          onIndexChange={onIndexChange}
          minimized={noticeMinimized}
          onMinimize={() => setNoticeMinimized(true)}
          onRestore={() => setNoticeMinimized(false)}
          onOpenDetails={() => {
            // Opening the modal always shows the ask the notice is showing:
            // a "decided elsewhere" note from an earlier look never sticks.
            setDecidedElsewhere(null);
            setQuestionElsewhere(null);
            setAskModalOpen(true);
            setAskActionError(null);
          }}
          decidingId={decidingId}
          switching={switching}
          onDecide={(approval, decision) => void onDecide(approval, decision)}
          onOpenTask={(taskId) => {
            setNoticeMinimized(true);
            openTask(taskId);
          }}
          actionError={askActionError}
          questionLink={(taskId) => resolveQuestionLink(taskId, chatMessages)}
          bottomPx={noticeBottomPx}
          nodeRef={setAskNoticeEl}
          onBox={onAskBox}
        />
      )}
      <AskModal
        open={askModalOpen}
        onClose={() => {
          setAskModalOpen(false);
          setAskActionError(null);
          setDecidedElsewhere(null);
          setQuestionElsewhere(null);
        }}
        asks={asks}
        index={safeAskIndex}
        onIndexChange={(next) => {
          setDecidedElsewhere(null);
          setQuestionElsewhere(null);
          onIndexChange(next);
        }}
        decidingId={decidingId}
        decisionReasons={decisionReasons}
        onReasonChange={(approvalId, value) =>
          setDecisionReasons((prev) => ({ ...prev, [approvalId]: value }))
        }
        onDecide={(approval, decision) => void onDecide(approval, decision)}
        decidedElsewhere={decidedElsewhere}
        onDismissDecidedElsewhere={() => {
          setDecidedElsewhere(null);
          setQuestionElsewhere(null);
        }}
        questionElsewhere={questionElsewhere}
        pendingReadOnly={pendingReadOnly}
        onOpenTask={(taskId) => openTask(taskId)}
        onAnswer={onAnswer}
        messages={chatMessages}
        answerDrafts={answerDrafts}
        onAnswerDraft={(taskId, value) =>
          setAnswerDrafts((prev) => ({ ...prev, [taskId]: value }))
        }
        actionError={askActionError}
        busy={decidingId !== null || postingChat || switching}
      />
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
      {limitsView.mountDialog && ws.state !== null && (
        <RunLimitsDialog
          open={limitsOpen}
          onClose={() => setLimitsOpen(false)}
          run={ws.state.run}
          isCurrentRun={() => aliveRef.current}
          onSaved={onLimitsSaved}
          onOpenRun={onOpenRun}
        />
      )}
      <p class="sr-only" aria-live="polite">
        {selectedTask ? `Selected task ${selectedTask.title}` : ""}
      </p>
    </div>
  );
}
