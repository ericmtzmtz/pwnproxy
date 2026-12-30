/** @jsxImportSource preact */
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { wsUrl } from "@/api/client";
import { useWebSocket } from "@/hooks/useWebSocket";
import { listSessions } from "@/api/session/calls";
import { decideHuntApproval, listHuntApprovals } from "@/api/hunt/calls";
import type { HuntApprovalItem, HuntEndpoint } from "@/api/hunt/types";
import { listAgents } from "@/api/agents/calls";
import {
  createPwnAgentParticipant,
  createPwnAgentTask,
  enqueuePwnAgentTurn,
  getPwnAgentState,
  kickPwnAgent,
  listPwnAgentBoard,
  listPwnAgentChat,
  listPwnAgentTurns,
  patchPwnAgentTask,
  postPwnAgentChat,
} from "@/api/pwnagent/calls";
import type {
  PwnAgentMessage,
  PwnAgentState,
  PwnAgentTask,
  PwnAgentTaskStatus,
  PwnAgentTurn,
} from "@/api/pwnagent/types";
import { formatTimestamp } from "@/utils/formatTimestamp";
import {
  BOARD_STATUS_ORDER,
  formatPwnAgentMessageText,
  formatPwnAgentRunCost,
  groupPwnAgentTasksByStatus,
  hasPwnAgentMessageGap,
  isTerminalPwnAgentRunStatus,
  mergePwnAgentMessages,
  mergePwnAgentTasks,
  mergePwnAgentTurns,
  pwnAgentMessageLinks,
} from "./pwnagentState";

const CHAT_PAGE_SIZE = 200;
const RELAY_MS = 30_000;

/** Live topics on the shared `hunt:<session>` room (D14). */
const PWNAGENT_TOPICS = new Set([
  "pwnagent.message",
  "pwnagent.board",
  "pwnagent.turn",
  "pwnagent.presence",
]);

const NO_ACTIVE_RUN_TEXT = "No active pwnagent run";

function endpointText(endpoint: HuntEndpoint): string {
  return `${endpoint.method} ${endpoint.host}${endpoint.route_template}`;
}

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

/**
 * Interactive pwnagent view of the active run (7.1): chat by cursor,
 * board by status, run state, approvals with decide buttons, cards
 * with links, participants and summed turn cost. Live notices arrive
 * on the same `hunt:<session>` room hunt uses, filtered to the four
 * pwnagent topics; a 30 s relay re-reads by cursor while a run is
 * active, covering a lost notice. Everything paints as JSX text.
 */
export function PwnAgentPage() {
  const [sessionName, setSessionName] = useState<string | null>(null);
  const [sessionResolved, setSessionResolved] = useState(false);

  useEffect(() => {
    listSessions()
      .then((sessions) => {
        const active = sessions.find((session) => session.active);
        setSessionName(active?.name ?? null);
      })
      .catch(() => setSessionName(null))
      .finally(() => setSessionResolved(true));
  }, []);

  if (!sessionResolved) {
    return <p class="text-sm text-neutral-400">Loading pwnagent…</p>;
  }
  if (sessionName === null) {
    return (
      <p class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-6 text-sm text-neutral-400">
        No active session. PwnAgent runs inside a session — pick or create one
        from the sidebar first.
      </p>
    );
  }
  return <PwnAgentLive sessionName={sessionName} />;
}

function PwnAgentLive({ sessionName }: { sessionName: string }) {
  const [runState, setRunState] = useState<PwnAgentState | null>(null);
  const [messages, setMessages] = useState<PwnAgentMessage[]>([]);
  const [tasks, setTasks] = useState<PwnAgentTask[]>([]);
  const [turns, setTurns] = useState<PwnAgentTurn[]>([]);
  const [approvals, setApprovals] = useState<HuntApprovalItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [kickGoal, setKickGoal] = useState("");
  const [kickTitle, setKickTitle] = useState("");
  const [kicking, setKicking] = useState(false);

  const [chatText, setChatText] = useState("");
  const [replyToId, setReplyToId] = useState<number | null>(null);
  const [postingChat, setPostingChat] = useState(false);

  const [taskTitle, setTaskTitle] = useState("");
  const [taskRole, setTaskRole] = useState("");
  const [taskHost, setTaskHost] = useState("");
  const [taskQuestion, setTaskQuestion] = useState("");
  const [taskBudget, setTaskBudget] = useState("");
  const [taskPriority, setTaskPriority] = useState("50");
  const [creatingTask, setCreatingTask] = useState(false);
  const [roleKeys, setRoleKeys] = useState<string[]>([]);

  const [participantId, setParticipantId] = useState("");
  const [newParticipantName, setNewParticipantName] = useState("");
  const [addingParticipant, setAddingParticipant] = useState(false);

  const [turnReason, setTurnReason] = useState("");
  const [enqueueingTurn, setEnqueueingTurn] = useState(false);

  const [decidingId, setDecidingId] = useState<number | null>(null);
  const [decisionReasons, setDecisionReasons] = useState<Record<number, string>>({});

  const runIdRef = useRef<string | null>(null);
  const cursorRef = useRef(0);
  const hasActiveRunRef = useRef(false);
  const catchUpInFlightRef = useRef(false);
  const chatScrollRef = useRef<HTMLDivElement>(null);

  const run = runState?.run ?? null;
  const boardColumns = groupPwnAgentTasksByStatus(tasks);
  const pendingApprovals = approvals.filter((approval) => approval.status === "pending");

  useEffect(() => {
    if (chatScrollRef.current) {
      chatScrollRef.current.scrollTop = chatScrollRef.current.scrollHeight;
    }
  }, [messages.length]);

  /** Catch-up by cursor: page the chat from the highest id seen. */
  const catchUpChat = useCallback(async (): Promise<void> => {
    const runId = runIdRef.current;
    if (!runId || catchUpInFlightRef.current) return;
    catchUpInFlightRef.current = true;
    try {
      for (;;) {
        const page = await listPwnAgentChat({
          afterId: cursorRef.current,
          limit: CHAT_PAGE_SIZE,
          runId,
        });
        if (page.data.length > 0) {
          setMessages((prev) => mergePwnAgentMessages(prev, page.data));
          cursorRef.current = page.data[page.data.length - 1].id;
        }
        if (page.data.length < CHAT_PAGE_SIZE) break;
      }
    } catch {
      // Keep what is on screen; the 30 s relay retries while a run
      // is active, and the next live notice re-reads as well.
    } finally {
      catchUpInFlightRef.current = false;
    }
  }, []);

  /** Reload state + board + turns + approvals for the current run. */
  const refreshAll = useCallback(async (): Promise<void> => {
    const runId = runIdRef.current;
    if (!runId) return;
    const [stateRes, boardRes, turnsRes, approvalsRes] = await Promise.all([
      getPwnAgentState(runId).catch(() => null),
      listPwnAgentBoard({ runId }).catch(() => null),
      listPwnAgentTurns(runId).catch(() => null),
      listHuntApprovals(runId).catch(() => null),
    ]);
    if (runIdRef.current !== runId) return; // a new run took over mid-flight
    if (stateRes) {
      setRunState(stateRes);
      hasActiveRunRef.current = !isTerminalPwnAgentRunStatus(stateRes.run.status);
    }
    if (boardRes) setTasks(boardRes.data);
    if (turnsRes) setTurns(turnsRes.data);
    if (approvalsRes) setApprovals(approvalsRes.approvals);
    else if (stateRes) setApprovals(stateRes.pending_approvals);
  }, []);

  const loadInitial = useCallback(async (): Promise<void> => {
    try {
      const state = await getPwnAgentState();
      runIdRef.current = state.run.id;
      setRunState(state);
      hasActiveRunRef.current = !isTerminalPwnAgentRunStatus(state.run.status);
      setError(null);
    } catch (err) {
      const text = errorText(err, "Failed to load pwnagent state.");
      if (!text.includes(NO_ACTIVE_RUN_TEXT)) setError(text);
      return;
    }
    await catchUpChat();
    await refreshAll();
  }, [catchUpChat, refreshAll]);

  // Mount: load the active run (or leave the kick form), then catch up
  // the chat from cursor 0. Role keys (for the task form hints) are
  // best-effort decoration over the global catalog.
  useEffect(() => {
    void (async () => {
      try {
        await loadInitial();
      } finally {
        setLoading(false);
      }
    })();
    listAgents()
      .then((res) => setRoleKeys(res.data.map((agent) => agent.key)))
      .catch(() => {});
  }, [loadInitial]);

  // D5-style relay: re-read by cursor every 30 s, only while the run
  // is non-terminal (covers a lost last notice).
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (!hasActiveRunRef.current) return;
      void catchUpChat();
      void refreshAll();
    }, RELAY_MS);
    return () => window.clearInterval(timer);
  }, [catchUpChat, refreshAll]);

  // Live notices ride the shared room `hunt:<session>`; filter by the
  // pwnagent topics, then by this page's session and run.
  const { connected } = useWebSocket({
    url: wsUrl(`/ws/rooms/hunt:${encodeURIComponent(sessionName)}`),
    onMessage: (msg) => {
      if (!PWNAGENT_TOPICS.has(msg.type)) return;
      const msgSession = typeof msg.session_id === "string" ? msg.session_id : null;
      if (msgSession !== null && msgSession !== "" && msgSession !== sessionName) return;
      const raw = msg.data;
      if (!raw || typeof raw !== "object") return;
      const data = raw as Record<string, unknown>;
      const dataSession = typeof data.session_id === "string" ? data.session_id : null;
      if (dataSession !== null && dataSession !== "" && dataSession !== sessionName) return;
      const dataRunId = typeof data.run_id === "string" ? data.run_id : null;
      if (dataRunId !== null && runIdRef.current !== null && dataRunId !== runIdRef.current) {
        return;
      }

      if (msg.type === "pwnagent.message") {
        const message = data as unknown as PwnAgentMessage;
        if (typeof message.id !== "number") return;
        if (message.id <= cursorRef.current) return; // already seen
        if (hasPwnAgentMessageGap(cursorRef.current, message.id)) {
          void catchUpChat();
        } else {
          cursorRef.current = message.id;
          setMessages((prev) => mergePwnAgentMessages(prev, [message]));
        }
      } else if (msg.type === "pwnagent.board") {
        const task = data as unknown as PwnAgentTask;
        if (typeof task.id !== "string") return;
        setTasks((prev) => mergePwnAgentTasks(prev, [task]));
        void refreshAll();
      } else if (msg.type === "pwnagent.turn") {
        const turn = data as unknown as PwnAgentTurn;
        if (typeof turn.id !== "number") return;
        setTurns((prev) => mergePwnAgentTurns(prev, [turn]));
      } else if (msg.type === "pwnagent.presence") {
        void refreshAll();
      }
    },
  });

  const onKick = async (ev: Event): Promise<void> => {
    ev.preventDefault();
    setKicking(true);
    setError(null);
    setNotice(null);
    try {
      const res = await kickPwnAgent({
        ...(kickTitle.trim() ? { title: kickTitle.trim() } : {}),
        ...(kickGoal.trim() ? { goal: kickGoal.trim() } : {}),
      });
      runIdRef.current = res.run.id;
      cursorRef.current = 0;
      setMessages([]);
      setKickGoal("");
      setKickTitle("");
      await loadInitial();
      setNotice(`Run ${res.run.id} started.`);
    } catch (err) {
      setError(errorText(err, "Failed to start a run."));
    } finally {
      setKicking(false);
    }
  };

  const onPostChat = async (ev: Event): Promise<void> => {
    ev.preventDefault();
    const text = chatText.trim();
    if (!text || !run) return;
    setPostingChat(true);
    setError(null);
    try {
      const res = await postPwnAgentChat(
        {
          text,
          run_id: run.id,
          ...(replyToId !== null ? { in_reply_to: replyToId } : {}),
        },
        participantId || undefined,
      );
      setMessages((prev) => mergePwnAgentMessages(prev, [res.message]));
      if (res.message.id > cursorRef.current) cursorRef.current = res.message.id;
      setTurns((prev) => mergePwnAgentTurns(prev, [res.turn]));
      setChatText("");
      setReplyToId(null);
    } catch (err) {
      setError(errorText(err, "Failed to post the message."));
    } finally {
      setPostingChat(false);
    }
  };

  const onCreateTask = async (ev: Event): Promise<void> => {
    ev.preventDefault();
    if (!run || !taskTitle.trim() || !taskRole.trim()) return;
    setCreatingTask(true);
    setError(null);
    try {
      const budget = Number(taskBudget);
      const created = await createPwnAgentTask(
        {
          title: taskTitle.trim(),
          role: taskRole.trim(),
          run_id: run.id,
          ...(taskHost.trim() ? { host: taskHost.trim() } : {}),
          ...(taskQuestion.trim() ? { question: taskQuestion.trim() } : {}),
          ...(taskBudget !== "" && Number.isFinite(budget) ? { budget } : {}),
          priority: Number(taskPriority) || 50,
        },
        participantId || undefined,
      );
      setTasks((prev) => mergePwnAgentTasks(prev, [created]));
      setTaskTitle("");
      setTaskHost("");
      setTaskQuestion("");
      void refreshAll();
    } catch (err) {
      setError(errorText(err, "Failed to create the task."));
    } finally {
      setCreatingTask(false);
    }
  };

  const onPatchTaskStatus = async (task: PwnAgentTask, status: PwnAgentTaskStatus) => {
    setError(null);
    try {
      const updated = await patchPwnAgentTask(
        task.id,
        { status },
        participantId || undefined,
      );
      setTasks((prev) => mergePwnAgentTasks(prev, [updated]));
      void refreshAll();
    } catch (err) {
      setError(errorText(err, "Failed to move the task."));
      void refreshAll();
    }
  };

  const onEnqueueTurn = async (): Promise<void> => {
    if (!run) return;
    setEnqueueingTurn(true);
    setError(null);
    setNotice(null);
    try {
      const res = await enqueuePwnAgentTurn(
        {
          run_id: run.id,
          ...(turnReason.trim() ? { reason: turnReason.trim() } : {}),
        },
        participantId || undefined,
      );
      setTurns((prev) => mergePwnAgentTurns(prev, [res.turn]));
      setTurnReason("");
      setNotice(`Turn #${res.turn.id} queued (${res.turn.state}).`);
    } catch (err) {
      // A braked or terminal run answers here (409): it stays visible
      // on purpose — the brake is answered in chat, not bypassed.
      setError(errorText(err, "Failed to enqueue a turn."));
    } finally {
      setEnqueueingTurn(false);
    }
  };

  const onDecide = async (approval: HuntApprovalItem, decision: "approved" | "rejected") => {
    setDecidingId(approval.id);
    setError(null);
    setNotice(null);
    try {
      const reason = decisionReasons[approval.id]?.trim() || undefined;
      await decideHuntApproval(approval.id, decision, reason);
      setNotice(`Approval #${approval.id} ${decision}.`);
      await refreshAll();
    } catch (err) {
      setError(errorText(err, "Failed to decide the approval."));
    } finally {
      setDecidingId(null);
    }
  };

  const onAddParticipant = async (ev: Event): Promise<void> => {
    ev.preventDefault();
    const name = newParticipantName.trim();
    if (!name) return;
    setAddingParticipant(true);
    setError(null);
    try {
      const created = await createPwnAgentParticipant(name);
      setNewParticipantName("");
      setParticipantId(created.id);
      setNotice(`Participant ${created.name} joined (${created.cap}).`);
      void refreshAll();
    } catch (err) {
      setError(errorText(err, "Failed to add the participant."));
    } finally {
      setAddingParticipant(false);
    }
  };

  return (
    <div>
      <div class="mb-6 flex items-center justify-between">
        <div>
          <h1 class="text-xl font-bold text-neutral-50">PwnAgent</h1>
          <p class="mt-0.5 text-sm text-neutral-400">
            Engagement chat and board for the active session
          </p>
        </div>
        <span class="flex items-center gap-3 text-xs text-neutral-400">
          <a href="/pwnagent/roles" class="text-primary-300 hover:underline">
            Role editor
          </a>
          <span class="flex items-center gap-1.5">
            <span
              class={`inline-flex h-2 w-2 rounded-full ${connected ? "bg-success-500" : "bg-yellow-500"}`}
            />
            {connected ? "Live" : "Reconnecting…"}
          </span>
        </span>
      </div>

      {error !== null && (
        <p role="alert" class="mb-4 rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3 text-sm text-danger-300">
          {error}
        </p>
      )}
      {notice !== null && (
        <p class="mb-4 rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3 text-sm text-neutral-300">
          {notice}
        </p>
      )}

      {loading ? (
        <p class="text-sm text-neutral-400">Loading pwnagent…</p>
      ) : run === null ? (
        <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-4">
          <h2 class="text-sm font-medium text-neutral-50">No active run</h2>
          <p class="mt-1 text-sm text-neutral-400">
            Kick a run to open its chat and board. Goal and title are optional;
            either one lands as the first chat message.
          </p>
          <form onSubmit={onKick} class="mt-3 space-y-2">
            <label class="block text-xs font-medium text-neutral-300">
              Title
              <input
                type="text"
                value={kickTitle}
                onInput={(e) => setKickTitle(e.currentTarget.value)}
                class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
              />
            </label>
            <label class="block text-xs font-medium text-neutral-300">
              Goal
              <textarea
                rows={4}
                value={kickGoal}
                onInput={(e) => setKickGoal(e.currentTarget.value)}
                class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
              />
            </label>
            <button
              type="submit"
              disabled={kicking}
              class="rounded-md bg-primary-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-primary-500 disabled:opacity-50"
            >
              {kicking ? "Starting…" : "Start run"}
            </button>
          </form>
        </section>
      ) : (
        <div class="space-y-4">
          <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
            <div class="flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <h2 class="text-sm font-medium text-neutral-50">
                Run {run.id} — {run.status}
              </h2>
              <span class="text-xs text-neutral-400">
                started {formatTimestamp(run.started_at)}
                {run.ended_at && ` · ended ${formatTimestamp(run.ended_at)}`}
              </span>
              <span class="text-xs text-neutral-300">
                cost {formatPwnAgentRunCost(turns)}
              </span>
            </div>
            {run.summary && <p class="mt-2 text-sm text-neutral-300">{run.summary}</p>}
            <ul class="mt-2 flex flex-wrap gap-1.5" aria-label="Task counts by status">
              {BOARD_STATUS_ORDER.map((status) => (
                <li
                  key={status}
                  class="rounded bg-neutral-800 px-1.5 py-0.5 text-[11px] text-neutral-300"
                >
                  {status}: {runState?.counts[status] ?? 0}
                </li>
              ))}
            </ul>
            <div class="mt-3 flex flex-wrap items-end gap-2 border-t border-neutral-800 pt-3">
              <label class="text-xs font-medium text-neutral-300">
                Turn reason (optional)
                <input
                  type="text"
                  value={turnReason}
                  onInput={(e) => setTurnReason(e.currentTarget.value)}
                  class="mt-1 block w-56 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                />
              </label>
              <button
                type="button"
                onClick={onEnqueueTurn}
                disabled={enqueueingTurn}
                class="rounded-md bg-primary-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-primary-500 disabled:opacity-50"
              >
                {enqueueingTurn ? "Queuing…" : "Run a turn now"}
              </button>
              {turns.length > 0 && (
                <span class="text-xs text-neutral-400">
                  {turns.length} turns · latest #{turns[turns.length - 1].id}{" "}
                  {turns[turns.length - 1].state}
                </span>
              )}
            </div>
          </section>

          <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
            <h2 class="text-sm font-medium text-neutral-50">Pending approvals</h2>
            {pendingApprovals.length === 0 ? (
              <p class="mt-2 text-sm text-neutral-400">None pending.</p>
            ) : (
              <ul class="mt-2 space-y-2">
                {pendingApprovals.map((approval) => (
                  <li
                    key={approval.id}
                    class="rounded-md border border-neutral-800 px-3 py-2 text-sm text-neutral-200"
                  >
                    <p>
                      <span class="font-medium">{endpointText(approval.action)}</span>
                      {" · "}requested {formatTimestamp(approval.requested_at)}
                    </p>
                    <p class="mt-0.5 text-neutral-300">{approval.action.reason}</p>
                    <div class="mt-2 flex flex-wrap items-center gap-2">
                      <label class="sr-only" for={`approval-reason-${approval.id}`}>
                        Decision reason for approval {approval.id}
                      </label>
                      <input
                        id={`approval-reason-${approval.id}`}
                        type="text"
                        placeholder="Decision reason (optional)"
                        value={decisionReasons[approval.id] ?? ""}
                        onInput={(e) =>
                          setDecisionReasons((prev) => ({
                            ...prev,
                            [approval.id]: e.currentTarget.value,
                          }))
                        }
                        class="w-56 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-xs text-neutral-100 outline-none focus:border-primary-500"
                      />
                      <button
                        type="button"
                        disabled={decidingId === approval.id}
                        onClick={() => void onDecide(approval, "approved")}
                        class="rounded-md bg-primary-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-primary-500 disabled:opacity-50"
                      >
                        Approve
                      </button>
                      <button
                        type="button"
                        disabled={decidingId === approval.id}
                        onClick={() => void onDecide(approval, "rejected")}
                        class="rounded-md border border-danger-700 px-3 py-1.5 text-xs font-medium text-danger-300 hover:bg-danger-900/30 disabled:opacity-50"
                      >
                        Reject
                      </button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <div class="grid gap-4 xl:grid-cols-[minmax(0,5fr)_minmax(0,4fr)]">
            <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
              <h2 class="text-sm font-medium text-neutral-50">Chat</h2>
              <div
                ref={chatScrollRef}
                class="mt-2 max-h-[480px] space-y-2 overflow-y-auto pr-1"
              >
                {messages.length === 0 ? (
                  <p class="text-sm text-neutral-400">No messages in this run yet.</p>
                ) : (
                  messages.map((message) => {
                    const links = pwnAgentMessageLinks(message);
                    return (
                      <article
                        key={message.id}
                        class="rounded-md border border-neutral-800 px-3 py-2"
                      >
                        <p class="text-xs text-neutral-400">
                          <span class="font-medium text-neutral-200">{message.author}</span>
                          {" · "}
                          {message.author_kind} · #{message.id} ·{" "}
                          {formatTimestamp(message.ts)}
                          {message.payload?.brake && (
                            <span class="ml-2 rounded bg-yellow-900/40 px-1.5 py-0.5 text-yellow-300">
                              brake: {message.payload.brake}
                            </span>
                          )}
                        </p>
                        {/* plain JSX text only: message text is data, never markup */}
                        <p class="mt-1 whitespace-pre-wrap break-words text-sm text-neutral-200">
                          {formatPwnAgentMessageText(message)}
                        </p>
                        {message.payload?.next && (
                          <p class="mt-1 text-xs text-neutral-400">
                            next: {message.payload.next}
                          </p>
                        )}
                        <p class="mt-1 flex flex-wrap items-center gap-2 text-xs">
                          {links.map((link) => (
                            <a
                              key={`${link.href}:${link.label}`}
                              href={link.href}
                              class="text-primary-300 hover:underline"
                            >
                              {link.label}
                            </a>
                          ))}
                          <button
                            type="button"
                            onClick={() => setReplyToId(message.id)}
                            class="text-neutral-400 hover:text-neutral-200 hover:underline"
                          >
                            Reply
                          </button>
                        </p>
                      </article>
                    );
                  })
                )}
              </div>
              <form onSubmit={onPostChat} class="mt-3 space-y-2 border-t border-neutral-800 pt-3">
                {replyToId !== null && (
                  <p class="flex items-center gap-2 text-xs text-neutral-400">
                    Replying to #{replyToId}
                    <button
                      type="button"
                      onClick={() => setReplyToId(null)}
                      class="text-neutral-300 hover:underline"
                    >
                      Clear
                    </button>
                  </p>
                )}
                <label class="sr-only" for="pwnagent-chat-text">
                  Chat message
                </label>
                <textarea
                  id="pwnagent-chat-text"
                  rows={3}
                  value={chatText}
                  onInput={(e) => setChatText(e.currentTarget.value)}
                  placeholder="Write to the run…"
                  class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                />
                <button
                  type="submit"
                  disabled={postingChat || chatText.trim().length === 0}
                  class="rounded-md bg-primary-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-primary-500 disabled:opacity-50"
                >
                  {postingChat ? "Sending…" : "Send"}
                </button>
              </form>
            </section>

            <div class="space-y-4">
              <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
                <h2 class="text-sm font-medium text-neutral-50">Board</h2>
                <form onSubmit={onCreateTask} class="mt-2 grid grid-cols-2 gap-2">
                  <label class="col-span-2 text-xs font-medium text-neutral-300">
                    Title
                    <input
                      type="text"
                      required
                      maxLength={300}
                      value={taskTitle}
                      onInput={(e) => setTaskTitle(e.currentTarget.value)}
                      class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                    />
                  </label>
                  <label class="text-xs font-medium text-neutral-300">
                    Role
                    <input
                      type="text"
                      required
                      list="pwnagent-role-keys"
                      value={taskRole}
                      onInput={(e) => setTaskRole(e.currentTarget.value)}
                      class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                    />
                    <datalist id="pwnagent-role-keys">
                      {roleKeys.map((key) => (
                        <option key={key} value={key} />
                      ))}
                    </datalist>
                  </label>
                  <label class="text-xs font-medium text-neutral-300">
                    Host (optional)
                    <input
                      type="text"
                      value={taskHost}
                      onInput={(e) => setTaskHost(e.currentTarget.value)}
                      class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                    />
                  </label>
                  <label class="col-span-2 text-xs font-medium text-neutral-300">
                    Question (optional)
                    <textarea
                      rows={2}
                      value={taskQuestion}
                      onInput={(e) => setTaskQuestion(e.currentTarget.value)}
                      class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                    />
                  </label>
                  <label class="text-xs font-medium text-neutral-300">
                    Budget (optional)
                    <input
                      type="number"
                      min={0}
                      value={taskBudget}
                      onInput={(e) => setTaskBudget(e.currentTarget.value)}
                      class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                    />
                  </label>
                  <label class="text-xs font-medium text-neutral-300">
                    Priority
                    <input
                      type="number"
                      min={0}
                      value={taskPriority}
                      onInput={(e) => setTaskPriority(e.currentTarget.value)}
                      class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                    />
                  </label>
                  <button
                    type="submit"
                    disabled={creatingTask}
                    class="col-span-2 justify-self-start rounded-md bg-primary-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-primary-500 disabled:opacity-50"
                  >
                    {creatingTask ? "Adding…" : "Add task"}
                  </button>
                </form>

                <div class="mt-3 space-y-3 border-t border-neutral-800 pt-3">
                  {boardColumns.map((column) => (
                    <div key={column.status}>
                      <h3 class="text-xs font-medium text-neutral-300">
                        {column.status} ({column.tasks.length})
                      </h3>
                      {column.tasks.length === 0 ? (
                        <p class="mt-1 text-xs text-neutral-500">—</p>
                      ) : (
                        <ul class="mt-1 space-y-1.5">
                          {column.tasks.map((task) => (
                            <li
                              key={task.id}
                              class="rounded-md border border-neutral-800 px-3 py-2 text-sm text-neutral-200"
                            >
                              <p class="font-medium">{task.title}</p>
                              <p class="mt-0.5 text-xs text-neutral-400">
                                {task.role}
                                {task.host && ` · ${task.host}`}
                                {` · priority ${task.priority} · by ${task.created_by}`}
                              </p>
                              {task.question && (
                                <p class="mt-0.5 text-xs text-neutral-300">{task.question}</p>
                              )}
                              {task.summary && (
                                <p class="mt-0.5 text-xs text-neutral-300">{task.summary}</p>
                              )}
                              <label class="mt-1.5 flex items-center gap-2 text-xs text-neutral-400">
                                Move to
                                <select
                                  aria-label={`Move task ${task.title} to a new status`}
                                  value={task.status}
                                  onInput={(e) =>
                                    void onPatchTaskStatus(
                                      task,
                                      e.currentTarget.value as PwnAgentTaskStatus,
                                    )
                                  }
                                  class="rounded-md border border-neutral-700 bg-neutral-800 px-1.5 py-1 text-xs text-neutral-100 outline-none focus:border-primary-500"
                                >
                                  {BOARD_STATUS_ORDER.map((status) => (
                                    <option key={status} value={status}>
                                      {status}
                                    </option>
                                  ))}
                                </select>
                              </label>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  ))}
                </div>
              </section>

              <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
                <h2 class="text-sm font-medium text-neutral-50">Participants</h2>
                {runState && runState.participants.length === 0 ? (
                  <p class="mt-2 text-sm text-neutral-400">No participants yet.</p>
                ) : (
                  <ul class="mt-2 space-y-1 text-sm text-neutral-200">
                    {(runState?.participants ?? []).map((participant) => (
                      <li key={participant.id}>
                        <span class="font-medium">{participant.name}</span>
                        {" · "}
                        {participant.cap}
                        <span class="text-xs text-neutral-400">
                          {" · joined "}
                          {formatTimestamp(participant.joined_at)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                <label class="mt-3 block text-xs font-medium text-neutral-300">
                  Acting as
                  <select
                    value={participantId}
                    onInput={(e) => setParticipantId(e.currentTarget.value)}
                    class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                  >
                    <option value="">human (no participant)</option>
                    {(runState?.participants ?? []).map((participant) => (
                      <option key={participant.id} value={participant.id}>
                        {participant.name} ({participant.cap})
                      </option>
                    ))}
                  </select>
                </label>
                <form onSubmit={onAddParticipant} class="mt-2 flex gap-2">
                  <label class="sr-only" for="pwnagent-participant-name">
                    New participant name
                  </label>
                  <input
                    id="pwnagent-participant-name"
                    type="text"
                    required
                    maxLength={120}
                    placeholder="New participant name"
                    value={newParticipantName}
                    onInput={(e) => setNewParticipantName(e.currentTarget.value)}
                    class="flex-1 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                  />
                  <button
                    type="submit"
                    disabled={addingParticipant}
                    class="rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-200 hover:bg-neutral-800 disabled:opacity-50"
                  >
                    Add
                  </button>
                </form>
              </section>

              <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
                <h2 class="text-sm font-medium text-neutral-50">Turns</h2>
                {turns.length === 0 ? (
                  <p class="mt-2 text-sm text-neutral-400">No turns yet.</p>
                ) : (
                  <ul class="mt-2 space-y-1.5">
                    {[...turns].reverse().map((turn) => (
                      <li
                        key={turn.id}
                        class="rounded-md border border-neutral-800 px-3 py-1.5 text-xs text-neutral-300"
                      >
                        <span class="font-medium text-neutral-100">#{turn.id}</span>{" "}
                        {turn.state} · {turn.trigger}
                        {turn.cost !== null && ` · $${turn.cost.toFixed(2)}`}
                        {turn.cost_unknown_calls > 0 &&
                          ` · ${turn.cost_unknown_calls} unpriced calls`}
                        {turn.model && ` · ${turn.model}`}
                        {turn.error && (
                          <span class="mt-0.5 block text-danger-300">{turn.error}</span>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
