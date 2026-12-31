/** @jsxImportSource preact */
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { listAgents } from "@/api/agents/calls";
import { decideHuntApproval } from "@/api/hunt/calls";
import type { HuntApprovalItem, HuntRunItem } from "@/api/hunt/types";
import {
  createPwnAgentParticipant,
  createPwnAgentTask,
  enqueuePwnAgentTurn,
  patchPwnAgentTask,
  postPwnAgentChat,
  stopPwnAgentRun,
} from "@/api/pwnagent/calls";
import type { PwnAgentTask, PwnAgentTaskStatus } from "@/api/pwnagent/types";
import { formatDateTimeShort, formatTimestamp } from "@/utils/formatTimestamp";
import { ApprovalBanner } from "./ApprovalBanner";
import { AddTaskDialog, type AddTaskInput } from "./AddTaskDialog";
import { EndRunDialog } from "./EndRunDialog";
import { TurnDialog } from "./TurnDialog";
import {
  authorKindLabel,
  brakeLabel,
  chatAuthorLabel,
  chatScrollAction,
  createdByLabel,
  effectiveRunStatus,
  endpointSummary,
  errorMessage,
  formatStopResult,
  isTerminalRunStatus,
  normalizeRunOrigin,
  participantCapLabel,
  roleLabel,
  runOriginLabel,
  runStatusLabel,
  runTitle,
  taskStatusLabel,
  triggerLabel,
  turnStateLabel,
  workspaceCapabilities,
} from "./agentsState";
import {
  BTN,
  BTN_DANGER,
  BTN_PRIMARY,
  CHIP_CLS,
  INLINE_INPUT_CLS,
  INPUT_CLS,
  LINK_BTN,
  PANEL_CLS,
  PANE_HEAD_CLS,
  SELECT_CLS,
} from "./agentsUi";
import {
  BOARD_STATUS_ORDER,
  formatPwnAgentMessageText,
  formatPwnAgentRunCost,
  groupPwnAgentTasksForBoard,
  pwnAgentMessageLinks,
} from "./pwnagentState";
import { useWorkspaceRun, type RegisterWsHandler } from "./useWorkspaceRun";

export interface WorkspaceViewProps {
  sessionName: string;
  runId: string;
  run: HuntRunItem;
  registerWsHandler: RegisterWsHandler;
  onRunsChanged: () => void | Promise<void>;
  onOpenActivity: () => void;
  notify: (message: string) => void;
  fail: (message: string) => void;
  clearStatus: () => void;
}

/**
 * Interactive view of one run: conversation with composer (Ctrl+Enter
 * sends), task board as a vertical list grouped by status, participants
 * and turns side panel, run actions (Run a turn, Stop, End run) and the
 * pending-approval banner. The chat is the protagonist (about 60 % of
 * the width on wide screens) with the board beside it. External (and
 * unknown-origin) runs show the notice and the approval banner only; a
 * terminal run hides every write control but keeps conversation and
 * board readable.
 */
export function WorkspaceView({
  sessionName,
  runId,
  run,
  registerWsHandler,
  onRunsChanged,
  onOpenActivity,
  notify,
  fail,
  clearStatus,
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

  const [chatText, setChatText] = useState("");
  const [replyToId, setReplyToId] = useState<number | null>(null);
  const [postingChat, setPostingChat] = useState(false);

  const [participantId, setParticipantId] = useState("");
  const [newParticipantName, setNewParticipantName] = useState("");
  const [addingParticipant, setAddingParticipant] = useState(false);

  const [stopping, setStopping] = useState(false);

  const [decidingId, setDecidingId] = useState<number | null>(null);
  const [decisionReasons, setDecisionReasons] = useState<Record<number, string>>({});

  const [roleKeys, setRoleKeys] = useState<string[]>([]);
  const [taskOpen, setTaskOpen] = useState(false);
  const [turnOpen, setTurnOpen] = useState(false);
  const [endOpen, setEndOpen] = useState(false);
  const [peopleOpen, setPeopleOpen] = useState(false);
  const [foldedOpen, setFoldedOpen] = useState(false);

  const chatScrollRef = useRef<HTMLDivElement>(null);
  const atBottomRef = useRef(true);
  const ownScrollRef = useRef(false);
  const prevCountRef = useRef(0);
  const [newBelow, setNewBelow] = useState(false);

  const pendingApprovals = useMemo(
    () => ws.approvals.filter((approval) => approval.status === "pending"),
    [ws.approvals],
  );
  const boardGroups = useMemo(() => groupPwnAgentTasksForBoard(ws.tasks), [ws.tasks]);
  const title = runTitle(run, formatDateTimeShort);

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

  // Conversation scroll: bottom on load and on my own message; foreign
  // messages follow only when I am already at the bottom.
  useEffect(() => {
    const count = ws.messages.length;
    const action = chatScrollAction(
      prevCountRef.current,
      count,
      atBottomRef.current,
      ownScrollRef.current,
    );
    ownScrollRef.current = false;
    prevCountRef.current = count;
    if (action === "stay") return;
    if (action === "bottom") {
      const el = chatScrollRef.current;
      if (el) el.scrollTop = el.scrollHeight;
      atBottomRef.current = true;
      setNewBelow(false);
      return;
    }
    setNewBelow(true);
  }, [ws.messages.length]);

  const scrollToBottom = (): void => {
    const el = chatScrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
    atBottomRef.current = true;
    setNewBelow(false);
  };

  const onChatScroll = (): void => {
    const el = chatScrollRef.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight <= 32;
    atBottomRef.current = atBottom;
    if (atBottom && newBelow) setNewBelow(false);
  };

  useEffect(() => {
    let cancelled = false;
    listAgents()
      .then((res) => {
        if (!cancelled) setRoleKeys(res.data.map((agent) => agent.key));
      })
      .catch(() => {
        if (!cancelled) setRoleKeys([]);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const onPostChat = async (event?: Event): Promise<void> => {
    event?.preventDefault();
    const text = chatText.trim();
    if (!text || postingChat) return;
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
      ownScrollRef.current = true;
      ws.applyMessage(res.message);
      ws.applyTurn(res.turn);
      setChatText("");
      setReplyToId(null);
    } catch (err) {
      fail(errorMessage(err, "Failed to post the message."));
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

  const onAddParticipant = async (event: Event): Promise<void> => {
    event.preventDefault();
    const name = newParticipantName.trim();
    if (!name || addingParticipant) return;
    setAddingParticipant(true);
    clearStatus();
    try {
      const created = await createPwnAgentParticipant(name);
      setNewParticipantName("");
      setParticipantId(created.id);
      notify(`Participant ${created.name} joined (${participantCapLabel(created.cap)}).`);
      await ws.refresh();
    } catch (err) {
      fail(errorMessage(err, "Failed to add the participant."));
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

  const onPatchTaskStatus = async (
    task: PwnAgentTask,
    status: PwnAgentTaskStatus,
  ): Promise<void> => {
    clearStatus();
    try {
      const updated = await patchPwnAgentTask(task.id, { status }, participantId || undefined);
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

  const renderTask = (task: PwnAgentTask) => (
    <article
      key={task.id}
      class="min-w-0 rounded-md border border-neutral-800 border-l-4 border-l-neutral-700 bg-neutral-950 p-2 text-xs"
    >
      <p class="break-words font-medium text-neutral-50">{task.title}</p>
      <p class="mt-0.5 break-words text-[11px] text-neutral-400">
        {roleLabel(task.role)}
        {task.host && ` · ${task.host}`}
        {` · priority ${task.priority} · by ${createdByLabel(task.created_by)}`}
      </p>
      {task.question && <p class="mt-1 break-words text-[11px] text-neutral-300">{task.question}</p>}
      {task.summary && <p class="mt-1 break-words text-[11px] text-neutral-300">{task.summary}</p>}
      {caps.canEditBoard ? (
        <label class="mt-1.5 flex items-center gap-1.5 text-[11px] text-neutral-400">
          Move to
          <select
            id={`agents-task-move-${task.id}`}
            name={`agents-task-move-${task.id}`}
            aria-label={`Move task ${task.title} to a new status`}
            value={task.status}
            onInput={(event) =>
              void onPatchTaskStatus(task, event.currentTarget.value as PwnAgentTaskStatus)
            }
            class={SELECT_CLS}
          >
            {BOARD_STATUS_ORDER.map((option) => (
              <option key={option} value={option}>
                {taskStatusLabel(option)}
              </option>
            ))}
          </select>
        </label>
      ) : (
        <p class="mt-1.5 text-[11px] text-neutral-400">{taskStatusLabel(task.status)}</p>
      )}
    </article>
  );

  return (
    <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
      {caps.canDecideApprovals && pendingApprovals.length > 0 && (
        <ApprovalBanner
          approvals={pendingApprovals}
          decidingId={decidingId}
          decisionReasons={decisionReasons}
          onReasonChange={(approvalId, value) =>
            setDecisionReasons((prev) => ({ ...prev, [approvalId]: value }))
          }
          onDecide={(approval, decision) => void onDecide(approval, decision)}
        />
      )}

      {caps.notice !== null && (
        <div
          role="note"
          class="mx-3 mt-3 flex flex-none flex-wrap items-center gap-2 rounded-lg border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-neutral-100"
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
          class="mx-3 mt-3 flex flex-none flex-wrap items-center gap-2 rounded-lg border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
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
          class="mx-3 mt-3 flex flex-none flex-wrap items-center gap-2 rounded-lg border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
        >
          <span class="min-w-0 flex-1 break-words">{ws.chatError}</span>
          <button type="button" class={BTN} onClick={() => void ws.retryChat()}>
            Retry
          </button>
        </div>
      )}

      {ws.loading && ws.state === null && ws.error === null ? (
        <p class="p-4 text-sm text-neutral-400">
          {caps.showConversation ? "Loading run…" : "Loading approvals…"}
        </p>
      ) : !caps.showConversation || !caps.showBoard ? (
        <div class="min-h-0 flex-1 overflow-y-auto p-3">
          <section class={PANEL_CLS}>
            <h2 class="text-sm font-medium text-neutral-50">{title}</h2>
            <p class="mt-0.5 text-xs text-neutral-400">
              {runStatusLabel(effectiveStatus)} · {runOriginLabel(run.origin)} · started{" "}
              {formatDateTimeShort(run.started_at)}
              {run.ended_at && ` · ended ${formatDateTimeShort(run.ended_at)}`}
            </p>
            <p class="mt-2 text-xs text-neutral-400">
              {caps.notice === null
                ? "This run is closed: no further writes are accepted."
                : "Monitoring only: the agent client that owns this run drives it, and its conversation and board are not shown here."}
            </p>
          </section>
        </div>
      ) : (
        <>
          <section
            aria-label="Run details"
            class="flex flex-none items-center gap-2 border-b border-neutral-800 bg-neutral-900 px-3 py-2"
          >
            <h2
              class="min-w-[8rem] flex-1 truncate text-sm font-semibold text-neutral-50"
              title={title}
            >
              {title}
            </h2>
            <span class={`${CHIP_CLS} flex-none`}>{runStatusLabel(effectiveStatus)}</span>
            <span class="min-w-0 truncate whitespace-nowrap text-xs text-neutral-400">
              {runOriginLabel(run.origin)} · started {formatDateTimeShort(run.started_at)}
              {run.ended_at && ` · ended ${formatDateTimeShort(run.ended_at)}`}
            </span>
            {!ws.loading && (
              <span class="flex-none whitespace-nowrap text-xs text-neutral-300">
                Cost {formatPwnAgentRunCost(ws.turns)}
              </span>
            )}
            <div class="ml-auto flex flex-none items-center gap-2">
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
                <span class="text-xs text-neutral-400">Run ended — read-only.</span>
              )}
            </div>
          </section>

          <div class="relative flex min-h-0 flex-1 flex-col overflow-hidden lg:flex-row">
            <section
              class="flex min-h-0 min-w-0 flex-col border-b border-neutral-800 bg-neutral-950 lg:max-w-[60%] lg:flex-[3_1_0%] lg:border-b-0 lg:border-r"
              aria-label="Conversation"
            >
              <div class={PANE_HEAD_CLS}>
                <h2 class="text-xs font-semibold text-neutral-50">Conversation</h2>
                <span class="ml-auto" />
                <button
                  type="button"
                  class={BTN}
                  aria-expanded={peopleOpen ? "true" : "false"}
                  aria-controls="agents-people-panel"
                  onClick={() => setPeopleOpen((open) => !open)}
                >
                  Participants &amp; Turns
                </button>
              </div>
              <div class="relative min-h-0 flex-1">
                <div
                  ref={chatScrollRef}
                  onScroll={onChatScroll}
                  class="absolute inset-0 space-y-2 overflow-y-auto p-3"
                >
                  {ws.messages.length === 0 ? (
                    <p class="text-xs text-neutral-400">No messages in this run yet.</p>
                  ) : (
                    ws.messages.map((message) => {
                      const links = pwnAgentMessageLinks(message);
                      return (
                        <article
                          key={message.id}
                          class={`min-w-0 rounded-lg border border-neutral-800 px-3 py-2 ${
                            message.author_kind === "human"
                              ? "bg-primary-900/20"
                              : "bg-neutral-900"
                          }`}
                        >
                          <p class="flex flex-wrap items-baseline gap-x-1.5 text-[11px] text-neutral-400">
                            <span class="font-semibold text-neutral-200">
                              {chatAuthorLabel(message.author, message.author_kind)}
                            </span>
                            <span>{authorKindLabel(message.author_kind)}</span>
                            <span>· #{message.id}</span>
                            <span>· {formatTimestamp(message.ts)}</span>
                            {message.payload?.brake && (
                              <span class="ml-1 rounded bg-yellow-900/40 px-1.5 py-0.5 text-yellow-300">
                                Brake: {brakeLabel(message.payload.brake)}
                              </span>
                            )}
                          </p>
                          {/* plain JSX text only: message text is data, never markup */}
                          <p class="mt-1 max-w-[75ch] whitespace-pre-wrap break-words text-sm text-neutral-200">
                            {formatPwnAgentMessageText(message)}
                          </p>
                          {message.payload?.next && (
                            <p class="mt-1 max-w-[75ch] text-xs text-neutral-400">
                              Next: {message.payload.next}
                            </p>
                          )}
                          {(links.length > 0 || caps.canCompose) && (
                            <p class="mt-1 flex flex-wrap items-center gap-2 text-xs">
                              {links.map((link) => (
                                <a
                                  key={`${link.href}:${link.label}`}
                                  href={link.href}
                                  class={LINK_BTN}
                                >
                                  {link.label}
                                </a>
                              ))}
                              {caps.canCompose && (
                                <button
                                  type="button"
                                  onClick={() => setReplyToId(message.id)}
                                  class="rounded text-xs text-neutral-400 hover:text-neutral-200 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
                                >
                                  Reply
                                </button>
                              )}
                            </p>
                          )}
                        </article>
                      );
                    })
                  )}
                </div>
                {newBelow && (
                  <button
                    type="button"
                    class={`${BTN_PRIMARY} absolute bottom-2 left-1/2 -translate-x-1/2 shadow-lg`}
                    onClick={scrollToBottom}
                  >
                    New messages
                  </button>
                )}
              </div>
              {caps.canCompose && (
                <form
                  onSubmit={onPostChat}
                  class="flex-none space-y-2 border-t border-neutral-800 p-3"
                >
                  {replyToId !== null && (
                    <p class="flex items-center gap-2 text-xs text-neutral-400">
                      Replying to #{replyToId}
                      <button type="button" class={LINK_BTN} onClick={() => setReplyToId(null)}>
                        Clear
                      </button>
                    </p>
                  )}
                  <label class="sr-only" for="agents-composer">
                    Message the agent
                  </label>
                  <textarea
                    id="agents-composer"
                    rows={2}
                    value={chatText}
                    onInput={(event) => setChatText(event.currentTarget.value)}
                    onKeyDown={(event) => {
                      if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
                        event.preventDefault();
                        void onPostChat();
                      }
                    }}
                    placeholder="Tell the agent what to do next…"
                    class={INPUT_CLS}
                  />
                  <div class="flex items-center justify-between gap-2">
                    <span class="text-[11px] text-muted-500">Ctrl+Enter sends</span>
                    <button
                      type="submit"
                      class={BTN_PRIMARY}
                      disabled={postingChat || chatText.trim().length === 0}
                    >
                      {postingChat ? "Sending…" : "Send"}
                    </button>
                  </div>
                </form>
              )}
            </section>

            <section
              class="flex min-h-0 min-w-0 flex-col bg-neutral-950 lg:min-w-[340px] lg:max-w-[42%] lg:flex-[2_1_0%]"
              aria-label="Task board"
            >
              <div class={PANE_HEAD_CLS}>
                <h2 class="text-xs font-semibold text-neutral-50">Board</h2>
                <span class="ml-auto" />
                {caps.canAddTask && (
                  <button type="button" class={BTN} onClick={() => setTaskOpen(true)}>
                    Add task
                  </button>
                )}
              </div>
              <div class="min-h-0 flex-1 space-y-3 overflow-y-auto p-2">
                {boardGroups.empty ? (
                  <p class="text-xs text-neutral-400">No tasks yet.</p>
                ) : (
                  <>
                    {boardGroups.open.map((group) => (
                      <section key={group.status} aria-label={taskStatusLabel(group.status)}>
                        <h3 class="text-[11px] font-semibold uppercase tracking-wide text-neutral-400">
                          {taskStatusLabel(group.status)}{" "}
                          <span class="font-normal text-muted-500">({group.tasks.length})</span>
                        </h3>
                        <div class="mt-1 space-y-1.5">{group.tasks.map(renderTask)}</div>
                      </section>
                    ))}
                    {boardGroups.folded.length > 0 && (
                      <div>
                        <button
                          type="button"
                          class={`${LINK_BTN} flex items-center gap-1 px-0.5 py-0.5`}
                          aria-expanded={foldedOpen ? "true" : "false"}
                          aria-controls="agents-folded-board"
                          onClick={() => setFoldedOpen((open) => !open)}
                        >
                          {foldedOpen ? "▾" : "▸"} Done / Discarded ({boardGroups.foldedCount})
                        </button>
                        {foldedOpen && (
                          <div id="agents-folded-board" class="mt-1 space-y-2">
                            {boardGroups.folded.map((group) => (
                              <section
                                key={group.status}
                                aria-label={taskStatusLabel(group.status)}
                              >
                                <h4 class="text-[11px] font-semibold uppercase tracking-wide text-neutral-400">
                                  {taskStatusLabel(group.status)}{" "}
                                  <span class="font-normal text-muted-500">
                                    ({group.tasks.length})
                                  </span>
                                </h4>
                                <div class="mt-1 space-y-1.5">
                                  {group.tasks.map(renderTask)}
                                </div>
                              </section>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </>
                )}
              </div>
            </section>

            {peopleOpen && (
              <aside
                id="agents-people-panel"
                aria-label="Participants and turns"
                class="absolute inset-y-0 right-0 z-10 w-[300px] max-w-[85%] overflow-y-auto border-l border-neutral-800 bg-neutral-900 p-3 shadow-lg"
              >
                <div class="flex items-center justify-between gap-2">
                  <h2 class="text-sm font-semibold text-neutral-50">Participants &amp; Turns</h2>
                  <button type="button" class={BTN} onClick={() => setPeopleOpen(false)}>
                    Close
                  </button>
                </div>
                <h3 class="mt-3 text-[11px] font-semibold uppercase tracking-wider text-muted-500">
                  Participants
                </h3>
                {ws.state && ws.state.participants.length === 0 ? (
                  <p class="mt-1 text-xs text-neutral-400">No participants yet.</p>
                ) : (
                  <ul class="mt-1 space-y-1 text-xs text-neutral-200">
                    {(ws.state?.participants ?? []).map((participant) => (
                      <li key={participant.id} class="break-words">
                        <span class="font-medium">{participant.name}</span> ·{" "}
                        {participantCapLabel(participant.cap)}
                        <span class="text-neutral-400">
                          {" "}
                          · joined {formatTimestamp(participant.joined_at)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                <label
                  class="mt-3 block text-xs font-medium text-neutral-300"
                  for="agents-acting-as"
                >
                  Acting as
                  <select
                    id="agents-acting-as"
                    value={participantId}
                    onInput={(event) => setParticipantId(event.currentTarget.value)}
                    class={`${SELECT_CLS} mt-1 w-full`}
                  >
                    <option value="">Human (no participant)</option>
                    {(ws.state?.participants ?? []).map((participant) => (
                      <option key={participant.id} value={participant.id}>
                        {participant.name} ({participantCapLabel(participant.cap)})
                      </option>
                    ))}
                  </select>
                </label>
                {caps.canAddParticipant && (
                  <form onSubmit={onAddParticipant} class="mt-2 flex gap-2">
                    <label class="sr-only" for="agents-participant-name">
                      New participant name
                    </label>
                    <input
                      id="agents-participant-name"
                      type="text"
                      required
                      maxLength={120}
                      placeholder="New participant name"
                      value={newParticipantName}
                      onInput={(event) => setNewParticipantName(event.currentTarget.value)}
                      class={`${INLINE_INPUT_CLS} min-w-0 flex-1`}
                    />
                    <button type="submit" class={BTN} disabled={addingParticipant}>
                      {addingParticipant ? "Adding…" : "Add"}
                    </button>
                  </form>
                )}
                <h3 class="mt-4 text-[11px] font-semibold uppercase tracking-wider text-muted-500">
                  Turns
                </h3>
                {ws.turns.length === 0 ? (
                  <p class="mt-1 text-xs text-neutral-400">No turns yet.</p>
                ) : (
                  <ul class="mt-1 space-y-1.5">
                    {[...ws.turns].reverse().map((turn) => (
                      <li
                        key={turn.id}
                        class="break-words rounded-md border border-neutral-800 px-2.5 py-1.5 text-[11px] text-neutral-300"
                      >
                        <span class="font-medium text-neutral-100">#{turn.id}</span>{" "}
                        {turnStateLabel(turn.state)} · {triggerLabel(turn.trigger)}
                        {turn.cost !== null ? ` · $${turn.cost.toFixed(2)}` : " · No cost data"}
                        {turn.cost_unknown_calls > 0 &&
                          ` · ${turn.cost_unknown_calls} unpriced calls`}
                        {turn.model && ` · ${turn.model}`}
                        {turn.error && (
                          <span class="mt-0.5 block break-words text-danger-300">{turn.error}</span>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </aside>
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
    </div>
  );
}
