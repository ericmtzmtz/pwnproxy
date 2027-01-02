/** @jsxImportSource preact */
import { useEffect, useRef, useState } from "preact/hooks";
import type { PwnAgentParticipant } from "@/api/pwnagent/types";
import { formatDateTimeShort, formatTimestamp } from "@/utils/formatTimestamp";
import { BTN, BTN_DANGER, BTN_PRIMARY, CHIP_CLS } from "./agentsUi";
import { taskStatePaint } from "./asks";
import { type ParticipantNameMap, proposedByLabel, taskStateOf } from "./boardModel";
import { DiscardTaskDialog } from "./DiscardTaskDialog";
import { isFinishedTask } from "./graphLayout";
import {
  REDISPATCH_PENDING_LABEL,
  moveOptionsForTask,
  redispatchView,
} from "./redispatchState";
import { TaskReview, WaitingForYou } from "./TaskReview";
import { TaskSteps } from "./TaskSteps";
import { visibleSummary } from "./summaryPreview";
import {
  participantCapLabel,
  triggerLabel,
  turnStateLabel,
} from "./agentsState";
import {
  rejectionActionLabel,
  rejectionSummary,
} from "./turnRejections";
import { useTurnRejections } from "./useTurnRejections";
import type { RegisterWsHandler } from "./useWorkspaceRun";

export interface TurnDetail {
  turns: import("@/api/pwnagent/types").PwnAgentTurn[];
  participants: PwnAgentParticipant[];
  canAddParticipant: boolean;
  addingParticipant: boolean;
  onAddParticipant: (name: string) => Promise<string | null>;
  newParticipantName: string;
  onNewParticipantName: (value: string) => void;
}

export interface ParticipantsTurnsProps {
  turns: TurnDetail["turns"];
  participants: PwnAgentParticipant[];
  canAddParticipant: boolean;
  addingParticipant: boolean;
  onAddParticipant: (name: string) => Promise<string | null>;
  newParticipantName: string;
  onNewParticipantName: (value: string) => void;
  /**
   * Session and run the turns belong to. They feed `useTurnRejections`, which
   * is mounted with this panel only (the panel is mounted only while it is
   * open, so closing it stops the event read and the live notice).
   */
  sessionName: string;
  runId: string;
  registerWsHandler: RegisterWsHandler;
}

/**
 * Participants and turns list (the old «Participants & Turns» side panel
 * content), now shown inside the right panel: the strip's Detail opens it
 * when no task is selected.
 *
 * Each turn also shows, inside a closed `<details>` in warning tokens, the
 * actions the orchestrator refused during it (read from `hunt.event`,
 * `turnRejections.ts`). A turn without refusals reads exactly as before.
 */
export function ParticipantsTurns({
  turns,
  participants,
  canAddParticipant,
  addingParticipant,
  onAddParticipant,
  newParticipantName,
  onNewParticipantName,
  sessionName,
  runId,
  registerWsHandler,
}: ParticipantsTurnsProps) {
  // A stable key of the turns (ids and states, in list order): the hook
  // re-reads the event history when it changes, never on the array identity.
  const turnsKey = turns.map((turn) => `${turn.id}:${turn.state}`).join(",");
  const rejections = useTurnRejections({ sessionName, runId, registerWsHandler, turnsKey });
  const submit = async (event: Event): Promise<void> => {
    event.preventDefault();
    const name = newParticipantName.trim();
    if (!name || addingParticipant) return;
    const error = await onAddParticipant(name);
    if (error === null) onNewParticipantName("");
  };
  return (
    <div class="min-h-0 flex-1 overflow-y-auto p-3">
      <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Participants</h3>
      {participants.length === 0 ? (
        <p class="mt-1 text-xs text-neutral-400">No participants yet.</p>
      ) : (
        <ul class="mt-1 space-y-1 text-xs text-neutral-200">
          {participants.map((participant) => (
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
      {canAddParticipant && (
        <form onSubmit={submit} class="mt-2 flex gap-2">
          <label class="sr-only" for="agents-participant-name-detail">
            New participant name
          </label>
          <input
            id="agents-participant-name-detail"
            type="text"
            required
            maxLength={120}
            placeholder="New participant name"
            value={newParticipantName}
            onInput={(event) => onNewParticipantName(event.currentTarget.value)}
            class="min-w-0 flex-1 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1 text-xs text-neutral-100 outline-none focus:border-primary-500"
          />
          <button type="submit" class={BTN} disabled={addingParticipant}>
            {addingParticipant ? "Adding…" : "Add"}
          </button>
        </form>
      )}
      <h3 class="mt-4 text-[11px] font-semibold uppercase tracking-wider text-muted-500">Turns</h3>
      {rejections.failed && (
        <p class="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-neutral-400" data-turn-rejections-failed="true">
          <span>Could not load rejected actions.</span>
          <button type="button" class={BTN} onClick={rejections.retry}>
            Retry
          </button>
        </p>
      )}
      {turns.length === 0 ? (
        <p class="mt-1 text-xs text-neutral-400">No turns yet.</p>
      ) : (
        <ul class="mt-1 space-y-1.5">
          {[...turns].reverse().map((turn) => {
            const refused = rejections.byTurn.get(turn.id) ?? [];
            return (
              <li
                key={turn.id}
                class="break-words rounded-md border border-neutral-800 px-2.5 py-1.5 text-[11px] text-neutral-300"
              >
                <span class="font-medium text-neutral-100">#{turn.id}</span>{" "}
                {turnStateLabel(turn.state)} · {triggerLabel(turn.trigger)}
                {turn.cost !== null ? ` · $${turn.cost.toFixed(2)}` : " · No cost data"}
                {turn.cost_unknown_calls > 0 && ` · ${turn.cost_unknown_calls} unpriced calls`}
                {turn.model && ` · ${turn.model}`}
                {turn.error && <span class="mt-0.5 block break-words text-danger-300">{turn.error}</span>}
                {/* Uncontrolled `<details>`: the open state belongs to the
                    person, so a re-read or a new notice never closes it. */}
                {refused.length > 0 && (
                  <details class="mt-1" data-turn-rejections={turn.id}>
                    <summary class="cursor-pointer select-none text-[11px] font-medium text-warning-300">
                      {rejectionSummary(refused.length)}
                    </summary>
                    <ul class="mt-1 space-y-1">
                      {refused.map((item) => (
                        <li key={item.id} data-rejection-id={item.id}>
                          <span class="font-medium text-warning-200">
                            {rejectionActionLabel(item.action)}
                          </span>
                          <span class="block whitespace-pre-wrap break-words text-neutral-300">
                            {item.reason}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </details>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/**
 * State of the one whole-task read the panel makes when the task it shows
 * was a preview (`summary_truncated: true`, contract v1).
 * - `idle`: the task is complete (or the whole read landed); no request.
 * - `loading`: the detail request is on the wire; the preview text stays.
 * - `failed`: the request failed; the preview stays, marked incomplete, Retry.
 * - `gone`: `404`; the task no longer exists in the active session.
 */
export type TaskDetailLoad = "idle" | "loading" | "failed" | "gone";

export interface TaskDetailProps {
  task: import("@/api/pwnagent/types").PwnAgentTask;
  canEditBoard: boolean;
  /** Ring of the task's area (for the chip). */
  areaLabel: string;
  specialist: string;
  onPatchStatus: (task: import("@/api/pwnagent/types").PwnAgentTask, status: string) => void;
  /** Discard with an optional reason (`PATCH` with `status: "discarded"` and `reason`). */
  onDiscard?: (
    task: import("@/api/pwnagent/types").PwnAgentTask,
    reason: string,
  ) => Promise<string | null>;
  /** General move (not a discard): same handler as before. */
  moveOptions: ReadonlyArray<{ status: string; label: string }>;
  /** Which central layout is on screen: the other one is one click away. */
  layout: "board" | "graph";
  /** Switch layout keeping the selection, bringing the task's node into view. */
  onShowIn: (layout: "board" | "graph") => void;
  /** State of the whole-task read for a preview summary (`idle` when complete). */
  detailLoad?: TaskDetailLoad;
  /** Ask for the whole task again after a failed read. */
  onRetryDetail?: () => void;
  /** Catalog names by role key (for the «Proposed by» role and the specialist). */
  roleNames?: import("./boardModel").RoleNameMap;
  /**
   * Participant names by id, from the workspace's own list (no extra
   * request): a task proposed by a participant shows that person's name,
   * never the id.
   */
  participants?: PwnAgentParticipant[];
  /** Open another task in the panel (the review task of a reviewed task). */
  onOpenTask?: (taskId: string) => void;
  /**
   * True when the server's autonomy says the run is paused (or pausing): an
   * `in_progress` task reads «Paused», never «Working».
   */
  paused?: boolean;
  /**
   * Relaunch a `blocked` task (`POST /board/{id}/redispatch`, `docs/api.md`
   * "Relaunch a blocked task"): the task goes back to `proposed` keeping its
   * saved progress. Offered only when the server says `can_redispatch` is
   * true; the page owns the request, the board write and the notice.
   */
  onRedispatch?: (task: import("@/api/pwnagent/types").PwnAgentTask) => Promise<void>;
  /** True while the relaunch request of THIS task is on the wire. */
  redispatching?: boolean;
}

/** Detail of the selected task, shown in the right panel instead of the chat. */
export function TaskDetail({
  task,
  canEditBoard,
  areaLabel,
  specialist,
  onPatchStatus,
  onDiscard,
  moveOptions,
  layout,
  onShowIn,
  detailLoad = "idle",
  onRetryDetail,
  roleNames,
  participants,
  onOpenTask,
  paused = false,
  onRedispatch,
  redispatching = false,
}: TaskDetailProps) {
  // Participant names by id, built from the workspace's own list (no request):
  // an author that is a participant id reads as that person's name, never the id.
  const participantNames: Record<string, string> = {};
  for (const participant of participants ?? []) {
    participantNames[participant.id] = participant.name;
  }
  const participantNameMap: ParticipantNameMap = participantNames;
  // The discard dialog is its own component, mounted with `key={task.id}`:
  // another task is another instance, so its draft and any late answer die
  // with the old one.
  //
  // The open state remembers WHICH task it belongs to, never a bare boolean:
  // this panel keeps its state across tasks (the parent mounts it without a
  // `key`), and the dialog itself is unmounted the moment its task stops
  // being discardable (a successful discard, or the task ending another way).
  // A boolean would then stay true and reopen the dialog on the next task.
  const [discardFor, setDiscardFor] = useState<string | null>(null);
  // Legal discard transitions (contracts.py: proposed, in_progress,
  // awaiting_human and blocked may go to `discarded`; done and discarded are
  // terminal): `isFinishedTask` is the Web's own reading of that set.
  const discardHandler = onDiscard;
  const canDiscard = canEditBoard && discardHandler !== undefined && !isFinishedTask(task);
  const discardOpen = canDiscard && discardFor === task.id;

  // When the dialog is unmounted while it was open (its task stopped being
  // discardable), the browser drops its focus to `body`. Send it to a control
  // that is still on screen — the «Discard task…» button if it is there, the
  // panel's header button otherwise — so the keyboard path is never lost.
  const lastDiscardOpenRef = useRef(false);
  const rootRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (lastDiscardOpenRef.current && !discardOpen) {
      const root = rootRef.current;
      const active = document.activeElement;
      const focusLost = active === null || active === document.body || !active.isConnected;
      if (root !== null && focusLost) {
        const fallback =
          root.querySelector<HTMLElement>("[data-discard-trigger]") ??
          document.querySelector<HTMLElement>("[data-detail-header] button[type='button']");
        fallback?.focus();
      }
    }
    lastDiscardOpenRef.current = discardOpen;
  }, [discardOpen]);

  // Known statuses in words; an unknown one shows the server's own text as is.
  const stateInfo = taskStateOf(task.status, paused);
  const state = stateInfo.label;
  const paint = taskStatePaint(stateInfo.id);
  // Relaunch of a blocked task: the server's `can_redispatch`/
  // `redispatch_blocked_reason` decide, never this page. A blocked task with
  // `can_redispatch === false` shows the server's reason and no button; any
  // other task shows neither.
  const relaunch = redispatchView(task, paused);
  const relaunchHandler = onRedispatch;
  const canRelaunch =
    relaunch.show && canEditBoard && relaunchHandler !== undefined && !isFinishedTask(task);
  // The select never offers a second route to `proposed` for a blocked task
  // the server says can be relaunched: the plain PATCH does not queue the
  // turn that runs it again, `POST /redispatch` does.
  const moveOptionsShown = moveOptionsForTask(task, moveOptions);
  const truncated = task.summary_truncated === true;
  // A cut preview ends in «…» (never printed as if it were the whole result):
  // same rule as the finished card and the terminal reason.
  const summaryText = visibleSummary(task);
  // What the Result box prints: the whole text as is; a preview as it came
  // (it ends in «…» so it never reads as complete) and, when the whole read
  // failed or found no task, marked incomplete with Retry (never passed off
  // as the whole result).
  const resultUpdate =
    detailLoad === "failed"
      ? {
          kind: "failed" as const,
          text: "The result could not be loaded in full. This is the preview.",
        }
      : detailLoad === "gone"
        ? { kind: "gone" as const, text: "This task no longer exists." }
        : null;
  // The discrete line beside «Result»: only a cut summary has one.
  const resultStatus: "loading" | "incomplete" | "preview" | null =
    !truncated || summaryText === ""
      ? null
      : detailLoad === "loading"
        ? "loading"
        : resultUpdate !== null
          ? "incomplete"
          : "preview";
  const resultLabel =
    resultStatus === "loading"
      ? "Loading the full result…"
      : resultStatus === "incomplete"
        ? "Incomplete"
        : resultStatus === "preview"
          ? "Preview"
          : null;
  const facts: Array<[string, string]> = [
    ["State", state],
    ["Specialist", specialist],
    ["Area", areaLabel],
    ["Host", task.host || "No host"],
    ["Priority", String(task.priority)],
    ["Created", formatDateTimeShort(task.created_at)],
    ["Proposed by", proposedByLabel(task.created_by, roleNames, participantNameMap)],
    [
      "Budget",
      task.budget === null ? "No budget" : `${task.budget} requests`,
    ],
  ];
  return (
    <div ref={rootRef} class="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div class="min-h-0 flex-1 space-y-4 overflow-y-auto p-3 text-xs">
        <button type="button" class={BTN} onClick={() => onShowIn(layout === "board" ? "graph" : "board")}>
          {layout === "board" ? "Show in graph" : "Show in board"}
        </button>
        <section aria-label="Task">
          <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Task</h3>
          <p class="mt-1.5 break-words text-sm font-medium text-neutral-50">{task.title}</p>
          <dl class="mt-1.5 space-y-1">
            {facts.map(([label, value]) => (
              <div key={label} class="flex gap-2">
                <dt class="w-20 flex-none text-muted-500">{label}</dt>
                <dd class="min-w-0 flex-1 break-words text-neutral-100">
                  {label === "State" ? (
                    <span class={stateInfo.id === "unknown" ? undefined : paint.text} data-task-state={stateInfo.id}>
                      {stateInfo.id === "blocked" && (
                        <svg
                          class="mr-1 inline-block h-2.5 w-2.5 align-baseline"
                          viewBox="0 0 10 10"
                          fill="currentColor"
                          aria-hidden="true"
                          data-blocked-mark="true"
                        >
                          <rect x="1.5" y="2" width="2.4" height="6" rx="0.6" />
                          <rect x="6.1" y="2" width="2.4" height="6" rx="0.6" />
                        </svg>
                      )}
                      {value}
                    </span>
                  ) : (
                    value
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </section>
        <WaitingForYou task={task} />
        {task.question && (
          <section aria-label="Question">
            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Question</h3>
            <p class="mt-1.5 whitespace-pre-wrap break-words rounded-md border border-neutral-800 bg-neutral-900 px-2.5 py-1.5 text-neutral-100">
              {task.question}
            </p>
          </section>
        )}
        {task.hypothesis && (
          <section aria-label="Hypothesis">
            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Hypothesis</h3>
            <p class="mt-1.5 whitespace-pre-wrap break-words rounded-md border border-neutral-800 bg-neutral-900 px-2.5 py-1.5 text-neutral-100">
              {task.hypothesis}
            </p>
          </section>
        )}
        {task.request && (
          <section aria-label="Request">
            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Request</h3>
            <p class="mt-1.5 whitespace-pre-wrap break-words rounded-md border border-neutral-800 bg-neutral-900 px-2.5 py-1.5 text-neutral-100">
              {task.request}
            </p>
          </section>
        )}
        {task.expected && (
          <section aria-label="Expected">
            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Expected</h3>
            <p class="mt-1.5 whitespace-pre-wrap break-words rounded-md border border-neutral-800 bg-neutral-900 px-2.5 py-1.5 text-neutral-100">
              {task.expected}
            </p>
          </section>
        )}
        {task.summary && (
          <section aria-label="Result" data-result-section="true">
            <div class="flex items-baseline gap-2">
              <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Result</h3>
              {resultStatus !== null && (
                <span
                  class="text-[11px] text-muted-500"
                  data-result-status={resultStatus}
                  role="status"
                >
                  {resultLabel}
                </span>
              )}
            </div>
            <p
              class="mt-1.5 whitespace-pre-wrap break-words rounded-md border border-neutral-800 bg-neutral-900 px-2.5 py-1.5 text-neutral-100"
              data-result-text={truncated ? "preview" : "full"}
            >
              {summaryText}
            </p>
            {resultUpdate !== null && (
              <div
                role="alert"
                data-result-incomplete={resultUpdate.kind}
                class="mt-1.5 flex flex-wrap items-center gap-2 rounded-md border border-danger-800 bg-danger-900/20 px-2.5 py-1.5 text-xs text-danger-300"
              >
                <span class="min-w-0 flex-1 break-words">{resultUpdate.text}</span>
                {resultUpdate.kind === "failed" && onRetryDetail !== undefined && (
                  <button type="button" class={BTN} onClick={onRetryDetail}>
                    Retry
                  </button>
                )}
              </div>
            )}
          </section>
        )}
        {typeof task.report_id === "number" && task.report_id > 0 ? (
          <section aria-label="Report">
            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Report</h3>
            <a
              href={`/reports?report=${task.report_id}`}
              class="mt-1.5 inline-block rounded text-xs font-medium text-primary-300 hover:underline"
            >
              View report
            </a>
          </section>
        ) : null}
        {/* `key={task.id}`: the Steps section (its open state, its read and
            its timers) belongs to the task on screen - another task starts
            from zero. */}
        <TaskSteps key={task.id} taskId={task.id} updatedAt={task.updated_at} status={task.status} />
        <TaskReview task={task} roleNames={roleNames} onOpenTask={onOpenTask} />
        {/* A finished task (done or discarded) is terminal on the server
            (`contracts.py` `_LEGAL_TASK_TRANSITIONS`: both map to the empty
            set, so a move answers 409 and a discard is not allowed): the
            whole «State» section is not offered for it — no select with no
            valid option, no discard button. */}
        {!isFinishedTask(task) && (
          <section aria-label="Move task">
            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">State</h3>
            {(canRelaunch || relaunch.reason !== null) && (
              <div class="mb-1.5" data-relaunch="true">
                {canRelaunch && relaunchHandler !== undefined && (
                  <div class="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      class={BTN_PRIMARY}
                      data-relaunch-trigger="true"
                      aria-disabled={redispatching}
                      onClick={() => {
                        // A second click while the request is on the wire is
                        // dropped here too, not only by the attribute.
                        if (redispatching) return;
                        void relaunchHandler(task);
                      }}
                    >
                      {redispatching ? REDISPATCH_PENDING_LABEL : "Try again"}
                    </button>
                    <span class="text-[11px] text-muted-500" data-relaunch-note="true">
                      {relaunch.note}
                    </span>
                  </div>
                )}
                {!canRelaunch && relaunch.reason !== null && (
                  <p class="break-words text-[11px] text-neutral-300" data-relaunch-reason="true">
                    {relaunch.reason}
                  </p>
                )}
              </div>
            )}
            {canEditBoard ? (
              <label class="mt-1.5 flex items-center gap-2 text-neutral-300">
                Move to
                <select
                  id={`agents-task-move-${task.id}`}
                  name={`agents-task-move-${task.id}`}
                  aria-label={`Move task ${task.title} to a new status`}
                  value={task.status}
                  onInput={(event) =>
                    onPatchStatus(task, event.currentTarget.value)
                  }
                  class="rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 outline-none focus:border-primary-500"
                >
                  {moveOptionsShown.map((option) => (
                    <option key={option.status} value={option.status}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <p class="mt-1.5 text-neutral-400">{state} — read-only in this run.</p>
            )}
            {canDiscard && (
              <button
                type="button"
                class={`${BTN_DANGER} mt-1.5`}
                data-discard-trigger="true"
                onClick={() => setDiscardFor(task.id)}
              >
                Discard task…
              </button>
            )}
          </section>
        )}
        {canDiscard && discardHandler !== undefined && (
          <DiscardTaskDialog
            key={task.id}
            open={discardOpen}
            task={task}
            onClose={() => setDiscardFor((forId) => (forId === task.id ? null : forId))}
            onDiscard={discardHandler}
          />
        )}
        <p class="flex flex-wrap gap-1.5">
          <span class={CHIP_CLS}>#{task.id.slice(0, 8)}</span>
          {task.closed_at && (
            <span class={CHIP_CLS}>Closed {formatDateTimeShort(task.closed_at)}</span>
          )}
        </p>
      </div>
    </div>
  );
}
