/** @jsxImportSource preact */
import { useMemo, useState } from "preact/hooks";
import type { PwnAgentTask } from "@/api/pwnagent/types";
import { categoryOf, roleInitials } from "@/components/pwnagent/rolesCategory";
import { LINK_BTN } from "./agentsUi";
import { taskStatePaint } from "./asks";
import { useObstacleEndPadding } from "./useObstacleEndPadding";
import {
  BOARD_AREAS,
  columnSummary,
  countTasks,
  groupAgents,
  groupBoard,
  specialistName,
  taskStateOf,
  taskUpdatedLabel,
  type AgentSummary,
  type BoardArea,
  type BoardColumn,
  type RoleNameMap,
} from "./boardModel";
import { isSummaryPreview, visibleSummary } from "./summaryPreview";
import { useNow } from "./useNow";

export type BoardGroupMode = "area" | "agent";

export interface TaskBoardProps {
  tasks: PwnAgentTask[];
  mode: BoardGroupMode;
  selectedTaskId: string | null;
  onSelectTask: (taskId: string) => void;
  /** True while the run is live: the cards' clock ticks only then. */
  live: boolean;
  /**
   * True when the server's autonomy says the run is paused: its in_progress
   * tasks are held for the resume and read «Paused», never «Working», their
   * age does not tick, and the column and agent counts say «N paused», never
   * «N working». While `pausing` this stays false: they are still working.
   */
  paused?: boolean;
  /** Catalog display names by role key (`listAgents`), for specialist names. */
  roleNames?: RoleNameMap;
  loading: boolean;
  /**
   * The floating obstacle over the board (the ask notice), or null when
   * there is none. Each scroll container computes the padding at the end of
   * its content from the obstacle's REAL box: the columns keep their full
   * height and a column whose content fits shows no scroll.
   */
  obstacle?: Element | null;
}

/** Round initials badge of a specialist (its category colour, translucent chip). */
export function SpecialistAvatar({ role, size }: { role: string; size: "sm" | "xs" }) {
  const cat = categoryOf(role);
  const box = size === "sm" ? "h-6 w-6 text-[10px]" : "h-5 w-5 text-[9px]";
  return (
    <span
      aria-hidden="true"
      class={`inline-flex flex-none items-center justify-center rounded-full font-semibold ${box} ${cat.badgeClass}`}
    >
      {roleInitials(role)}
    </span>
  );
}

/**
 * The "Working" + "updated 6m ago" line of a card: only an in_progress task is
 * Working, and the age is when the task was last updated (never "how long it
 * has been working": the task row has no start of work). Invalid or missing
 * stamps print nothing at all, not "0s". The clock is the shared one but only
 * this leaf subscribes, so a tick re-renders this line and not the board.
 */
function TaskStateLine({
  task,
  live,
  paused,
}: {
  task: PwnAgentTask;
  live: boolean;
  paused: boolean;
}) {
  const state = taskStateOf(task.status, paused);
  const paint = taskStatePaint(state.id);
  return (
    <p class={`mt-1.5 flex min-w-0 items-center gap-1.5 text-[11px] ${paint.text}`}>
      {state.id === "working" && (
        <span class="inline-block h-1.5 w-1.5 flex-none rounded-full bg-primary-400" aria-hidden="true" />
      )}
      {state.id === "blocked" && <BlockedMark />}
      <span class="min-w-0 truncate font-medium">{state.label}</span>
      <TaskAge task={task} live={live && state.id === 'working'} />
    </p>
  );
}

/** The pause mark of a `blocked` task: two bars in the state's own tone, never the "×" of a failure. */
function BlockedMark() {
  return (
    <svg
      class="h-2.5 w-2.5 flex-none"
      viewBox="0 0 10 10"
      fill="currentColor"
      aria-hidden="true"
      data-blocked-mark="true"
    >
      <rect x="1.5" y="2" width="2.4" height="6" rx="0.6" />
      <rect x="6.1" y="2" width="2.4" height="6" rx="0.6" />
    </svg>
  );
}

/**
 * The age of a card's task ("47m ago"), ticking only while the run is live.
 * The short form keeps state + age on one line in a narrow column; the full
 * "updated 47m ago" is the tooltip.
 */
function TaskAge({ task, live }: { task: PwnAgentTask; live: boolean }) {
  const nowMs = useNow(live);
  const label = taskUpdatedLabel(task.updated_at, nowMs);
  if (label === null) return null;
  const short = label.replace(/^updated /, "").replace(/ ago$/, "");
  return (
    <span class="ml-auto flex-none whitespace-nowrap font-normal text-muted-500" title={label}>
      {short} ago
    </span>
  );
}

/** One active card: title as is, host, round avatar + specialist, state in words, updated age. */
function ActiveCard({
  task,
  selected,
  onSelect,
  live,
  paused,
  roleNames,
}: {
  task: PwnAgentTask;
  selected: boolean;
  onSelect: (taskId: string) => void;
  live: boolean;
  paused: boolean;
  roleNames?: RoleNameMap;
}) {
  const state = taskStateOf(task.status, paused);
  const specialist = specialistName(task.role, roleNames);
  const ring = taskStatePaint(state.id).ring;
  return (
    <button
      type="button"
      onClick={() => onSelect(task.id)}
      aria-pressed={selected ? "true" : "false"}
      data-task-id={task.id}
      aria-label={`${task.title} — ${state.label}`}
      class={`block w-full min-w-0 rounded-lg border px-2.5 py-2 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
        selected ? "bg-primary-900/20 ring-1 ring-primary-400" : `${ring} bg-neutral-900 hover:bg-neutral-800`
      }`}
    >
      <p class="break-words text-sm font-medium leading-snug text-neutral-50">{task.title}</p>
      {task.host && (
        <p class="mt-0.5 truncate text-[11px] text-neutral-400" title={task.host}>
          {task.host}
        </p>
      )}
      <p class="mt-1.5 flex min-w-0 items-center gap-1.5 text-[11px] text-neutral-300">
        <SpecialistAvatar role={task.role} size="sm" />
        <span class="min-w-0 truncate" title={specialist}>
          {specialist}
        </span>
      </p>
      <TaskStateLine task={task} live={live} paused={paused} />
    </button>
  );
}

/** Compact finished card: title, specialist, result (summary or done/discarded); opens the detail. */
function FinishedCard({
  task,
  selected,
  onSelect,
  roleNames,
}: {
  task: PwnAgentTask;
  selected: boolean;
  onSelect: (taskId: string) => void;
  roleNames?: RoleNameMap;
}) {
  const state = taskStateOf(task.status);
  const specialist = specialistName(task.role, roleNames);
  return (
    <button
      type="button"
      onClick={() => onSelect(task.id)}
      aria-pressed={selected ? "true" : "false"}
      data-task-id={task.id}
      aria-label={`${task.title} — ${state.label}`}
      class={`block w-full min-w-0 rounded-md border px-2 py-1.5 text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
        selected ? "border-primary-400 bg-primary-900/20" : "border-neutral-800 bg-neutral-900 hover:bg-neutral-800"
      }`}
    >
      <p
        class="line-clamp-2 text-xs font-medium text-neutral-100 [overflow-wrap:anywhere]"
        title={task.title}
      >
        {task.title}
      </p>
      <p class="mt-0.5 flex min-w-0 items-start gap-1.5 text-[11px] text-neutral-400">
        <SpecialistAvatar role={task.role} size="xs" />
        {/* The specialist's name is never cut: it wraps inside the card. */}
        <span class="min-w-0 [overflow-wrap:anywhere]" title={specialist}>
          {specialist}
        </span>
      </p>
      <p class="text-[11px] text-neutral-400">{state.label}</p>
      {visibleSummary(task) !== null && (
        <p
          class="mt-1 line-clamp-2 break-words text-[11px] text-neutral-300"
          data-summary-preview={isSummaryPreview(task) ? "true" : undefined}
        >
          {visibleSummary(task)}
        </p>
      )}
    </button>
  );
}

/**
 * Completed / discarded tasks of one column, folded behind a toggle until
 * asked for. The open state is owned by the board (`open`, `onToggle`): a
 * column that only had finished tasks is a narrow strip until it opens, and
 * grows into a full column when it does.
 */
function FoldedFinished({
  column,
  showFinished,
  open,
  onToggle,
  selectedTaskId,
  onSelectTask,
  roleNames,
}: {
  column: BoardColumn;
  showFinished: boolean;
  open: boolean;
  onToggle: () => void;
  selectedTaskId: string | null;
  onSelectTask: (taskId: string) => void;
  roleNames?: RoleNameMap;
}) {
  const expanded = showFinished || open;
  const done = column.done;
  const discarded = column.discarded;
  // The column sub-line already carries "N done · N discarded", so the toggle
  // says "Finished (N)" and the count is never printed twice in the column.
  const total = done.length + discarded.length;
  const label = `Finished (${total})`;
  const listId = `agents-col-${column.area.id}-finished`;
  // Nothing finished: no toggle and no empty block at the foot of the column.
  if (total === 0) return null;
  return (
    <div class={showFinished ? "mt-2 space-y-1.5" : "mt-2"}>
      {!showFinished && (
        <button
          type="button"
          class={`${LINK_BTN} flex items-center gap-1 px-0.5 py-0.5`}
          aria-expanded={expanded ? "true" : "false"}
          aria-controls={listId}
          onClick={onToggle}
        >
          <span aria-hidden="true">{expanded ? "▾" : "▸"}</span> {label}
        </button>
      )}
      {expanded && (
        <div id={listId} class="space-y-1.5">
          {[...done, ...discarded].map((task) => (
            <FinishedCard
              key={task.id}
              task={task}
              selected={selectedTaskId === task.id}
              onSelect={onSelectTask}
              roleNames={roleNames}
            />
          ))}
        </div>
      )}
    </div>
  );
}

/** A column with active cards, scrollable inside itself. */
function AreaColumn({
  column,
  showFinished,
  openFinished,
  onToggleFinished,
  selectedTaskId,
  onSelectTask,
  live,
  paused,
  roleNames,
  obstacle = null,
}: {
  column: BoardColumn;
  showFinished: boolean;
  openFinished: boolean;
  onToggleFinished: () => void;
  selectedTaskId: string | null;
  onSelectTask: (taskId: string) => void;
  live: boolean;
  paused: boolean;
  roleNames?: RoleNameMap;
  obstacle?: Element | null;
}) {
  // The extra space for the floating notice goes at the END of the content
  // inside the scroll, measured from the notice's real box: the column keeps
  // its full height and a column whose content fits shows no scrollbar.
  const { ref, endPadding } = useObstacleEndPadding<HTMLDivElement>(obstacle);
  const summary = columnSummary(column, paused);
  return (
    <section
      aria-label={column.area.label}
      data-area={column.area.id}
      class="flex min-h-0 min-w-0 flex-1 flex-col"
    >
      <header class="flex flex-none flex-wrap items-baseline gap-x-2 gap-y-0.5 px-1 pb-1">
        <h2 class="text-sm font-semibold text-neutral-50">{column.area.label}</h2>
        <span class="ml-auto text-right text-[11px] text-muted-500" title={summary}>
          {summary}
        </span>
      </header>
      <div
        ref={ref}
        class="min-h-0 flex-1 space-y-1.5 overflow-y-auto pr-1"
        style={endPadding > 0 ? { paddingBottom: `${endPadding}px` } : undefined}
        data-column-scroller="true"
        data-end-padding={endPadding}
      >
        {column.active.map((task) => (
          <ActiveCard
            key={task.id}
            task={task}
            selected={selectedTaskId === task.id}
            onSelect={onSelectTask}
            live={live}
            paused={paused}
            roleNames={roleNames}
          />
        ))}
        <FoldedFinished
          column={column}
          showFinished={showFinished}
          open={openFinished}
          onToggle={onToggleFinished}
          selectedTaskId={selectedTaskId}
          onSelectTask={onSelectTask}
          roleNames={roleNames}
        />
      </div>
    </section>
  );
}

/**
 * A column that only has finished tasks, folded: a narrow strip with the
 * area's heading and its "Finished (N)" toggle reading vertically. Opening it
 * turns it into a normal column; it can be closed again.
 */
function FinishedOnlyStrip({
  column,
  open,
  onToggle,
  selectedTaskId,
  onSelectTask,
  roleNames,
}: {
  column: BoardColumn;
  open: boolean;
  onToggle: () => void;
  selectedTaskId: string | null;
  onSelectTask: (taskId: string) => void;
  roleNames?: RoleNameMap;
}) {
  const total = column.done.length + column.discarded.length;
  const listId = `agents-col-${column.area.id}-finished`;
  return (
    <section
      aria-label={column.area.label}
      data-area={column.area.id}
      data-finished-only="true"
      class="flex min-h-0 min-w-0 flex-1 flex-col"
    >
      <header class="flex min-h-[2.25rem] flex-none items-start justify-center px-1 pb-1">
        <h2
          class="text-xs font-semibold leading-tight text-neutral-400 [writing-mode:vertical-rl]"
          title={column.area.label}
        >
          {column.area.label}
        </h2>
      </header>
      <div class="flex min-h-0 flex-1 items-start justify-center overflow-y-auto rounded-lg border border-dashed border-neutral-800 px-0.5 py-2">
        <button
          type="button"
          class={`${LINK_BTN} whitespace-nowrap px-0.5 py-0.5 [writing-mode:vertical-rl]`}
          aria-expanded={open ? "true" : "false"}
          aria-controls={listId}
          onClick={onToggle}
          title={`${column.area.label} — Finished (${total})`}
        >
          <span aria-hidden="true">{open ? "▾" : "▸"}</span> {`Finished (${total})`}
        </button>
      </div>
    </section>
  );
}

/** Narrow strip for a column without tasks. */
function EmptyAreaStrip({ area }: { area: BoardArea }) {
  return (
    <section
      aria-label={area.label}
      data-area={area.id}
      class="flex min-h-0 min-w-0 flex-1 flex-col"
    >
      {/* The strip is narrow, so the heading reads vertically (`writing-mode`)
          instead of breaking inside the word ("Surfac/e", "Validat/ion"). */}
      <header class="flex min-h-[2.25rem] flex-none items-start justify-center px-1 pb-1">
        <h2
          class="text-xs font-semibold leading-tight text-neutral-400 [writing-mode:vertical-rl]"
          title={area.label}
        >
          {area.label}
        </h2>
      </header>
      <div class="flex h-full items-center justify-center rounded-lg border border-dashed border-neutral-800 px-1 py-3 text-center text-[11px] leading-tight text-muted-500">
        <span class="[writing-mode:vertical-rl]">No tasks</span>
      </div>
    </section>
  );
}

/** Compact agent row: avatar, specialist, its active cards, counts. Never repeats the specialist per card. */
function AgentRow({
  agent,
  selectedTaskId,
  onSelectTask,
  live,
  paused,
  roleNames,
}: {
  agent: AgentSummary;
  selectedTaskId: string | null;
  onSelectTask: (taskId: string) => void;
  live: boolean;
  paused: boolean;
  roleNames?: RoleNameMap;
}) {
  const specialist = specialistName(agent.role, roleNames);
  const counts = [
    agent.needsYou > 0 ? `${agent.needsYou} needs you` : "",
    agent.working > 0 ? `${agent.working} working` : "",
    agent.paused > 0 ? `${agent.paused} paused` : "",
    agent.blocked > 0 ? `${agent.blocked} blocked` : "",
    agent.proposed > 0 ? `${agent.proposed} proposed` : "",
    agent.done > 0 ? `${agent.done} done` : "",
    agent.discarded > 0 ? `${agent.discarded} discarded` : "",
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <section aria-label={specialist} data-agent={agent.role} class="min-w-0">
      <header class="flex items-center gap-2 border-b border-neutral-800 pb-1">
        <SpecialistAvatar role={agent.role} size="sm" />
        <h2 class="truncate text-xs font-semibold text-neutral-50">{specialist}</h2>
        <span class="text-[11px] text-muted-500">{agent.area.label}</span>
        <span class="ml-auto flex-none text-[11px] text-muted-500">{counts || "No active tasks"}</span>
      </header>
      {agent.active.length > 0 && (
        <ul class="mt-1 space-y-1">
          {agent.active.map((task) => {
            const state = taskStateOf(task.status, paused);
            const paint = taskStatePaint(state.id);
            // A row's resting border stays quiet: only a state that has its
            // own ring (needs you, blocked) brings a coloured edge.
            const tone =
              state.id === "needs_you" || state.id === "blocked" ? paint.ring : "border-neutral-800";
            return (
              <li key={task.id}>
                <button
                  type="button"
                  onClick={() => onSelectTask(task.id)}
                  aria-pressed={selectedTaskId === task.id ? "true" : "false"}
                  data-task-id={task.id}
                  aria-label={`${task.title} — ${state.label}`}
                  class={`flex w-full min-w-0 items-center gap-2 rounded-md border px-2 py-1.5 text-left text-xs focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
                    selectedTaskId === task.id
                      ? "border-primary-400 bg-primary-900/20"
                      : `${tone} bg-neutral-900 hover:bg-neutral-800`
                  }`}
                >
                  <span class="min-w-0 flex-1 truncate text-neutral-100" title={task.title}>
                    {task.title}
                  </span>
                  {task.host && (
                    <span class="hidden max-w-[12rem] truncate text-[11px] text-neutral-400 sm:inline" title={task.host}>
                      {task.host}
                    </span>
                  )}
                  <AgentTaskState task={task} live={live} paused={paused} />
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

/** State word of a row in the Agent view, with the updated age when working. */
function AgentTaskState({
  task,
  live,
  paused,
}: {
  task: PwnAgentTask;
  live: boolean;
  paused: boolean;
}) {
  const state = taskStateOf(task.status, paused);
  const nowMs = useNow(live && state.id === "working");
  const age = state.id === "working" ? taskUpdatedLabel(task.updated_at, nowMs) : null;
  const tone = taskStatePaint(state.id).text;
  return (
    <span class={`flex flex-none items-center gap-1 text-[11px] ${tone}`}>
      {state.id === "blocked" && <BlockedMark />}
      {state.label}
      {age !== null && ` · ${age}`}
    </span>
  );
}

/**
 * The task board: one column per area of work (grouping by role, not a
 * sequence: no numbers, arrows or lines), only the areas that have tasks.
 * Done tasks fold at the foot of each column and open up by themselves when
 * the run has no active task. `Area | Agent` switches the grouping; the Agent
 * view is one compact row per specialist with a task.
 */
export function TaskBoard({
  tasks,
  mode,
  selectedTaskId,
  onSelectTask,
  live,
  paused = false,
  roleNames,
  loading,
  obstacle = null,
}: TaskBoardProps) {
  const board = useMemo(() => groupBoard(tasks, paused), [tasks, paused]);
  const agents = useMemo(() => groupAgents(tasks, paused), [tasks, paused]);
  const counts = useMemo(() => countTasks(tasks, paused), [tasks, paused]);
  const showFinished = board.noActive;
  // Which finished-only columns are open (width grows into a normal column).
  const [openFinished, setOpenFinished] = useState<ReadonlySet<string>>(new Set());
  const toggleFinished = (areaId: string): void => {
    setOpenFinished((prev) => {
      const next = new Set(prev);
      if (next.has(areaId)) next.delete(areaId);
      else next.add(areaId);
      return next;
    });
  };
  const agentScroll = useObstacleEndPadding<HTMLDivElement>(obstacle);
  const finishedGridScroll = useObstacleEndPadding<HTMLDivElement>(obstacle);

  return (
    <section class="flex min-h-0 flex-1 flex-col overflow-hidden" aria-label="Task board">
      {loading ? (
        <p class="p-4 text-sm text-neutral-400">Loading the board…</p>
      ) : board.empty ? (
        <div class="flex min-h-0 flex-1 items-center justify-center overflow-y-auto p-6">
          <div class="max-w-md rounded-lg border border-dashed border-neutral-800 bg-neutral-900 px-5 py-6 text-center">
            <h3 class="text-sm font-semibold text-neutral-50">No tasks yet</h3>
            <p class="mt-1 text-xs text-neutral-400">
              The orchestrator creates tasks as it works. You can also add one yourself.
            </p>
          </div>
        </div>
      ) : mode === "area" && showFinished ? (
        // No active task: finished columns come open and wrap into rows, so
        // none of them has to scroll sideways at 1440 px.
        <div
          ref={finishedGridScroll.ref}
          class="grid min-h-0 flex-1 auto-rows-min grid-cols-[repeat(auto-fill,minmax(10.5rem,1fr))] items-start gap-2 overflow-y-auto p-2"
          style={finishedGridScroll.endPadding > 0 ? { paddingBottom: `${finishedGridScroll.endPadding}px` } : undefined}
        >
          {board.columns.map((column) => (
            <AreaColumn
              key={column.area.id}
              column={column}
              showFinished
              openFinished={false}
              onToggleFinished={() => {}}
              selectedTaskId={selectedTaskId}
              onSelectTask={onSelectTask}
              live={live}
              paused={paused}
              roleNames={roleNames}
              obstacle={obstacle}
            />
          ))}
        </div>
      ) : mode === "area" ? (
        <div class="flex min-h-0 flex-1 items-stretch gap-2 overflow-x-auto overflow-y-auto p-2 xl:overflow-y-hidden">
          {BOARD_AREAS.map((area) => {
            const column = board.columns.find((c) => c.area.id === area.id);
            // `other` is the catch-all: an empty one is not a column at all.
            if (!column && area.id === "other") return null;
            if (!column) {
              return (
                <div key={area.id} class="flex w-12 flex-none flex-col">
                  <EmptyAreaStrip area={area} />
                </div>
              );
            }
            const finishedOnly = column.active.length === 0;
            const open = openFinished.has(area.id);
            if (finishedOnly && !open) {
              // A column that only has finished tasks stays a narrow strip
              // (readable, vertical) so active columns keep their width and
              // 1440 px with the conversation open needs no sideways scroll.
              return (
                <div key={area.id} class="flex w-14 flex-none flex-col">
                  <FinishedOnlyStrip
                    column={column}
                    open={false}
                    onToggle={() => toggleFinished(area.id)}
                    selectedTaskId={selectedTaskId}
                    onSelectTask={onSelectTask}
                    roleNames={roleNames}
                  />
                </div>
              );
            }
            return (
              <div key={area.id} class="flex min-h-0 min-w-[10.5rem] flex-1 basis-[10.5rem] flex-col">
                <AreaColumn
                  column={column}
                  showFinished={false}
                  openFinished={open}
                  onToggleFinished={() => toggleFinished(area.id)}
                  selectedTaskId={selectedTaskId}
                  onSelectTask={onSelectTask}
                  live={live}
                  paused={paused}
                  roleNames={roleNames}
                  obstacle={obstacle}
                />
              </div>
            );
          })}
        </div>
      ) : (
        <div
          ref={agentScroll.ref}
          class="min-h-0 flex-1 space-y-3 overflow-y-auto p-3"
          style={agentScroll.endPadding > 0 ? { paddingBottom: `${agentScroll.endPadding}px` } : undefined}
        >
          <p class="text-[11px] text-muted-500">
            {counts.active} active · {counts.done} done
            {counts.discarded > 0 ? ` · ${counts.discarded} discarded` : ""}
          </p>
          {agents.agents.map((agent) => (
            <AgentRow
              key={agent.role}
              agent={agent}
              selectedTaskId={selectedTaskId}
              onSelectTask={onSelectTask}
              live={live}
              paused={paused}
              roleNames={roleNames}
            />
          ))}
        </div>
      )}
    </section>
  );
}
