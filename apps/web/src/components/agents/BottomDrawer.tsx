/** @jsxImportSource preact */
import type { ComponentChildren } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import type { PwnAgentTask } from "@/api/pwnagent/types";
import { BTN, SEG_OFF, SEG_ON } from "./agentsUi";
import {
  TASK_FILTERS,
  filterCount,
  filterTasks,
  specialistName,
  taskStateOf,
  type RoleNameMap,
  type TaskFilterId,
} from "./boardModel";
import { taskStatePaint } from "./asks";

export interface BottomDrawerProps {
  tasks: PwnAgentTask[];
  selectedTaskId: string | null;
  onSelectTask: (taskId: string) => void;
  /** Catalog display names by role key (`listAgents`), for specialist names. */
  roleNames?: RoleNameMap;
  /**
   * True when the server's autonomy says the run is paused (or pausing): its
   * `in_progress` tasks read «Paused», never «Working».
   */
  paused?: boolean;
  /** Rendered by the caller (ActivityView takes session-wide props: not duplicated here). */
  activity: ComponentChildren;
  /** Rendered by the caller (RunInsights takes the run id: not duplicated here). */
  coverage: ComponentChildren;
  onClose: () => void;
}

/** The drawer's three tabs, in the order the arrow keys walk them. */
const DRAWER_TABS = ["tasks", "activity", "coverage"] as const;
type DrawerTab = (typeof DRAWER_TABS)[number];

const DRAWER_TAB_LABEL: Readonly<Record<DrawerTab, string>> = {
  tasks: "Tasks",
  activity: "Activity",
  coverage: "Coverage",
};

/**
 * Hidden bottom drawer: the complete task list (with a filter), the
 * Activity timeline of the run (ActivityView, untouched) and the run's
 * Coverage (RunInsights, rendered by the caller so it takes the run id).
 *
 * It OVERLAYS the central zone (the board and the chat): the drawer is
 * `absolute` over the content area, so opening it never reflows or hides the
 * board behind it. Escape closes it and focus returns to the control that
 * opened it (the caller's trigger has `aria-controls` naming this panel).
 */
export function BottomDrawer({
  tasks,
  selectedTaskId,
  onSelectTask,
  roleNames,
  paused = false,
  activity,
  coverage,
  onClose,
}: BottomDrawerProps) {
  const [tab, setTab] = useState<DrawerTab>("tasks");
  const [filter, setFilter] = useState<TaskFilterId>("open");
  const visible = useMemo(() => filterTasks(tasks, filter, paused), [tasks, filter, paused]);
  const all = tasks.length;
  const rootRef = useRef<HTMLElement>(null);
  const restoreRef = useRef<HTMLElement | null>(null);

  // Remember what had focus when the drawer mounted (the trigger), and give
  // it back when the drawer closes. Escape closes it from anywhere inside it.
  useEffect(() => {
    restoreRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    return () => {
      const restore = restoreRef.current;
      if (restore && document.contains(restore)) restore.focus();
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key !== "Escape") return;
      // A modal dialog opened above the drawer (Add task, Run a turn, End
      // run) owns Escape: it closes itself and the drawer stays as it is.
      const modal = document.querySelector("dialog[open]");
      if (modal) return;
      event.preventDefault();
      onClose();
    };
    // Listen on the document so Escape works whether focus is inside the
    // drawer or still on the page behind it.
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  return (
    <section
      ref={rootRef}
      id="agents-bottom-drawer"
      aria-label="Tasks, activity and coverage"
      class="absolute inset-x-0 bottom-0 z-30 flex h-[42vh] max-h-[26rem] min-h-[12rem] flex-col border-t border-neutral-800 bg-neutral-950 shadow-2xl"
    >
      <div class="flex flex-none items-center gap-2 border-b border-neutral-800 bg-neutral-900 px-3 py-1.5">
        <div role="tablist" aria-label="Drawer view" class="flex overflow-hidden rounded-md border border-neutral-700">
          {DRAWER_TABS.map((option, index) => {
            const active = tab === option;
            return (
              <button
                key={option}
                id={`agents-drawer-tab-${option}`}
                type="button"
                role="tab"
                aria-selected={active ? "true" : "false"}
                aria-controls={`agents-drawer-panel-${option}`}
                tabIndex={active ? 0 : -1}
                onClick={() => setTab(option)}
                onKeyDown={(event) => {
                  if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
                  event.preventDefault();
                  const step = event.key === "ArrowRight" ? 1 : -1;
                  const other = DRAWER_TABS[(index + step + DRAWER_TABS.length) % DRAWER_TABS.length];
                  setTab(other);
                  document.getElementById(`agents-drawer-tab-${other}`)?.focus();
                }}
                class={active ? SEG_ON : SEG_OFF}
              >
                {DRAWER_TAB_LABEL[option]}
              </button>
            );
          })}
        </div>
        <button type="button" class={`${BTN} ml-auto`} onClick={onClose}>
          Close
        </button>
      </div>

      {tab === "tasks" ? (
        <div
          id="agents-drawer-panel-tasks"
          role="tabpanel"
          aria-labelledby="agents-drawer-tab-tasks"
          class="flex min-h-0 flex-1 flex-col"
        >
          <div class="flex flex-none flex-wrap items-center gap-1.5 px-3 py-1.5">
            <div role="group" aria-label="Filter tasks" class="flex flex-wrap gap-1.5">
              {TASK_FILTERS.map((option) => {
                const active = filter === option.id;
                const n = filterCount(tasks, option.id, paused);
                return (
                  <button
                    key={option.id}
                    type="button"
                    aria-pressed={active ? "true" : "false"}
                    onClick={() => setFilter(option.id)}
                    class={active ? SEG_ON : `${SEG_OFF} rounded-md border border-neutral-700`}
                  >
                    {option.label} ({n})
                  </button>
                );
              })}
            </div>
            <span class="ml-auto text-[11px] text-muted-500">
              {visible.length} of {all}
            </span>
          </div>
          {visible.length === 0 ? (
            <p class="px-3 py-4 text-xs text-neutral-400">No task matches this filter.</p>
          ) : (
            <ul class="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
              {visible.map((task) => {
                const state = taskStateOf(task.status, paused);
                const selected = selectedTaskId === task.id;
                return (
                  <li key={task.id}>
                    <button
                      type="button"
                      onClick={() => onSelectTask(task.id)}
                      aria-pressed={selected ? "true" : "false"}
                      class={`flex w-full min-w-0 items-center gap-3 rounded-md px-2 py-1.5 text-left text-xs focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
                        selected ? "bg-primary-900/20 ring-1 ring-primary-400" : "hover:bg-neutral-800"
                      }`}
                    >
                      <span class="min-w-0 flex-1 truncate text-neutral-100" title={task.title}>
                        {task.title}
                      </span>
                      <span class="hidden w-36 flex-none truncate text-neutral-400 sm:block">
                        {specialistName(task.role, roleNames)}
                      </span>
                      <span class="hidden w-44 flex-none truncate text-neutral-400 md:block" title={task.host ?? ""}>
                        {task.host ?? "No host"}
                      </span>
                      <span
                        class={`flex w-20 flex-none items-center justify-end gap-1 ${taskStatePaint(state.id).text}`}
                      >
                        {state.id === "blocked" && (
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
                        )}
                        {state.label}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      ) : tab === "activity" ? (
        <div
          id="agents-drawer-panel-activity"
          role="tabpanel"
          aria-labelledby="agents-drawer-tab-activity"
          class="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          {activity}
        </div>
      ) : (
        <div
          id="agents-drawer-panel-coverage"
          role="tabpanel"
          aria-labelledby="agents-drawer-tab-coverage"
          class="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          {coverage}
        </div>
      )}
    </section>
  );
}
