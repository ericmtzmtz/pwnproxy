/** @jsxImportSource preact */
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import type { PwnAgentTask } from "@/api/pwnagent/types";
import { categoryOf, roleInitials } from "@/components/pwnagent/rolesCategory";
import {
  branchKeys,
  buildGraphModel,
  foldedNodeKey,
  isFinishedTask,
  layoutGraph,
  originLit,
  stationStateLabel,
  type GraphStation,
  type MeasuredBox,
  type GraphMeasure,
  type RailTone,
} from "./graphLayout";
import { areaOf, countTasks, taskStateOf, type AreaStationState, type RoleNameMap } from "./boardModel";

export interface TaskGraphProps {
  tasks: PwnAgentTask[];
  selectedTaskId: string | null;
  onSelectTask: (taskId: string) => void;
  /** Bumped when the selection must be brought into view ("Show in graph"). */
  revealSelection?: number;
  roleNames?: RoleNameMap;
  loading: boolean;
  /** The run on screen: a new run resets the opened nodes and the pinned highlight. */
  runId?: string;
}

const PAD = 8;
/** Real gutter between two columns: the channel where origin lines run. */
const CHANNEL_GAP = 24;
/** Channel kept right of the LAST column (its own origin lines route there). */
const CHANNEL_TRAIL = 22;

/** Circle of a station, by state. A task waiting for the person wins over "working". */
const STATION_ICON: Record<string, { glyph: string; cls: string }> = {
  done: { glyph: "✓", cls: "border-success-600 bg-success-900/30 text-success-300" },
  // Never the "✓": a station whose tasks were all discarded did not finish.
  discarded: { glyph: "×", cls: "border-neutral-600 bg-neutral-900 text-neutral-400" },
  working: { glyph: "●", cls: "border-primary-500 bg-primary-900/30 text-primary-300" },
  needs_you: { glyph: "!", cls: "border-warning-600 bg-warning-900/30 text-warning-300" },
  blocked: { glyph: "×", cls: "border-danger-600 bg-danger-900/30 text-danger-300" },
  proposed: { glyph: "○", cls: "border-neutral-600 bg-neutral-900 text-neutral-300" },
  unknown: { glyph: "?", cls: "border-neutral-600 bg-neutral-900 text-neutral-300" },
  empty: { glyph: "○", cls: "border-dashed border-neutral-700 bg-transparent text-muted-500" },
};

function railClass(tone: RailTone): string {
  if (tone === "active") return "text-primary-400";
  if (tone === "done") return "text-muted-600";
  return "text-muted-500";
}

function stationCircleState(station: GraphStation): string {
  return station.needsYou ? "needs_you" : station.state;
}

function stationTone(station: GraphStation): RailTone {
  if (station.working) return "active";
  if (station.state === "done" || station.state === "discarded") return "done";
  return "idle";
}

function stationAria(station: GraphStation): string {
  const parts = [station.area.label, stationStateLabel(stationCircleState(station) as AreaStationState)];
  if (station.countLabel) parts.push(station.countLabel);
  return parts.join(" — ");
}

/** Task key as the graph model names it (`task:<id>`), or its folded node key when folded. */
function taskKeyOf(task: PwnAgentTask, openDone: ReadonlySet<string>): string {
  if (!isFinishedTask(task)) return `task:${task.id}`;
  const folded = foldedNodeKey(areaOfTask(task), roleKeyOf(task));
  return openDone.has(folded) ? `task:${task.id}` : folded;
}

/** Area id of a task's role, from the Board model's one role → area map. */
function areaOfTask(task: PwnAgentTask): string {
  return areaOf(roleKeyOf(task)).id;
}

function roleKeyOf(task: PwnAgentTask): string {
  return (task.role ?? "").trim() || "unknown";
}

/**
 * The Graph view of a run: an AREA of work is a station in its own place
 * (empty areas stay, faint and narrow), the specialists of an area are pills
 * under it and each task hangs under its specialist.
 *
 * The lines are a metro map (see `layoutGraph`): a faint guide joins the
 * station circles, a rail leaves the bottom of each circle into its
 * specialists and another leaves the bottom of each pill (under the avatar)
 * into its tasks. An origin line (`parent_id`) leaves the right edge of the
 * child, runs down its column's channel, along a free corridor between the
 * station texts and the first pill, and enters the right edge of the mother
 * with an arrow head. Daughters of one mother share one lane and one corridor.
 *
 * Hovering, focusing or selecting a station, a specialist or a task lights
 * its own branch (ancestors, descendants and origins) and dims the rest. A
 * click on a station or a specialist pins the highlight (`aria-pressed`)
 * until it is clicked again or Escape is pressed; selecting a task replaces
 * the pin. No zoom, no drag. Under 640px it becomes a list per area.
 */
export function TaskGraph({
  tasks,
  selectedTaskId,
  onSelectTask,
  revealSelection,
  roleNames,
  loading,
  runId,
}: TaskGraphProps) {
  const [openDone, setOpenDone] = useState<ReadonlySet<string>>(new Set());
  const [pinned, setPinned] = useState<string | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [measure, setMeasure] = useState<GraphMeasure | null>(null);
  const canvasRef = useRef<HTMLDivElement>(null);
  const model = useMemo(() => buildGraphModel(tasks, roleNames, openDone), [tasks, roleNames, openDone]);
  const counts = useMemo(() => countTasks(tasks), [tasks]);

  // A new run starts closed and without a pin.
  const lastRun = useRef<string | undefined>(runId);
  useEffect(() => {
    if (lastRun.current === runId) return;
    lastRun.current = runId;
    setOpenDone(new Set());
    setPinned(null);
    setHover(null);
  }, [runId]);

  const toggleDone = useCallback((key: string): void => {
    setOpenDone((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  // The folded nodes of the run, whatever their state.
  const allFolded = useMemo(
    () =>
      buildGraphModel(tasks, roleNames).stations.flatMap((s) =>
        s.agents.flatMap((a) => (a.foldedKey !== null ? [a.foldedKey] : [])),
      ),
    [tasks, roleNames],
  );

  // A run with no active task opens its folded nodes ONCE (the person can
  // close them again); a selected finished task opens its node once, when it
  // is selected; a new run starts closed. The effect never re-opens a node
  // the person closed.
  const autoOpenedRun = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (counts.active > 0 || allFolded.length === 0) return;
    if (autoOpenedRun.current === runId) return;
    autoOpenedRun.current = runId;
    setOpenDone((prev) => {
      const next = new Set(prev);
      for (const k of allFolded) next.add(k);
      return next;
    });
  }, [counts.active, allFolded, runId]);

  const openedFor = useRef<string | null>(null);
  useEffect(() => {
    if (!selectedTaskId) {
      openedFor.current = null;
      return;
    }
    if (openedFor.current === selectedTaskId) return;
    const task = model.taskById.get(selectedTaskId);
    if (!task || !isFinishedTask(task)) {
      openedFor.current = selectedTaskId;
      return;
    }
    openedFor.current = selectedTaskId;
    const key = foldedNodeKey(areaOfTask(task), roleKeyOf(task));
    setOpenDone((prev) => {
      if (prev.has(key)) return prev;
      const next = new Set(prev);
      next.add(key);
      return next;
    });
  }, [selectedTaskId, model]);

  // Selecting a task replaces whatever station or specialist was pinned.
  useEffect(() => {
    if (selectedTaskId) setPinned(null);
  }, [selectedTaskId]);

  // What each task and each folded node hangs from: its specialist's key.
  const launches = useMemo(() => {
    const taskLaunch = new Map<string, string>();
    const doneLaunch = new Map<string, string>();
    for (const station of model.stations) {
      for (const agent of station.agents) {
        const agentKey = `agent:${agent.role}`;
        for (const task of [...agent.tasks, ...agent.foldedDone, ...agent.foldedDiscarded]) {
          taskLaunch.set(`task:${task.id}`, agentKey);
        }
        if (agent.foldedKey !== null) doneLaunch.set(agent.foldedKey, agentKey);
      }
    }
    return { taskLaunch, doneLaunch };
  }, [model]);

  /**
   * Read the real rectangles of the canvas (columns and drawn boxes) and the
   * geometry of the round mark each box draws: the station circle (its centre
   * is the rail's x, its bottom edge is where the rail leaves) and the status
   * dot of a task or folded node (the branch reaches its left edge).
   */
  const measureNow = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const cr = canvas.getBoundingClientRect();
    if (cr.width === 0 || cr.height === 0) return;
    const columns = new Map<string, { left: number; right: number }>();
    for (const el of canvas.querySelectorAll<HTMLElement>("[data-graph-column-box]")) {
      const id = el.dataset.graphColumnBox ?? "";
      if (!id) continue;
      const r = el.getBoundingClientRect();
      columns.set(id, { left: r.left - cr.left, right: r.right - cr.left });
    }
    const read = (attr: string, kind: MeasuredBox["kind"]): MeasuredBox[] => {
      const out: MeasuredBox[] = [];
      for (const el of canvas.querySelectorAll<HTMLElement>(`[data-graph-${attr}]`)) {
        const key = el.dataset.graphKey ?? "";
        if (!key) continue;
        const r = el.getBoundingClientRect();
        const column = Number(el.dataset.graphColumn ?? "-1");
        const col = columns.get(el.dataset.graphCol ?? "") ?? { left: r.left - cr.left, right: r.right - cr.left };
        const box: MeasuredBox = {
          key,
          kind,
          column,
          columnLeft: col.left,
          columnRight: col.right,
          tone: (el.dataset.graphTone as RailTone | undefined) ?? "idle",
          left: r.left - cr.left,
          right: r.right - cr.left,
          top: r.top - cr.top,
          bottom: r.bottom - cr.top,
        };
        const mark = el.querySelector<HTMLElement>("[data-graph-mark]");
        if (mark) {
          const mr = mark.getBoundingClientRect();
          box.mark = mark.dataset.graphMark === "station" ? "station" : "status";
          box.markCx = mr.left - cr.left + mr.width / 2;
          box.markCy = mr.top - cr.top + mr.height / 2;
          box.markR = mr.width / 2;
        }
        // A station's box is the whole button (circle + name + count): every
        // obstacle test uses its full rect; the guide and the rail use the
        // measured circle geometry instead (`markCx/Cy/R`).
        out.push(box);
      }
      return out;
    };
    const stations = read("station", "station");
    const agents = read("agent", "agent");
    const taskBoxes = read("task", "task");
    const done = read("done", "done");
    const bottom = [...stations, ...agents, ...taskBoxes, ...done].reduce((m, b) => Math.max(m, b.bottom), 0);
    setMeasure({ width: cr.width, height: cr.height, stations, agents, tasks: taskBoxes, done, bottom });
  }, []);

  // Measure after every render that can move a box: new data, another
  // selection (the selected node grows), a node opened or closed, the
  // catalog names arriving, a pin changing the ring. Never on the 1 s clock.
  useLayoutEffect(() => {
    measureNow();
  }, [measureNow, tasks, selectedTaskId, openDone, roleNames, pinned]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => measureNow());
    ro.observe(canvas);
    return () => ro.disconnect();
  }, [measureNow]);

  // "Show in graph": bring the selected node into view once per request,
  // after the layout that follows it (a folded node may just have opened).
  const revealed = useRef<number | null>(null);
  useEffect(() => {
    if (revealSelection === undefined || !selectedTaskId) return;
    if (revealed.current === revealSelection) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const target = canvas.querySelector<HTMLElement>(`[data-graph-key="${cssEscape(`task:${selectedTaskId}`)}"]`);
    if (!target) return;
    revealed.current = revealSelection;
    target.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [revealSelection, selectedTaskId, measure, openDone]);

  // Escape releases the pinned highlight (a dialog open above wins). The
  // focused node would keep its branch lit through focus, so blur it too.
  useEffect(() => {
    if (pinned === null) return;
    const onKey = (event: KeyboardEvent): void => {
      if (event.key !== "Escape") return;
      if (document.querySelector("dialog[open]")) return;
      setPinned(null);
      setHover(null);
      const active = document.activeElement;
      if (active instanceof HTMLElement && canvasRef.current?.contains(active)) active.blur();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [pinned]);

  const routes = useMemo(() => {
    if (!measure) return null;
    return layoutGraph(measure, launches.doneLaunch, launches.taskLaunch, model.edges, model.stations.length);
  }, [measure, model, launches]);

  const focusKey = hover ?? pinned ?? (selectedTaskId ? `task:${selectedTaskId}` : null);
  const lit = useMemo(
    () => (focusKey === null ? null : branchKeys(model, focusKey, openDone)),
    [model, focusKey, openDone],
  );

  const pin = useCallback((key: string): void => {
    setPinned((prev) => (prev === key ? null : key));
  }, []);

  const selectTask = useCallback(
    (taskId: string): void => {
      setPinned(null);
      onSelectTask(taskId);
    },
    [onSelectTask],
  );

  if (loading) return <p class="p-4 text-sm text-neutral-400">Loading the graph…</p>;

  if (model.empty) {
    return (
      <section class="flex min-h-0 flex-1 flex-col overflow-hidden" aria-label="Task graph">
        <div class="flex min-h-0 flex-1 items-center justify-center overflow-y-auto p-6">
          <div class="max-w-md rounded-lg border border-dashed border-neutral-800 bg-neutral-900 px-5 py-6 text-center">
            <h3 class="text-sm font-semibold text-neutral-50">No tasks yet</h3>
            <p class="mt-1 text-xs text-neutral-400">
              The orchestrator creates tasks as it works; as they appear the graph fills by area.
            </p>
          </div>
        </div>
      </section>
    );
  }

  // The canvas always leaves a channel to the right of the LAST column: an
  // origin line in the last column routes in that channel too. Each column's
  // minimum is its share of that budget: a column whose longest title needs
  // more lines gets more width, so a title wraps up to 4 lines instead of
  // being cut.
  const columnMin = columnMinWidths(model.stations);
  const minWidth =
    PAD * 2 +
    columnMin.reduce((sum, w) => sum + w, 0) +
    Math.max(0, model.stations.length - 1) * CHANNEL_GAP +
    CHANNEL_GAP +
    CHANNEL_TRAIL;
  const svgHeight = measure ? Math.max(measure.height, measure.bottom + 24) : 0;

  return (
    <section class="flex min-h-0 flex-1 flex-col overflow-hidden" aria-label="Task graph">
      <div class="hidden min-h-0 flex-1 overflow-auto p-2 sm:block">
        <div ref={canvasRef} class="relative min-h-full" style={{ minWidth: `${minWidth}px` }}>
          <div class="flex items-stretch" style={{ padding: `0 ${PAD}px`, gap: `${CHANNEL_GAP}px` }}>
            {model.stations.map((station, columnIndex) => (
              <GraphColumn
                key={station.area.id}
                station={station}
                columnIndex={columnIndex}
                columnMin={columnMin[columnIndex] ?? 118}
                selectedKey={selectedTaskId}
                pinnedKey={pinned}
                lit={lit}
                openDone={openDone}
                onPin={pin}
                onHover={setHover}
                onSelectTask={selectTask}
                onToggleDone={toggleDone}
              />
            ))}
            {/* The trailing channel: an origin line in the LAST column routes
                in the gutter right of it, never under the canvas bottom. */}
            <div aria-hidden="true" class="flex-none" style={{ width: `${CHANNEL_TRAIL}px` }} />
          </div>

          {measure && routes && (
            <svg
              aria-hidden="true"
              class="pointer-events-none absolute inset-0 overflow-visible"
              width={measure.width}
              height={svgHeight}
              viewBox={`0 0 ${measure.width} ${svgHeight}`}
            >
              {routes.guides.map((guide) => (
                <path
                  key={guide.id}
                  d={guide.d}
                  fill="none"
                  stroke="currentColor"
                  stroke-width={1}
                  class={`text-muted-600 opacity-60 ${dimLine(guide.nodes, lit)}`}
                />
              ))}
              {routes.rails.map((rail) => {
                const onBranch = lit !== null && rail.nodes.every((n) => lit.has(n));
                const flowing = rail.tone === "active" && onBranch;
                return (
                  <path
                    key={rail.id}
                    d={rail.d}
                    fill="none"
                    stroke="currentColor"
                    stroke-width={rail.tone === "active" ? 2.5 : 1.5}
                    stroke-linecap="round"
                    class={`${railClass(rail.tone)} ${dimLine(rail.nodes, lit)} ${
                      flowing ? "motion-safe:animate-rail-flow" : ""
                    }`}
                  />
                );
              })}
              {routes.branches.map((branch) => {
                const onBranch = lit !== null && lit.has(branch.node);
                const flowing = branch.tone === "active" && onBranch;
                return (
                  <path
                    key={branch.id}
                    d={branch.d}
                    fill="none"
                    stroke="currentColor"
                    stroke-width={branch.tone === "active" ? 2.5 : 1.5}
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    class={`${railClass(branch.tone)} ${dimLine([branch.node], lit)} ${
                      flowing ? "motion-safe:animate-rail-flow" : ""
                    }`}
                  />
                );
              })}
              {routes.origins.map((origin) => {
                // A shared span (the mother's lane, stub and arrow) lights
                // when the mother and at least ONE of her daughters are in
                // the branch; a daughter's own lane when she and the mother
                // are (see `OriginRoute.kind`).
                const on = lit !== null && originLit(origin, lit);
                return (
                  <g key={origin.id} class={dimLine(origin.nodes, lit)}>
                    <path
                      d={origin.d}
                      fill="none"
                      stroke="currentColor"
                      stroke-width={on ? 2.2 : 1.2}
                      stroke-dasharray={on ? "6 4" : "4 4"}
                      stroke-linecap="round"
                      stroke-linejoin="round"
                      class={on ? "text-primary-300" : "text-muted-600"}
                    />
                    <polygon points={origin.arrow} class={on ? "fill-primary-300" : "fill-muted-600"} />
                  </g>
                );
              })}
            </svg>
          )}
        </div>
      </div>

      <div class="min-h-0 flex-1 overflow-y-auto p-2 sm:hidden">
        {model.stations.filter((s) => s.hasWork).map((station) => (
          <StackedArea
            key={station.area.id}
            station={station}
            selectedKey={selectedTaskId}
            openDone={openDone}
            onSelectTask={selectTask}
            onToggleDone={toggleDone}
          />
        ))}
      </div>
    </section>
  );
}

function cssEscape(value: string): string {
  return value.replace(/["\\]/g, "\\$&");
}

/** Dim a node or line when a branch is lit and it is not part of it (text stays legible). */
function dimLine(nodes: readonly string[], lit: ReadonlySet<string> | null): string {
  if (lit === null) return "";
  return nodes.some((n) => lit.has(n)) ? "" : "opacity-40";
}

function StationCircle({ state, small }: { state: string; small?: boolean }) {
  const icon = STATION_ICON[state] ?? STATION_ICON.empty!;
  const size = small ? "h-5 w-5 text-[10px]" : "h-6 w-6 text-[11px]";
  return (
    <span
      aria-hidden="true"
      data-graph-mark="station"
      class={`inline-flex flex-none items-center justify-center rounded-full border font-semibold ${size} ${icon.cls}`}
    >
      {icon.glyph}
    </span>
  );
}

/**
 * Minimum width of every column of the graph, summing to the width the
 * 118 px-per-column layout always had (so the page still fits at 1280 with
 * the chat open). A column's minimum is 118 px, or more when its longest
 * task title does not fit in three lines at that width (the title block has
 * 66 px there). Width above 118 px comes from the columns that do not need
 * it, proportionally, and a column never shrinks below 90 px (the folded
 * node's label must still fit).
 */
function columnMinWidths(stations: GraphStation[]): number[] {
  const budget = stations.reduce((sum, s) => sum + (s.hasWork ? 118 : 76), 0);
  const need = stations.map((s) => {
    if (!s.hasWork) return 76;
    let longest = 0;
    for (const agent of s.agents) {
      for (const task of agent.tasks) longest = Math.max(longest, task.title.length);
    }
    // An 11 px title averages ~5.4 px per character; three lines need a text
    // block of `ceil(longest * 5.4 / 3)` px, plus the node indent (32), dot
    // gutter (12), text pad (6) and right margin (4).
    const threeLines = Math.ceil((longest * 5.4) / 3) + 54;
    return Math.min(200, Math.max(118, threeLines));
  });
  const asked = need.reduce((sum, w) => sum + w, 0);
  if (asked <= budget) return need;
  // Over budget: the surplus comes off the columns that are still at 118,
  // never below 90 px.
  const over = asked - budget;
  const floor = 90;
  const donors = need.filter((w) => w === 118).length;
  if (donors === 0) return need;
  const cut = Math.min(over / donors, 118 - floor);
  return need.map((w) => (w === 118 ? w - cut : w));
}

function GraphColumn({
  station,
  columnIndex,
  columnMin,
  selectedKey,
  pinnedKey,
  lit,
  openDone,
  onPin,
  onHover,
  onSelectTask,
  onToggleDone,
}: {
  station: GraphStation;
  columnIndex: number;
  /** This column's share of the canvas width (see `columnMinWidths`). */
  columnMin: number;
  selectedKey: string | null;
  pinnedKey: string | null;
  lit: ReadonlySet<string> | null;
  openDone: ReadonlySet<string>;
  onPin: (key: string) => void;
  onHover: (key: string | null) => void;
  onSelectTask: (taskId: string) => void;
  onToggleDone: (key: string) => void;
}) {
  const tone = stationTone(station);
  const stationKey = `station:${station.area.id}`;
  const pinned = pinnedKey === stationKey;
  // Wider columns where there is more work: the column grows in proportion to
  // its specialists' content (the minimum already carries the title room).
  const work = station.agents.reduce(
    (sum, a) => sum + 1 + Math.max(1, Math.ceil(a.tasks.length / 2)),
    0,
  );
  return (
    <div
      data-graph-column-box={station.area.id}
      style={
        station.hasWork
          ? { flexGrow: Math.max(1, Math.min(6, work)), minWidth: `${Math.round(columnMin)}px` }
          : undefined
      }
      class={`flex flex-col ${station.hasWork ? "flex-1 basis-0" : "w-[76px] min-w-0 flex-none"}`}
    >
      {/* The station: the circle sits left of the column and its centre is the
          rail's x; the name and count hang below it, right of the rail. */}
      <button
        type="button"
        data-graph-station={station.area.id}
        data-graph-key={stationKey}
        data-graph-column={columnIndex}
        data-graph-col={station.area.id}
        data-graph-tone={tone}
        aria-label={stationAria(station)}
        aria-pressed={pinned ? "true" : "false"}
        onMouseEnter={() => onHover(stationKey)}
        onMouseLeave={() => onHover(null)}
        onFocus={() => onHover(stationKey)}
        onBlur={() => onHover(null)}
        onClick={() => onPin(stationKey)}
        class={`mb-2 flex min-w-0 flex-col items-start rounded-lg pb-1 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
          station.hasWork ? "" : "opacity-60"
        } ${lit !== null && !lit.has(stationKey) ? "opacity-50" : ""} ${
          pinned ? "bg-primary-900/20 ring-1 ring-primary-400" : "hover:bg-neutral-800/40"
        }`}
      >
        <StationCircle state={stationCircleState(station)} />
        <span class="mt-1 flex w-full min-w-0 flex-col pl-[20px]">
          <span
            class={`text-[12px] font-semibold leading-tight ${
              station.hasWork ? "text-neutral-100" : "text-neutral-400"
            }`}
          >
            {station.area.label}
          </span>
          <span class="text-[10px] leading-tight text-neutral-400">{station.countLabel || "No tasks"}</span>
        </span>
      </button>

      <div class="flex min-w-0 flex-1 flex-col gap-2 pt-3">
        {station.agents.map((agent) => {
          const agentKey = `agent:${agent.role}`;
          const agentPinned = pinnedKey === agentKey;
          return (
            <div key={agent.role} class="flex min-w-0 flex-col">
              <button
                type="button"
                data-graph-agent={agent.role}
                data-graph-key={agentKey}
                data-graph-column={columnIndex}
                data-graph-col={station.area.id}
                data-graph-tone={agent.tone}
                aria-label={`${agent.label} — ${agent.stateLabel}`}
                aria-pressed={agentPinned ? "true" : "false"}
                onMouseEnter={() => onHover(agentKey)}
                onMouseLeave={() => onHover(null)}
                onFocus={() => onHover(agentKey)}
                onBlur={() => onHover(null)}
                onClick={() => onPin(agentKey)}
                class={`ml-[12px] mr-1 mb-0.5 flex min-w-0 items-center gap-1 rounded-full border px-1.5 py-1 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
                  agent.tone === "active" ? "border-primary-600 bg-primary-900/20" : "border-neutral-700 bg-neutral-900"
                } ${lit !== null && !lit.has(agentKey) ? "opacity-50" : ""} ${
                  agentPinned ? "ring-1 ring-primary-400" : ""
                } hover:bg-neutral-800`}
              >
                <span
                  aria-hidden="true"
                  class={`inline-flex h-5 w-5 flex-none items-center justify-center rounded-full text-[9px] font-semibold ${categoryOf(agent.role).badgeClass}`}
                >
                  {roleInitials(agent.role)}
                </span>
                <span class="flex min-w-0 flex-col">
                  <span
                    class="line-clamp-2 min-w-0 break-normal hyphens-none text-[12px] font-medium leading-tight text-neutral-50"
                    title={agent.label}
                  >
                    {agent.label}
                  </span>
                  <span
                    class={`text-[10px] leading-tight ${
                      agent.tone === "active" ? "text-primary-300" : "text-neutral-400"
                    }`}
                  >
                    {agent.stateLabel}
                  </span>
                </span>
              </button>

              <div class="flex min-w-0 flex-col gap-0.5">
                {agent.tasks.map((task) => (
                  <GraphTaskNode
                    key={task.id}
                    task={task}
                    keyName={`task:${task.id}`}
                    columnIndex={columnIndex}
                    columnId={station.area.id}
                    tone={agent.tone}
                    selected={selectedKey === task.id}
                    lit={lit}
                    onHover={onHover}
                    onSelectTask={onSelectTask}
                  />
                ))}
                {agent.foldedKey !== null && (
                  <FoldedNode
                    agent={agent}
                    foldedKey={agent.foldedKey}
                    columnIndex={columnIndex}
                    columnId={station.area.id}
                    open={openDone.has(agent.foldedKey)}
                    lit={lit}
                    onToggle={onToggleDone}
                    onHover={onHover}
                  />
                )}
                {agent.foldedKey !== null && openDone.has(agent.foldedKey) && (
                  <OpenDoneTasks
                    agent={agent}
                    columnIndex={columnIndex}
                    columnId={station.area.id}
                    selectedKey={selectedKey}
                    lit={lit}
                    onHover={onHover}
                    onSelectTask={onSelectTask}
                  />
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

/** The tasks of an opened "done" node: each one a node of its own, selectable and with its own branch. */
function OpenDoneTasks({
  agent,
  columnIndex,
  columnId,
  selectedKey,
  lit,
  onHover,
  onSelectTask,
}: {
  agent: { foldedDone: PwnAgentTask[]; foldedDiscarded: PwnAgentTask[] };
  columnIndex: number;
  columnId: string;
  selectedKey: string | null;
  lit: ReadonlySet<string> | null;
  onHover: (key: string | null) => void;
  onSelectTask: (taskId: string) => void;
}) {
  const finished = useMemo(
    () =>
      [...agent.foldedDone, ...agent.foldedDiscarded].sort(
        (a, b) =>
          (taskStateOf(a.status).id === "done" ? 0 : 1) - (taskStateOf(b.status).id === "done" ? 0 : 1) ||
          (b.closed_at ?? "").localeCompare(a.closed_at ?? ""),
      ),
    [agent.foldedDone, agent.foldedDiscarded],
  );
  return (
    <>
      {finished.map((task) => (
        <GraphTaskNode
          key={task.id}
          task={task}
          keyName={`task:${task.id}`}
          columnIndex={columnIndex}
          columnId={columnId}
          tone="done"
          selected={selectedKey === task.id}
          lit={lit}
          onHover={onHover}
          onSelectTask={onSelectTask}
        />
      ))}
    </>
  );
}

function GraphTaskNode({
  task,
  keyName,
  columnIndex,
  columnId,
  tone,
  selected,
  lit,
  onHover,
  onSelectTask,
}: {
  task: PwnAgentTask;
  keyName: string;
  columnIndex: number;
  columnId: string;
  tone: RailTone;
  selected: boolean;
  lit: ReadonlySet<string> | null;
  onHover: (key: string | null) => void;
  onSelectTask: (taskId: string) => void;
}) {
  const state = taskStateOf(task.status);
  const dot =
    state.id === "working"
      ? "bg-primary-400"
      : state.id === "needs_you"
        ? "bg-warning-400"
        : state.id === "blocked"
          ? "bg-danger-400"
          : state.id === "discarded"
            ? "bg-neutral-600"
            : "bg-neutral-500";
  return (
    <button
      type="button"
      data-graph-task={task.id}
      data-graph-key={keyName}
      data-graph-column={columnIndex}
      data-graph-col={columnId}
      data-graph-tone={tone}
      data-task-id={task.id}
      aria-pressed={selected ? "true" : "false"}
      aria-label={`${task.title} — ${state.label}`}
      onMouseEnter={() => onHover(keyName)}
      onMouseLeave={() => onHover(null)}
      onFocus={() => onHover(keyName)}
      onBlur={() => onHover(null)}
      onClick={() => onSelectTask(task.id)}
      class={`ml-[32px] mr-1 flex min-w-0 items-start rounded-md py-1 pr-1 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
        selected ? "bg-primary-900/30 ring-1 ring-primary-400" : "hover:bg-neutral-800/70"
      } ${lit !== null && !lit.has(keyName) ? "opacity-50" : ""}`}
    >
      {/* The status dot sits 6 px from the node's left edge and a 6 px gap
          follows it before the text; the text takes the rest of the width. */}
      <span class="mt-[3px] flex h-3 w-[12px] flex-none items-center justify-start pl-[6px]" aria-hidden="true">
        <span data-graph-mark="status" class={`inline-block h-1.5 w-1.5 rounded-full ${dot}`} />
      </span>
      <span class="line-clamp-4 min-w-0 break-normal hyphens-none pl-[6px] text-[11px] leading-snug text-neutral-100" title={task.title}>
        {task.title}
      </span>
    </button>
  );
}

function FoldedNode({
  agent,
  foldedKey,
  columnIndex,
  columnId,
  open,
  lit,
  onToggle,
  onHover,
}: {
  agent: { label: string; foldedLabel: string };
  foldedKey: string;
  columnIndex: number;
  columnId: string;
  open: boolean;
  lit: ReadonlySet<string> | null;
  onToggle: (key: string) => void;
  onHover: (key: string | null) => void;
}) {
  return (
    <button
      type="button"
      data-graph-done={foldedKey}
      data-graph-key={foldedKey}
      data-graph-column={columnIndex}
      data-graph-col={columnId}
      data-graph-tone="done"
      aria-expanded={open ? "true" : "false"}
      aria-label={`${agent.foldedLabel}, ${agent.label}`}
      onMouseEnter={() => onHover(foldedKey)}
      onMouseLeave={() => onHover(null)}
      onFocus={() => onHover(foldedKey)}
      onBlur={() => onHover(null)}
      onClick={() => onToggle(foldedKey)}
      class={`ml-[32px] mr-1 flex min-w-0 items-start rounded-md py-1 pr-1 text-left text-[11px] text-neutral-300 hover:bg-neutral-800/70 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
        lit !== null && !lit.has(foldedKey) ? "opacity-50" : ""
      }`}
    >
      <span
        class="mt-[3px] flex h-3 w-[14px] flex-none items-center justify-start pl-[6px] text-[9px]"
        aria-hidden="true"
      >
        <span data-graph-mark="status" class="inline-flex h-3 w-3 items-center justify-center">
          <span class="inline-block h-1.5 w-1.5 rounded-full bg-neutral-600" />
        </span>
      </span>
      {/* A hanging indent: a wrapped line lines up with the first one (the
          arrow glyph sits inside the text block, not outside it). */}
      <span class="flex min-w-0 pl-1.5 leading-tight">
        <span aria-hidden="true" class="w-[10px] flex-none">
          {open ? "▾" : "▸"}
        </span>
        <span class="min-w-0">{agent.foldedLabel}</span>
      </span>
    </button>
  );
}

function StackedArea({
  station,
  selectedKey,
  openDone,
  onSelectTask,
  onToggleDone,
}: {
  station: GraphStation;
  selectedKey: string | null;
  openDone: ReadonlySet<string>;
  onSelectTask: (taskId: string) => void;
  onToggleDone: (key: string) => void;
}) {
  return (
    <section data-graph-station={station.area.id} class="mb-3">
      <header class="flex items-center gap-2 border-b border-neutral-800 pb-1">
        <StationCircle state={stationCircleState(station)} small />
        <h3 class="text-xs font-semibold text-neutral-50">{station.area.label}</h3>
        <span class="truncate text-[11px] text-neutral-400">{station.countLabel || "No tasks"}</span>
      </header>
      {station.agents.map((agent) => (
        <div key={agent.role} class="mt-2">
          <p class="flex items-center gap-1.5 px-0.5 text-[11px] font-medium text-neutral-300">
            <span
              aria-hidden="true"
              class={`inline-flex h-5 w-5 flex-none items-center justify-center rounded-full text-[9px] font-semibold ${categoryOf(agent.role).badgeClass}`}
            >
              {roleInitials(agent.role)}
            </span>
            <span class="truncate">{agent.label}</span>
            <span class="truncate text-neutral-400">— {agent.stateLabel}</span>
          </p>
          <ul class="mt-1 space-y-1">
            {agent.tasks.map((task) => (
              <StackedTask key={task.id} task={task} selected={selectedKey === task.id} onSelectTask={onSelectTask} />
            ))}
          </ul>
          {agent.foldedKey !== null && (
            <div class="mt-1">
              <button
                type="button"
                aria-expanded={openDone.has(agent.foldedKey) ? "true" : "false"}
                aria-label={`${agent.foldedLabel}, ${agent.label}`}
                onClick={() => onToggleDone(agent.foldedKey!)}
                class="flex w-full items-start px-0.5 pl-2 text-left text-[11px] text-neutral-400 focus-visible:outline-2 focus-visible:outline-primary-400"
              >
                <span class="min-w-0">
                  <span aria-hidden="true" class="text-[9px]">
                    {openDone.has(agent.foldedKey) ? "▾" : "▸"}{" "}
                  </span>
                  {agent.foldedLabel}
                </span>
              </button>
              {openDone.has(agent.foldedKey) && (
                <ul class="mt-1 space-y-1">
                  {[...agent.foldedDone, ...agent.foldedDiscarded].map((task) => (
                    <StackedTask
                      key={task.id}
                      task={task}
                      selected={selectedKey === task.id}
                      onSelectTask={onSelectTask}
                    />
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      ))}
    </section>
  );
}

function StackedTask({
  task,
  selected,
  onSelectTask,
}: {
  task: PwnAgentTask;
  selected: boolean;
  onSelectTask: (taskId: string) => void;
}) {
  const state = taskStateOf(task.status);
  return (
    <li>
      <button
        type="button"
        data-task-id={task.id}
        aria-pressed={selected ? "true" : "false"}
        aria-label={`${task.title} — ${state.label}`}
        onClick={() => onSelectTask(task.id)}
        class={`flex w-full min-w-0 items-center gap-2 rounded-md border px-2 py-1.5 text-left text-xs focus-visible:outline-2 focus-visible:outline-primary-400 ${
          selected ? "border-primary-400 bg-primary-900/20" : "border-neutral-800 bg-neutral-900 hover:bg-neutral-800"
        }`}
      >
        <span class="min-w-0 flex-1 truncate text-neutral-100" title={task.title}>
          {task.title}
        </span>
        <span class="flex-none text-[11px] text-neutral-400">{state.label}</span>
      </button>
    </li>
  );
}
