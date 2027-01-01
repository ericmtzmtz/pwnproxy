/**
 * Pure model and route plan of the Graph view of a run.
 *
 * The graph answers "who takes part, where they sit and what came out of
 * what": every area of `BOARD_AREAS` is a station in its own place, the
 * specialists of an area are pills under their station, and each task hangs
 * under its specialist. Nothing here measures the DOM: the component measures
 * the real rectangles and calls `layoutGraph`, which returns every path of
 * the picture (rails, station guides, branches, origin lines).
 *
 * It reuses `groupBoard` / `groupAgents` / `countTasks` / `taskStateOf` from
 * `boardModel.ts`, so a count can never disagree with the Board.
 */
import {
  areaOf,
  areaStationState,
  groupAgents,
  groupBoard,
  specialistName,
  taskStateOf,
  type AreaStationState,
  type BoardArea,
  type BoardColumn,
  type RoleNameMap,
} from "./boardModel.ts";
import type { PwnAgentTask } from "../../api/pwnagent/types.ts";

/* ------------------------------------------------------------------------- */
/* Model                                                                      */
/* ------------------------------------------------------------------------- */

/** Tone of a rail or a branch: something in progress, something finished, or quiet. */
export type RailTone = "active" | "done" | "idle";

/** One specialist row of the graph: its pill and its tasks under it. */
export interface GraphAgent {
  /** Role key (`api-audit`). */
  role: string;
  /** Catalog name when known (`API audit`), else the key-derived label. */
  label: string;
  /** Active tasks in the Board's reading order (urgent first, then priority, oldest). */
  tasks: PwnAgentTask[];
  /** Done tasks folded into the "N done" node of this specialist, newest first. */
  foldedDone: PwnAgentTask[];
  /** Discarded tasks folded with the done ones, counted apart, newest first. */
  foldedDiscarded: PwnAgentTask[];
  /** Node key of the folded node (`done:<area>:<role>`), present only when the node is drawn. */
  foldedKey: string | null;
  /** True when every task of this specialist is folded (no active task). */
  onlyFinished: boolean;
  /** True when a task of this specialist is in progress (`in_progress`). */
  working: boolean;
  /** True when a task of this specialist waits for the person (`awaiting_human`). */
  needsYou: boolean;
  /** "Working" only for `in_progress`; else "Needs you", "Blocked", "Proposed", "Done", "Discarded", the server's word, or "No tasks". */
  stateLabel: string;
  /** "3 done", "3 done · 1 discarded", "1 discarded" or "". */
  foldedLabel: string;
  /** Tone of this specialist's rail and its branches. */
  tone: RailTone;
}

/** One station of the graph: an area of work, its state and its specialists. */
export interface GraphStation {
  area: BoardArea;
  /** What the station circle shows, from the area's own tasks. */
  state: AreaStationState;
  /** True when the area has a task that waits for the person: it always wins over "working". */
  needsYou: boolean;
  /** True when the area has a task in progress (`in_progress`). */
  working: boolean;
  /** The area's column as the Board groups it (same counts, same order). */
  column: BoardColumn;
  /** Specialists with at least one task of this area, in the Board's role order. */
  agents: GraphAgent[];
  /** False for an area with no task of this run: always shown, faint, in its place. */
  hasWork: boolean;
  /** The line under the station name: "1 working · 1 needs you · 4 done". */
  countLabel: string;
}

/** One origin line of the graph: a task and the task it came from (`parent_id`). */
export interface GraphEdge {
  /** Node key of the child: its id, or the folded node it hides in. */
  child: string;
  /** Node key of the parent: its id, or the folded node it hides in. */
  parent: string;
  /** Id of the parent task. */
  parentId: string;
}

/** Everything the graph view renders, computed once from the run's tasks. */
export interface GraphModel {
  /** Every station in BOARD_AREAS order; `other` only when it has a task. */
  stations: GraphStation[];
  /** Origin lines after dropping absent, self, circular and unplottable ones. */
  edges: GraphEdge[];
  /** Every task by id, for lookups while measuring and routing. */
  taskById: ReadonlyMap<string, PwnAgentTask>;
  /** True when there is no task at all. */
  empty: boolean;
}

/** Node key of a specialist's folded node. */
export function foldedNodeKey(areaId: string, role: string): string {
  return `done:${areaId}:${role}`;
}

/** True when a task is finished (done or discarded): it folds into a "done" node. */
export function isFinishedTask(task: Pick<PwnAgentTask, "status">, paused = false): boolean {
  const state = taskStateOf(task.status, paused).id;
  return state === "done" || state === "discarded";
}

function roleOf(task: PwnAgentTask): string {
  return (task.role ?? "").trim() || "unknown";
}

/** The line under a station name, e.g. "1 working · 1 needs you · 4 done · 1 discarded". */
export function stationCountLabel(column: BoardColumn, paused = false): string {
  const parts: string[] = [];
  const active = column.active;
  const count = (id: string): number => active.filter((t) => taskStateOf(t.status, paused).id === id).length;
  const working = count("working");
  const pausedCount = count("paused");
  const needsYou = count("needs_you");
  const blocked = count("blocked");
  const proposed = count("proposed");
  const unknown = active.filter((t) => taskStateOf(t.status, paused).id === "unknown");
  if (working > 0) parts.push(`${working} working`);
  if (pausedCount > 0) parts.push(`${pausedCount} paused`);
  if (needsYou > 0) parts.push(`${needsYou} needs you`);
  if (blocked > 0) parts.push(`${blocked} blocked`);
  if (proposed > 0) parts.push(`${proposed} proposed`);
  if (unknown.length > 0) parts.push(`${unknown.length} ${taskStateOf(unknown[0]!.status, paused).label}`);
  if (column.done.length > 0) parts.push(`${column.done.length} done`);
  if (column.discarded.length > 0) parts.push(`${column.discarded.length} discarded`);
  return parts.join(" · ");
}

/**
 * Group a run's tasks into graph stations. Same grouping and order as the
 * Board (`groupBoard`) plus the specialist rows of `groupAgents`, so the two
 * views can never disagree about a count or an order.
 *
 * A finished task (done or discarded) folds into its specialist's `<n> done`
 * node. When `openDone` names that node key, the node is opened: each
 * finished task is then a node of its own, drawn after the folded label row,
 * so an origin line can reach the concrete task and the task can be selected.
 */
export function buildGraphModel(
  tasks: PwnAgentTask[],
  names?: RoleNameMap,
  openDone: ReadonlySet<string> = new Set(),
  paused = false,
): GraphModel {
  const board = groupBoard(tasks, paused);
  const grouped = groupAgents(tasks, paused);
  const roleOrder = new Map<string, number>();
  grouped.agents.forEach((agent, index) => roleOrder.set(agent.role, index));

  const taskById = new Map<string, PwnAgentTask>();
  for (const task of tasks) taskById.set(task.id, task);

  const stations: GraphStation[] = [];
  for (const column of board.columns) {
    const activeByRole = new Map<string, PwnAgentTask[]>();
    const doneByRole = new Map<string, PwnAgentTask[]>();
    const discardedByRole = new Map<string, PwnAgentTask[]>();
    const push = (map: Map<string, PwnAgentTask[]>, role: string, task: PwnAgentTask): void => {
      const list = map.get(role);
      if (list) list.push(task);
      else map.set(role, [task]);
    };
    for (const task of column.active) push(activeByRole, roleOf(task), task);
    for (const task of column.done) push(doneByRole, roleOf(task), task);
    for (const task of column.discarded) push(discardedByRole, roleOf(task), task);
    const roles = new Set([...activeByRole.keys(), ...doneByRole.keys(), ...discardedByRole.keys()]);
    const ordered = [...roles].sort(
      (a, b) =>
        (roleOrder.get(a) ?? Number.MAX_SAFE_INTEGER) - (roleOrder.get(b) ?? Number.MAX_SAFE_INTEGER) ||
        a.localeCompare(b),
    );

    const agents: GraphAgent[] = ordered.map((role) => {
      const active = activeByRole.get(role) ?? [];
      const foldedDone = doneByRole.get(role) ?? [];
      const foldedDiscarded = discardedByRole.get(role) ?? [];
      const key = foldedNodeKey(column.area.id, role);
      const finishedCount = foldedDone.length + foldedDiscarded.length;
      const opened = finishedCount > 0 && openDone.has(key);
      void opened;
      const taskStates = active.map((task) => taskStateOf(task.status, paused).id);
      const working = taskStates.includes("working");
      const heldPaused = taskStates.includes("paused");
      const needsYou = taskStates.includes("needs_you");
      const blocked = taskStates.includes("blocked");
      const proposed = taskStates.includes("proposed");
      // A specialist whose finished tasks were ALL discarded never says
      // "Done": the folded node reads "1 discarded" and the specialist
      // "Discarded" (a station with only discarded tasks says so too).
      const discardedOnly = active.length === 0 && foldedDone.length === 0 && foldedDiscarded.length > 0;
      // Same order as the Board's `STATE_ORDER`: holding for the resume
      // (`paused`) never hides something the person can do: a task waiting for
      // them (`needs_you`) still says so on a paused run, before «Paused».
      const stateLabel = working
        ? "Working"
        : needsYou
          ? "Needs you"
          : heldPaused
            ? "Paused"
            : blocked
              ? "Blocked"
              : proposed
                ? "Proposed"
                : active.length > 0
                  ? taskStateOf(active[0]!.status, paused).label
                  : discardedOnly
                    ? "Discarded"
                    : finishedCount > 0
                      ? "Done"
                      : "No tasks";
      const tone: RailTone = working
        ? "active"
        : needsYou || heldPaused || blocked || proposed
          ? "idle"
          : finishedCount > 0 && active.length === 0
            ? "done"
            : "idle";
      const foldedLabel =
        finishedCount === 0
          ? ""
          : foldedDone.length === 0
            ? `${foldedDiscarded.length} discarded`
            : foldedDiscarded.length > 0
              ? `${foldedDone.length} done · ${foldedDiscarded.length} discarded`
              : `${foldedDone.length} done`;
      return {
        role,
        label: specialistName(role, names),
        tasks: active,
        // The folded row stays as the open/close header even when opened: the
        // concrete tasks render under it, and the header keeps the count.
        foldedDone,
        foldedDiscarded,
        foldedKey: finishedCount > 0 ? key : null,
        onlyFinished: active.length === 0 && finishedCount > 0,
        working,
        needsYou,
        stateLabel,
        foldedLabel,
        tone,
      };
    });
    stations.push({
      area: column.area,
      state: areaStationState(column, paused),
      needsYou: column.active.some((task) => taskStateOf(task.status, paused).id === "needs_you"),
      working: column.active.some((task) => taskStateOf(task.status, paused).id === "working"),
      column,
      agents,
      hasWork: column.total > 0,
      countLabel: stationCountLabel(column, paused),
    });
  }

  // Every area of BOARD_AREAS is a station in its own place, even when this
  // run has no task in it (it stays faint and narrow). `other` is the
  // catch-all: it only earns a station when it has a task.
  for (const area of board.emptyAreas) {
    if (area.id === "other") continue;
    stations.push({
      area,
      state: "empty",
      needsYou: false,
      working: false,
      column: { area, active: [], done: [], discarded: [], total: 0 },
      agents: [],
      hasWork: false,
      countLabel: "",
    });
  }
  stations.sort((a, b) => areaOrder(a.area.id) - areaOrder(b.area.id));

  const edges = buildEdges(tasks, taskById, openDone);

  return { stations, edges, taskById, empty: board.empty };
}

function areaOrder(id: string): number {
  const order = ["scope", "surface", "testing", "chains", "validation", "report", "other"];
  const index = order.indexOf(id);
  return index < 0 ? order.length : index;
}

/**
 * Origin lines from `parent_id`. A line needs both ends drawn for the user:
 * - the parent is not a task of this run (absent) -> dropped;
 * - `parent_id === id` (self) -> dropped;
 * - following `parent_id` comes back to the child (circular) -> dropped;
 * - the parent is hidden inside a "done" node the user has not opened ->
 *   dropped (it would point at a node that does not stand for the parent);
 * - both ends land on the same drawn node -> dropped.
 *
 * A child hidden in a closed folded node keeps its line: the line leaves
 * the folded node of the specialist (that node stands for the finished
 * tasks of the specialist). While the child's node is open, the line leaves
 * the child's own task (the key is the task id).
 */
export function buildEdges(
  tasks: PwnAgentTask[],
  taskById: ReadonlyMap<string, PwnAgentTask>,
  openDone: ReadonlySet<string> = new Set(),
): GraphEdge[] {
  const edges: GraphEdge[] = [];
  for (const task of tasks) {
    const parentId = (task.parent_id ?? "").trim();
    if (!parentId || parentId === task.id) continue;
    const parent = taskById.get(parentId);
    if (!parent) continue;
    if (createsCycle(task.id, parentId, taskById)) continue;
    const childKey = drawnKeyOf(task, openDone);
    const parentKey = drawnKeyOf(parent, openDone);
    if (childKey === parentKey) continue;
    edges.push({ child: childKey, parent: parentKey, parentId });
  }
  return edges;
}

/** The key a task is drawn at: `task:<id>`, or its folded node; a finished task's node exists even when closed. */
function drawnKeyOf(task: PwnAgentTask, openDone: ReadonlySet<string>): string {
  if (!isFinishedTask(task)) return `task:${task.id}`;
  const folded = foldedNodeKey(areaOf(task.role).id, roleOf(task));
  if (openDone.has(folded)) return `task:${task.id}`;
  return folded;
}

function createsCycle(childId: string, parentId: string, byId: ReadonlyMap<string, PwnAgentTask>): boolean {
  const seen = new Set<string>();
  let cursor: string | null = parentId;
  while (cursor && !seen.has(cursor)) {
    if (cursor === childId) return true;
    seen.add(cursor);
    const node = byId.get(cursor);
    const next = (node?.parent_id ?? "").trim();
    cursor = next && next !== cursor ? next : null;
  }
  return false;
}

/** State word of a station for the graph badge (the label under the icon). */
export function stationStateLabel(state: AreaStationState): string {
  switch (state) {
    case "working":
      return "Working";
    case "needs_you":
      return "Needs you";
    case "paused":
      return "Paused";
    case "blocked":
      return "Blocked";
    case "proposed":
      return "Proposed";
    case "done":
      return "Done";
    case "discarded":
      return "Discarded";
    case "unknown":
      return "No status";
    case "empty":
      return "No tasks";
  }
}

/** Task key as the graph model names it (`task:<id>`), or the folded node key when folded. */
export function taskKey(task: PwnAgentTask, openDone: ReadonlySet<string>): string {
  if (!isFinishedTask(task)) return `task:${task.id}`;
  const folded = foldedNodeKey(areaOf(task.role).id, roleOf(task));
  return openDone.has(folded) ? `task:${task.id}` : folded;
}

/* ------------------------------------------------------------------------- */
/* Gutters: only the ones an origin line needs                                */
/* ------------------------------------------------------------------------- */

/** A gutter with no origin line in it: the gap between two columns' cards. */
export const GRAPH_GUTTER_LEAN = 8;
/** A gutter an origin line runs through: the channel's own width. */
export const GRAPH_CHANNEL_GAP = 24;

/**
 * Station index of every task id (the station of the task's role): the map
 * `gutterWidths` needs to place a `task:<id>` edge end in its column.
 *
 * Every task of the station counts, not only the active ones: an opened
 * folded node draws its finished tasks as nodes of their own (`task:<id>`,
 * see `taskKey`), and their origin lines need their column's channel too.
 */
export function taskColumns(model: GraphModel): ReadonlyMap<string, number> {
  const out = new Map<string, number>();
  model.stations.forEach((station, i) => {
    for (const agent of station.agents) {
      for (const task of agent.tasks) out.set(task.id, i);
      for (const task of agent.foldedDone) out.set(task.id, i);
      for (const task of agent.foldedDiscarded) out.set(task.id, i);
    }
  });
  return out;
}

/**
 * Width of every gutter of the graph, one entry per gap the row draws:
 * `stations.length` entries — `[0]` the gutter between column 0 and 1, ...,
 * `[n-2]` between column n-2 and n-1, and `[n-1]` the trailing channel right
 * of the last column. (A single station still gets one entry: its trailing
 * channel.)
 *
 * An origin line runs in the channel right of its column, so a gutter is
 * `GRAPH_CHANNEL_GAP` wide when a line passes through it: the child's lane in the
 * channel right of the child's column, the mother's lane in the channel right
 * of the mother's, and the corridor crossing every gutter between the two
 * columns. A gutter with none of that keeps `GRAPH_GUTTER_LEAN`: the guide
 * between stations runs from circle to circle through the columns, never in
 * the gutter.
 *
 * `taskColumn` maps a task id to its station index (the station of the task's
 * role); a key that is not a task, folded node or station, and not in that
 * map, widens nothing.
 */
export function gutterWidths(
  stations: ReadonlyArray<{ area: { id: string }; agents: ReadonlyArray<{ role: string }> }>,
  edges: readonly { child: string; parent: string }[],
  taskColumn: ReadonlyMap<string, number>,
): number[] {
  const width = new Array<number>(Math.max(1, stations.length)).fill(GRAPH_GUTTER_LEAN);
  if (edges.length === 0) return width;
  const stationOfArea = new Map<string, number>();
  const stationOfRole = new Map<string, number>();
  stations.forEach((s, i) => {
    stationOfArea.set(s.area.id, i);
    for (const a of s.agents) stationOfRole.set(a.role, i);
  });
  const stationOf = (key: string): number | undefined => {
    if (key.startsWith("station:")) return stationOfArea.get(key.slice("station:".length));
    if (key.startsWith("agent:")) return stationOfRole.get(key.slice("agent:".length));
    if (key.startsWith("done:")) return stationOfArea.get(key.split(":")[1] ?? "");
    if (key.startsWith("task:")) return taskColumn.get(key.slice("task:".length));
    return undefined;
  };
  const use = (k: number): void => {
    if (k >= 0 && k < width.length) width[k] = GRAPH_CHANNEL_GAP;
  };
  for (const edge of edges) {
    const c = stationOf(edge.child);
    const p = stationOf(edge.parent);
    if (c === undefined || p === undefined) continue;
    // The child's lane (the channel right of its column) and the mother's.
    use(c);
    use(p);
    // The corridor crosses every gutter strictly between the two columns.
    const lo = Math.min(c, p);
    const hi = Math.max(c, p);
    for (let k = lo + 1; k < hi; k += 1) use(k);
  }
  return width;
}

/* ------------------------------------------------------------------------- */
/* Column widths: the longest word of every column sets its floor             */
/* ------------------------------------------------------------------------- */

/**
 * Width of a column with no task: the circle and the area's name under it in
 * 11 px type. The narrowest the graph draws, because every pixel it does not
 * take goes to the areas with work.
 */
export const GRAPH_EMPTY_COLUMN = 56;
/** Narrowest a column with work may be when its words would allow less. */
export const GRAPH_WORK_FLOOR = 112;
/**
 * Widest a column goes because of one word. A word that does not fit at 200
 * px breaks inside itself — the only case the graph allows that.
 */
export const GRAPH_WORK_CAP = 200;
/** Horizontal padding the canvas row puts on each side of the columns. */
export const GRAPH_ROW_PAD = 8;

/**
 * How wide a text is at a font size, in px. The graph passes a function that
 * measures with the real font (canvas `measureText`); a pure test passes its
 * own table.
 */
export type GraphTextWeight = 400 | 500 | 600;
export type GraphTextMeasure = (text: string, sizePx: number, weight: GraphTextWeight) => number;

/**
 * What a work column holds, with the indent each kind of text pays before its
 * first glyph and the font it is drawn in — the same numbers the markup uses:
 *
 * - task title: `ml-[32px]` + dot cell (`w-[12px]`) + `pl-[6px]` 44 px to
 *   the span, plus the span's own `pl-[6px]` 6 = 50 px to the first glyph,
 *   `pr-1` + `mr-1` = 8 px right, 11 px normal (400);
 * - specialist pill: `ml-[12px]` + border 0.8 + `px-1.5` 6 + avatar 20 +
 *   `gap-1` 4 = 42.8 px left, border 0.8 + `px-1.5` 6 + `mr-1` 4 = 10.8 px
 *   right, 12 px `font-medium` (500) for the name, 10 px normal (400) for
 *   the state word;
 * - folded label: `ml-[20px]` + `pl-1.5` 6 + `pl-1.5` on the text block 6 +
 *   arrow `w-[10px]` 10 = 50 px left (the arrow glyph sits inside the text
 *   block), `pr-1` + `mr-1` = 8 px right, 11 px normal (400);
 * - station name: `pl-[20px]` left, 12 px `font-semibold` (600).
 *
 * `GRAPH_TEXT_INDENT` is the furniture each kind adds to its widest word.
 * The numbers were read off the rendered graph (measured to the tenth of a
 * pixel); the sub-pixel border counts, because the column is sized from them.
 */
const GRAPH_TEXT_INDENT = {
  task: { left: 50, right: 8, size: 11, weight: 400 },
  agent: { left: 42.8, right: 10.8, size: 12, weight: 500 },
  state: { left: 42.8, right: 10.8, size: 10, weight: 400 },
  folded: { left: 50, right: 8, size: 11, weight: 400 },
  station: { left: 20, right: 0, size: 12, weight: 600 },
} as const satisfies Record<
  string,
  { left: number; right: number; size: number; weight: GraphTextWeight }
>;

/**
 * The widest word of a text, in the font it is drawn in: split on whitespace
 * only (a column never breaks a word wider than that). The widest, not the
 * longest: "Validate" and "checkout" are both 8 letters and only one of them
 * is the one that breaks.
 */
function widestWord(text: string, indent: ColumnText["indent"], measure: GraphTextMeasure): number {
  let best = 0;
  for (const word of text.split(/\s+/)) {
    if (!word) continue;
    const width = measure(word, indent.size, indent.weight);
    if (width > best) best = width;
  }
  return best;
}

/** One piece of text a column draws, and the furniture that sits before it. */
interface ColumnText {
  text: string;
  indent: (typeof GRAPH_TEXT_INDENT)[keyof typeof GRAPH_TEXT_INDENT];
}

/**
 * Every piece of text a station with work draws in its column: the station
 * name and count, each specialist's name and state word, every task title,
 * and each folded node's label. An opened folded node draws its finished
 * tasks as nodes of their own, so their titles count too — the widths are the
 * same as any task title's.
 */
function columnTexts(station: GraphStation, openDone: ReadonlySet<string> = new Set()): ColumnText[] {
  const out: ColumnText[] = [{ text: station.area.label, indent: GRAPH_TEXT_INDENT.station }];
  for (const agent of station.agents) {
    out.push({ text: agent.label, indent: GRAPH_TEXT_INDENT.agent });
    out.push({ text: agent.stateLabel, indent: GRAPH_TEXT_INDENT.state });
    for (const task of agent.tasks) out.push({ text: task.title, indent: GRAPH_TEXT_INDENT.task });
    if (agent.foldedLabel) out.push({ text: agent.foldedLabel, indent: GRAPH_TEXT_INDENT.folded });
    if (agent.foldedKey !== null && openDone.has(agent.foldedKey)) {
      for (const task of [...agent.foldedDone, ...agent.foldedDiscarded]) {
        out.push({ text: task.title, indent: GRAPH_TEXT_INDENT.task });
      }
    }
  }
  return out;
}

/**
 * Width a column with work needs so that no word inside it is cut: the widest
 * single word, measured in the font its own text is drawn in, plus the real
 * indents of that kind of text, plus 1 px of slack for sub-pixel rounding
 * (the text width is a float, the column an integer). `GRAPH_WORK_CAP` caps
 * it (a word wider than that breaks — the one place the graph lets a word
 * break).
 *
 * The floor of the column is `max(GRAPH_WORK_FLOOR, wordNeed)`; the floor is
 * the least it may get to keep its words whole, not what it asks for: the
 * canvas gives the rest to the columns with more work.
 *
 * `openDone` names the folded nodes that are open on screen: their finished
 * task titles are drawn as nodes and set a floor of their own.
 */
export function columnWordWidth(
  station: GraphStation,
  measure: GraphTextMeasure,
  openDone: ReadonlySet<string> = new Set(),
): number {
  let need = 0;
  for (const { text, indent } of columnTexts(station, openDone)) {
    const widest = widestWord(text, indent, measure);
    if (widest <= 0) continue;
    const width = widest + indent.left + indent.right + 1;
    if (width > need) need = width;
  }
  return Math.min(GRAPH_WORK_CAP, Math.ceil(need));
}

/**
 * Minimum width of every column of the graph, in display order.
 *
 * - A column with no task takes `GRAPH_EMPTY_COLUMN`.
 * - A column with work takes its word floor (see `columnWordWidth`), never
 *   under `GRAPH_WORK_FLOOR`: every word it draws then stays whole.
 *
 * `available` is the width the scroller really gives the canvas (0 before the
 * first measure) and `gutters` is `gutterWidths`' output. When the floors do
 * not fit, the columns that are above what their words need (their share of
 * `GRAPH_WORK_FLOOR`) give what they have to give — their floor is the word,
 * not 112 — until the column that needs it is covered. A column whose word
 * does not fit even at `GRAPH_WORK_CAP`, or when there is no room left at
 * all, keeps its floor and the canvas asks for its total, so the scroller
 * scrolls sideways: a legible column behind a scrollbar beats words broken
 * mid-word in view.
 *
 * `openDone` names the folded nodes open on screen: their finished task
 * titles are drawn as nodes and count towards the word floor of their column.
 */
export function columnMinWidths(
  stations: GraphStation[],
  available: number,
  gutters: readonly number[],
  measure: GraphTextMeasure,
  openDone: ReadonlySet<string> = new Set(),
): number[] {
  const wordFloors = stations.map((s) =>
    s.hasWork ? columnWordWidth(s, measure, openDone) : GRAPH_EMPTY_COLUMN,
  );
  const floors = stations.map((s, i) =>
    s.hasWork ? Math.max(GRAPH_WORK_FLOOR, wordFloors[i]!) : GRAPH_EMPTY_COLUMN,
  );
  if (available <= 0) return floors;
  const empty = stations.filter((s) => !s.hasWork).length;
  const work = stations.length - empty;
  if (work === 0) return floors;
  // What the row spends around the columns: its padding and the real gutters
  // (the trailing channel included). The empty columns are already inside
  // `floors`, so they are not subtracted here: `total` counts them once.
  const furniture = GRAPH_ROW_PAD * 2 + gutters.reduce((sum, w) => sum + w, 0);
  const room = available - furniture;
  const total = floors.reduce((sum, w) => sum + w, 0);
  if (total <= room) return floors;
  // Every work column can give the part of its floor above its own word need
  // (that gap is its `GRAPH_WORK_FLOOR` share, not a word's). Columns that
  // only need their word give it last.
  let deficit = total - room;
  const out = [...floors];
  for (let i = 0; i < stations.length && deficit > 0; i += 1) {
    if (!stations[i]!.hasWork) continue;
    const give = Math.min(deficit, out[i]! - wordFloors[i]!);
    out[i] = out[i]! - give;
    deficit -= give;
  }
  // Still short: keep the word floors and let the scroller scroll. Nothing is
  // squeezed under what its words need.
  return out;
}

/* ------------------------------------------------------------------------- */
/* Branch: the nodes a focus lights up                                        */
/* ------------------------------------------------------------------------- */

/**
 * The node keys one branch lights up, for a focus that is a task, a folded
 * node, a specialist or a station.
 *
 * - task / folded node: the focus, its ancestors and its descendants through
 *   the origin lines, and the specialist and station of every node touched;
 * - specialist: itself, its station, its tasks and folded node, plus the
 *   ancestors and descendants of those;
 * - station: its specialists and their tasks, plus their ancestors and
 *   descendants.
 *
 * The graph only lights a line when BOTH of its ends are in the set (see
 * `TaskGraph`), so the set is always a closed picture of the branch.
 */
export function branchKeys(
  model: { stations: GraphStation[]; edges: readonly { child: string; parent: string }[] },
  focus: string,
  openDone: ReadonlySet<string>,
): Set<string> {
  const keys = new Set<string>([focus]);
  const stationOfRole = new Map<string, string>();
  const roleOfTask = new Map<string, string>();
  const stationIdOfTask = new Map<string, string>();
  const taskKeysOfRole = new Map<string, string[]>();
  for (const station of model.stations) {
    for (const agent of station.agents) {
      stationOfRole.set(agent.role, station.area.id);
      const list: string[] = [];
      for (const task of [...agent.tasks, ...agent.foldedDone, ...agent.foldedDiscarded]) {
        const key = taskKey(task, openDone);
        roleOfTask.set(key, agent.role);
        stationIdOfTask.set(key, station.area.id);
        list.push(key);
      }
      if (agent.foldedKey) list.push(agent.foldedKey);
      taskKeysOfRole.set(agent.role, list);
    }
  }

  const addNode = (key: string): void => {
    keys.add(key);
    const role = roleOfTask.get(key);
    if (!role) return;
    keys.add(`agent:${role}`);
    const area = stationIdOfTask.get(key) ?? stationOfRole.get(role);
    if (area) keys.add(`station:${area}`);
  };

  const close = (seed: Iterable<string>): void => {
    const down = new Set<string>([...seed]);
    let grew = true;
    while (grew) {
      grew = false;
      for (const edge of model.edges) {
        if (down.has(edge.parent) && !down.has(edge.child)) {
          down.add(edge.child);
          addNode(edge.child);
          grew = true;
        }
      }
    }
    const up = new Set<string>([...seed]);
    grew = true;
    while (grew) {
      grew = false;
      for (const edge of model.edges) {
        if (up.has(edge.child) && !up.has(edge.parent)) {
          up.add(edge.parent);
          addNode(edge.parent);
          grew = true;
        }
      }
    }
  };

  if (focus.startsWith("task:") || focus.startsWith("done:")) {
    addNode(focus);
    close([focus]);
    return keys;
  }

  const seeds: string[] = [];
  if (focus.startsWith("agent:")) {
    const role = focus.slice("agent:".length);
    keys.add(focus);
    const area = stationOfRole.get(role);
    if (area) keys.add(`station:${area}`);
    for (const station of model.stations) {
      for (const agent of station.agents) {
        if (agent.role !== role) continue;
        for (const key of taskKeysOfRole.get(role) ?? []) {
          addNode(key);
          seeds.push(key);
        }
        if (agent.foldedKey) {
          keys.add(agent.foldedKey);
          seeds.push(agent.foldedKey);
        }
      }
    }
    close(seeds);
    return keys;
  }

  if (focus.startsWith("station:")) {
    const id = focus.slice("station:".length);
    for (const station of model.stations) {
      if (station.area.id !== id) continue;
      for (const agent of station.agents) {
        keys.add(`agent:${agent.role}`);
        for (const key of taskKeysOfRole.get(agent.role) ?? []) {
          addNode(key);
          seeds.push(key);
        }
        if (agent.foldedKey) {
          keys.add(agent.foldedKey);
          seeds.push(agent.foldedKey);
        }
      }
    }
    close(seeds);
    return keys;
  }

  return keys;
}

/* ------------------------------------------------------------------------- */
/* Route plan: measured boxes in, every path out                              */
/* ------------------------------------------------------------------------- */

/** A rectangle in canvas pixels. */
export interface Rect {
  left: number;
  right: number;
  top: number;
  bottom: number;
}

/** What a measured box is: a station, a specialist pill, a task or a folded node. */
export type BoxKind = "station" | "agent" | "task" | "done";

/** One measured box of the DOM, in canvas pixels. */
export interface MeasuredBox extends Rect {
  /** Node key: `station:<area>`, `agent:<role>`, `task:<id>` or the folded node key. */
  key: string;
  kind: BoxKind;
  /** Column index in `stations`. */
  column: number;
  /** Left edge of the column's content: the station rail hangs from here. */
  columnLeft: number;
  /** Right edge of the column's content: the gutter right of the column starts here. */
  columnRight: number;
  /** Rail tone of this box (`active`: something is in progress). */
  tone: RailTone;
  /**
   * Which round mark this box draws, when it draws one:
   * "station" = the station circle (its centre is the rail x, its bottom edge
   * is where the rail leaves); "status" = the status dot of a task or folded
   * node (the branch reaches its left edge). Absent on a specialist pill and
   * on any box that draws no mark.
   */
  mark?: "station" | "status";
  /** Geometry of `mark`: the circle's centre and radius (station) or the dot's centre and radius (status). */
  markCy?: number;
  markCx?: number;
  markR?: number;
}

/** What a task or folded node hangs from: its specialist's key (`agent:<role>`). */
export type LaunchMap = ReadonlyMap<string, string>;

/** Everything the component measured, in canvas coordinates. */
export interface GraphMeasure {
  /** Canvas width and height. */
  width: number;
  height: number;
  /** Station boxes, one per station in order. */
  stations: MeasuredBox[];
  /** Specialist pills (key `agent:<role>`). */
  agents: MeasuredBox[];
  /** Task nodes (key `task:<id>`); active ones and the tasks of an opened "done" node. */
  tasks: MeasuredBox[];
  /** Folded `<n> done` nodes (key: the folded node key). */
  done: MeasuredBox[];
  /** Lowest y of every box. */
  bottom: number;
}

/** A rounded orthogonal path plus the polyline it was built from. */
export interface Route {
  d: string;
  points: Array<{ x: number; y: number }>;
}

export interface RailRoute extends Route {
  id: string;
  tone: RailTone;
  /** Station index, for highlighting a station's whole branch. */
  station: number;
  /** Node keys this rail serves. */
  nodes: string[];
  /** Whose rail this is: `station:<area>` or `agent:<role>`. */
  owner: string;
}

export interface BranchRoute extends Route {
  id: string;
  tone: RailTone;
  station: number;
  /** Node key of the box the branch enters. */
  node: string;
}

export interface GuideRoute extends Route {
  id: string;
  station: number;
  /** Node keys of the two stations the guide joins (both is a constant link). */
  nodes: string[];
}

export interface OriginRoute extends Route {
  id: string;
  /** Node key of the child this segment belongs to; `""` for a span shared by a mother's daughters. */
  child: string;
  /** Node key of the mother this segment reaches; `""` for a daughter's own lane. */
  parent: string;
  /**
   * Which ends light this segment: a shared span (the mother's lane, stub and
   * arrow) lights when the mother and at least ONE of her daughters are in the
   * branch; a daughter's own lane lights when that daughter and the mother are.
   */
  kind: "shared" | "own";
  /** Mother node key (shared spans) or the daughter/mother pair (own spans). */
  nodes: string[];
  /** Arrow head polygon (SVG `points`) at the parent end. */
  arrow: string;
}

/**
 * True when an origin segment is in the lit branch:
 * - `shared`: the mother (`nodes[0]`) and at least one of its daughters;
 * - `own`: both ends (`nodes[0]` is the daughter, `nodes[1]` the mother).
 */
export function originLit(route: Pick<OriginRoute, "kind" | "nodes">, lit: ReadonlySet<string>): boolean {
  if (route.nodes.length === 0) return false;
  if (route.kind === "own") return route.nodes.every((n) => lit.has(n));
  return lit.has(route.nodes[0]!) && route.nodes.slice(1).some((n) => lit.has(n));
}

export interface GraphRoutes {
  rails: RailRoute[];
  branches: BranchRoute[];
  origins: OriginRoute[];
  guides: GuideRoute[];
}

/** Distance between two lanes of the same channel. */
export const GRAPH_LANE_GAP = 6;
/** Corner radius of a branch or of an origin line. */
export const GRAPH_CORNER = 7;
/** Extra room right of a column's content edge for the channel where at least one line runs. */
export const GRAPH_CHANNEL_MARGIN = 6;
/** A usage mark of one channel (a vertical or horizontal run in it). */
interface Usage {
  x: number;
  yTop: number;
  yBottom: number;
}

const n1 = (v: number): number => Math.round(v * 10) / 10;

function fmt(n: number): string {
  const v = n1(n);
  return Number.isInteger(v) ? String(v) : v.toFixed(1);
}

interface Channel {
  /** Left edge of the gutter: the right edge of column k's content. */
  left: number;
  /** Right edge of the gutter: the left edge of column k+1's content (canvas edge for the last column). */
  right: number;
}

/**
 * Build EVERY path of the graph from the measured boxes:
 *
 * The picture is a metro map:
 *
 * 1. a faint horizontal guide joins the stations' circle centres, edge to
 *    edge between each pair of circles;
 * 2. a vertical rail leaves the bottom edge of each station circle (the circle
 *    sits left of its column and its centre is the rail's x) and runs down to
 *    the elbow of the last specialist's branch: the rail is split in one
 *    segment per specialist so a highlight can light only the way to a node;
 * 3. a rounded branch runs from the rail to each specialist pill's left edge;
 * 4. under each specialist pill, a rail leaves its bottom edge (under the
 *    avatar) and runs to the elbow of its last task, split per task, with a
 *    rounded branch reaching each task's status dot;
 * 5. one origin line per `parent_id` edge: it leaves the RIGHT edge of the
 *    child, enters the channel right of ITS column and arrives, arrow head
 *    first, at the RIGHT edge of the parent through the channel right of the
 *    parent's column. Same column: that channel only. Other columns: up (or
 *    down) the child's channel to a free corridor between the station texts
 *    and the first pill, along it, and down (or up) the parent's channel.
 *    Daughters of one mother share one lane and one corridor, drawn once.
 */
export function layoutGraph(
  measure: GraphMeasure,
  doneLaunch: LaunchMap,
  taskLaunch: LaunchMap,
  edges: readonly GraphEdge[],
  stationCount: number,
): GraphRoutes {
  const rails: RailRoute[] = [];
  const branches: BranchRoute[] = [];
  const guides: GuideRoute[] = [];

  for (let si = 0; si < measure.stations.length; si += 1) {
    const station = measure.stations[si]!;
    const stationAgents = measure.agents.filter((a) => a.column === si).sort(byTop);
    if (stationAgents.length === 0) continue;
    if (station.markCx === undefined || station.markCy === undefined || station.markR === undefined) continue;
    // Station rail: the circle sits left of its column and its centre x is the
    // rail's x; the rail leaves the bottom edge of the circle, one segment per
    // specialist, ending at the elbow of the last one (never beyond).
    const railX = station.markCx;
    const railTop = station.markCy + station.markR;
    // Each specialist branch leaves the rail at the pill's vertical mid.
    const stops = stationAgents.map((agent) => (agent.top + agent.bottom) / 2);
    for (let ai = 0; ai < stationAgents.length; ai += 1) {
      const agent = stationAgents[ai]!;
      const y0 = ai === 0 ? railTop : stops[ai - 1]!;
      const y1 = stops[ai]!;
      rails.push({
        id: `rail:station:${station.key}:${agent.key}`,
        tone: station.tone,
        station: si,
        nodes: [station.key, agent.key],
        owner: station.key,
        ...roundedPolyline(
          [
            { x: railX, y: y0 },
            { x: railX, y: y1 },
          ],
          GRAPH_CORNER,
        ),
      });
    }

    for (const agent of stationAgents) {
      const cy = (agent.top + agent.bottom) / 2;
      const r = Math.min(GRAPH_CORNER, Math.max(0, (agent.left - railX) / 2), Math.max(0, cy - railTop));
      branches.push({
        id: `branch:${agent.key}`,
        tone: agent.tone,
        station: si,
        node: agent.key,
        ...branchPolyline(railX, cy, r, agent.left),
      });

      const children = [
        ...measure.tasks.filter((t) => taskLaunch.get(t.key) === agent.key),
        ...measure.done.filter((d) => doneLaunch.get(d.key) === agent.key),
      ].sort(byTop);
      if (children.length === 0) continue;

      // Specialist rail: under the pill, under the avatar, one segment per child.
      // A child's elbow is the height of its status dot (the branch reaches the
      // dot's edge), so the rail ends exactly at the last elbow, never past it.
      const agentRailX = agent.left + GRAPH_AGENT_RAIL_INSET;
      const agentRailTop = agent.bottom;
      const childYs = children.map((c) => (c.markCy !== undefined ? c.markCy : (c.top + c.bottom) / 2));
      for (let ci = 0; ci < children.length; ci += 1) {
        const y0 = ci === 0 ? agentRailTop : childYs[ci - 1]!;
        const y1 = childYs[ci]!;
        rails.push({
          id: `rail:${agent.key}:${children[ci]!.key}`,
          tone: agent.tone,
          station: si,
          nodes: [agent.key, children[ci]!.key],
          owner: agent.key,
          ...roundedPolyline(
            [
              { x: agentRailX, y: y0 },
              { x: agentRailX, y: y1 },
            ],
            GRAPH_CORNER,
          ),
        });
      }
      for (const child of children) {
        const cyy = child.markCy !== undefined ? child.markCy : (child.top + child.bottom) / 2;
        const markX = child.markCx !== undefined && child.markR !== undefined ? child.markCx - child.markR : child.left;
        const targetX = markX;
        const rr = Math.min(GRAPH_CORNER, Math.max(0, (targetX - agentRailX) / 2), Math.max(0, cyy - agentRailTop));
        branches.push({
          id: `branch:${child.key}`,
          tone: child.tone,
          station: si,
          node: child.key,
          ...branchPolyline(agentRailX, cyy, rr, targetX),
        });
      }
    }
  }

  // Guides between consecutive stations' circles: edge to edge, at the
  // height of their centres, one per pair (never a line past a circle).
  for (let si = 0; si + 1 < measure.stations.length; si += 1) {
    const a = measure.stations[si]!;
    const b = measure.stations[si + 1]!;
    if (a.markCx === undefined || a.markCy === undefined || a.markR === undefined) continue;
    if (b.markCx === undefined || b.markCy === undefined || b.markR === undefined) continue;
    if (Math.abs(a.markCy - b.markCy) > 0.5) continue;
    const left = a.markCx + a.markR;
    const right = b.markCx - b.markR;
    if (right <= left) continue;
    guides.push({
      id: `guide:${a.key}>${b.key}`,
      station: si,
      nodes: [a.key, b.key],
      ...roundedPolyline(
        [
          { x: left, y: a.markCy },
          { x: right, y: a.markCy },
        ],
        0,
      ),
    });
  }

  const origins = routeOrigins(measure, edges, stationCount);

  return { rails, branches, origins, guides };
}

function byTop(a: MeasuredBox, b: MeasuredBox): number {
  return a.top - b.top || a.left - b.left;
}

/**
 * x of a specialist's rail, relative to the pill's left edge: under the
 * avatar (the pill's `px-1.5` inset + half of the 20 px avatar = 16).
 */
export const GRAPH_AGENT_RAIL_INSET = 16;

function branchPolyline(
  railX: number,
  cy: number,
  r: number,
  targetX: number,
): { d: string; points: Array<{ x: number; y: number }> } {
  return roundedPolyline(
    [
      { x: railX, y: cy - r },
      { x: railX, y: cy },
      { x: targetX, y: cy },
    ],
    GRAPH_CORNER,
  );
}

/* ------------------------------------------------------------------------- */
/* Origin lines                                                               */
/* ------------------------------------------------------------------------- */

/**
 * One channel right of every column: index k runs from column k's content
 * right edge to the next column's content left edge; the last one ends at the
 * canvas edge.
 */
function channelsOf(measure: GraphMeasure, stationCount: number): Channel[] {
  // Every box that lives in a column (station, pill, task, folded node) is an
  // obstacle for the channels: the channel opens right of the widest of them.
  const contentRight = new Map<number, number>();
  const contentLeft = new Map<number, number>();
  for (const box of [...measure.stations, ...measure.agents, ...measure.tasks, ...measure.done]) {
    const c = box.column;
    contentRight.set(c, Math.max(contentRight.get(c) ?? 0, box.right, box.kind === "station" ? box.columnRight : 0));
    contentLeft.set(c, Math.min(contentLeft.get(c) ?? Infinity, box.left, box.kind === "station" ? box.columnLeft : Infinity));
  }
  const out: Channel[] = [];
  for (let i = 0; i < stationCount; i += 1) {
    const a = measure.stations[i];
    const b = measure.stations[i + 1];
    const left = Math.max(a ? a.columnRight : 0, contentRight.get(i) ?? 0) || (b ? b.columnLeft : measure.width);
    const nextLeft = b ? Math.min(b.columnLeft, contentLeft.get(i + 1) ?? b.columnLeft) : measure.width;
    const right = b ? Math.max(nextLeft, left + GRAPH_CHANNEL_MARGIN * 2) : Math.max(left + GRAPH_CHANNEL_MARGIN * 2, measure.width);
    out.push({ left, right });
  }
  return out;
}

/** A free x inside a channel: clear of the column edges and of every reserved lane. */
function freeLaneX(channel: Channel, reserved: number[], want?: number): number {
  const lo = channel.left + GRAPH_CHANNEL_MARGIN;
  const hi = Math.max(lo, channel.right - GRAPH_CHANNEL_MARGIN);
  const ok = (x: number): boolean => reserved.every((r) => Math.abs(r - x) >= GRAPH_LANE_GAP);
  if (want !== undefined && want >= lo && want <= hi && ok(want)) return want;
  if (ok(lo)) return lo;
  for (let x = lo + GRAPH_LANE_GAP; x <= hi + 0.01; x += GRAPH_LANE_GAP) {
    if (ok(x)) return x;
  }
  // Full: stack beyond the channel's right edge (never happens with the
  // real layouts: a channel holds 1-3 lanes and the gap is 22-40 px).
  let x = hi + GRAPH_LANE_GAP;
  while (!ok(x)) x += GRAPH_LANE_GAP;
  return x;
}

/**
 * Route every origin line of the graph. One rule for every case:
 *
 * - a line leaves the RIGHT edge of the child and enters the channel that
 *   sits right of the child's column (`channels[cc]`);
 * - it arrives, arrow head first, at the RIGHT edge of the mother through the
 *   channel that sits right of the mother's column (`channels[pc]`);
 * - same column: the two channels are the same one, so the only leg is that
 *   channel: right out of the child, up (or down) the lane, and into the mother;
 * - different columns: right out of the child, along her channel's lane to a
 *   corridor between the station texts and the first pill, across the
 *   corridor, and down (or up) the mother's channel lane into her right edge;
 * - the daughters of ONE mother share one lane in the mother's channel and
 *   one corridor band: the shared span is drawn ONCE (the lane from the
 *   mother's edge to the farthest corner, and the corridor from the lane to
 *   the farthest daughter's lane); each daughter adds only its own pieces;
 * - a mother's lane is one x in one channel; different mothers never share a
 *   lane (`GRAPH_LANE_GAP` apart), and corridors used by different spans are
 *   `GRAPH_LANE_GAP` apart too.
 *
 * Horizontal pieces that run inside a channel or inside the corridor are
 * drawn once per (span, mother) and never overlap another mother's line.
 */
function routeOrigins(
  measure: GraphMeasure,
  edges: readonly GraphEdge[],
  stationCount: number,
): OriginRoute[] {
  const boxByKey = new Map<string, MeasuredBox>();
  for (const box of [...measure.agents, ...measure.tasks, ...measure.done]) boxByKey.set(box.key, box);
  const channels = channelsOf(measure, stationCount);
  const reserved = channels.map((): number[] => []);

  // The free band between the station texts and the first pill of each column.
  const firstPillTop: Array<number | undefined> = [];
  for (let si = 0; si < stationCount; si += 1) {
    const pills = measure.agents.filter((a) => a.column === si);
    if (pills.length === 0) continue;
    firstPillTop[si] = Math.min(...pills.map((p) => p.top));
  }
  let stationTextBottom = 0;
  for (const st of measure.stations) stationTextBottom = Math.max(stationTextBottom, st.bottom);

  // Group edges by mother (parent node key).
  const byParent = new Map<string, GraphEdge[]>();
  for (const edge of edges) {
    const child = boxByKey.get(edge.child);
    const parent = boxByKey.get(edge.parent);
    if (!child || !parent) continue;
    const list = byParent.get(edge.parent);
    if (list) list.push(edge);
    else byParent.set(edge.parent, [edge]);
  }

  // Corridors already taken (one per distinct column span), `GRAPH_LANE_GAP` apart.
  const corridors: Array<{ y: number; from: number; to: number; key: string }> = [];
  const out: OriginRoute[] = [];
  // Vertical runs to emit: one per lane (a lane belongs to one mother, or to
  // one daughter's approach), from its topmost to its bottommost corner.
  // `nodes` is what lights it: a mother's lane serves the mother and every
  // daughter whose corner it reaches; a daughter's own lane serves her and
  // the mother (see `OriginRoute.kind`).
  const runs: Array<{ x: number; top: number; bottom: number; kind: "shared" | "own"; nodes: string[] }> = [];
  const hSegs: Array<{
    x1: number;
    x2: number;
    y: number;
    kind: "shared" | "own";
    nodes: string[];
    id: string;
  }> = [];

  const parents = [...byParent.keys()].sort((a, b) => {
    const pa = boxByKey.get(a)!;
    const pb = boxByKey.get(b)!;
    return pa.column - pb.column || pa.top - pb.top;
  });

  for (const parentKey of parents) {
    const parent = boxByKey.get(parentKey)!;
    const pc = parent.column;
    const pChannel = channels[pc];
    if (!pChannel) continue;
    const parentY = (parent.top + parent.bottom) / 2;
    const enterX = parent.right + 2;
    const arrow = arrowHead({ x: enterX, y: parentY }, -1);
    const laneX = freeLaneX(pChannel, reserved[pc]!);
    reserved[pc]!.push(laneX);

    const group = byParent.get(parentKey)!.map((edge) => {
      const child = boxByKey.get(edge.child)!;
      return { edge, child, childY: (child.top + child.bottom) / 2 };
    });
    group.sort((a, b) => a.child.column - b.child.column || a.childY - b.childY);

    // Same-column daughters: their exit, lane and arrow are one polyline each
    // but they share the lane's vertical run (drawn once below, from the
    // farthest corner to the mother's edge).
    const laneCorners: number[] = [parentY];
    const corridorYByChild = new Map<string, number>();

    // First pass: every corner the mother's lane has to reach (a same-column
    // daughter's exit height, or a different-column daughter's corridor).
    for (const item of group) {
      const cc = item.child.column;
      if (cc === pc) {
        laneCorners.push(item.childY);
        continue;
      }
      const corridor = pickCorridor(firstPillTop, stationTextBottom, cc, pc, corridors, parentY);
      if (!corridors.some((c) => c.key === corridor.key)) corridors.push(corridor);
      corridorYByChild.set(item.edge.child, corridor.y);
      laneCorners.push(corridor.y);
    }

    // The mother's lane: one vertical run from her edge to the farthest corner.
    // It is shared: the mother and every daughter whose corner it reaches.
    // (Only those: a daughter in a channel the mother's lane never touches is
    // not served by it.)
    const laneTop = Math.min(...laneCorners);
    const laneBottom = Math.max(...laneCorners);
    const laneOwner = new Set<string>([parentKey]);
    for (const item of group) {
      const corner = item.child.column === pc ? item.childY : corridorYByChild.get(item.edge.child);
      if (corner !== undefined && corner >= laneTop && corner <= laneBottom) laneOwner.add(item.edge.child);
    }
    const sharedNodes = [...laneOwner];
    runs.push({ x: laneX, top: laneTop, bottom: laneBottom, kind: "shared", nodes: sharedNodes });

    // The mother's arrow stub (lane -> right edge of the mother): shared too.
    out.push({
      id: `${parentKey}#arrow`,
      child: "",
      parent: parentKey,
      kind: "shared",
      nodes: sharedNodes,
      arrow,
      ...roundedPolyline(
        [
          { x: laneX, y: parentY },
          { x: enterX, y: parentY },
        ],
        0,
      ),
    });

    for (const item of group) {
      const cc = item.child.column;
      const child = item.child;
      const childY = item.childY;
      const exitX = child.right + 2;
      const id = `${item.edge.child}->${item.edge.parent}`;

      const ownNodes = [item.edge.child, item.edge.parent];
      if (cc === pc) {
        // Same column: out of the child, along the lane, into the mother.
        // The stub is the daughter's own (she and the mother).
        out.push({
          id,
          child: item.edge.child,
          parent: item.edge.parent,
          kind: "own",
          nodes: ownNodes,
          arrow: "",
          ...roundedPolyline(
            [
              { x: exitX, y: childY },
              { x: laneX, y: childY },
            ],
            0,
          ),
        });
        continue;
      }

      const cChannel = channels[cc];
      if (!cChannel) continue;
      const childLaneX = freeLaneX(cChannel, reserved[cc]!);
      reserved[cc]!.push(childLaneX);
      const corridorY = corridorYByChild.get(item.edge.child)!;

      // The daughter's exit stub (right edge -> her lane): own.
      hSegs.push({
        x1: exitX,
        x2: childLaneX,
        y: childY,
        kind: "own",
        nodes: ownNodes,
        id: `${id}#exit`,
      });
      // Her lane from her edge to the corridor: own.
      runs.push({
        x: childLaneX,
        top: Math.min(childY, corridorY),
        bottom: Math.max(childY, corridorY),
        kind: "own",
        nodes: ownNodes,
      });
      // The corridor from her lane to the mother's lane: own.
      hSegs.push({
        x1: childLaneX,
        x2: laneX,
        y: corridorY,
        kind: "own",
        nodes: ownNodes,
        id: `${id}#corridor`,
      });
    }
  }

  // Emit the vertical runs (deduplicated: two runs on the same x that overlap
  // are merged into one span; the span serves every node of the merged runs).
  const byX = new Map<number, Array<{ top: number; bottom: number; kind: "shared" | "own"; nodes: string[] }>>();
  for (const r of runs) {
    const list = byX.get(r.x) ?? [];
    list.push({ top: r.top, bottom: r.bottom, kind: r.kind, nodes: r.nodes });
    byX.set(r.x, list);
  }
  for (const [x, list] of byX) {
    list.sort((a, b) => a.top - b.top);
    const merged: Array<{ top: number; bottom: number; kind: "shared" | "own"; nodes: string[] }> = [];
    for (const seg of list) {
      const last = merged[merged.length - 1];
      if (last && seg.top <= last.bottom) {
        last.bottom = Math.max(last.bottom, seg.bottom);
        for (const n of seg.nodes) if (!last.nodes.includes(n)) last.nodes.push(n);
        if (seg.kind === "own") last.kind = "own";
      } else {
        merged.push({ top: seg.top, bottom: seg.bottom, kind: seg.kind, nodes: [...seg.nodes] });
      }
    }
    for (const seg of merged) {
      if (seg.bottom - seg.top < 0.5) continue;
      out.push({
        id: `run:${fmt(x)}:${fmt(seg.top)}`,
        child: "",
        parent: "",
        kind: seg.kind,
        nodes: seg.nodes,
        arrow: "",
        ...roundedPolyline(
          [
            { x, y: seg.top },
            { x, y: seg.bottom },
          ],
          GRAPH_CORNER,
        ),
      });
    }
  }
  // Emit the horizontal pieces, merging identical spans (a shared corridor
  // span from the same lane pair is drawn once); the merged span serves every
  // node of the runs that share it.
  const mergedH = new Map<string, { x1: number; x2: number; y: number; kind: "shared" | "own"; nodes: string[] }>();
  for (const h of hSegs) {
    const lo = Math.min(h.x1, h.x2);
    const hi = Math.max(h.x1, h.x2);
    const key = `${fmt(lo)}:${fmt(hi)}:${fmt(h.y)}`;
    const seen = mergedH.get(key);
    if (seen) {
      for (const n of h.nodes) if (!seen.nodes.includes(n)) seen.nodes.push(n);
      if (h.kind === "own") seen.kind = "own";
    } else {
      mergedH.set(key, { x1: lo, x2: hi, y: h.y, kind: h.kind, nodes: [...h.nodes] });
    }
  }
  for (const [key, h] of mergedH) {
    out.push({
      id: `h:${key}`,
      child: "",
      parent: "",
      kind: h.kind,
      nodes: h.nodes,
      arrow: "",
      ...roundedPolyline(
        [
          { x: h.x1, y: h.y },
          { x: h.x2, y: h.y },
        ],
        0,
      ),
    });
  }
  return out;
}

/** A corridor inside the free band of every column between `a` and `b`, apart from the used ones. */
function pickCorridor(
  firstPillTop: Array<number | undefined>,
  stationTextBottom: number,
  a: number,
  b: number,
  used: Array<{ y: number; from: number; to: number; key: string }>,
  want: number,
): { y: number; from: number; to: number; key: string } {
  const from = Math.min(a, b);
  const to = Math.max(a, b);
  const key = `${from}-${to}`;
  let lo = stationTextBottom + 6;
  let hi = Infinity;
  for (let c = from; c <= to; c += 1) {
    const t = firstPillTop[c];
    if (t !== undefined) hi = Math.min(hi, t - 6);
  }
  if (!Number.isFinite(hi)) hi = lo + 40;
  const same = used.find((u) => u.key === key);
  if (same) return same;
  let y = Math.min(Math.max(Math.round(want), lo), Math.max(lo, hi));
  const clash = (v: number): boolean => used.some((u) => Math.abs(u.y - v) < GRAPH_LANE_GAP);
  if (clash(y)) {
    for (let k = 1; k < 60; k += 1) {
      const up = y - k * GRAPH_LANE_GAP;
      const down = y + k * GRAPH_LANE_GAP;
      if (up >= lo && !clash(up)) { y = up; break; }
      if (down <= hi && !clash(down)) { y = down; break; }
      if (up < lo && down > hi) { y = hi; break; }
    }
  }
  return { y, from, to, key };
}

/** Remove consecutive duplicate points so the rounded corners are well formed. */
function dedupe(points: Array<{ x: number; y: number }>): Array<{ x: number; y: number }> {
  const out: Array<{ x: number; y: number }> = [];
  for (const p of points) {
    const last = out[out.length - 1];
    if (last && Math.abs(last.x - p.x) < 0.25 && Math.abs(last.y - p.y) < 0.25) continue;
    out.push(p);
  }
  return out;
}

/** Arrow head pointing along +x (dir 1) or -x (dir -1) at `tip`; returns SVG polygon points. */
export function arrowHead(tip: { x: number; y: number }, dir: 1 | -1): string {
  const len = 7;
  const half = 3.5;
  const backX = tip.x - dir * len;
  return `${fmt(tip.x)},${fmt(tip.y)} ${fmt(backX)},${fmt(tip.y - half)} ${fmt(backX)},${fmt(tip.y + half)}`;
}

/**
 * Convert an orthogonal polyline into an SVG path rounded at the corners by
 * `r`, clipped to the legs so a short leg never overshoots.
 */
export function roundedPolyline(
  points: Array<{ x: number; y: number }>,
  r: number,
): { d: string; points: Array<{ x: number; y: number }> } {
  const pts = dedupe(points);
  if (pts.length === 0) return { d: "", points: [] };
  if (pts.length === 1) return { d: `M ${fmt(pts[0]!.x)} ${fmt(pts[0]!.y)}`, points: pts };
  const parts: string[] = [`M ${fmt(pts[0]!.x)} ${fmt(pts[0]!.y)}`];
  for (let i = 1; i < pts.length - 1; i += 1) {
    const prev = pts[i - 1]!;
    const cur = pts[i]!;
    const next = pts[i + 1]!;
    const inLen = Math.abs(cur.x - prev.x) + Math.abs(cur.y - prev.y);
    const outLen = Math.abs(next.x - cur.x) + Math.abs(next.y - cur.y);
    const rr = Math.max(0, Math.min(r, inLen / 2, outLen / 2));
    if (rr < 0.5) {
      parts.push(`L ${fmt(cur.x)} ${fmt(cur.y)}`);
      continue;
    }
    const inX = cur.x - Math.sign(cur.x - prev.x) * rr;
    const inY = cur.y - Math.sign(cur.y - prev.y) * rr;
    const outX = cur.x + Math.sign(next.x - cur.x) * rr;
    const outY = cur.y + Math.sign(next.y - cur.y) * rr;
    parts.push(`L ${fmt(inX)} ${fmt(inY)}`);
    parts.push(`Q ${fmt(cur.x)} ${fmt(cur.y)} ${fmt(outX)} ${fmt(outY)}`);
  }
  const last = pts[pts.length - 1]!;
  parts.push(`L ${fmt(last.x)} ${fmt(last.y)}`);
  return { d: parts.join(" "), points: pts };
}

/** One sampled point of a polyline every `step` px (the verifier and the tests walk these). */
export function samplePolyline(
  points: ReadonlyArray<{ x: number; y: number }>,
  step = 4,
): Array<{ x: number; y: number }> {
  const out: Array<{ x: number; y: number }> = [];
  for (let i = 1; i < points.length; i += 1) {
    const a = points[i - 1]!;
    const b = points[i]!;
    const len = Math.hypot(b.x - a.x, b.y - a.y);
    const n = Math.max(1, Math.ceil(len / step));
    for (let k = 0; k <= n; k += 1) {
      const t = k / n;
      out.push({ x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t });
    }
  }
  return out;
}

/** True when any sampled point of `points` falls strictly inside one of `rects`. */
export function pathCrosses(
  points: ReadonlyArray<{ x: number; y: number }>,
  rects: readonly Rect[],
  allowed: readonly Rect[] = [],
): boolean {
  const inRect = (p: { x: number; y: number }, r: Rect): boolean =>
    p.x > r.left + 0.5 && p.x < r.right - 0.5 && p.y > r.top + 0.5 && p.y < r.bottom - 0.5;
  for (const p of points) {
    if (allowed.some((r) => inRect(p, r))) continue;
    if (rects.some((r) => inRect(p, r))) return true;
  }
  return false;
}

/** True when any sampled point of `points` comes closer than `gap` px to `rect`, unless inside an allowed rect. */
export function pathNear(
  points: ReadonlyArray<{ x: number; y: number }>,
  rect: Rect,
  gap: number,
  allowed: readonly Rect[] = [],
): boolean {
  const near = (p: { x: number; y: number }): boolean =>
    p.x > rect.left - gap && p.x < rect.right + gap && p.y > rect.top - gap && p.y < rect.bottom + gap;
  const inside = (p: { x: number; y: number }, r: Rect): boolean =>
    p.x > r.left && p.x < r.right && p.y > r.top && p.y < r.bottom;
  for (const p of points) {
    if (allowed.some((r) => inside(p, r))) continue;
    if (near(p)) return true;
  }
  return false;
}
