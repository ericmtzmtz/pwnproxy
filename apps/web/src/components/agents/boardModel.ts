/**
 * Pure model of the Agents board redesign: which area of work a role belongs
 * to, the board grouping, every count (one owner shared by the run state chip, the
 * columns, the bottom drawer and the Findings strip), the state of a task and
 * of an agent, and the headline that must answer "what is going on" in two
 * seconds.
 *
 * No DOM and no network: the components paint what these functions return as
 * JSX text. Every missing datum reads "No data", never a 0 that was invented.
 */
import type { HuntApprovalItem } from "../../api/hunt/types.ts";
import type { PwnAgentTask, PwnAgentTurn } from "../../api/pwnagent/types.ts";
import { visibleSummary } from "./summaryPreview.ts";

export type BoardAreaId =
  | "scope"
  | "surface"
  | "testing"
  | "chains"
  | "validation"
  | "report"
  | "other";

export interface BoardArea {
  id: BoardAreaId;
  /** Column title. */
  label: string;
  /** Phrase used in the headline ("Testing - 2 agents working"). */
  phrase: string;
  /** Short noun phrase used in the sub-line ("API audit test order endpoints"). */
  noun: string;
}

export const BOARD_AREAS: ReadonlyArray<BoardArea> = [
  { id: "scope", label: "Scope", phrase: "Scope", noun: "Scope" },
  { id: "surface", label: "Surface", phrase: "Surface mapping", noun: "Surface" },
  { id: "testing", label: "Testing", phrase: "Testing", noun: "Testing" },
  { id: "chains", label: "Chains", phrase: "Chains", noun: "Chains" },
  { id: "validation", label: "Validation", phrase: "Validation", noun: "Validation" },
  { id: "report", label: "Report", phrase: "Report", noun: "Report" },
  { id: "other", label: "Other", phrase: "Other work", noun: "Other" },
];

/**
 * Role key -> area of work. The role catalog is open (a person can create
 * any slug from the Roles screen), so an unlisted key lands in `other`.
 * Keys cover the 12 native seeds plus the specialist roles of the hunt
 * catalog; `hunt-operator` is the orchestrator itself and has no task board.
 */
const ROLE_AREA: Record<string, BoardAreaId> = {
  "pwnproxy-scope": "scope",

  "pwnproxy": "surface",
  "pentest-discovery": "surface",
  "taxonomy-planner": "surface",

  "api-audit": "testing",
  "web-vulns": "testing",
  "auth-tester": "testing",
  "ai-security-researcher": "testing",
  "binary-auditor": "testing",
  "cloud-auditor": "testing",
  "mobile-auditor": "testing",
  "network-auditor": "testing",

  "chain-builder": "chains",

  "exploit-validator": "validation",
  "reviewer": "validation",

  "triage-finder": "report",
  "pentest-report": "report",
};

const AREA_BY_ID: Record<BoardAreaId, BoardArea> = Object.fromEntries(
  BOARD_AREAS.map((area) => [area.id, area]),
) as Record<BoardAreaId, BoardArea>;

/** Area of a role key; anything unknown (or empty) is `other`. */
export function areaOf(role: string | null | undefined): BoardArea {
  const key = (role ?? "").trim().toLowerCase();
  const id = Object.prototype.hasOwnProperty.call(ROLE_AREA, key)
    ? (ROLE_AREA[key] ?? "other")
    : "other";
  return AREA_BY_ID[id];
}

/**
 * Catalog display names by role key (`listAgents`, e.g. `api-audit` -> "API
 * audit"). The catalog is the server's own name for the specialist; a role the
 * catalog does not know keeps the key-derived label.
 */
export type RoleNameMap = Readonly<Record<string, string>>;

/** Human name of a role key: underscores/dashes to spaces, one capital letter. */
export function specialistLabel(role: string | null | undefined): string {
  const raw = (role ?? "").trim();
  if (!raw) return "Unknown specialist";
  const words = raw.replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/**
 * Name of a specialist: the catalog's display name when the catalog knows the
 * role, else {@link specialistLabel}. Blank catalog names are ignored, and
 * the lookup normalises the key's case and trimming like {@link areaOf} does.
 *
 * A catalog name that is merely the role key again (`pwnproxy-scope` stored as
 * its own `name`, which is how the imported hunt catalog reads) carries no
 * information the key does not: the key-derived label wins ("Pwnproxy scope").
 * Any other name — "API audit", "Cartógrafo" — is respected as given.
 */
export function specialistName(role: string | null | undefined, names?: RoleNameMap): string {
  const raw = (role ?? "").trim();
  if (raw && names) {
    const direct = (names[raw] ?? "").trim();
    if (direct && direct.toLowerCase() !== raw.toLowerCase()) return direct;
    const lower = raw.toLowerCase();
    for (const [key, value] of Object.entries(names)) {
      if (key.trim().toLowerCase() === lower && value.trim() && value.trim().toLowerCase() !== lower) {
        return value.trim();
      }
    }
  }
  return specialistLabel(raw);
}

/**
 * Participant name by participant id (`list_participants` / `PwnAgentState`
 * `participants`): an id the workspace knows reads as that person's name.
 */
export type ParticipantNameMap = Readonly<Record<string, string>>;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Fixed `agent:<tag>` author strings that are NOT a specialist role: they are
 * written by the server's own machinery, so they read in words and never as a
 * specialist name.
 * - `agent:proposal` (`proposals.py` `PROPOSAL_CREATED_BY`): the proposal pass.
 * - `agent:verification` (`verification.py`): the automatic review pass.
 */
const AGENT_TAG_LABELS: Record<string, string> = {
  proposal: "Agent proposal",
  verification: "Automatic review",
};

/**
 * How one task's `created_by` reads («Proposed by»), from the author strings
 * the server publishes (`pwnagent/service.py` `_participant_item`,
 * `orchestrator.py`, `proposals.py`, `verification.py`):
 *
 * - `agent:orchestrator` (any case, trimmed) -> "Orchestrator";
 * - `agent:proposal` -> "Agent proposal" (not a specialist);
 * - `agent:verification` -> "Automatic review" (not a specialist);
 * - `agent:<role>` -> the specialist's name (`specialistName`);
 * - a participant id that the workspace's participant list knows -> that
 *   person's name (never the id itself);
 * - any other uuid (a participant id the workspace does not know) ->
 *   "A person";
 * - the literal "human" (the server's default author when no participant
 *   header was sent, `pwnagent.py` `DEFAULT_AUTHOR`) -> "A person";
 * - another free-form name typed by a person -> as typed;
 * - an unknown `kind:value` tag -> shown as is, never guessed;
 * - empty -> "Unknown".
 */
export function proposedByLabel(
  value: string | null | undefined,
  names?: RoleNameMap,
  participants?: ParticipantNameMap,
): string {
  const raw = (value ?? "").trim();
  if (!raw) return "Unknown";
  if (raw.toLowerCase().startsWith("agent:")) {
    const role = raw.slice("agent:".length).trim();
    if (!role) return raw;
    const lower = role.toLowerCase();
    if (lower === "orchestrator") return "Orchestrator";
    const tag = AGENT_TAG_LABELS[lower];
    if (tag !== undefined) return tag;
    return specialistName(role, names);
  }
  if (UUID_RE.test(raw)) {
    const known = (participants?.[raw] ?? "").trim();
    if (known) return known;
    for (const [id, name] of Object.entries(participants ?? {})) {
      const trimmed = name.trim();
      if (id.trim().toLowerCase() === raw.toLowerCase() && trimmed) return trimmed;
    }
    return "A person";
  }
  if (raw.toLowerCase() === "human") return "A person";
  return raw;
}

/**
 * `unknown` is any status the server sent that this UI does not know yet: it
 * is shown with the server's own words and is neither working nor proposed.
 */
export type TaskStateId =
  | "needs_you"
  | "working"
  | "paused"
  | "blocked"
  | "proposed"
  | "done"
  | "discarded"
  | "unknown";

export interface TaskStateInfo {
  id: TaskStateId;
  label: string;
}

const TASK_STATES: Record<TaskStateId, TaskStateInfo> = {
  needs_you: { id: "needs_you", label: "Needs you" },
  working: { id: "working", label: "Working" },
  paused: { id: "paused", label: "Paused" },
  blocked: { id: "blocked", label: "Blocked" },
  proposed: { id: "proposed", label: "Proposed" },
  done: { id: "done", label: "Done" },
  discarded: { id: "discarded", label: "Discarded" },
  unknown: { id: "unknown", label: "" },
};

/**
 * State of one task, in words. Only `in_progress` is "Working": an
 * `awaiting_human` task is waiting for the person, a `blocked` one cannot
 * move. Any other server value keeps the server's own text (never a guessed
 * label) under `unknown`, which is not counted as working nor proposed.
 */
export function taskStateOf(
  status: string | null | undefined,
  paused = false,
): TaskStateInfo {
  const raw = (status ?? "").trim();
  switch (raw) {
    case "in_progress":
      return paused ? TASK_STATES.paused : TASK_STATES.working;
    case "awaiting_human":
      return TASK_STATES.needs_you;
    case "blocked":
      return TASK_STATES.blocked;
    case "proposed":
      return TASK_STATES.proposed;
    case "done":
      return TASK_STATES.done;
    case "discarded":
      return TASK_STATES.discarded;
    default:
      return { id: "unknown", label: raw || "Unknown" };
  }
}

const STATE_ORDER: Record<TaskStateId, number> = {
  needs_you: 0,
  working: 1,
  paused: 2,
  blocked: 3,
  proposed: 4,
  unknown: 5,
  done: 6,
  discarded: 7,
};

/** Active states, in the order the board reads them. */
export const ACTIVE_STATE_ORDER: ReadonlyArray<TaskStateId> = [
  "needs_you",
  "working",
  "paused",
  "blocked",
  "proposed",
];

/** Open (not finished) states, after the active ones; `unknown` is open until proven otherwise. */
export const OPEN_STATE_ORDER: ReadonlyArray<TaskStateId> = [
  ...ACTIVE_STATE_ORDER,
  "unknown",
];

export function isActiveTask(task: Pick<PwnAgentTask, "status">, paused = false): boolean {
  return STATE_ORDER[taskStateOf(task.status, paused).id] < STATE_ORDER.done;
}

/** Active tasks: most urgent first (needs you, working, paused, blocked, proposed), then priority, then oldest. */
export function sortActiveTasks(tasks: PwnAgentTask[], paused = false): PwnAgentTask[] {
  return [...tasks].sort(
    (a, b) =>
      STATE_ORDER[taskStateOf(a.status, paused).id] - STATE_ORDER[taskStateOf(b.status, paused).id] ||
      a.priority - b.priority ||
      a.created_at.localeCompare(b.created_at),
  );
}

/** Finished tasks: newest first (closed, else updated, else created). */
export function sortFinishedTasks(tasks: PwnAgentTask[]): PwnAgentTask[] {
  const stamp = (t: PwnAgentTask): string => t.closed_at || t.updated_at || t.created_at;
  return [...tasks].sort((a, b) => stamp(b).localeCompare(stamp(a)));
}

export interface BoardColumn {
  area: BoardArea;
  /** Active cards, in reading order. */
  active: PwnAgentTask[];
  /** Done, newest first. */
  done: PwnAgentTask[];
  /** Discarded, newest first (counted apart from done). */
  discarded: PwnAgentTask[];
  /** Active + done + discarded. */
  total: number;
}

export interface BoardGrouping {
  /** Columns with at least one task, in BOARD_AREAS order. Empty areas are omitted. */
  columns: BoardColumn[];
  /** Areas that exist in the catalog but have no task in this run. */
  emptyAreas: BoardArea[];
  activeCount: number;
  doneCount: number;
  discardedCount: number;
  /** Areas with at least one active task, in BOARD_AREAS order. */
  activeAreas: BoardArea[];
  /** True when there is no task at all. */
  empty: boolean;
  /** True when there is no active task (finished run or a quiet moment). */
  noActive: boolean;
}

/** Group a run's tasks by area of work (role), then by state. */
export function groupBoard(tasks: PwnAgentTask[], paused = false): BoardGrouping {
  const byArea = new Map<BoardAreaId, { active: PwnAgentTask[]; done: PwnAgentTask[]; discarded: PwnAgentTask[] }>();
  for (const area of BOARD_AREAS) {
    byArea.set(area.id, { active: [], done: [], discarded: [] });
  }
  for (const task of tasks) {
    const bucket = byArea.get(areaOf(task.role).id);
    if (!bucket) continue;
    const state = taskStateOf(task.status, paused).id;
    if (state === "done") bucket.done.push(task);
    else if (state === "discarded") bucket.discarded.push(task);
    else bucket.active.push(task);
  }
  const columns: BoardColumn[] = [];
  const emptyAreas: BoardArea[] = [];
  const activeAreas: BoardArea[] = [];
  let activeCount = 0;
  let doneCount = 0;
  let discardedCount = 0;
  for (const area of BOARD_AREAS) {
    const bucket = byArea.get(area.id);
    if (!bucket) continue;
    const active = sortActiveTasks(bucket.active);
    const done = sortFinishedTasks(bucket.done);
    const discarded = sortFinishedTasks(bucket.discarded);
    const total = active.length + done.length + discarded.length;
    activeCount += active.length;
    doneCount += done.length;
    discardedCount += discarded.length;
    if (active.length > 0) activeAreas.push(area);
    if (total === 0) emptyAreas.push(area);
    else columns.push({ area, active, done, discarded, total });
  }
  return {
    columns,
    emptyAreas,
    activeCount,
    doneCount,
    discardedCount,
    activeAreas,
    empty: columns.length === 0,
    noActive: activeCount === 0,
  };
}

export interface BoardCounts {
  /** Open tasks (needs you, working, paused, blocked, proposed, unknown). */
  active: number;
  needsYou: number;
  working: number;
  /** `in_progress` tasks of a paused run: kept for the resume, not working. */
  paused: number;
  blocked: number;
  proposed: number;
  /** Open tasks with a status this UI does not know (server text). */
  unknown: number;
  done: number;
  discarded: number;
  /** Every task of the run. */
  total: number;
  /** Areas with at least one active task (needs you, working, paused, blocked, proposed). */
  activeAreas: number;
}

/** The one count used by the run state chip, the columns, the drawer tabs and the Findings strip. */
export function countTasks(tasks: PwnAgentTask[], paused = false): BoardCounts {
  const counts: BoardCounts = {
    active: 0,
    needsYou: 0,
    working: 0,
    paused: 0,
    blocked: 0,
    proposed: 0,
    unknown: 0,
    done: 0,
    discarded: 0,
    total: tasks.length,
    activeAreas: 0,
  };
  const areasWithActive = new Set<BoardAreaId>();
  for (const task of tasks) {
    const state = taskStateOf(task.status, paused).id;
    if (state === "needs_you") counts.needsYou += 1;
    else if (state === "working") counts.working += 1;
    else if (state === "paused") counts.paused += 1;
    else if (state === "blocked") counts.blocked += 1;
    else if (state === "proposed") counts.proposed += 1;
    else if (state === "unknown") counts.unknown += 1;
    else if (state === "done") counts.done += 1;
    else counts.discarded += 1;
    if (ACTIVE_STATE_ORDER.includes(state)) {
      counts.active += 1;
      areasWithActive.add(areaOf(task.role).id);
    }
  }
  counts.active += counts.unknown;
  counts.activeAreas = areasWithActive.size;
  return counts;
}

export interface AgentSummary {
  role: string;
  label: string;
  area: BoardArea;
  /** Open cards (needs you, working, paused, blocked, proposed, unknown), in reading order. */
  active: PwnAgentTask[];
  needsYou: number;
  working: number;
  /** `in_progress` tasks of a paused run: kept for the resume, not working. */
  paused: number;
  blocked: number;
  proposed: number;
  unknown: number;
  done: number;
  discarded: number;
  total: number;
}

export interface AgentGrouping {
  agents: AgentSummary[];
  empty: boolean;
}

/** Open-work rank of an agent: needs you, working, paused, blocked, proposed, unknown, then finished only. */
function agentRank(agent: AgentSummary): number {
  if (agent.needsYou > 0) return 0;
  if (agent.working > 0) return 1;
  if (agent.paused > 0) return 2;
  if (agent.blocked > 0) return 3;
  if (agent.proposed > 0) return 4;
  if (agent.unknown > 0) return 5;
  return 6;
}

const AREA_INDEX: Record<BoardAreaId, number> = Object.fromEntries(
  BOARD_AREAS.map((area, index) => [area.id, index]),
) as Record<BoardAreaId, number>;

/**
 * Open cards per agent (role): needs you first, then working, paused, blocked,
 * proposed, unknown, and the agents with only finished tasks last; ties go by
 * area in BOARD_AREAS order and then by name. Discarded is counted apart.
 * `paused` reads an `in_progress` task of a paused run as `paused`, never as
 * `working` (the same flag `taskStateOf` takes for the cards).
 */
export function groupAgents(tasks: PwnAgentTask[], paused = false): AgentGrouping {
  const byRole = new Map<string, PwnAgentTask[]>();
  for (const task of tasks) {
    const key = (task.role ?? "").trim() || "unknown";
    const list = byRole.get(key);
    if (list) list.push(task);
    else byRole.set(key, [task]);
  }
  const agents: AgentSummary[] = [];
  for (const [role, list] of byRole) {
    const states = list.map((task) => taskStateOf(task.status, paused).id);
    const active = sortActiveTasks(list.filter((task) => isActiveTask(task, paused)), paused);
    agents.push({
      role,
      label: specialistLabel(role),
      area: areaOf(role),
      active,
      needsYou: states.filter((s) => s === "needs_you").length,
      working: states.filter((s) => s === "working").length,
      paused: states.filter((s) => s === "paused").length,
      blocked: states.filter((s) => s === "blocked").length,
      proposed: states.filter((s) => s === "proposed").length,
      unknown: states.filter((s) => s === "unknown").length,
      done: states.filter((s) => s === "done").length,
      discarded: states.filter((s) => s === "discarded").length,
      total: list.length,
    });
  }
  agents.sort(
    (a, b) =>
      agentRank(a) - agentRank(b) ||
      AREA_INDEX[a.area.id] - AREA_INDEX[b.area.id] ||
      a.label.localeCompare(b.label),
  );
  return { agents, empty: agents.length === 0 };
}

/** Spoken label of one state count, e.g. "2 working", "1 needs you". */
export function stateCountLabel(state: TaskStateId, count: number, statusText?: string): string {
  if (state === "unknown") {
    const text = (statusText ?? "").trim() || "status";
    return `${count} ${text}`;
  }
  const noun: Record<Exclude<TaskStateId, "unknown">, string> = {
    needs_you: "needs you",
    working: "working",
    paused: "paused",
    blocked: "blocked",
    proposed: "proposed",
    done: "done",
    discarded: "discarded",
  };
  return `${count} ${noun[state]}`;
}

/**
 * Counts of open tasks per state in words, in board order. Unknown statuses
 * keep the server's own text: "2 awaiting_review". `paused` (the server's
 * autonomy says the run is paused) reads an `in_progress` task as "paused",
 * never as "working".
 */
export function stateBreakdown(
  tasks: PwnAgentTask[],
  states: ReadonlyArray<TaskStateId>,
  paused = false,
): string {
  const parts: string[] = [];
  for (const state of states) {
    const matching = tasks.filter((task) => taskStateOf(task.status, paused).id === state);
    if (matching.length === 0) continue;
    const text = state === "unknown" ? taskStateOf(matching[0].status).label : undefined;
    parts.push(stateCountLabel(state, matching.length, text));
  }
  return parts.join(" · ");
}

/**
 * Column sub-line, e.g. "2 working · 1 done". Empty string when the column is
 * empty. The "N done" is counted here, so a column whose only finished tasks
 * are folded carries the count ONCE: the fold toggle reads "Finished" instead
 * of repeating "1 done".
 *
 * `paused` (the server's autonomy says the run is paused) reads the `in_progress`
 * tasks of the column as "N paused", never "N working"; while `pausing` it stays
 * false and they keep counting as working.
 */
export function columnSummary(column: BoardColumn, paused = false): string {
  const parts = stateBreakdown(column.active, OPEN_STATE_ORDER, paused).split(" · ").filter(Boolean);
  if (column.done.length > 0) parts.push(`${column.done.length} done`);
  if (column.discarded.length > 0) parts.push(`${column.discarded.length} discarded`);
  return parts.join(" · ");
}

/** One option of the task "Move to" control. */
export interface TaskMoveOption {
  status: string;
  label: string;
}

/**
 * Options of the task "Move to" select. `discarded` is NOT here: discarding
 * is its own action with an optional reason (`DiscardTaskDialog`, one path
 * per action), never a silent option of the move select.
 */
export const TASK_MOVE_OPTIONS: ReadonlyArray<TaskMoveOption> = [
  { status: "proposed", label: "Proposed" },
  { status: "in_progress", label: "In progress" },
  { status: "awaiting_human", label: "Needs you" },
  { status: "blocked", label: "Blocked" },
  { status: "done", label: "Done" },
];

export type BannerKind =
  | "running"
  | "approval"
  | "needs_you"
  | "done"
  | "failed"
  | "stopped"
  | "idle"
  | "empty";

export interface BoardBanner {
  kind: BannerKind;
  /** Big line: what is going on right now. */
  title: string;
  /** Second line: the active card titles, the failure reason or the next step. */
  detail: string;
  /** Text of the approvals part (pending count when approval), else null. */
  approvalNote: string | null;
}

export interface BannerInput {
  /** Effective run status (`running`, `awaiting_approval`, `completed`...). */
  runStatus: string | null | undefined;
  runSummary: string | null | undefined;
  tasks: PwnAgentTask[];
  approvesPending: number;
  /** Most recent turn; its state and error describe the orchestrator. */
  lastTurn: PwnAgentTurn | null | undefined;
  /** True while the run payload has not arrived yet. */
  loading: boolean;
  /** True when there is not even a run to talk about. */
  noRun?: boolean;
  /**
   * True when the server's `autonomy` says the run is `paused` or `pausing`:
   * its `in_progress` tasks are held for the resume, so they are not working
   * and no "working" headline is derived from them. Default false.
   */
  paused?: boolean;
}

/** Tasks that are actually being worked on: only `in_progress` (none of a paused run). */
function workingTasks(tasks: PwnAgentTask[], paused = false): PwnAgentTask[] {
  return tasks.filter((task) => taskStateOf(task.status, paused).id === "working");
}

/**
 * "X - 2 agents working on <host>", "X and Y - 3 agents working",
 * "X - 1 agent working". Areas, agents and hosts come only from tasks with
 * `in_progress`: a task that is proposed, blocked or awaiting a person is not
 * being worked on. Empty string when nothing is in progress — a paused run
 * has nothing in progress (`paused`), so its title is empty too.
 */
export function workingTitle(tasks: PwnAgentTask[], paused = false): string {
  const working = workingTasks(tasks, paused);
  if (working.length === 0) return "";
  const areaIds: BoardAreaId[] = [];
  const hosts: string[] = [];
  for (const area of BOARD_AREAS) {
    if (working.some((task) => areaOf(task.role).id === area.id)) areaIds.push(area.id);
  }
  for (const task of working) {
    const host = (task.host ?? "").trim();
    if (host && !hosts.includes(host)) hosts.push(host);
  }
  const phrases = areaIds.map((id) => AREA_BY_ID[id].phrase);
  const areaText =
    phrases.length <= 1
      ? phrases[0] ?? "Other work"
      : `${phrases.slice(0, -1).join(", ")} and ${phrases[phrases.length - 1]}`;
  // "agents" counts distinct agents (roles) with a task in progress, not cards.
  const roles = new Set(working.map((task) => (task.role ?? "").trim() || "unknown"));
  const agents = roles.size;
  const agentText = agents === 1 ? "1 agent working" : `${agents} agents working`;
  const hostText = hosts.length === 1 ? ` on ${hosts[0]}` : hosts.length > 1 ? ` on ${hosts.length} hosts` : "";
  return `${areaText} - ${agentText}${hostText}`;
}

/**
 * Second line of the run state chip: the first tasks being worked on (`in_progress`
 * only), each as "<Specialist>: <task title>" in reading order ("API audit:
 * test order endpoints · Web vulns: check X"), at most 3 (+N more).
 *
 * The specialist name comes from the role catalog when it is known
 * (`listAgents`, e.g. "API audit") and falls back to the key-derived label
 * ("Auth tester") otherwise; the separator is always there, so the name and
 * the task title never run together.
 */
export function activeDetail(tasks: PwnAgentTask[], names?: RoleNameMap, paused = false): string {
  const working = sortActiveTasks(workingTasks(tasks, paused), paused);
  if (working.length === 0) return "";
  const shown = working
    .slice(0, 3)
    .map((task) => `${specialistName(task.role, names)}: ${task.title.trim()}`);
  const rest = working.length - shown.length;
  return rest > 0 ? `${shown.join(" · ")} · +${rest} more` : shown.join(" · ");
}

export function approvalTitle(approvesPending: number): string {
  const n = approvesPending;
  if (n <= 1) return "Waiting for you - approve 1 request to continue";
  return `Waiting for you - approve ${n} requests to continue`;
}

/** One sentence: what the tasks are doing while an approval waits for the person. */
export function approvalDetail(tasks: PwnAgentTask[]): string {
  const working = workingTasks(tasks).length;
  const waiting = tasks.filter((task) => taskStateOf(task.status).id === "needs_you").length;
  if (working > 0) {
    return working === 1
      ? "The task in progress keeps working and still reaches the orchestrator."
      : `The ${working} tasks in progress keep working and still reach the orchestrator.`;
  }
  if (waiting > 0) return "No task is in progress while the request waits for your decision.";
  return "No task is open while the request waits for your decision.";
}

/** Headline when at least one task is `awaiting_human` and nothing else is in progress. */
export function needsYouTitle(tasks: PwnAgentTask[]): string {
  const waiting = tasks.filter((task) => taskStateOf(task.status).id === "needs_you").length;
  if (waiting === 1) return "Waiting for you - 1 task needs your answer";
  return `Waiting for you - ${waiting} tasks need your answer`;
}

/** Detail for `needsYouTitle`: says how many tasks keep working, if any. */
export function needsYouDetail(tasks: PwnAgentTask[]): string {
  const working = workingTasks(tasks).length;
  if (working > 0) {
    return working === 1
      ? "1 task keeps working while you decide."
      : `${working} tasks keep working while you decide.`;
  }
  return "No task is in progress until you answer.";
}

/** Title when there are open tasks but nothing is in progress and none needs the person. */
export function idleTasksTitle(tasks: PwnAgentTask[]): string {
  const counts = countTasks(tasks);
  const parts: string[] = [];
  if (counts.proposed > 0) parts.push(`${counts.proposed} proposed`);
  if (counts.blocked > 0) parts.push(`${counts.blocked} blocked`);
  if (counts.unknown > 0) parts.push(`${counts.unknown} with no known state`);
  return `No one is working - ${parts.join(", ")}`;
}

/** Why a terminal run ended: the last failed turn's error, else the run summary, else "No reason recorded". */
export function terminalReason(
  tasks: PwnAgentTask[],
  lastTurn: PwnAgentTurn | null | undefined,
  runSummary: string | null | undefined,
): string {
  const err = (lastTurn?.error ?? "").trim();
  if (err) return err;
  const summary = (runSummary ?? "").trim().replace(/\s+/g, " ");
  if (summary) return summary;
  const blocked = tasks.find((task) => taskStateOf(task.status).id === "blocked");
  // The board row may be a cut preview (`summary_truncated`): `visibleSummary`
  // adds the ellipsis so a cut text never reads as the whole reason.
  const blockedText = blocked === undefined ? null : visibleSummary(blocked);
  if (blockedText !== null) {
    const why = blockedText.trim();
    if (why) return `Task blocked: ${why}`;
  }
  return "No reason recorded";
}

/** What the run state chip says, derived from the task board first and the run second. */
export function boardBanner(input: BannerInput): BoardBanner {
  if (input.noRun) {
    return {
      kind: "empty",
      title: "No agent run is open in this session",
      detail: "Start a run to open the board, the chat with the orchestrator and the approvals.",
      approvalNote: null,
    };
  }
  if (input.loading) {
    return { kind: "idle", title: "Loading run…", detail: "", approvalNote: null };
  }
  const status = (input.runStatus ?? "").trim();

  // Chronic: a closed run stays closed even if a stale approval is still
  // pending (the page stops offering the approval controls then, and the chip
  // must not claim work can "continue"). Same wording as before this change.
  const terminalBanner = (): BoardBanner | null => {
    const titles: Record<string, [BannerKind, string]> = {
      completed: ["done", "Run completed"],
      failed: ["failed", "Run failed"],
      stopped_on_proof: ["stopped", "Run stopped on proof"],
      abandoned: ["stopped", "Run abandoned"],
    };
    const hit = titles[status];
    if (!hit) return null;
    return {
      kind: hit[0],
      title: hit[1],
      detail: terminalReason(input.tasks, input.lastTurn, input.runSummary),
      approvalNote: null,
    };
  };
  const terminal = terminalBanner();
  if (terminal) return terminal;

  const approvalNote = input.approvesPending > 0 ? `${input.approvesPending} waiting for you` : null;

  if (input.approvesPending > 0) {
    return {
      kind: "approval",
      title: approvalTitle(input.approvesPending),
      detail: approvalDetail(input.tasks),
      approvalNote,
    };
  }

  const working = workingTasks(input.tasks, input.paused).length;
  const waiting = input.tasks.filter((task) => taskStateOf(task.status, input.paused).id === "needs_you").length;
  if (waiting > 0) {
    return {
      kind: "needs_you",
      title: needsYouTitle(input.tasks),
      detail: needsYouDetail(input.tasks),
      approvalNote,
    };
  }

  if (working > 0) {
    return {
      kind: "running",
      title: workingTitle(input.tasks, input.paused),
      detail: activeDetail(input.tasks, undefined, input.paused),
      approvalNote,
    };
  }

  // Open tasks (proposed, blocked, unknown) but nothing in progress.
  const counts = countTasks(input.tasks, input.paused);
  const open = counts.active;
  const turn = input.lastTurn ?? null;
  const turnState = (turn?.state ?? "").trim();
  if (open > 0) {
    if (turnState === "running") {
      return {
        kind: "idle",
        title: "Orchestrator is thinking",
        detail: idleTasksTitle(input.tasks),
        approvalNote,
      };
    }
    if (turnState === "queued") {
      return {
        kind: "idle",
        title: "A turn is queued",
        detail: idleTasksTitle(input.tasks),
        approvalNote,
      };
    }
    if (turnState === "failed") {
      const err = (turn?.error ?? "").trim();
      return {
        kind: "failed",
        title: "The last turn failed",
        detail: err || "No reason recorded",
        approvalNote,
      };
    }
    return {
      kind: "idle",
      title: idleTasksTitle(input.tasks),
      detail: "No task is in progress; the orchestrator resumes on the next turn or message.",
      approvalNote,
    };
  }

  // Truly no open task: talk about the orchestrator's turn.
  if (turnState === "running") {
    return {
      kind: "idle",
      title: "Orchestrator is thinking",
      detail: "No task is in progress; the orchestrator is running a turn.",
      approvalNote,
    };
  }
  if (turnState === "queued") {
    return {
      kind: "idle",
      title: "A turn is queued",
      detail: "No task is in progress; the queued turn starts when the current work finishes.",
      approvalNote,
    };
  }
  if (turnState === "failed") {
    const err = (turn?.error ?? "").trim();
    return {
      kind: "failed",
      title: "The last turn failed",
      detail: err || "No reason recorded",
      approvalNote,
    };
  }
  return {
    kind: "idle",
    title: "Waiting for results",
    detail: "No task is in progress; the orchestrator resumes on the next turn or message.",
    approvalNote,
  };
}

/** Orchestrator strip: the state of the last turn in words. */
export interface OrchestratorState {
  label: string;
  /** Turn count, or null when there are no turns (reads "No turns yet"). */
  turns: number;
  lastTurnId: number | null;
  error: string | null;
  cost: string | null;
  unpricedCalls: number;
}

const TURN_STATE_WORDS: Record<string, string> = {
  queued: "Turn queued",
  running: "Running a turn",
  done: "Waiting for results",
  failed: "Last turn failed",
  cancelled: "Last turn cancelled",
};

export function orchestratorState(
  turns: PwnAgentTurn[],
  runStatus: string | null | undefined,
  approvesPending: number,
  terminal: boolean,
): OrchestratorState {
  const last = turns.length > 0 ? turns[turns.length - 1] : null;
  let label: string;
  if (approvesPending > 0) {
    label = approvesPending === 1 ? "Waiting for your approval" : "Waiting for your approvals";
  } else if (terminal) {
    const status = (runStatus ?? "").trim();
    label = status === "completed" ? "Run closed" : status === "failed" ? "Run failed" : "Run closed";
  } else if (last) {
    label = TURN_STATE_WORDS[last.state] ?? "Waiting for results";
  } else {
    label = "No turns yet";
  }
  let cost: string | null = null;
  let unpricedCalls = 0;
  if (turns.length > 0) {
    const summary = runCostSummary(turns);
    unpricedCalls = summary.unpricedCalls;
    cost = summary.incomplete ? `~$${summary.total.toFixed(2)}` : `$${summary.total.toFixed(2)}`;
  }
  return {
    label,
    turns: turns.length,
    lastTurnId: last ? last.id : null,
    error: (last?.error ?? "").trim() || null,
    cost,
    unpricedCalls,
  };
}

export interface RunCostSummary {
  /** Sum of priced turns only. */
  total: number;
  /**
   * Calls with no price, each counted once: a turn with `cost === null`
   * adds one, and every turn adds its `cost_unknown_calls`. A null-cost turn
   * with `cost_unknown_calls: 3` is 4, never 3 or 5.
   */
  unpricedCalls: number;
  /** True when any turn has no price (`cost === null` or `cost_unknown_calls > 0`). */
  incomplete: boolean;
}

/**
 * The one cost summary of a run: the run state chip's cost text and the orchestrator
 * strip both read this, so the two can never disagree. A turn contributes
 * its `cost` when priced, plus its `cost_unknown_calls`, and a turn with
 * `cost === null` counts as one unpriced call (never twice).
 */
export function runCostSummary(turns: PwnAgentTurn[]): RunCostSummary {
  let total = 0;
  let unpricedCalls = 0;
  for (const turn of turns) {
    const unknown = Number.isFinite(turn.cost_unknown_calls) ? Math.max(0, Math.trunc(turn.cost_unknown_calls)) : 0;
    if (typeof turn.cost === "number" && Number.isFinite(turn.cost)) total += turn.cost;
    else unpricedCalls += 1;
    unpricedCalls += unknown;
  }
  return { total, unpricedCalls, incomplete: unpricedCalls > 0 };
}

/**
 * Time on the right of the run state chip: elapsed while live (whole seconds), total
 * between start and end when terminal, or "No data" when there is no start.
 */
export function elapsedSeconds(
  startedAt: string | null | undefined,
  endedAt: string | null | undefined,
  nowMs: number,
): number | null {
  const start = parseIso(startedAt);
  if (start === null) return null;
  const end = endedAt ? parseIso(endedAt) : null;
  const endMs = end !== null ? end : endedAt ? null : nowMs;
  if (endMs === null) return null;
  return Math.max(0, Math.floor((endMs - start) / 1000));
}

function parseIso(ts: string | null | undefined): number | null {
  const raw = (ts ?? "").trim();
  if (!raw) return null;
  const hasOffset = raw.endsWith("Z") || /[+-]\d{2}:?\d{2}$/.test(raw);
  const ms = Date.parse(hasOffset ? raw : `${raw}+00:00`);
  return Number.isNaN(ms) ? null : ms;
}

/**
 * Seconds between a task's `updated_at` and the clock, or null when the stamp
 * is missing or not a date (nothing is printed then: an invalid date is not
 * "0s"). The stamp is read by the SAME rule as the chip's own times (a value
 * without a zone is UTC, never the browser's local time), so the chip and the
 * cards can never disagree about one timestamp.
 */
export function taskAgeSeconds(updatedAt: string | null | undefined, nowMs: number): number | null {
  const stamp = parseIso(updatedAt);
  if (stamp === null) return null;
  return Math.max(0, Math.floor((nowMs - stamp) / 1000));
}

/**
 * Age text of a task card: "updated 6m ago", "updated 45s ago", "updated 2h
 * ago", "updated 3d ago"; null when the stamp is missing or invalid.
 *
 * `updated_at` moves whenever the task is edited (status, priority, result),
 * so this is when the task was LAST CHANGED, never "how long it has been
 * working": the task row the server publishes carries no start of work
 * (`pwnagent/services/pwnagent/service.py::_task_item` has created_at,
 * updated_at and closed_at only), and created_at is when it was proposed.
 */
export function taskUpdatedLabel(updatedAt: string | null | undefined, nowMs: number): string | null {
  const seconds = taskAgeSeconds(updatedAt, nowMs);
  if (seconds === null) return null;
  const age = formatAge(seconds);
  return `updated ${age} ago`;
}

/** Coarse age of a stamp: "45s", "6m", "2h", "3d". Whole units, never a guess. */
export function formatAge(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  if (total < 60) return `${total}s`;
  if (total < 3600) return `${Math.floor(total / 60)}m`;
  if (total < 86400) return `${Math.floor(total / 3600)}h`;
  return `${Math.floor(total / 86400)}d`;
}

/** "12m 40s", "4h 05m", "3d 2h", "45s"; negative or unknown -> "No data". */
export function formatDuration(seconds: number | null | undefined): string {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return "No data";
  const total = Math.floor(seconds);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${String(minutes).padStart(2, "0")}m`;
  if (minutes > 0) return `${minutes}m ${String(secs).padStart(2, "0")}s`;
  return `${secs}s`;
}

/**
 * Cost text for the run state chip: "No data" without turns (never $0.00), the sum
 * when every call is priced, and "~$0.41 (3 calls with no price)" otherwise.
 */
export function costLabel(turns: PwnAgentTurn[]): string {
  if (turns.length === 0) return "No data";
  const summary = runCostSummary(turns);
  const amount = `$${summary.total.toFixed(2)}`;
  if (!summary.incomplete) return amount;
  const n = summary.unpricedCalls;
  return `~${amount} (${n} ${n === 1 ? "call" : "calls"} with no price)`;
}

/**
 * Requests text for the run state chip: just the run's total ("214"), or "No data".
 *
 * The run's `host_request_budget` is a limit PER HOST, so it can never be
 * divided against the run-wide total (that would read "214 / 400" for a total
 * spent across several hosts, which is false). The per-host breakdown lives
 * in the Activity view; nothing about the host limit is invented here.
 */
export function requestsBandLabel(totalRequests: number | null | undefined): string {
  const requests = typeof totalRequests === "number" && Number.isFinite(totalRequests) ? totalRequests : null;
  return requests === null ? "No data" : `${requests}`;
}

export interface FindingsCounts {
  proposed: number;
  testing: number;
  confirmed: number;
  rejected: number;
  total: number;
}

/** Candidates per state, from the candidates the run API returned. Unknown statuses count in `total` only. */
export function countFindings(candidates: ReadonlyArray<{ status: string }>): FindingsCounts {
  const counts: FindingsCounts = { proposed: 0, testing: 0, confirmed: 0, rejected: 0, total: candidates.length };
  for (const candidate of candidates) {
    const status = (candidate.status ?? "").trim();
    if (status === "proposed") counts.proposed += 1;
    else if (status === "testing") counts.testing += 1;
    else if (status === "confirmed") counts.confirmed += 1;
    else if (status === "rejected") counts.rejected += 1;
  }
  return counts;
}

export type TaskFilterId = "open" | "needs_you" | "done" | "all";

export const TASK_FILTERS: ReadonlyArray<{ id: TaskFilterId; label: string }> = [
  { id: "open", label: "Open" },
  { id: "needs_you", label: "Needs you" },
  { id: "done", label: "Done" },
  { id: "all", label: "All" },
];

/**
 * Tasks of the full list under one filter, in reading order (open first,
 * then finished). `needs_you` is only `awaiting_human`, so its count matches
 * the run state chip's "needs you" counter (`countTasks().needsYou`). `done` covers
 * every finished task: done first, discarded after, so discarded is visibly
 * apart (and labelled Discarded on its row). `open` is every task still
 * open: needs you, working, blocked, proposed, unknown (= countTasks().active).
 */
export function filterTasks(
  tasks: PwnAgentTask[],
  filter: TaskFilterId,
  paused = false,
): PwnAgentTask[] {
  const open = sortActiveTasks(
    tasks.filter((task) => isActiveTask(task, paused)),
    paused,
  );
  const done = sortFinishedTasks(tasks.filter((t) => taskStateOf(t.status, paused).id === "done"));
  const discarded = sortFinishedTasks(tasks.filter((t) => taskStateOf(t.status, paused).id === "discarded"));
  switch (filter) {
    case "needs_you":
      return open.filter((t) => taskStateOf(t.status, paused).id === "needs_you");
    case "done":
      return [...done, ...discarded];
    case "all":
      return [...open, ...done, ...discarded];
    default:
      return open;
  }
}

/** Count shown on a filter chip; it is the same number the chip/columns use for that state. */
export function filterCount(tasks: PwnAgentTask[], filter: TaskFilterId, paused = false): number {
  return filterTasks(tasks, filter, paused).length;
}

/** What a station (an area of work) shows in the graph. */
export type AreaStationState =
  | "empty"
  | "proposed"
  | "blocked"
  | "needs_you"
  | "working"
  | "paused"
  | "done"
  | "discarded"
  | "unknown";

/**
 * What a station (an area of work) shows in the graph, from its own tasks:
 * every task finished -> `done` (or `discarded` when every one of them was
 * discarded: a closed station that never says "Done" for work that was
 * thrown away); something in progress -> `working`; a task waiting for the
 * person -> `needs_you`; only blocked -> `blocked`; only proposals ->
 * `proposed`; no task at all -> `empty`; an open task with a status this UI
 * does not know and nothing else open -> `unknown` (the station never claims
 * "proposed" or "working" for a status it cannot read).
 *
 * A finished task next to an open one does not make the station `done`: it
 * only counts when ALL of the area's tasks are finished. Discarded tasks
 * count as finished (they are closed, not open work).
 *
 * With the run paused an `in_progress` task reads `paused`; a task waiting for
 * the person (`needs_you`) still wins over it: the person CAN answer during a
 * pause, so the station keeps saying what they can do. Same order as
 * `taskStateOf` / `sortActiveTasks` (`STATE_ORDER`).
 */
export function areaStationState(column: BoardColumn, paused = false): AreaStationState {
  if (column.total === 0) return "empty";
  if (column.active.length === 0) return column.done.length > 0 ? "done" : "discarded";
  const states = column.active.map((task) => taskStateOf(task.status, paused).id);
  if (states.includes("working")) return "working";
  if (states.includes("needs_you")) return "needs_you";
  if (states.includes("paused")) return "paused";
  if (states.includes("blocked")) return "blocked";
  if (states.includes("proposed")) return "proposed";
  return "unknown";
}
