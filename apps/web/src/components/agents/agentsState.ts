/**
 * Pure presentation and permission rules for the Agents page (Workspace and
 * Activity views). No DOM and no network: components interpolate every
 * returned string as JSX text.
 *
 * All server vocabularies (run status, origin, event type, role, trigger,
 * task/turn/candidate status) go through a label function with a
 * `foo_bar` -> "Foo bar" fallback so raw snake_case never reaches the
 * screen as a main text. Missing data says "No data" instead of a 0.
 */
import type { HuntEndpoint } from "../../api/hunt/types.ts";

export type AgentsView = "workspace" | "activity";
export type RunOrigin = "pwnagent" | "external" | "unknown";
/** Central layout of the Workspace: Board (task by task) or Graph (who takes part). */
export type AgentsLayout = "board" | "graph";

/**
 * Run statuses that never move again (D3): no writes, no relay.
 *
 * `paused` is NOT terminal: a paused run keeps its tasks and progress and
 * resumes from its checkpoint, so it is neither closed nor does it hold the
 * single active slot (another run can be kicked meanwhile).
 */
const TERMINAL_RUN_STATUSES = new Set([
  "completed",
  "failed",
  "stopped_on_proof",
  "abandoned",
]);

export function isTerminalRunStatus(status: string | null | undefined): boolean {
  return TERMINAL_RUN_STATUSES.has((status ?? "").trim());
}

/**
 * What the one next step of the Agents empty state is, per view.
 *
 * The Workspace is where a run begins: its next step is "new run". Activity
 * is a read-only monitor: nothing is started from there, so its next step is
 * to open the Workspace (where "New run" lives) - never a "New run" button in a
 * read-only view.
 */
export type EmptyRunsAction = "new-run" | "open-workspace";

export function emptyRunsAction(view: AgentsView): EmptyRunsAction {
  return view === "activity" ? "open-workspace" : "new-run";
}

/**
 * Which status the Workspace should act on. A terminal status wins: if the
 * run list OR the live state says the run ended, the run is treated as
 * over even when the other source still shows a live status (a delayed
 * socket notice must never revive a closed run).
 */
export function effectiveRunStatus(
  listStatus: string | null | undefined,
  stateStatus: string | null | undefined,
): string {
  const listed = (listStatus ?? "").trim();
  const live = (stateStatus ?? "").trim();
  if (isTerminalRunStatus(listed)) return listed;
  if (isTerminalRunStatus(live)) return live;
  return live || listed;
}

export interface CursorStep {
  /** New max-seen id after a live item, or null when the cursor must not move. */
  advanceTo: number | null;
  /** True when the live id skipped ids: the caller re-reads from the cursor. */
  catchUp: boolean;
  /** True when the id was already seen (nothing to paint or read). */
  duplicate: boolean;
}

/**
 * Cursor rule for a live item (chat message or hunt event) arriving on the
 * socket. Only a consecutive id moves the cursor. A hole never advances it:
 * advancing past unseen ids would lose them forever — the item is painted
 * and the view re-reads from the cursor to fill the hole.
 */
export function decideCursorStep(maxSeenId: number, incomingId: number): CursorStep {
  if (incomingId <= maxSeenId) return { advanceTo: null, catchUp: false, duplicate: true };
  if (incomingId > maxSeenId + 1) return { advanceTo: null, catchUp: true, duplicate: false };
  return { advanceTo: incomingId, catchUp: false, duplicate: false };
}

export type ChatScrollAction = "bottom" | "offer" | "stay";

/**
 * Scroll rule for the conversation: jump to the bottom on first load and
 * for my own message; follow foreign messages only when I am already at
 * the bottom; otherwise offer a «New messages» button.
 */
export function chatScrollAction(
  previousCount: number,
  nextCount: number,
  atBottom: boolean,
  ownMessage: boolean,
): ChatScrollAction {
  if (nextCount <= previousCount) return "stay";
  if (previousCount === 0) return "bottom";
  if (ownMessage) return "bottom";
  if (atBottom) return "bottom";
  return "offer";
}

/** Server-reserved event types (D5): on any of these the views reload. */
const SYSTEM_EVENT_TYPES = new Set([
  "awaiting_approval",
  "approval_decided",
  "chain_proposed",
  "chain_updated",
  "run_closed",
  "run_abandoned",
]);

export function isSystemEventType(eventType: string | null | undefined): boolean {
  return SYSTEM_EVENT_TYPES.has((eventType ?? "").trim());
}

/** `foo_bar` / `foo-bar` -> "Foo bar"; empty -> "Unknown". */
export function humanizeToken(token: string | null | undefined): string {
  const raw = (token ?? "").trim();
  if (!raw) return "Unknown";
  const words = raw.replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim().split(" ");
  const [first, ...rest] = words;
  const head = first.charAt(0).toUpperCase() + first.slice(1).toLowerCase();
  return [head, ...rest.map((word) => word.toLowerCase())].join(" ");
}

type LabelMap = Record<string, string>;

function labelOr(map: LabelMap, value: string | null | undefined, unknown: string): string {
  const key = (value ?? "").trim();
  if (!key) return unknown;
  return map[key] ?? humanizeToken(key);
}

const RUN_STATUS_LABELS: LabelMap = {
  running: "Running",
  awaiting_approval: "Waiting for approval",
  paused: "Paused",
  completed: "Completed",
  failed: "Failed",
  stopped_on_proof: "Stopped on proof",
  abandoned: "Abandoned",
};

export function runStatusLabel(status: string | null | undefined): string {
  return labelOr(RUN_STATUS_LABELS, status, "Unknown status");
}

export function normalizeRunOrigin(origin: string | null | undefined): RunOrigin {
  const key = (origin ?? "").trim().toLowerCase();
  if (key === "pwnagent") return "pwnagent";
  if (key === "external") return "external";
  return "unknown";
}

export function runOriginLabel(origin: string | null | undefined): string {
  switch (normalizeRunOrigin(origin)) {
    case "pwnagent":
      return "PwnAgent";
    case "external":
      return "External";
    default:
      return "Unknown origin";
  }
}

/** Default view for a run: PwnAgent runs open in Workspace, the rest in Activity. */
export function defaultViewForRun(origin: string | null | undefined): AgentsView {
  return normalizeRunOrigin(origin) === "pwnagent" ? "workspace" : "activity";
}

export interface AgentsQuery {
  view: AgentsView | null;
  run: string | null;
  /** Workspace central layout; null = default (board). */
  layout: AgentsLayout | null;
}

/** Parse `?view=workspace|activity&layout=board|graph&run=<id>`; anything else is ignored. */
export function parseAgentsQuery(search: string): AgentsQuery {
  const query = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const viewRaw = query.get("view");
  const view: AgentsView | null =
    viewRaw === "workspace" || viewRaw === "activity" ? viewRaw : null;
  const layoutRaw = query.get("layout");
  const layout: AgentsLayout | null =
    layoutRaw === "board" || layoutRaw === "graph" ? layoutRaw : null;
  const runRaw = (query.get("run") ?? "").trim();
  return { view, run: runRaw ? runRaw : null, layout };
}

/** Build the Agents query string; empty values are omitted. */
export function buildAgentsQuery(state: {
  view?: AgentsView | null;
  run?: string | null;
  layout?: AgentsLayout | null;
}): string {
  const query = new URLSearchParams();
  if (state.view) query.set("view", state.view);
  if (state.layout) query.set("layout", state.layout);
  if (state.run) query.set("run", state.run);
  const qs = query.toString();
  return qs ? `?${qs}` : "";
}

/**
 * Next URL state for a navigation patch. Choosing a different run clears
 * the pinned view (`view: null`), so the new run opens in the view its
 * origin prefers; an explicit view in the patch always wins, and changing
 * only the view keeps the run. `layout` is the Workspace's own choice and
 * survives run and view changes (Back/Forward walks it like the rest).
 */
export function nextAgentsQuery(
  current: AgentsQuery,
  patch: { view?: AgentsView | null; run?: string | null; layout?: AgentsLayout | null },
): AgentsQuery {
  const run = patch.run !== undefined ? patch.run : current.run;
  const runChanged = patch.run !== undefined && patch.run !== current.run;
  const view = patch.view !== undefined ? patch.view : runChanged ? null : current.view;
  const layout = patch.layout !== undefined ? patch.layout : current.layout;
  return { view, run, layout };
}

interface RunLike {
  id: string;
  status: string;
  started_at?: string | null;
  summary?: string | null;
  origin?: string | null;
}

/**
 * Preferred run when none is pinned: a live run first (`running`, then
 * `awaiting_approval`), else a `paused` one (alive, waiting to resume), else
 * the newest one (the server lists newest first).
 *
 * A `paused` run is NOT active — it does not hold the single slot and another
 * run can be kicked meanwhile (`docs/api.md` "Pause and resume") — so it never
 * wins over a running or waiting run; it is only preferred over a closed row.
 */
export function defaultRunId(runs: Array<Pick<RunLike, "id" | "status">>): string | null {
  const running = runs.find((run) => run.status === "running");
  if (running) return running.id;
  const awaiting = runs.find((run) => run.status === "awaiting_approval");
  if (awaiting) return awaiting.id;
  const paused = runs.find((run) => run.status === "paused");
  if (paused) return paused.id;
  return runs[0]?.id ?? null;
}

/** Keep a wanted run id when it exists; otherwise fall back to the default. */
export function resolveRunId(
  runs: Array<Pick<RunLike, "id" | "status">>,
  wantedId: string | null,
): string | null {
  if (wantedId && runs.some((run) => run.id === wantedId)) return wantedId;
  return defaultRunId(runs);
}

/** Readable title: the summary, else the start date through `formatDate`. */
export function runTitle(
  run: Pick<RunLike, "summary" | "started_at">,
  formatDate: (ts: string) => string,
): string {
  const summary = (run.summary ?? "").trim().replace(/\s+/g, " ");
  if (summary) return summary.length > 80 ? `${summary.slice(0, 77)}…` : summary;
  const started = (run.started_at ?? "").trim();
  return started ? `Started ${formatDate(started)}` : "Run";
}

/** Notice when `?run=` named a run that is not in the list. */
export function runNotFoundNotice(
  selected: Pick<RunLike, "summary" | "started_at">,
  formatDate: (ts: string) => string,
): string {
  return `Run not found. Showing ${runTitle(selected, formatDate)}.`;
}

/** One option of the run selector: title, status in words, origin and id secondary. */
export function runOptionLabel(run: RunLike, formatDate: (ts: string) => string): string {
  return `${runTitle(run, formatDate)} — ${runStatusLabel(run.status)} · ${runOriginLabel(run.origin)} · ${run.id}`;
}

export interface WorkspaceCapabilities {
  /** A run that never moves again: no writes of any kind. */
  terminal: boolean;
  /** No controls at all: external (or unknown-origin) runs are monitored from here. */
  notice: string | null;
  canCompose: boolean;
  canEditBoard: boolean;
  canAddTask: boolean;
  canAddParticipant: boolean;
  canRunTurn: boolean;
  canStop: boolean;
  canEndRun: boolean;
  /** Approvals stay decidable while the run is live, whatever its origin. */
  canDecideApprovals: boolean;
  showBoard: boolean;
  showConversation: boolean;
}

/** What the Workspace may offer for a run of this origin and status. */
export function workspaceCapabilities(
  origin: string | null | undefined,
  status: string | null | undefined,
): WorkspaceCapabilities {
  const normalized = normalizeRunOrigin(origin);
  const terminal = isTerminalRunStatus(status);
  const interactive = normalized === "pwnagent" && !terminal;
  return {
    terminal,
    notice: workspaceNotice(origin),
    canCompose: interactive,
    canEditBoard: interactive,
    canAddTask: interactive,
    canAddParticipant: interactive,
    canRunTurn: interactive,
    canStop: interactive,
    canEndRun: interactive,
    canDecideApprovals: !terminal,
    showBoard: normalized === "pwnagent",
    showConversation: normalized === "pwnagent",
  };
}

/** Notice shown in Workspace when the run is not controlled by this page. */
export function workspaceNotice(origin: string | null | undefined): string | null {
  const normalized = normalizeRunOrigin(origin);
  if (normalized === "pwnagent") return null;
  if (normalized === "external") return "External run: another agent client controls it";
  return "Run origin is unknown: controls are hidden to stay safe";
}

/**
 * What sits where the chat composer is, given the run's origin and status.
 *
 * - `compose`: a live run this page controls — the textarea and Send, as before.
 * - `ended`: a pwnagent run that is over — the composer never disappears
 *   silently: it says the run ended and offers the New run dialog of the page.
 * - `notice`: a run another client controls (external or unknown origin) — the
 *   page's own notice sentence, with no button: nothing is started from here.
 *
 * `canCompose` follows the same rule: only `compose` can write.
 */
export type ChatComposerState =
  | { kind: "compose" }
  | { kind: "ended" }
  | { kind: "notice"; reason: string };

export function chatComposerState(
  origin: string | null | undefined,
  status: string | null | undefined,
): ChatComposerState {
  const normalized = normalizeRunOrigin(origin);
  // Another client controls the run whatever its status: its own notice, no
  // "New run" button (nothing is started from an external run's Workspace).
  if (normalized !== "pwnagent") return { kind: "notice", reason: workspaceNotice(origin) ?? "" };
  if (isTerminalRunStatus(status)) return { kind: "ended" };
  return { kind: "compose" };
}

const EVENT_TYPE_LABELS: LabelMap = {
  started: "Started",
  progress: "Progress",
  budget_spent: "Budget spent",
  finding_candidate: "Finding candidate",
  discarded: "Discarded",
  stopped_on_proof: "Stopped on proof",
  error: "Error",
  awaiting_approval: "Awaiting approval",
  approval_decided: "Approval decided",
  chain_proposed: "Chain proposed",
  chain_updated: "Chain updated",
  run_closed: "Run closed",
  run_abandoned: "Run abandoned",
};

export function eventTypeLabel(eventType: string | null | undefined): string {
  return labelOr(EVENT_TYPE_LABELS, eventType, "Unknown event");
}

const ROLE_LABELS: LabelMap = {
  orchestrator: "Orchestrator",
  discovery: "Discovery",
  checker: "Checker",
  scorer: "Scorer",
  chain_builder: "Chain builder",
  impact: "Impact",
  reporter: "Reporter",
  system: "System",
};

export function roleLabel(role: string | null | undefined): string {
  return labelOr(ROLE_LABELS, role, "Unknown role");
}

/**
 * How a `created_by` style value reads: a known role key becomes its role
 * label (“orchestrator” -> "Orchestrator"), a snake/kebab token is
 * humanised, and a plain name (`Eric`) stays exactly as typed.
 */
export function createdByLabel(value: string | null | undefined): string {
  const raw = (value ?? "").trim();
  if (!raw) return "Unknown";
  const key = raw.toLowerCase();
  if (Object.prototype.hasOwnProperty.call(ROLE_LABELS, key)) return roleLabel(key);
  if (/[_-]/.test(raw)) return humanizeToken(raw);
  return raw;
}

const TRIGGER_LABELS: LabelMap = {
  kickoff: "Kickoff",
  human_message: "Human message",
  approval_decided: "Approval decided",
  task_result: "Task result",
  manual: "Manual",
};

export function triggerLabel(trigger: string | null | undefined): string {
  return labelOr(TRIGGER_LABELS, trigger, "Unknown trigger");
}

const TURN_STATE_LABELS: LabelMap = {
  queued: "Queued",
  running: "Running",
  done: "Done",
  failed: "Failed",
  cancelled: "Cancelled",
};

export function turnStateLabel(state: string | null | undefined): string {
  return labelOr(TURN_STATE_LABELS, state, "Unknown state");
}

const TASK_STATUS_LABELS: LabelMap = {
  proposed: "Proposed",
  in_progress: "In progress",
  awaiting_human: "Needs you",
  blocked: "Blocked",
  done: "Done",
  discarded: "Discarded",
};

export function taskStatusLabel(status: string | null | undefined): string {
  return labelOr(TASK_STATUS_LABELS, status, "Unknown status");
}

const CANDIDATE_STATUS_LABELS: LabelMap = {
  proposed: "Proposed",
  testing: "Testing",
  confirmed: "Confirmed",
  rejected: "Rejected",
};

export function candidateStatusLabel(status: string | null | undefined): string {
  return labelOr(CANDIDATE_STATUS_LABELS, status, "Unknown status");
}

const APPROVAL_STATUS_LABELS: LabelMap = {
  pending: "Pending",
  approved: "Approved",
  rejected: "Rejected",
};

export function approvalStatusLabel(status: string | null | undefined): string {
  return labelOr(APPROVAL_STATUS_LABELS, status, "Unknown status");
}

const PARTICIPANT_CAP_LABELS: LabelMap = {
  owner: "Owner",
  tester: "Tester",
};

export function participantCapLabel(cap: string | null | undefined): string {
  return labelOr(PARTICIPANT_CAP_LABELS, cap, "Unknown capability");
}

const AUTHOR_KIND_LABELS: LabelMap = {
  human: "Human",
  agent: "Agent",
  system: "System",
};

export function authorKindLabel(kind: string | null | undefined): string {
  return labelOr(AUTHOR_KIND_LABELS, kind, "Unknown author");
}

/**
 * How one chat message names its author: agent and system authors are role
 * keys (`orchestrator` -> "Orchestrator"), while human authors keep the
 * name they typed untouched.
 */
export function chatAuthorLabel(
  author: string | null | undefined,
  authorKind: string | null | undefined,
): string {
  const raw = (author ?? "").trim();
  const kind = (authorKind ?? "").trim().toLowerCase();
  if (!raw) return kind === "human" ? "Human" : "Unknown author";
  if (kind === "agent" || kind === "system") return roleLabel(raw);
  return raw;
}

/**
 * Why the server says a run was paused (`autonomy.pause.reason`, part A only
 * knows `requested`). Part B's reasons arrive as codes the server also sends
 * in words (`pause.text`), so a reason not in this map falls back to that
 * server text — never a derived guess.
 */
const PAUSE_REASON_LABELS: LabelMap = {
  requested: "Paused by a person",
};

export function pauseReasonLabel(
  reason: string | null | undefined,
  serverText?: string | null,
): string {
  const key = (reason ?? "").trim();
  const known = key ? PAUSE_REASON_LABELS[key] : undefined;
  if (known) return known;
  const text = (serverText ?? "").trim();
  if (text) return text;
  return labelOr(PAUSE_REASON_LABELS, reason, "Paused");
}

const BRAKE_LABELS: LabelMap = {
  cost: "Cost limit",
  turns: "Turn limit",
};

export function brakeLabel(brake: string | null | undefined): string {
  return labelOr(BRAKE_LABELS, brake, "Brake engaged");
}

/** `METHOD host/route` of one hunt endpoint, or "No data". */
export function endpointSummary(endpoint: HuntEndpoint | null | undefined): string {
  if (!endpoint) return "No data";
  const method = (endpoint.method ?? "").trim();
  const host = (endpoint.host ?? "").trim();
  const route = (endpoint.route_template ?? "").trim();
  const target = `${host}${route}`.trim();
  if (!method && !target) return "No data";
  return [method, target].filter(Boolean).join(" ");
}

/** Request count wording; a missing count is "No data", never a 0. */
export function requestsLabel(count: number | null | undefined): string {
  if (typeof count !== "number" || !Number.isFinite(count)) return "No data";
  return count === 1 ? "1 request" : `${count} requests`;
}

/** Event count wording; a missing count is "No data", never a 0. */
export function eventsLabel(count: number | null | undefined): string {
  if (typeof count !== "number" || !Number.isFinite(count)) return "No data";
  return count === 1 ? "1 event" : `${count} events`;
}

/**
 * Per-host request budget in plain words (never money):
 * "48 of 200 requests" or "12 requests · No limit declared".
 */
export function formatHostBudget(
  spent: number | null | undefined,
  budget: number | null | undefined,
): string {
  const spentOk = typeof spent === "number" && Number.isFinite(spent) ? spent : null;
  const budgetOk = typeof budget === "number" && Number.isFinite(budget) ? budget : null;
  if (spentOk === null && budgetOk === null) return "No data";
  if (spentOk === null) return `No data · limit ${budgetOk} requests`;
  if (budgetOk === null) return `${spentOk} requests · No limit declared`;
  return `${spentOk} of ${budgetOk} requests`;
}

/** Whether a host's declared spend went past its declared limit. */
export function isOverBudget(
  spent: number | null | undefined,
  budget: number | null | undefined,
): boolean {
  if (typeof spent !== "number" || typeof budget !== "number") return false;
  return spent > budget;
}

/** Bar width (0..100) of one host's spend against its declared limit. */
export function budgetPercent(
  spent: number | null | undefined,
  budget: number | null | undefined,
): number {
  if (typeof spent !== "number" || typeof budget !== "number") return 0;
  if (!Number.isFinite(spent) || !Number.isFinite(budget) || budget <= 0 || spent <= 0) return 0;
  const pct = (spent / budget) * 100;
  return Math.min(100, Math.max(0, Math.round(pct)));
}

export interface StopRunResult {
  cancelled_queued: boolean;
  flagged_running: boolean;
}

/** Plain-word outcome of `POST /pwnagent/runs/{id}/stop`. */
export function formatStopResult(result: StopRunResult): string {
  if (result.cancelled_queued && result.flagged_running) {
    return "Queued turn cancelled and the running turn was flagged to stop.";
  }
  if (result.cancelled_queued) return "Queued turn cancelled.";
  if (result.flagged_running) return "The running turn was flagged to stop.";
  return "Nothing queued or running to stop.";
}

/** Whether a failed kick was the server refusing because a run is already active. */
export function isActiveRunConflict(message: string | null | undefined): boolean {
  return (message ?? "").toLowerCase().includes("already active");
}

/**
 * The run that holds the single active slot, if the list knows it: a
 * `running` run first, then `awaiting_approval` (the server refuses a new
 * kick while ANY run is live, external runs included).
 *
 * A `paused` run is not active: the server reports the active statuses as
 * `running` and `awaiting_approval` only, so a paused run never blocks a kick.
 */
export function activeBlockingRun(
  runs: Array<Pick<RunLike, "id" | "status" | "origin">>,
): Pick<RunLike, "id" | "status" | "origin"> | null {
  const running = runs.find((run) => run.status === "running");
  if (running) return running;
  return runs.find((run) => run.status === "awaiting_approval") ?? null;
}

/**
 * Why «New run» cannot start while a run is open, in plain words for the
 * origin that holds the slot. Unknown origin gets the PwnAgent wording
 * (the safe default: the server's own refusal is about the agent kick).
 */
export function newRunBlockNotice(origin: string | null | undefined): string {
  return normalizeRunOrigin(origin) === "external"
    ? "An external run is still open. A new run can start once its client closes it."
    : "An agent run is still open. End it before starting a new one.";
}

/**
 * Text shown inside «New run» for a failed kick: the already-active
 * refusal is replaced with the plain notice (never the raw server text),
 * any other refusal (e.g. a scope 409) keeps its own detail.
 */
export function newRunFailureMessage(
  message: string,
  origin: string | null | undefined,
): string {
  if (isActiveRunConflict(message)) return newRunBlockNotice(origin);
  return message;
}

/** Readable text out of any thrown value. */
export function errorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === "string" && err.trim()) return err.trim();
  return fallback;
}
