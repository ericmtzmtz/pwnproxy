/**
 * Pure rules for what the run is ASKING the person right now: pending
 * approvals first, then tasks waiting for an answer. No DOM and no network —
 * the floating notice and its modal read from here.
 *
 * Everything the notice shows has a fixed size: the action is one truncated
 * line, the reason is clamped to two lines in CSS, the full text lives in the
 * modal. Nothing here decides an approval or posts an answer.
 */
import type { HuntApprovalItem } from "../../api/hunt/types.ts";
import type { PwnAgentTask } from "../../api/pwnagent/types.ts";

/* ------------------------------------------------------------------------- */
/* Tone of a task state: needs_you vs blocked vs failed                       */
/* ------------------------------------------------------------------------- */

export interface TaskStatePaint {
  /** Ring of an active card / row (border class, no fill for blocked). */
  ring: string;
  /** Word of the state in a card line or a row. */
  text: string;
  /** Status dot in the graph. */
  dot: string;
  /** Station circle of the graph (border, fill and text). */
  stationCls: string;
  /** Glyph inside the graph's station circle. */
  glyph: string;
  /** Filled with the warning wash (`needs_you` only). */
  filled: boolean;
}

const PAINT: Record<string, TaskStatePaint> = {
  needs_you: {
    ring: "border-warning-700 bg-warning-900/20",
    text: "text-warning-300",
    dot: "bg-warning-400",
    stationCls: "border-warning-600 bg-warning-900/30 text-warning-300",
    glyph: "!",
    filled: true,
  },
  working: {
    ring: "border-neutral-700",
    text: "text-primary-300",
    dot: "bg-primary-400",
    stationCls: "border-primary-500 bg-primary-900/30 text-primary-300",
    glyph: "●",
    filled: false,
  },
  blocked: {
    ring: "border-warning-700",
    text: "text-warning-300",
    dot: "bg-warning-400",
    stationCls: "border-warning-600 bg-neutral-900 text-warning-300",
    glyph: "❚❚",
    filled: false,
  },
  done: {
    ring: "border-success-700",
    text: "text-success-300",
    dot: "bg-success-400",
    stationCls: "border-success-600 bg-success-900/30 text-success-300",
    glyph: "✓",
    filled: false,
  },
  discarded: {
    ring: "border-neutral-600",
    text: "text-neutral-400",
    dot: "bg-neutral-600",
    stationCls: "border-neutral-600 bg-neutral-900 text-neutral-400",
    glyph: "×",
    filled: false,
  },
  proposed: {
    ring: "border-neutral-700",
    text: "text-neutral-400",
    dot: "bg-neutral-500",
    stationCls: "border-neutral-600 bg-neutral-900 text-neutral-300",
    glyph: "○",
    filled: false,
  },
  unknown: {
    ring: "border-neutral-700",
    text: "text-neutral-400",
    dot: "bg-neutral-500",
    stationCls: "border-neutral-600 bg-neutral-900 text-neutral-300",
    glyph: "?",
    filled: false,
  },
  // An `in_progress` task of a run the server reports as paused: held for the
  // resume, so it reads neutral — never the working primary tone, never the
  // warning of `blocked` nor the danger of a failure.
  paused: {
    ring: "border-neutral-700",
    text: "text-neutral-300",
    dot: "bg-neutral-400",
    stationCls: "border-neutral-600 bg-neutral-900 text-neutral-300",
    glyph: "||",
    filled: false,
  },
};

/**
 * How one task state is painted, by state id (`taskStateOf(...).id`).
 *
 * `blocked` reads as a pause in warning amber with NO fill and a pause glyph
 * (two bars) — never the red "×" of a failure, never the "!" of a task waiting
 * for the person. `needs_you` keeps its amber wash and its "!" and is the only
 * state that is filled, so the two are told apart without colour alone.
 * `discarded` is grey; anything unknown stays neutral.
 */
export function taskStatePaint(stateId: string): TaskStatePaint {
  return PAINT[stateId] ?? PAINT.unknown;
}

/* ------------------------------------------------------------------------- */
/* What the run asks of the person                                            */
/* ------------------------------------------------------------------------- */

export interface ApprovalAsk {
  kind: "approval";
  /** Approval id, unique in the run. */
  approval: HuntApprovalItem;
}

export interface QuestionAsk {
  kind: "question";
  /** Task id, unique in the run (message ids and task ids never collide). */
  taskId: string;
  task: PwnAgentTask;
  /** The question's text, never blank (the task's or its open message's body). */
  question: string;
}

/** The bits of a chat message `buildAsks` reads to find a task's open question. */
export interface AskMessage {
  id: number;
  kind: string;
  task_id: string | null;
  in_reply_to: number | null;
  body?: string;
  payload?: Record<string, unknown> | null;
}

/** Minimal message shape for the question rules (`resolveQuestionLink` and `openQuestions`). */
export interface QuestionMessage {
  id: number;
  kind: string;
  task_id: string | null;
  in_reply_to: number | null;
  body?: string;
  payload?: Record<string, unknown> | null;
}

/**
 * True when the message is the pause of a task waiting for an APPROVAL.
 *
 * The approval pause posts a `question` message whose payload names
 * `approval_id` (`pwnproxy/services/pwnagent/turn.py`, NEEDS_APPROVAL) — and
 * such a message is NEVER a question to the person: the approval is decided on
 * its own route (Approve/Reject, `hunt/approvals/{id}/decision`), no reply
 * ever points at it with `in_reply_to`, and it stays in the chat forever, also
 * after the approval was decided. Counting it as a question would make every
 * task that ever paused for an approval look like a question (or an ambiguous
 * one) for the rest of the run.
 */
export function isApprovalPauseMessage(message: Pick<QuestionMessage, "kind" | "payload">): boolean {
  if (message.kind !== "question") return false;
  const payload = message.payload ?? null;
  if (payload === null || typeof payload !== "object") return false;
  const approvalId = (payload as { approval_id?: unknown }).approval_id;
  return approvalId !== undefined && approvalId !== null;
}

export type Ask = ApprovalAsk | QuestionAsk;

export interface Asks {
  approvals: ApprovalAsk[];
  questions: QuestionAsk[];
  /** Approvals first, then questions: the order the notice reads them in. */
  all: Ask[];
}

/**
 * The REAL open questions of one task in the chat the page holds, oldest
 * first: `question` messages that name the task, are NOT an approval pause
 * (`isApprovalPauseMessage`), and that no message has already replied to
 * (`in_reply_to` equal to the question's id — the only reply the server
 * accepts to resume a task, `service.py` `resume`). A message with a blank
 * body has nothing to answer and is not a question here either.
 *
 * This is the ONE rule shared by `buildAsks` (what the notice shows) and
 * `resolveQuestionLink` (which message an answer replies to). Approval pauses
 * are decided by their own route and never receive a reply, so they are
 * excluded from BOTH: otherwise every task that ever paused for an approval
 * would keep a phantom unanswered question for the rest of the run.
 */
export function openQuestions(
  taskId: string,
  messages: ReadonlyArray<QuestionMessage>,
): QuestionMessage[] {
  const answered = new Set<number>();
  for (const message of messages) {
    if (message.in_reply_to !== null) answered.add(message.in_reply_to);
  }
  return messages
    .filter(
      (message) =>
        message.kind === "question" &&
        message.task_id === taskId &&
        !answered.has(message.id) &&
        !isApprovalPauseMessage(message) &&
        // A body the page knows is blank is not a question (nothing to show);
        // a message object that carries no `body` at all (the minimal shape
        // callers pass to `resolveQuestionLink`) is not judged on it.
        !(typeof message.body === "string" && message.body.trim() === ""),
    )
    .sort((a, b) => a.id - b.id);
}

/**
 * Whether THIS page may show Approve/Reject for an approval: the server's
 * `can_decide` flag, and nothing else.
 *
 * `can_decide` is `true` only when the request is still `pending`, a person is
 * the expected decider and the caller holds a `full` token
 * (`pwnproxy/services/hunt/service.py` `can_decide_approval`). The page never
 * derives that from `decider`, `status` or its own token — a missing or
 * non-boolean value counts as NO (buttons are not drawn).
 */
export function approvalDecidable(approval: Pick<HuntApprovalItem, "can_decide"> | null | undefined): boolean {
  return approval?.can_decide === true;
}

/**
 * The line the detail modal prints under «Who decides» for an approval the
 * caller cannot decide: the server's own `decider_label` and, when it sends
 * one, its `decider_reason` (verbatim, as text). Null when the server names no
 * decider at all — nothing is invented here.
 */
export function deciderNote(approval: HuntApprovalItem): { label: string; reason: string | null } | null {
  const label = typeof approval.decider_label === "string" ? approval.decider_label.trim() : "";
  if (label === "") return null;
  const reason =
    typeof approval.decider_reason === "string" && approval.decider_reason.trim() !== ""
      ? approval.decider_reason
      : null;
  return { label, reason };
}

/**
 * Whether a pending approval the caller cannot decide (`can_decide: false`)
 * is STILL this page's to WAIT FOR, shown read-only instead of vanishing.
 *
 * `can_decide_approval` (`pwnproxy/services/hunt/service.py`) is false for two
 * very different reasons:
 *   - the request waits for the ORCHESTRATOR (`decider: "orchestrator"`): not
 *     this person's to wait for — no notice, no count;
 *   - the request waits for a PERSON, but THIS caller's token is not a `full`
 *     one (the MCP's `agent` token): the decision IS a person's; the page
 *     just cannot make it. Hiding it in silence would lose a request the
 *     person still has to decide on. That case keeps its old place in
 *     «Waiting for you», read-only (no buttons — the server would answer 403).
 *
 * Only called with `can_decide !== true`; the person's side is read from the
 * server's own `decider` (never derived for the buttons, see
 * `approvalDecidable`).
 */
export function approvalWaitsForPersonReadOnly(
  approval: Pick<HuntApprovalItem, "can_decide" | "decider" | "status"> | null | undefined,
): boolean {
  return (
    approval !== null &&
    approval !== undefined &&
    approval.status === "pending" &&
    approval.decider === "person" &&
    !approvalDecidable(approval)
  );
}

/**
 * The ONE rule for an approval this page shows as «waiting for you»: it is
 * pending AND either this caller may decide it (`can_decide: true`) or it is
 * a person's decision this token cannot make (shown read-only, never hidden).
 * An orchestrator's request is neither — no count in the header, no notice,
 * no approval ask, no Activity banner. Shared by `buildAsks`, the Workspace
 * count and the Activity banner so the three never disagree.
 */
export function approvalWaitsForYou(
  approval: Pick<HuntApprovalItem, "can_decide" | "decider" | "status"> | null | undefined,
): boolean {
  return (
    approvalWaitsForPersonReadOnly(approval) ||
    (approval !== null &&
      approval !== undefined &&
      approval.status === "pending" &&
      approvalDecidable(approval))
  );
}


/**
 * Everything the run is waiting on the person for, in the order it is read:
 * PENDING APPROVALS FIRST (as the server lists them, oldest first), then the
 * tasks in `awaiting_human` (most urgent first: `priority`, then oldest).
 * Approvals only when the page may decide them: a read-only or external run
 * keeps its current rules and gets no approval ask. Within that:
 *   - `can_decide: true` -> the approval ask with Approve/Reject;
 *   - `can_decide: false` on an ORCHESTRATOR's request -> not this person's
 *     to wait for: no count, no notice, no ask;
 *   - `can_decide: false` on a PERSON's request (the caller's token is not a
 *     `full` one, see `approvalWaitsForPersonReadOnly`) -> kept as an ask,
 *     READ-ONLY: still counts and still opens the notice/modal, with no
 *     buttons (the server would answer 403) and its «Who decides» note.
 *
 * A task's question text is its newest REAL OPEN question message
 * (`openQuestions`: never an approval pause, never one already answered) —
 * and ONLY when the chat the page holds has none for it, the row's own
 * `question` field, unless the task is paused for an approval: there the
 * `question` field is the pause's own words (or the orchestrator's note) and
 * would show an approval as a question.
 *
 * The approval pause is a `question` message whose payload names `approval_id`
 * and the task is `awaiting_human` then; it is the approval ask already (never
 * shown twice as a question). A DECIDED approval leaves that message in the
 * chat forever, so a real question asked after it is still shown: the task is
 * never dropped for having had an approval.
 */
export function buildAsks(
  approvals: HuntApprovalItem[],
  tasks: PwnAgentTask[],
  canDecideApprovals: boolean,
  /** Questions are answered from the chat composer only when the run can take messages at all (ours, live). */
  canAnswerQuestions: boolean = canDecideApprovals,
  /** The chat the page holds: the source of an `awaiting_human` task's question text. */
  messages: ReadonlyArray<AskMessage> = [],
): Asks {
  const approvalAsks: ApprovalAsk[] = [];
  if (canDecideApprovals) {
    const seen = new Set<number>();
    for (const approval of approvals) {
      if (approval.status !== "pending" || seen.has(approval.id)) continue;
      // One rule (approvalWaitsForYou): decidable now, or a person's decision
      // this token cannot make (read-only, never hidden). An orchestrator's
      // request is neither (not this person's to wait for).
      if (!approvalWaitsForYou(approval)) continue;
      seen.add(approval.id);
      approvalAsks.push({ kind: "approval", approval });
    }
  }
  const questionAsks: QuestionAsk[] = [];
  if (canAnswerQuestions) {
    const byTask = new Map<string, PwnAgentTask>();
    for (const task of tasks) if (task.status === "awaiting_human") byTask.set(task.id, task);
    // A task whose chat carries ANY approval pause is a task paused for an
    // approval: its `question` field is the pause's own words (or the row's
    // `question` written by the orchestrator) and must never show as a
    // question. It still becomes a question ask when it has a REAL OPEN
    // question message (openQuestions: not a pause, not answered) — that is a
    // question asked AFTER the approval, which used to be hidden forever.
    // A task with no approval pause keeps its own `question` text when the
    // chat has no open message for it yet (a task created with a question).
    const approvalPausedTasks = new Set<string>();
    for (const message of messages) {
      if (message.task_id === null) continue;
      if (isApprovalPauseMessage(message)) approvalPausedTasks.add(message.task_id);
    }
    for (const task of byTask.values()) {
      const open = openQuestions(task.id, messages);
      const newestBody = open.length > 0 ? (open[open.length - 1]!.body ?? "").trim() : "";
      const own = approvalPausedTasks.has(task.id) ? "" : (task.question ?? "").trim();
      const text = newestBody !== "" ? newestBody : own;
      if (text === "") continue;
      questionAsks.push({ kind: "question", taskId: task.id, task, question: text });
    }
    questionAsks.sort((a, b) => a.task.priority - b.task.priority || a.task.created_at.localeCompare(b.task.created_at));
  }
  return { approvals: approvalAsks, questions: questionAsks, all: [...approvalAsks, ...questionAsks] };
}

/** Identity of one ask: `a:<approval id>` or `q:<task id>`. */
export function askId(ask: Ask): string {
  return ask.kind === "approval" ? `a:${ask.approval.id}` : `q:${ask.taskId}`;
}

/**
 * Index in `asks.all` of the ask identified by *selectedId*, or the fallback
 * slot clamped to the list when that ask is gone (the next one, or the last;
 * `-1` when nothing is left). Selection is by IDENTITY: an ask arriving or
 * leaving elsewhere in the list never changes what is on display.
 */
export function selectionIndex(asks: Asks, selectedId: string | null, fallbackIndex = 0): number {
  if (asks.all.length === 0) return -1;
  if (selectedId !== null) {
    const found = asks.all.findIndex((ask) => askId(ask) === selectedId);
    if (found >= 0) return found;
  }
  return Math.min(Math.max(fallbackIndex, 0), asks.all.length - 1);
}

/* ------------------------------------------------------------------------- */
/* An ask that disappears: decided here, decided elsewhere, or just gone     */
/* ------------------------------------------------------------------------- */

/**
 * What the page saw on its LAST render: the ids of the asks it was showing,
 * whether the detail modal was open on screen, and the ask the modal was on
 * (the selection that was on display, not a selection left behind).
 */
export interface ShownAsks {
  /** Identity of every ask the notice/modal were reading (`a:1`, `q:t-1`), in display order. */
  ids: string[];
  modalOpen: boolean;
  /** Identity of the ask the modal showed in that render; null when nothing was shown. */
  modalAskId: string | null;
}

/** The inputs the rule needs: what was on screen before, and what the run asks now. */
export interface AskDepartureInput {
  /** Last render's snapshot; null the first time the ids are known. */
  previous: ShownAsks | null;
  /** Ids of the asks the run currently asks, in display order. */
  currentIds: string[];
  /** The ask the page has selected right now (may be stale: the one shown may be its fallback). */
  selectedId: string | null;
  /** The ask shown RIGHT NOW (`askId(selectedAsk)`), or "". */
  shownId: string;
  /** The ask the notice/its modal is on screen for: true only while the modal is OPEN. */
  modalOpen: boolean;
  /** The ask this page decided or answered itself, still in flight (never «elsewhere»). */
  decidedHere: string | null;
}

/** What an ask that left the list turned out to be. */
export type AskDeparture = "elsewhere" | "own" | "unseen";

export interface AskDepartureResult {
  /** Snapshot the page stores for the next render (ALWAYS updated, modal open or not). */
  next: ShownAsks;
  /** The ask that was on screen in the modal and has left the list… */
  gone: { id: string; reason: AskDeparture } | null;
  /** Selection fixed up so it names an ask that exists now, or null when nothing is left. */
  selection: string | null;
}

/**
 * The ONE rule for an ask that disappears from the list, shared by approvals
 * and questions.
 *
 * 1. The snapshot (`next`) is ALWAYS updated: a closed modal must not leave
 *    stale ids behind (an ask that left while the modal was closed was NOT
 *    being looked at, so nothing is recorded for it, and it never comes
 *    back as «already decided» later).
 * 2. «Decided elsewhere» is only claimed when the modal was OPEN in the
 *    previous render AND it was showing that very ask: `gone` is that ask
 *    when it is no longer in `currentIds`. It was decided HERE (in flight
 *    from this page) or there is no previous snapshot -> `"own"` / `"unseen"`.
 * 3. The selection never keeps an id that no longer exists: while the modal
 *    is closed (and also while it is open, because the modal falls back to
 *    the next ask on display anyway) a stale selection becomes the ask shown
 *    now, so opening the modal later shows the ask the notice shows — never
 *    a stale «decided elsewhere» note.
 */
export function askDeparture(input: AskDepartureInput): AskDepartureResult {
  const next: ShownAsks = {
    ids: [...input.currentIds],
    modalOpen: input.modalOpen,
    modalAskId: input.modalOpen ? input.shownId : null,
  };
  const previous = input.previous;
  let gone: AskDepartureResult["gone"] = null;
  if (
    previous !== null &&
    previous.modalOpen &&
    previous.modalAskId !== null &&
    !input.currentIds.includes(previous.modalAskId)
  ) {
    const id = previous.modalAskId;
    const reason: AskDeparture =
      input.decidedHere !== null && input.decidedHere === id ? "own" : "elsewhere";
    gone = { id, reason };
  }
  // A selection that no longer names an ask on the list follows what is shown.
  const selection =
    input.selectedId !== null && input.currentIds.includes(input.selectedId)
      ? input.selectedId
      : input.shownId !== ""
        ? input.shownId
        : null;
  return { next, gone, selection };
}

/**
 * A «decided/answered elsewhere» note raised for a departed ask, latched to
 * the selection the departure fixed (the next ask on display).
 *
 * The note belongs on screen while the selection stays where the departure
 * left it: a person's own move (Next/Previous, opening/closing the modal,
 * deciding or answering) changes the selection and drops the note. Comparing
 * against the ask currently SHOWN instead would drop it the same render it is
 * raised, because a departure fixes the selection to the next ask.
 */
export interface DepartureLatch<T> {
  note: T;
  /** Selection the departure left; the note lives while `selectedId` is still this. */
  selectionAfter: string | null;
}

/** The latch if the selection is still where the departure left it, else null. */
export function departureLatchAfter<T>(
  latch: DepartureLatch<T> | null,
  selectedId: string | null,
): DepartureLatch<T> | null {
  if (latch === null) return null;
  return selectedId === latch.selectionAfter ? latch : null;
}

/** Id of an approval ask, from its approval id. */
export function approvalAskId(approvalId: number): string {
  return `a:${approvalId}`;
}

/** Id of a question ask, from its task id. */
export function questionAskId(taskId: string): string {
  return `q:${taskId}`;
}

/** «1 of 3» for a 0-based index of a total. */
export function positionLabel(index: number, total: number): string {
  return `${index + 1} of ${total}`;
}

/** Text of the minimised pill: «1 waiting for you» / «2 waiting for you». */
export function waitingLabel(count: number): string {
  return count === 1 ? "1 waiting for you" : `${count} waiting for you`;
}

/**
 * Visible title of the floating notice and of its modal: «Approval needed»
 * alone while there is one, «Approval needed · 1 of 3» while there are more.
 * A question ask reads «Question for you».
 */
export function askTitle(ask: Ask, approvalIndex: number, ofApprovals: number): string {
  if (ask.kind === "question") return "Question for you";
  return ofApprovals <= 1
    ? "Approval needed"
    : `Approval needed · ${positionLabel(approvalIndex, ofApprovals)}`;
}

/** Where an approval sits among the approval asks, or -1 when it is gone. */
export function approvalIndexOf(asks: Asks, approvalId: number): number {
  return asks.approvals.findIndex((ask) => ask.approval.id === approvalId);
}

/* ------------------------------------------------------------------------- */
/* Reading one approval                                                       */
/* ------------------------------------------------------------------------- */

/** The two lines of an approval's request: what it does, and where. */
export interface ActionSummary {
  /** First line: the action in words and, when it has one, its path («POST /api/BasketItems», «Replay flow»). */
  line: string;
  /** Second line: the host alone, never glued to the path. */
  host: string;
}

/**
 * The approval's request as TWO short lines: the action in words with its
 * path when it has one («POST /api/BasketItems», «Replay flow»), and the host
 * on its own line (never repeated inside the route, never «juice.test:3000/
 * api/BasketItems»). A tool-ish method name (`REPLAY_FLOW`) is read as words
 * («Replay flow»); a JSON object template is not a route to read inline, so
 * it says «Replay flow» / «See request details» instead. Nothing to say: «No
 * request details» and «No host».
 */
export function actionSummary(
  action: Partial<HuntApprovalItem["action"]> | null | undefined,
): ActionSummary {
  if (!action) return { line: "No request details", host: "No host" };
  const method = (action.method ?? "").trim().toUpperCase();
  const host = (action.host ?? "").trim() || "No host";
  const route = (action.route_template ?? "").trim();
  const routeIsObject = route.startsWith("{") || route.startsWith("[");
  const methodWords = method.replace(/[_-]+/g, " ").trim().toLowerCase();
  let line = "";
  if (routeIsObject) {
    line = methodWords !== "" ? capitalizeFirst(methodWords) : "See request details";
  } else {
    const parts: string[] = [];
    if (method !== "") parts.push(method);
    if (route !== "") parts.push(route);
    line = parts.join(" ");
  }
  return { line: line === "" ? "No request details" : line, host };
}

function capitalizeFirst(text: string): string {
  return text.length === 0 ? text : text[0]!.toUpperCase() + text.slice(1);
}

/** Host of the approval, or «No host» when the action does not carry one. */
export function actionHost(
  action: Partial<HuntApprovalItem["action"]> | null | undefined,
): string {
  const host = (action?.host ?? "").trim();
  return host || "No host";
}

/** Full text of the approval's reason; an empty one says so instead of blank. */
export function actionReason(
  action: Partial<HuntApprovalItem["action"]> | null | undefined,
): string {
  const reason = (action?.reason ?? "").trim();
  return reason || "No reason given";
}

export type RouteTemplate =
  | { kind: "rows"; rows: Array<[string, string]> }
  | { kind: "text"; text: string }
  | { kind: "empty" };

/**
 * `route_template` as the modal shows it. It is usually a JSON object written
 * as a STRING (`{"flow_id": 37, ...}`): that becomes key/value rows, nested
 * values rendered as compact JSON. A plain path stays text. Anything that
 * does not parse as a JSON object (or parses to something that is not one) is
 * shown as the exact text the server sent — never dropped.
 */
export function routeTemplateRows(routeTemplate: string | null | undefined): RouteTemplate {
  const raw = (routeTemplate ?? "").trim();
  if (!raw) return { kind: "empty" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { kind: "text", text: raw };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { kind: "text", text: typeof parsed === "string" && parsed.trim() !== "" ? parsed : raw };
  }
  const entries = Object.entries(parsed as Record<string, unknown>);
  if (entries.length === 0) return { kind: "text", text: raw };
  return {
    kind: "rows",
    rows: entries.map(([key, value]) => [key, routeValueText(value)] as [string, string]),
  };
}

/** One value of a parsed `route_template`: text as is, anything else as JSON. */
export function routeValueText(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (value === null) return "null";
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

/* ------------------------------------------------------------------------- */
/* Which message answers a task's question                                   */
/* ------------------------------------------------------------------------- */

export interface QuestionLink {
  /** Message id of the question to reply to, or null when it cannot be known. */
  replyToId: number | null;
  /**
   * `linked`: exactly one `question` message names this task AND has no reply
   * yet. `no-message`: no such message is waiting (the chat the page holds has
   * none, or every `question` for the task already has a reply).
   * `ambiguous`: several unanswered `question` messages disagree.
   */
  reason: "linked" | "no-message" | "ambiguous";
  /** All question-message ids for this task, answered or not (oldest first). */
  candidates: number[];
}

/**
 * The message id of the question a task is waiting on, from the chat the page
 * already loaded (`id`, `kind`, `task_id`, `in_reply_to`, `payload` on each
 * message).
 *
 * The server only resumes a task when the reply's `in_reply_to` points at ITS
 * question (`service.py` `resume`). So: take the REAL open questions of the
 * task — `openQuestions`, which discards the messages an existing reply
 * already answered AND the approval pauses (a `question` message whose
 * payload names `approval_id`: it is decided by its own route and never
 * receives a reply, so counting it would make every task that paused for an
 * approval look like an `ambiguous` question forever). If exactly ONE
 * remains, link to it. If NONE remain there is nothing to answer (the task is
 * not waiting on a message the page can see) -> `no-message`. If MORE than one
 * remain the data does not say which is THE open question -> `ambiguous`, and
 * the caller offers «Open task» instead of «Answer» (the modal has no text
 * field). `candidates` stays every `question` message of the task, answered
 * or not, for the record.
 */
export function resolveQuestionLink(
  taskId: string,
  messages: ReadonlyArray<QuestionMessage>,
): QuestionLink {
  const candidates = messages
    .filter((message) => message.kind === "question" && message.task_id === taskId)
    .map((message) => message.id)
    .sort((a, b) => a - b);
  const unanswered = openQuestions(taskId, messages).map((message) => message.id);
  if (unanswered.length === 0) {
    return { replyToId: null, reason: "no-message", candidates };
  }
  if (unanswered.length > 1) {
    return { replyToId: null, reason: "ambiguous", candidates };
  }
  return { replyToId: unanswered[0]!, reason: "linked", candidates };
}

/** Short label of a question ask: the task title (never blank). */
export function questionSummary(task: Pick<PwnAgentTask, "title">): string {
  const title = (task.title ?? "").trim();
  return title || "Task";
}

/** What the question modal shows as the question itself. */
export function questionText(task: Pick<PwnAgentTask, "question">): string {
  const text = (task.question ?? "").trim();
  return text || "No question text was recorded for this task.";
}

/* ------------------------------------------------------------------------- */
/* The Enter key in a message box                                             */
/* ------------------------------------------------------------------------- */

export interface ComposerKey {
  key: string;
  shiftKey?: boolean;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  repeat?: boolean;
  /** IME composition in progress (accents, Japanese/Chinese input). */
  isComposing?: boolean;
  /** Legacy IME flag: some browsers send only `keyCode 229` while composing. */
  keyCode?: number;
  /** The trimmed text currently in the box. */
  text: string;
  /** A send already in flight. */
  sending: boolean;
  /** A mention/autocomplete list is open: Enter belongs to it, not to Send. */
  listOpen: boolean;
}

export type ComposerKeyAction =
  /** Enter with text: send it now (the box keeps focus; the text clears only on success). */
  | "send"
  /** Enter that the box handles but does not send: "newline" inserts a line break, "block" keeps the caret where it is (never a stray line break). */
  | "newline"
  | "block"
  /** Leave the key to the browser (not Enter, composition, other modifiers, list open, sending). */
  | "ignore";

/**
 * What Enter means in a message box (the chat composer and the «Answer» box).
 *
 * - `Enter` alone SENDs, but only when there is text: an empty or
 *   whitespace-only box neither sends nor inserts a line (`block`).
 * - `Shift+Enter` inserts a line break and never sends (`newline`).
 * - Composition (accents, IME) is never interrupted: `isComposing`,
 *   `keyCode 229` → `ignore` (the IME keeps the Enter).
 * - A held key (`repeat`) sends nothing, and a send already in flight sends
 *   nothing a second time → `block`: the browser must NOT insert a stray
 *   newline either.
 * - With a mention/autocomplete list open, Enter is the list's to pick the
 *   highlighted option, not Send → `ignore`.
 * - `Ctrl+Enter` keeps its old chat meaning: it sends when there is text and
 *   nothing blocks it; with a blank box it blocks. `Meta+Enter` is the same
 *   for macOS. `Alt+Enter` and `Ctrl+Shift+Enter`-style combinations are left
 *   to the browser.
 */
export function composerKeyAction(ev: ComposerKey): ComposerKeyAction {
  if (ev.key !== "Enter") return "ignore";
  if (ev.isComposing === true || ev.keyCode === 229) return "ignore";
  if (ev.altKey === true) return "ignore";
  const force = ev.ctrlKey === true || ev.metaKey === true;
  if (force && ev.shiftKey === true) return "ignore";
  if (ev.repeat === true) return "block";
  if (!force && ev.shiftKey === true) return "newline";
  if (ev.listOpen) return "ignore";
  if (ev.sending) return "block";
  if (ev.text.trim().length === 0) return "block";
  return "send";
}
