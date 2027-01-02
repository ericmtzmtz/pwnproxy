/**
 * Pure rules for the conversation the person reads (`ChatPanel.tsx`).
 *
 * A real run holds hundreds of messages and most of them are not for a
 * person: every specialist step (`kind: "progress"`, "step 1: get_app_map…"),
 * every specialist result and approval verdict (`task_id` set: those live on
 * the task, not in the chat) and every system notice carrying a task uuid.
 * The chat only paints what the human has to read, plus the questions and
 * cards the run asks for. Everything else (the question search, the approvals
 * notice, the asks) keeps reading the FULL list: this module only decides what
 * the panel paints.
 *
 * Also here: how a group of messages is named (the name only opens a group of
 * messages by the same author, so the speaker is not repeated row after row),
 * the short clock and the day separator, the one-line quote of a reply, the
 * text cut of a long message, and the one status line between the list and the
 * composer. No DOM and no React in here: `chatConversation.test.ts` checks the
 * rules.
 */
import type { PwnAgentMessage, PwnAgentTask } from "../../api/pwnagent/types.ts";
import { isTerminalRunStatus } from "./agentsState.ts";

/** A message the chat paints, or not. */
export function isConversationMessage(message: PwnAgentMessage): boolean {
  // A person's own message is always read.
  if (message.author_kind === "human") return true;
  // A specialist step ("step 1: get_app_map…") is noise for a person.
  if (message.kind === "progress") return false;
  // A question, a card or a brake notice is the run asking something: always.
  if (message.kind === "question" || message.kind === "card" || message.payload?.brake) return true;
  // A message about a task is a specialist's result, a verdict or a review
  // notice: it belongs on the task, not in the conversation.
  if (message.task_id !== null && message.task_id !== undefined && message.task_id !== "") return false;
  // The orchestrator, the run's own notices and external messages are read.
  return true;
}

/**
 * The messages the chat paints, oldest first, in the order they arrived.
 *
 * The SAME array comes back when no message in `messages` is painted and the
 * input is the same list: a hidden step landing (296 of the 317 messages of a
 * real run) must not make the painted list a new reference, or the row memo
 * and the scroll effect would believe the conversation changed.
 */
export function conversationMessages(messages: ReadonlyArray<PwnAgentMessage>): PwnAgentMessage[] {
  const out: PwnAgentMessage[] = [];
  for (const message of messages) {
    if (isConversationMessage(message)) out.push(message);
  }
  // Nothing was dropped: every input message is painted, so the caller's own
  // list is already the painted list (same reference, same objects).
  return out.length === messages.length ? (messages as PwnAgentMessage[]) : out;
}

/**
 * Same messages, same array: `previous` comes back when `next` holds exactly
 * the same message objects in the same order (a hidden step landing changes
 * neither). Used on mount to memoize the painted list across renders.
 */
export function keepSamePainted(
  previous: ReadonlyArray<PwnAgentMessage>,
  next: ReadonlyArray<PwnAgentMessage>,
): ReadonlyArray<PwnAgentMessage> {
  if (previous === next) return previous;
  if (previous.length !== next.length) return next;
  for (let i = 0; i < previous.length; i += 1) {
    if (previous[i] !== next[i]) return next;
  }
  return previous;
}

export interface ConversationItem {
  message: PwnAgentMessage;
  /** Name above the message: only the first of a group by the same author. */
  authorLabel: string | null;
  /** True when this message starts a group (name + spacing). */
  groupStart: boolean;
}

/**
 * One painted row, as plain values (strings, never fresh objects):
 * `ChatMessageRow` is memoized on these props, so two rows that read the same
 * are the same props.
 */
export interface ConversationRow {
  message: PwnAgentMessage;
  /** Name above the message, or null inside a group of the same author. */
  authorLabel: string | null;
  /** True when this message opens a group (larger gap above). */
  groupStart: boolean;
  /** Short clock (`HH:MM`), or "" when this row paints no clock. */
  clockLabel: string;
  /** Day separator label above this row, or "" when the day did not change. */
  dayLabel: string;
  /** Replied-to author for the one-line quote, or "" when there is no quote. */
  quoteAuthor: string;
  /** Replied-to text, cut to one line, or "" when there is no quote. */
  quoteText: string;
}

function authorKey(message: PwnAgentMessage): string {
  return `${message.author_kind}\u0000${message.author}`;
}

/**
 * Name one message's author: the role in words for an agent or the system
 * (`orchestrator` -> "Orchestrator"), the participant's name for a person
 * (their id resolved against the participant list), or the name the person
 * typed. "You" only for the server's default human author (`author: "human"`
 * or an empty one).
 */
export function conversationAuthorLabel(
  message: PwnAgentMessage,
  participantNames: Record<string, string> = {},
): string {
  if (message.author_kind === "human") {
    const name = (message.author ?? "").trim();
    if (!name || name.toLowerCase() === "human") return "You";
    const participant = participantNames[name];
    if (participant !== undefined && participant.trim() !== "") return participant.trim();
    return name;
  }
  const raw = (message.author ?? "").trim();
  if (!raw) return message.author_kind === "system" ? "System" : "Unknown author";
  if (raw.toLowerCase() === "system" && message.author_kind === "system") return "System";
  const words = raw.replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim().split(" ");
  const [first, ...rest] = words;
  const head = first.charAt(0).toUpperCase() + first.slice(1).toLowerCase();
  return [head, ...rest.map((word) => word.toLowerCase())].join(" ");
}

/**
 * Walk the painted messages: a name only when the author changes, and never
 * twice in a row for the same author.
 */
export function conversationItems(
  messages: ReadonlyArray<PwnAgentMessage>,
  participantNames: Record<string, string> = {},
): ConversationItem[] {
  const items: ConversationItem[] = [];
  let previousKey: string | null = null;
  for (const message of messages) {
    const key = authorKey(message);
    const groupStart = key !== previousKey;
    items.push({
      message,
      authorLabel: groupStart ? conversationAuthorLabel(message, participantNames) : null,
      groupStart,
    });
    previousKey = key;
  }
  return items;
}

/** A clock is painted again only after this long inside one group of the same author. */
export const CLOCK_GAP_MS = 5 * 60 * 1000;

/** Milliseconds of a stamp, or null when it does not parse. */
function stampMs(ts: string | null | undefined): number | null {
  const value = (ts ?? "").trim();
  if (!value) return null;
  const hasOffset = value.endsWith("Z") || /[+-]\d{2}:?\d{2}$/.test(value);
  const date = new Date(hasOffset ? value : `${value}+00:00`);
  const ms = date.getTime();
  return Number.isNaN(ms) ? null : ms;
}

/**
 * Walk the painted messages into one row descriptor per message:
 *
 * - the speaker's name only when a group of the same author opens;
 * - the clock on the first message of a group, and again when 5 minutes or
 *   more passed since the row above (`CLOCK_GAP_MS`); a row with neither name
 *   nor clock paints neither;
 * - the day separator when the local day changes;
 * - the one-line quote of a reply, with the replied-to author named through
 *   the same rule (a message in the middle of its own group is still named
 *   properly), and NEVER when the replied-to message is the row right above
 *   (a quote of the previous message would just repeat it).
 */
export function conversationRows(
  messages: ReadonlyArray<PwnAgentMessage>,
  participantNames: Record<string, string> = {},
  now: Date = new Date(),
): ConversationRow[] {
  const items = conversationItems(messages, participantNames);
  const byId = new Map<number, PwnAgentMessage>();
  for (const message of messages) byId.set(message.id, message);
  const out: ConversationRow[] = [];
  let previousDay = "";
  let previousMs: number | null = null;
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i];
    const message = item.message;
    const ms = stampMs(message.ts);
    const day = conversationDay(message.ts);
    const dayLabel = day !== "" && day !== previousDay ? conversationDayLabel(day, now) : "";
    if (day !== "") previousDay = day;

    let clockLabel = "";
    if (ms !== null) {
      const newGroup = item.groupStart;
      const gap = previousMs === null ? Number.POSITIVE_INFINITY : ms - previousMs;
      if (newGroup || gap >= CLOCK_GAP_MS || ms < previousMs!) clockLabel = conversationClock(message.ts);
    }

    let quoteAuthor = "";
    let quoteText = "";
    const replyTo = message.in_reply_to;
    if (
      replyTo !== null &&
      replyTo !== undefined &&
      i > 0 &&
      items[i - 1].message.id !== replyTo
    ) {
      const target = byId.get(replyTo);
      if (target !== undefined) {
        quoteAuthor = conversationAuthorLabel(target, participantNames);
        quoteText = replyTargetQuote(target);
      }
    }

    out.push({
      message,
      authorLabel: item.authorLabel,
      groupStart: item.groupStart,
      clockLabel,
      dayLabel,
      quoteAuthor,
      quoteText,
    });
    previousMs = ms;
  }
  return out;
}

/** `HH:MM` in the reader's own clock, or "" for a stamp that does not parse. */
export function conversationClock(ts: string | null | undefined): string {
  const value = (ts ?? "").trim();
  if (!value) return "";
  const hasOffset = value.endsWith("Z") || /[+-]\d{2}:?\d{2}$/.test(value);
  const date = new Date(hasOffset ? value : `${value}+00:00`);
  if (Number.isNaN(date.getTime())) return "";
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  return `${hours}:${minutes}`;
}

/** Local calendar day (`2027-01-01`) of a stamp, or "" when it does not parse. */
export function conversationDay(ts: string | null | undefined): string {
  const value = (ts ?? "").trim();
  if (!value) return "";
  const hasOffset = value.endsWith("Z") || /[+-]\d{2}:?\d{2}$/.test(value);
  const date = new Date(hasOffset ? value : `${value}+00:00`);
  if (Number.isNaN(date.getTime())) return "";
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(
    date.getDate(),
  ).padStart(2, "0")}`;
}

/** Words for a day separator: "Today", "Yesterday" or the localized date. */
export function conversationDayLabel(day: string, now: Date = new Date()): string {
  if (!day) return "";
  const today = conversationDay(now.toISOString());
  if (day === today) return "Today";
  const yesterday = new Date(now.getTime() - 24 * 60 * 60 * 1000);
  if (day === conversationDay(yesterday.toISOString())) return "Yesterday";
  const [year, month, date] = day.split("-").map((part) => Number(part));
  if (!year || !month || !date) return day;
  const parsed = new Date(year, month - 1, date);
  if (Number.isNaN(parsed.getTime())) return day;
  return parsed.toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
}

/** Longest text quoted from the replied-to message or from a preview. */
export const QUOTE_MAX_LENGTH = 120;

/**
 * Cut a text to `max` characters, marking the cut with an ellipsis. The text
 * is flattened to one line first: a quote is one line, never a paragraph.
 */
export function clipText(text: string, max: number = QUOTE_MAX_LENGTH): string {
  const flat = text.replace(/\s+/g, " ").trim();
  if (flat.length <= max) return flat;
  return `${flat.slice(0, Math.max(0, max - 1)).trimEnd()}…`;
}

/**
 * A message longer than this is painted cut, with "Show more".
 * A specialist report is thousands of characters; the chat is not the place
 * to read all of it, and the task detail keeps the whole text.
 */
export const LONG_MESSAGE_THRESHOLD = 1200;

export function isLongMessage(text: string): boolean {
  return text.length > LONG_MESSAGE_THRESHOLD;
}

/**
 * The text painted when a long message is cut: at most `threshold` characters
 * of text plus the ellipsis.
 *
 * It cuts at the last line break before the limit when that keeps more than
 * half the text: a report is written in blocks (a table, a code fence), and
 * cutting mid-line would paint half a row of a table or a fence that never
 * closes. A single long line (no break in the second half) is cut at the
 * limit, as before.
 */
export function cutMessageText(text: string, threshold: number = LONG_MESSAGE_THRESHOLD): string {
  if (text.length <= threshold) return text;
  const head = text.slice(0, threshold);
  const lastBreak = head.lastIndexOf("\n");
  const body = lastBreak >= Math.floor(threshold / 2) ? head.slice(0, lastBreak) : head;
  return `${body.trimEnd()}…`;
}

/**
 * The one status line between the list and the composer: what the board is
 * doing right now, in plain words, with no specialist names and no counts of
 * anything the person does not care about. Empty when the run ended or the
 * board holds no task: there is nothing to say and the line is not painted.
 *
 * A paused run keeps its `in_progress` tasks on hold (the checkpoint the
 * resume continues from), so the line says "Paused · N tasks on hold" instead
 * of claiming work is running.
 */
export function conversationStatusLine(
  tasks: ReadonlyArray<PwnAgentTask>,
  runStatus: string | null | undefined,
  paused: boolean = false,
): string {
  if (isTerminalRunStatus(runStatus)) return "";
  const isPaused = paused || (runStatus ?? "").trim() === "paused";
  let inProgress = 0;
  let done = 0;
  for (const task of tasks) {
    const status = (task.status ?? "").trim();
    if (status === "in_progress") inProgress += 1;
    else if (status === "done") done += 1;
  }
  const parts: string[] = [];
  if (isPaused) parts.push("Paused");
  if (inProgress > 0) {
    const count = `${inProgress} ${inProgress === 1 ? "task" : "tasks"}`;
    parts.push(isPaused ? `${count} on hold` : `${count} in progress`);
  }
  if (done > 0) parts.push(`${done} done`);
  return parts.join(" · ");
}

/** One-line preview of the message being replied to (the composer's chip). */
export function replyTargetQuote(target: PwnAgentMessage | null): string {
  if (target === null) return "";
  return clipText(target.body ?? "");
}

export { authorKey as conversationAuthorKey };
