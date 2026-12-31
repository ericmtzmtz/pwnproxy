/**
 * Pure presentation rules for the pwnagent chat view: how one server message
 * becomes plain text, which links a card carries, how chat pages merge by
 * cursor, and how turns merge. No DOM, no network — the component only paints
 * what these functions return, as JSX text interpolation (see
 * `pwnagentState.test.ts` for the markup case: a body carrying HTML tags must
 * survive as the exact same characters, never parsed).
 */
import type {
  PwnAgentMessage,
  PwnAgentTask,
  PwnAgentTurn,
} from "../../api/pwnagent/types.ts";
import { isTerminalRunStatus } from "./agentsState.ts";

/** Run statuses that never move again: no writes, no 30 s relay. */
export function isTerminalPwnAgentRunStatus(status: string): boolean {
  return isTerminalRunStatus(status);
}

/**
 * The plain text the page shows for one chat message.
 *
 * A `text` message is its `body`, verbatim. A `card` paints its
 * payload's `title` and `body` (in that order, joined by a newline,
 * blank parts dropped); when the payload is absent the card falls
 * back to `body`. Every field is concatenated as data — the result is
 * a plain string the component interpolates as text.
 */
export function formatPwnAgentMessageText(message: PwnAgentMessage): string {
  if (message.kind === "card" && message.payload) {
    const parts = [message.payload.title, message.payload.body].filter(
      (part): part is string => typeof part === "string" && part.length > 0,
    );
    if (parts.length > 0) return parts.join("\n");
  }
  return message.body ?? "";
}

export interface PwnAgentMessageLink {
  href: string;
  label: string;
}

/**
 * Links a card carries: its finding goes to the reports page and each
 * evidence flow to the repeater page (the general screens — no
 * per-id deep link exists in the Web UI yet). A text message, and a
 * card without those ids, carry no links.
 */
export function pwnAgentMessageLinks(message: PwnAgentMessage): PwnAgentMessageLink[] {
  const payload = message.payload;
  if (!payload) return [];
  const links: PwnAgentMessageLink[] = [];
  if (payload.finding_id !== null && payload.finding_id !== undefined && payload.finding_id !== "") {
    links.push({ href: "/reports", label: `Finding #${payload.finding_id}` });
  }
  for (const flowId of payload.evidence_flow_ids ?? []) {
    links.push({ href: "/repeater", label: `Flow #${flowId}` });
  }
  return links;
}

/**
 * Merge two chat pages into one ascending list deduplicated by id
 * (the client deduplicates by `id` and ignores `id <= max_seen`).
 * A message whose content did not change keeps its old object, and when
 * nothing changed at all the old array comes back as-is.
 */
export function mergePwnAgentMessages(
  existing: PwnAgentMessage[],
  incoming: PwnAgentMessage[],
): PwnAgentMessage[] {
  const byId = new Map<number, PwnAgentMessage>();
  for (const message of existing) byId.set(message.id, message);
  for (const message of incoming) {
    const old = byId.get(message.id);
    byId.set(message.id, old !== undefined && sameJsonValue(old, message) ? old : message);
  }
  const merged = [...byId.values()].sort((a, b) => a.id - b.id);
  if (merged.length === existing.length && merged.every((m, i) => m === existing[i])) {
    return existing;
  }
  return merged;
}

/** True when a live id skipped at least one id past what was seen. */
export function hasPwnAgentMessageGap(maxSeenId: number, incomingId: number): boolean {
  return incomingId > maxSeenId + 1;
}

/**
 * Deep equality of two JSON-shaped values (objects, arrays, primitives).
 * Used to keep the previous object when a response carries the same content:
 * a reload that changed nothing must not replace every row of the board.
 */
export function sameJsonValue(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null) return false;
  if (typeof a !== "object" || typeof b !== "object") return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!sameJsonValue(a[i], b[i])) return false;
    }
    return true;
  }
  const ao = a as Record<string, unknown>;
  const bo = b as Record<string, unknown>;
  const aKeys = Object.keys(ao);
  const bKeys = Object.keys(bo);
  if (aKeys.length !== bKeys.length) return false;
  for (const key of aKeys) {
    if (!Object.prototype.hasOwnProperty.call(bo, key)) return false;
    if (!sameJsonValue(ao[key], bo[key])) return false;
  }
  return true;
}

/**
 * Reconcile a freshly read list against the one on screen: every row whose
 * content is unchanged keeps the OLD object, and when the whole list has the
 * same ids in the same order with the same content the OLD ARRAY comes back
 * untouched (so `useMemo` consumers and the rows below do not re-run).
 * Deletions are respected: the incoming list is the authority on what exists.
 */
export function reconcileList<T>(
  previous: ReadonlyArray<T>,
  incoming: ReadonlyArray<T>,
  idOf: (item: T) => string | number,
): T[] {
  if (previous === incoming) return previous as T[];
  const byId = new Map<string | number, T>();
  for (const item of previous) byId.set(idOf(item), item);
  let identical = previous.length === incoming.length;
  const next: T[] = [];
  for (let i = 0; i < incoming.length; i += 1) {
    const item = incoming[i]!;
    const old = byId.get(idOf(item));
    const unchanged = old !== undefined && sameJsonValue(old, item);
    const kept = unchanged ? old : item;
    if (!unchanged) identical = false; // this row is new content
    if (previous[i] !== kept) identical = false; // the row moved or changed position
    next.push(kept);
  }
  return identical ? (previous as T[]) : next;
}

/** Reconcile an approval list (`HuntApprovalItem.id` is a number). */
export function reconcileHuntApprovals<T extends { id: number }>(
  previous: ReadonlyArray<T>,
  incoming: ReadonlyArray<T>,
): T[] {
  return reconcileList(previous, incoming, (approval) => approval.id);
}

/**
 * Upsert tasks by id (a live board notice replaces the stored row). A row
 * whose content did not change keeps its old object; if nothing changed the
 * old array comes back untouched (no re-memo of the board or the graph).
 */
export function mergePwnAgentTasks(
  existing: PwnAgentTask[],
  incoming: PwnAgentTask[],
): PwnAgentTask[] {
  const byId = new Map<string, PwnAgentTask>();
  let changed = false;
  for (const task of existing) byId.set(task.id, task);
  for (const task of incoming) {
    const old = byId.get(task.id);
    if (old !== undefined && sameJsonValue(old, task)) continue;
    byId.set(task.id, task);
    changed = true;
  }
  if (!changed) return existing;
  return [...byId.values()];
}

/**
 * Upsert turns by id (a live turn notice replaces the stored row). Same
 * identity rule as tasks: unchanged rows keep their object, and nothing
 * changed means the old array back.
 */
export function mergePwnAgentTurns(
  existing: PwnAgentTurn[],
  incoming: PwnAgentTurn[],
): PwnAgentTurn[] {
  const byId = new Map<number, PwnAgentTurn>();
  let changed = false;
  for (const turn of existing) byId.set(turn.id, turn);
  for (const turn of incoming) {
    const old = byId.get(turn.id);
    if (old !== undefined && sameJsonValue(old, turn)) continue;
    byId.set(turn.id, turn);
    changed = true;
  }
  if (!changed) return existing;
  return [...byId.values()].sort((a, b) => a.id - b.id);
}
