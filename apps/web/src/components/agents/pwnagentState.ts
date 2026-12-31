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
 */
export function mergePwnAgentMessages(
  existing: PwnAgentMessage[],
  incoming: PwnAgentMessage[],
): PwnAgentMessage[] {
  const byId = new Map<number, PwnAgentMessage>();
  for (const message of existing) byId.set(message.id, message);
  for (const message of incoming) byId.set(message.id, message);
  return [...byId.values()].sort((a, b) => a.id - b.id);
}

/** True when a live id skipped at least one id past what was seen. */
export function hasPwnAgentMessageGap(maxSeenId: number, incomingId: number): boolean {
  return incomingId > maxSeenId + 1;
}

/** Upsert tasks by id (a live board notice replaces the stored row). */
export function mergePwnAgentTasks(
  existing: PwnAgentTask[],
  incoming: PwnAgentTask[],
): PwnAgentTask[] {
  const byId = new Map<string, PwnAgentTask>();
  for (const task of existing) byId.set(task.id, task);
  for (const task of incoming) byId.set(task.id, task);
  return [...byId.values()];
}

/** Upsert turns by id (a live turn notice replaces the stored row). */
export function mergePwnAgentTurns(
  existing: PwnAgentTurn[],
  incoming: PwnAgentTurn[],
): PwnAgentTurn[] {
  const byId = new Map<number, PwnAgentTurn>();
  for (const turn of existing) byId.set(turn.id, turn);
  for (const turn of incoming) byId.set(turn.id, turn);
  return [...byId.values()].sort((a, b) => a.id - b.id);
}


