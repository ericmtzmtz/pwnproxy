/**
 * Pure presentation rules for the Hunt/Activity view: how one server
 * event becomes one plain-text line (labels in words, never raw
 * snake_case or raw JSON), how the payload is shown separately, how
 * live/catch-up pages merge into the session cursor without duplicates,
 * and how a run's events summarize per role and host. No DOM, no network
 * — the component only paints what these functions return, as JSX text.
 */
import type { HuntEvent } from "../../api/hunt/types.ts";
import {
  eventTypeLabel,
  isTerminalRunStatus,
  requestsLabel,
  roleLabel,
} from "./agentsState.ts";

/** Run statuses that never move again (D3): no writes, no relay. */
export function isTerminalHuntRunStatus(status: string): boolean {
  return isTerminalRunStatus(status);
}

/**
 * The one line the page shows for an event, in words: event type, role,
 * host when there is one, requests when any, and the model when used.
 * Every field is concatenated as data — the result is a plain string the
 * component interpolates as JSX text, never parsed (see
 * `huntEventText.test.ts` for the `<script>` case).
 */
export function formatHuntEventLine(event: HuntEvent): string {
  const parts = [eventTypeLabel(event.event_type), roleLabel(event.role)];
  if (event.target_host) parts.push(event.target_host);
  if (event.request_count > 0) parts.push(requestsLabel(event.request_count));
  if (event.model_used) parts.push(event.model_used);
  return parts.join(" · ");
}

/**
 * One-line note for a progress event the server emits when it let a DELETE
 * of a resource this run created go out WITHOUT asking the person
 * (`payload.reason === "self_cleanup"`, `services/pwnagent/turn.py`). The
 * event is emitted BEFORE the request is sent (`loop.py`, the
 * `_report_self_cleanup` call sits before the handler runs), so the note
 * never claims the delete succeeded. Anything else is null and never throws:
 * a payload that is null, not an object, another reason or another event
 * type is an ordinary event with its own label.
 */
export function selfCleanupNote(event: HuntEvent): string | null {
  if (event.event_type !== "progress") return null;
  const payload: unknown = event.payload;
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) return null;
  const reason = (payload as Record<string, unknown>).reason;
  if (reason !== "self_cleanup") return null;
  return "Allowed to delete a resource this run created, without asking";
}

/**
 * The full payload, pretty-printed for a `<details>` block, or null when
 * the event carries none. Plain text, painted through JSX text only.
 */
export function formatHuntEventPayload(event: HuntEvent): string | null {
  if (event.payload === null || event.payload === undefined) return null;
  return JSON.stringify(event.payload, null, 2);
}

/**
 * Merge two event pages into one ascending list deduplicated by id
 * (D5: the client deduplicates by `id` and ignores `id <= max_seen`).
 */
export function mergeHuntEvents(existing: HuntEvent[], incoming: HuntEvent[]): HuntEvent[] {
  const byId = new Map<number, HuntEvent>();
  for (const event of existing) byId.set(event.id, event);
  for (const event of incoming) byId.set(event.id, event);
  return [...byId.values()].sort((a, b) => a.id - b.id);
}

/** True when a live id skipped at least one id past what was seen. */
export function hasHuntEventGap(maxSeenId: number, incomingId: number): boolean {
  return incomingId > maxSeenId + 1;
}

export interface HuntRoleHostSummary {
  role: string;
  host: string;
  events: number;
  requests: number;
  lastEventType: string;
  lastTs: string;
}

/**
 * Per-(role, host) rollup of one run's events, in first-appearance
 * order. Events of other runs never enter the summary.
 */
export function summarizeHuntEventsByRoleAndHost(
  events: HuntEvent[],
  runId: string,
): HuntRoleHostSummary[] {
  const byPair = new Map<string, HuntRoleHostSummary & { lastId: number }>();
  for (const event of events) {
    if (event.run_id !== runId) continue;
    const host = event.target_host ? event.target_host : "—";
    const key = `${event.role}\u0000${host}`;
    const row = byPair.get(key);
    if (!row) {
      byPair.set(key, {
        role: event.role,
        host,
        events: 1,
        requests: event.request_count,
        lastEventType: event.event_type,
        lastTs: event.ts,
        lastId: event.id,
      });
    } else {
      row.events += 1;
      row.requests += event.request_count;
      if (event.id > row.lastId) {
        row.lastId = event.id;
        row.lastEventType = event.event_type;
        row.lastTs = event.ts;
      }
    }
  }
  return [...byPair.values()].map(({ lastId: _lastId, ...row }) => row);
}
