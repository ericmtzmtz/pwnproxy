/**
 * Pure presentation rules for the Hunt activity view: how one server
 * event becomes one plain-text line, how live/catch-up pages merge
 * into the session cursor without duplicates, and how a run's events
 * summarize per role and host. No DOM, no network — the component
 * only paints what these functions return, as JSX text.
 */
import type { HuntEvent } from "../../api/hunt/types.ts";

/** Run statuses that never move again (D3): no writes, no 30 s relay. */
const TERMINAL_RUN_STATUSES = new Set([
  "completed",
  "failed",
  "stopped_on_proof",
  "abandoned",
]);

export function isTerminalHuntRunStatus(status: string): boolean {
  return TERMINAL_RUN_STATUSES.has(status);
}

/**
 * The one line the page shows for an event. Every field — above all
 * the `payload`, an opaque server object — is concatenated as data:
 * the result is a plain string the component interpolates as JSX
 * text, never as HTML (see `huntEventText.test.ts` for the
 * `<script>` case).
 */
export function formatHuntEventLine(event: HuntEvent): string {
  const parts = [
    `#${event.id}`,
    `${event.role}/${event.event_type}`,
    `run=${event.run_id}`,
    `host=${event.target_host ? event.target_host : "—"}`,
    `requests=${event.request_count}`,
  ];
  if (event.model_used) parts.push(`model=${event.model_used}`);
  if (event.payload !== null && event.payload !== undefined) {
    parts.push(`payload=${JSON.stringify(event.payload)}`);
  }
  return parts.join(" ");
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
