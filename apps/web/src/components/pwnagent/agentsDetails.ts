/**
 * Details for the Roles map: the list route (`GET /agents`) carries only the
 * name, enabled, version and tool count. The description, the skills and the
 * tool names live in `GET /agents/{key}` (the role detail).
 *
 * This module loads those details for the whole catalog under a hard cap of
 * concurrent requests, keeps the last known detail of each agent, and turns a
 * `MapAgent` (the map's own shape) from a summary plus whatever detail arrived.
 *
 * Pure logic, no DOM, no timers: the caller passes the two requests and the
 * starting record; `loadDetails` resolves to the record it reached.
 */

import type { AgentDetail, AgentSummary, AgentToolMode } from "../../api/agents/types.ts";
import type { DetailState, MapAgent } from "./agentsMapModel.ts";

/** The map's record: each agent's detail (or that it failed) by role key. */
export type DetailsRecord = Record<string, AgentDetail | "failed">;

/** How many `GET /agents/{key}` requests may be in flight at the same time. */
export const DETAIL_CONCURRENCY = 4;

/** What a role's grants say about the tool names on the card: only the granted ones. */
function grantedToolNames(tools: Record<string, AgentToolMode>): string[] {
  return Object.keys(tools).filter((name) => tools[name] !== "deny");
}

/**
 * One row of the map: the summary (name, enabled, tool count) plus the detail
 * when it has arrived.
 *
 * `skills: null` until the detail lands, so `cardFooter` shows the tools alone
 * — never a fake "0 skills". The tool count comes from the summary's
 * `tools_count` (the number the server reports) and the tool NAMES from the
 * detail's grants; before the detail arrives the card can be searched by name
 * and key, not by a skill or tool it has not read yet.
 */
export function mapAgentFrom(
  summary: AgentSummary,
  detail: AgentDetail | "failed" | undefined,
): MapAgent {
  const state: DetailState =
    detail === undefined ? "loading" : detail === "failed" ? "failed" : "ready";
  if (state !== "ready") {
    return {
      key: summary.key,
      name: summary.name,
      description: null,
      enabled: summary.enabled,
      skills: null,
      toolNames: [],
      toolsCount: summary.tools_count,
      detailState: state,
    };
  }
  const found = detail as AgentDetail;
  return {
    key: summary.key,
    name: summary.name,
    description: found.description,
    enabled: summary.enabled,
    skills: found.skills.map((skill) => skill.name),
    toolNames: grantedToolNames(found.tools),
    toolsCount: summary.tools_count,
    detailState: "ready",
  };
}

/** The whole catalog in the map's shape, in the list's order. */
export function mapAgentsFrom(summaries: AgentSummary[], details: DetailsRecord): MapAgent[] {
  return summaries.map((summary) => mapAgentFrom(summary, details[summary.key]));
}

/**
 * Merge one detail for one key into the record, never letting an older answer
 * overwrite a newer one:
 *   - a load failure (`"failed"`) never replaces a detail already held (a save
 *     or an earlier read is newer knowledge than a failed read);
 *   - a detail whose `version` is lower than the one held is dropped (a save
 *     answered while the read was in flight).
 * A key that is not in the list is not added (`keys`), and a detail that wins
 * also clears a previous `"failed"` marker (allowing a retry).
 */
export function mergeDetail(
  record: DetailsRecord,
  key: string,
  incoming: AgentDetail | "failed",
  keys: readonly string[],
): DetailsRecord {
  if (!keys.includes(key)) return record;
  const held = record[key];
  if (incoming === "failed") {
    // Keep what we have: a newer detail (or a failure already recorded) stands.
    return held === undefined ? { ...record, [key]: "failed" } : record;
  }
  if (incoming.key !== key) return record;
  if (held !== undefined && held !== "failed" && held.version > incoming.version) return record;
  return { ...record, [key]: incoming };
}

/**
 * Merge one fresh detail (a save's answer, a restore) into the record. A
 * detail for a key that is not in the list is not added: the map only paints
 * the catalog. A detail is never "older" here — it is the answer the server
 * just gave for a save — so it wins over whatever the map held, even if a
 * read that started before is still in flight.
 */
export function withFreshDetail(
  details: DetailsRecord,
  fresh: AgentDetail,
  keys: readonly string[],
): DetailsRecord {
  return mergeDetail(details, fresh.key, fresh, keys);
}

/**
 * Read `GET /agents/{key}` for every key that has no detail yet, at most
 * DETAIL_CONCURRENCY at a time. A failed read marks that key `failed` and
 * never stops the others.
 *
 * Each answer calls `onUpdate(key, result)` for THAT key only — never the
 * whole record — so the caller can merge it with its own state
 * (`setDetails(previous => mergeDetail(previous, key, result, keys))`) and a
 * save that landed while the read was in flight cannot be overwritten by it.
 *
 * Resolves with the record this pass reached. It never rejects: every
 * failure is part of the record (`"failed"`).
 */
export async function loadDetails(input: {
  keys: readonly string[];
  getAgent: (key: string) => Promise<AgentDetail>;
  details: DetailsRecord;
  onUpdate?: (key: string, result: AgentDetail | "failed") => void;
  concurrency?: number;
}): Promise<DetailsRecord> {
  const limit = Math.max(1, Math.trunc(input.concurrency ?? DETAIL_CONCURRENCY));
  let record = input.details;
  const queue = input.keys.filter((key) => record[key] === undefined);
  let next = 0;

  const worker = async (): Promise<void> => {
    for (;;) {
      const at = next;
      next += 1;
      const key = queue[at];
      if (key === undefined) return;
      let result: AgentDetail | "failed";
      try {
        const detail = await input.getAgent(key);
        result = detail.key === key ? detail : "failed";
      } catch {
        result = "failed";
      }
      record = mergeDetail(record, key, result, input.keys);
      input.onUpdate?.(key, result);
    }
  };

  const workers = Array.from({ length: Math.min(limit, queue.length) }, () => worker());
  await Promise.all(workers);
  return record;
}
