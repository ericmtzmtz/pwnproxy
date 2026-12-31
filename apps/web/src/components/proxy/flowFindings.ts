/**
 * Findings attached to the loaded flows, without a linear scan per row.
 *
 * A finding links to a flow by the exact pair (method, url) — the rule the
 * Proxy page has always used. The lookup is a Map keyed by that pair, so
 * drawing N rows with M findings costs O(N + M) instead of O(N × M).
 */
import type { Finding } from "@/api/findings/types";
import type { FlowSummary } from "@/api/traffic/types";

/** The part of a flow the matching needs. */
export interface FlowIdentity {
  method: string;
  url: string;
}

/** Stable key of the (method, url) pair a finding points at. */
export function findingKey(item: FlowIdentity): string {
  return `${item.method.toUpperCase()}\n${item.url}`;
}

/** Keep the findings a session has seen so far, newest first, without repeats.
 *  A repeat of the same logical finding (same id and scanner) replaces the
 *  earlier copy, like the server's merge/upgrade does. */
export function addFinding(list: readonly Finding[], next: Finding, limit = 200): Finding[] {
  const index = list.findIndex((f) => f.id === next.id && f.scanner === next.scanner);
  if (index >= 0) {
    const out = list.slice();
    out[index] = next;
    return out;
  }
  return [next, ...list].slice(0, limit);
}

/** Number of findings per flow id, keyed by the loaded flows' (method, url).
 *  A finding that matches no loaded flow is simply not counted. */
export function findingsByFlowId(
  flows: readonly FlowSummary[],
  findings: readonly Finding[],
): Record<number, number> {
  // One flow per (method, url): the newest loaded row wins, as the old
  // `flows.find` over a newest-first list did.
  const flowByKey = new Map<string, number>();
  for (const flow of flows) {
    const key = findingKey(flow);
    if (!flowByKey.has(key)) flowByKey.set(key, flow.id);
  }
  const counts: Record<number, number> = {};
  const counted = new Set<string>();
  for (const finding of findings) {
    // Dedupe by id+scanner so one logical finding never counts twice.
    const identity = `${finding.id}\n${finding.scanner}`;
    if (counted.has(identity)) continue;
    counted.add(identity);
    const flowId = flowByKey.get(findingKey(finding));
    if (flowId !== undefined) counts[flowId] = (counts[flowId] ?? 0) + 1;
  }
  return counts;
}

/** Findings of one flow: the ones whose (method, url) match it. */
export function findingsForFlow(findingList: readonly Finding[], flow: FlowIdentity): Finding[] {
  const key = findingKey(flow);
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const finding of findingList) {
    if (findingKey(finding) !== key) continue;
    const identity = `${finding.id}\n${finding.scanner}`;
    if (seen.has(identity)) continue;
    seen.add(identity);
    out.push(finding);
  }
  return out;
}
