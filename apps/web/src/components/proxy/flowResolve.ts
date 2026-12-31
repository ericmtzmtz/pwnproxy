/**
 * Getting the complete flow for an action.
 *
 * List rows are `FlowSummary`: the server was never asked for headers or
 * bodies (`include_bodies=false`), so those fields are `null`. An action that
 * builds a request (cURL, Repeater, Intruder, Scanner) must load the full
 * flow with `getFlow(id)` first; using a summary would silently send a
 * request without headers or body.
 *
 * `resolveActionFlow` is the single gate for that: it never reads a payload
 * field off the summary, always asks `resolveFull` for the complete flow, and
 * reports a failure as `null` (so the caller shows an error and does nothing
 * else).
 */
import type { FlowRecord, FlowSummary } from "@/api/traffic/types";

/** The minimal identity an action needs to fetch the full flow. */
export type FlowRef = Pick<FlowSummary, "id">;

export interface ResolvedActionFlow {
  flow: FlowRecord;
}

/**
 * Fetch the full flow for an action.
 *
 * Returns `null` when the fetch fails; the caller reports the error and does
 * not send or copy anything (a request missing its headers or body would be a
 * silently wrong request). Never falls back to the summary's payload fields:
 * they are `null` in a summary by contract.
 */
export async function resolveActionFlow(
  ref: FlowRef,
  resolveFull: (id: number) => Promise<FlowRecord>,
): Promise<ResolvedActionFlow | null> {
  try {
    const flow = await resolveFull(ref.id);
    if (!flow || typeof flow !== "object") return null;
    return { flow };
  } catch {
    return null;
  }
}

/**
 * A guard against a double click while an action is still loading the flow.
 *
 * `sendToRepeater` and friends are async: the fetch of the full flow can
 * take a moment, and a second click in that window would run the whole
 * action again — two Repeater tabs, two navigations to Intruder or Scanner.
 * `run` returns `undefined` for a call whose key is already in flight and
 * clears the key when the action settles (success or failure), so a later
 * click works again.
 */
export interface ActionGuard {
  run: (key: string, action: () => Promise<void>) => Promise<void>;
  /** Whether `key` is currently in flight (used by tests and callers). */
  isBusy: (key: string) => boolean;
}

export function createActionGuard(): ActionGuard {
  const inFlight = new Set<string>();
  return {
    async run(key, action) {
      if (inFlight.has(key)) return;
      inFlight.add(key);
      try {
        await action();
      } finally {
        inFlight.delete(key);
      }
    },
    isBusy: (key) => inFlight.has(key),
  };
}
