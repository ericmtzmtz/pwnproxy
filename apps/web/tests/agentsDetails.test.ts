/**
 * Tests for the Roles map's detail loader (`agentsDetails.ts`): how a
 * summary becomes a `MapAgent`, the hard cap of concurrent requests, a
 * single failure that never breaks the rest, a stale answer that is dropped,
 * and the in-place update after a save.
 *
 * Pure logic only: no DOM, no network. The fake detail source records how
 * many calls are open at once, so the cap is measured, not assumed. Invented
 * roles only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  DETAIL_CONCURRENCY,
  loadDetails,
  mapAgentFrom,
  mapAgentsFrom,
  mergeDetail,
  withFreshDetail,
  type DetailsRecord,
} from "../src/components/pwnagent/agentsDetails.ts";
import type { AgentDetail, AgentSummary } from "../src/api/agents/types.ts";

function summary(key: string, over: Partial<AgentSummary> = {}): AgentSummary {
  return {
    key,
    name: key
      .split("-")
      .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
      .join(" "),
    enabled: true,
    model: null,
    version: 1,
    tools_count: 2,
    ...over,
  };
}

function detail(key: string, over: Partial<AgentDetail> = {}): AgentDetail {
  return {
    key,
    name: summary(key).name,
    description: `The ${key} role.`,
    system_prompt: "You work.",
    model: null,
    enabled: true,
    version: 1,
    updated_at: "2026-01-01T00:00:00Z",
    skills: [],
    tools: {},
    ...over,
  };
}

/** The key of the detail stored for a role, or the failure marker. */
function storedKey(record: DetailsRecord, key: string): string {
  const entry = record[key];
  if (entry === undefined) return "missing";
  if (entry === "failed") return "failed";
  return entry.key;
}

const KEYS = ["a-one", "b-two", "c-three", "d-four", "e-five", "f-six", "g-seven", "h-eight", "i-nine"];

/* ------------------------------------------------------------------------- */
/* The map's shape                                                           */
/* ------------------------------------------------------------------------- */

test("mapAgentFrom marks the detail state and never invents skills before the detail lands", () => {
  const row = summary("api-audit", { name: "API Audit", enabled: false, tools_count: 3 });
  // No detail yet: loading; the tool count is the summary's, the skills are null, no names.
  assert.deepEqual(mapAgentFrom(row, undefined), {
    key: "api-audit",
    name: "API Audit",
    description: null,
    enabled: false,
    skills: null,
    toolNames: [],
    toolsCount: 3,
    detailState: "loading",
  });
  // Failed: the same shape, with the state that says so.
  assert.deepEqual(mapAgentFrom(row, "failed"), {
    key: "api-audit",
    name: "API Audit",
    description: null,
    enabled: false,
    skills: null,
    toolNames: [],
    toolsCount: 3,
    detailState: "failed",
  });
  // Ready: description, skill names, and the granted tool names (deny is not a tool name).
  const ready = detail("api-audit", {
    description: "Audits an API surface.",
    skills: [
      { id: 1, agent_key: "api-audit", name: "parameter map", content: "x", enabled: true, position: 0 },
      { id: 2, agent_key: "api-audit", name: "report format", content: "y", enabled: false, position: 1 },
    ],
    tools: { get_flow: "allow", trigger_scan: "ask", delete_session: "deny" },
  });
  assert.deepEqual(mapAgentFrom(row, ready), {
    key: "api-audit",
    name: "API Audit",
    description: "Audits an API surface.",
    enabled: false,
    skills: ["parameter map", "report format"],
    toolNames: ["get_flow", "trigger_scan"],
    toolsCount: 3,
    detailState: "ready",
  });
});

test("mapAgentsFrom keeps the catalog's order and reads each key's own record", () => {
  const rows = [summary("b-two"), summary("a-one")];
  const details: DetailsRecord = { "a-one": detail("a-one"), "b-two": "failed" };
  assert.deepEqual(
    mapAgentsFrom(rows, details).map((a) => ({ key: a.key, state: a.detailState })),
    [
      { key: "b-two", state: "failed" },
      { key: "a-one", state: "ready" },
    ],
  );
});

/* ------------------------------------------------------------------------- */
/* The loader: cap, failures, stale answers                                  */
/* ------------------------------------------------------------------------- */

test("loadDetails never has more than DETAIL_CONCURRENCY requests open", async () => {
  assert.equal(DETAIL_CONCURRENCY, 4);
  let open = 0;
  let peak = 0;
  let calls = 0;
  const record = await loadDetails({
    keys: KEYS,
    details: {},
    getAgent: async (key) => {
      calls += 1;
      open += 1;
      peak = Math.max(peak, open);
      await Promise.resolve();
      await Promise.resolve();
      open -= 1;
      return detail(key);
    },
  });
  // 9 keys, 4 open at once: every key was asked once and the cap was 4.
  assert.deepEqual([calls, peak, open], [KEYS.length, 4, 0]);
  // Every key has its own detail, none left loading.
  assert.deepEqual(
    KEYS.map((key) => storedKey(record, key)),
    KEYS,
  );

  // A cap below the default is honoured too: 2 open at most.
  open = 0;
  peak = 0;
  calls = 0;
  await loadDetails({
    keys: KEYS,
    details: {},
    concurrency: 2,
    getAgent: async (key) => {
      calls += 1;
      open += 1;
      peak = Math.max(peak, open);
      await Promise.resolve();
      await Promise.resolve();
      open -= 1;
      return detail(key);
    },
  });
  assert.deepEqual([calls, peak, open], [KEYS.length, 2, 0]);
});

test("a failed read marks only that key failed and the rest still load", async () => {
  const updates: Array<[string, AgentDetail | "failed"]> = [];
  const record = await loadDetails({
    keys: ["a-one", "b-two", "c-three"],
    details: {},
    getAgent: async (key) => {
      await Promise.resolve();
      await Promise.resolve();
      if (key === "b-two") throw new Error("500");
      return detail(key);
    },
    onUpdate: (key, result) => updates.push([key, result]),
  });
  assert.deepEqual(
    ["a-one", "b-two", "c-three"].map((key) => storedKey(record, key)),
    ["a-one", "failed", "c-three"],
  );
  // One update per key — keyed, never the whole record — and the failed one
  // says "failed" alone.
  assert.deepEqual(
    updates.map(([key, result]) => [key, result === "failed" ? "failed" : result.key]),
    [
      ["a-one", "a-one"],
      ["b-two", "failed"],
      ["c-three", "c-three"],
    ],
  );
  // Reaching the map's shape: the failed one shows "failed", the others "ready".
  assert.deepEqual(
    mapAgentsFrom([summary("a-one"), summary("b-two"), summary("c-three")], record).map(
      (a) => a.detailState,
    ),
    ["ready", "failed", "ready"],
  );
});

test("an answer for another role is treated as a failure, not stored under the wrong key", async () => {
  const record = await loadDetails({
    keys: ["a-one"],
    details: {},
    getAgent: async () => detail("someone-else"),
  });
  // The server answered with a role that was not asked for: the read failed.
  assert.deepEqual(record, { "a-one": "failed" });
});

test("a detail that was already loaded is not asked again", async () => {
  const asked: string[] = [];
  const first = await loadDetails({
    keys: ["a-one", "b-two"],
    details: {},
    getAgent: async (key) => {
      asked.push(key);
      return detail(key);
    },
  });
  assert.deepEqual(asked, ["a-one", "b-two"]);
  // A second pass starts from the record already reached: nothing is re-read,
  // only the new key is asked, and the old details stay.
  asked.length = 0;
  const second = await loadDetails({
    keys: ["a-one", "b-two", "c-three"],
    details: first,
    getAgent: async (key) => {
      asked.push(key);
      return detail(key);
    },
  });
  assert.deepEqual(asked, ["c-three"]);
  assert.deepEqual(Object.keys(second).sort(), ["a-one", "b-two", "c-three"]);
  assert.equal(storedKey(second, "a-one"), "a-one");
});

test("an old pass's answer cannot overwrite a newer snapshot: the page keeps only the pass it asked for", async () => {
  // Pass 1: keys a-one and b-two, held until this test releases them. Pass 2
  // (the list changed): d-four and e-five, answered at once. `onUpdate` is the
  // only channel into the page's state, so the page tags each pass with a
  // ticket and drops the updates of a superseded one.
  const pending: Array<() => void> = [];
  let ticket = 0;
  let painted: DetailsRecord = {};
  let released = false;
  const run = (keys: string[], slow: boolean): Promise<void> => {
    const mine = ++ticket;
    return loadDetails({
      keys,
      details: {},
      getAgent: async (key) => {
        if (slow) {
          await new Promise<void>((resolve) => {
            if (released) resolve();
            else pending.push(resolve);
          });
        }
        return detail(key);
      },
      onUpdate: (key, result) => {
        if (mine !== ticket) return;
        painted = mergeDetail(painted, key, result, keys);
      },
    }).then(() => undefined);
  };
  const old = run(["a-one", "b-two"], true);
  const fresh = run(["d-four", "e-five"], false);
  await fresh;
  // Only the newer pass has painted anything so far.
  assert.deepEqual(Object.keys(painted).sort(), ["d-four", "e-five"]);
  // Now the old pass answers: its updates arrive under a dead ticket.
  released = true;
  for (const resolve of pending.splice(0)) resolve();
  await old;
  assert.deepEqual(Object.keys(painted).sort(), ["d-four", "e-five"]);
});

test("a save that lands while other details load is never overwritten by the older read", async () => {
  // a-one is saved at version 2 while a-one's own earlier read (version 1)
  // is still in flight. The loader's update for a-one arrives after the save:
  // merging it key by key must keep the version 2 text.
  const keys = ["a-one", "b-two"];
  let paint: (key: string, result: AgentDetail | "failed") => void = () => {};
  let painted: DetailsRecord = {
    // The save's answer is already in the record, newer than the read.
    "a-one": detail("a-one", { description: "Saved text.", version: 2 }),
  };
  paint = (key, result) => {
    painted = mergeDetail(painted, key, result, keys);
  };
  const record = await loadDetails({
    keys,
    details: { "a-one": detail("a-one", { description: "Old text.", version: 1 }) },
    getAgent: async (key) =>
      key === "a-one"
        ? detail("a-one", { description: "Old text.", version: 1 })
        : detail(key),
    onUpdate: (key, result) => paint(key, result),
  });
  // a-one still says what the save wrote; b-two is the new detail.
  assert.equal((painted["a-one"] as AgentDetail).description, "Saved text.");
  assert.equal((painted["b-two"] as AgentDetail).key, "b-two");
  // The loader's own record started from the old snapshot, so it may hold
  // version 1 there — the page's state is what matters and it kept version 2.
  assert.equal((record["a-one"] as AgentDetail).description, "Old text.");
  assert.equal(storedKey(record, "b-two"), "b-two");

  // A failure of a read never replaces a detail already held.
  const kept: DetailsRecord = { "a-one": detail("a-one", { description: "Held.", version: 3 }) };
  assert.equal(mergeDetail(kept, "a-one", "failed", keys), kept);
  // A detail with a lower version is dropped.
  assert.equal(
    mergeDetail(kept, "a-one", detail("a-one", { description: "Stale.", version: 2 }), keys),
    kept,
  );
  // A key outside the catalog is not added.
  assert.equal(mergeDetail(kept, "z-nine", detail("z-nine"), keys), kept);
});

/* ------------------------------------------------------------------------- */
/* Updating after a save                                                     */
/* ------------------------------------------------------------------------- */

test("withFreshDetail puts a saved detail in place without reading the catalog again", () => {
  const before: DetailsRecord = {
    "a-one": detail("a-one", { description: "Old text." }),
    "b-two": "failed",
  };
  const fresh = detail("a-one", { description: "New text.", version: 2 });
  const after = withFreshDetail(before, fresh, ["a-one", "b-two", "c-three"]);
  assert.deepEqual(after["a-one"], fresh);
  assert.equal(after["b-two"], "failed");
  // The old record is not mutated.
  assert.equal((before["a-one"] as AgentDetail).description, "Old text.");

  // A detail for a key that is not in the catalog is not added.
  const stranger = detail("c-three");
  assert.deepEqual(withFreshDetail(before, stranger, ["a-one", "b-two"]), before);
});
