/**
 * Tests for the Interceptor editor state machine (`editorMachine.ts`) with
 * controlled promises, so the interleavings the review found are exercised
 * for real: a poll answer arriving while the person is typing, a row change
 * while a detail is still loading, overlapping polls, a flow forwarded or
 * dropped while a poll was in flight, a phase that moved under unsent edits.
 *
 * Rules under test (the contract, not the implementation):
 * - a poll answer never overwrites typed text;
 * - what is sent is always the flow that is selected and shown;
 * - an identical detail rewrites nothing and moves no cursor (no state
 *   object, no listener call, same draft object);
 * - a flow that left the queue while clean hands over to the next one (or
 *   to the empty state); with unsent edits it is kept and marked gone;
 * - a phase that moved is announced, the words stay, loading the current
 *   phase is a new selection.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  applyPollRows,
  canSendFlow,
  createEditorMachine,
  loadTicket,
  sameDetail,
  selectFlow,
  type EditorMachine,
} from "../src/components/interceptor/editorMachine.ts";
import type { PendingFlow, PendingFlowDetail } from "../src/api/interceptor/types.ts";

interface Deferred<T> {
  promise: Promise<T>;
  resolve(value: T): void;
  reject(err: unknown): void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function detail(over: Partial<PendingFlowDetail> = {}): PendingFlowDetail {
  return {
    id: "A",
    phase: "request",
    method: "POST",
    url: "https://in-scope.test/api/orders",
    status_code: null,
    request_headers: [["Host", "in-scope.test"], ["Content-Type", "text/plain"]],
    request_body: "amount=10",
    response_headers: null,
    response_body: null,
    body_editable: true,
    body_size: 9,
    body_truncated: false,
    ...over,
  };
}

function row(id: string, phase: PendingFlowDetail["phase"] = "request"): PendingFlow {
  return {
    id,
    phase,
    method: "POST",
    url: "https://in-scope.test/api/orders",
    status_code: phase === "response" ? 200 : null,
    timestamp: null,
  };
}

/** Machine already showing an id's loaded detail (no pending promise). */
function loaded(id: string, over: Partial<PendingFlowDetail> = {}): EditorMachine {
  const machine = createEditorMachine();
  const d = detail({ id, ...over });
  machine.detailLoaded(machine.select(id), d);
  return machine;
}

function countNotifications(machine: EditorMachine): () => number {
  let n = 0;
  machine.subscribe(() => {
    n += 1;
  });
  return () => n;
}

// --- A1: typing during the poll's detail await wins ----------------------

test("typing while a poll detail is in flight is not overwritten by it", async () => {
  const machine = loaded("A");
  const pending = deferred<PendingFlowDetail>();
  const poll = applyPollRows(machine, machine.rowsTicket(), [row("A")], {
    getDetail: () => pending.promise,
  });
  // The person types while the detail request is awaiting.
  machine.edit({ body: "amount=99 typed" });
  assert.equal(machine.getState().dirty, true);
  // The answer arrives (server still has the old text).
  pending.resolve(detail({ id: "A", request_body: "amount=10" }));
  await poll;
  const st = machine.getState();
  assert.equal(st.draft?.body, "amount=99 typed");
  assert.equal(st.detail?.request_body, "amount=10");
  assert.equal(st.dirty, true);
});

// --- A2: changing rows during the await never mixes two flows ----------

test("selecting B while A's detail is still loading discards the late A", async () => {
  const machine = createEditorMachine();
  const pA = deferred<PendingFlowDetail>();
  const pB = deferred<PendingFlowDetail>();
  const selectA = selectFlow(machine, "A", { getDetail: () => pA.promise });
  const selectB = selectFlow(machine, "B", { getDetail: () => pB.promise });
  // B answers first, A answers late.
  pB.resolve(detail({ id: "B", url: "https://in-scope.test/api/b" }));
  await selectB;
  pA.resolve(detail({ id: "A" }));
  await selectA;
  const st = machine.getState();
  assert.equal(st.selectedId, "B");
  assert.deepEqual(st.detail, detail({ id: "B", url: "https://in-scope.test/api/b" }));
  assert.equal(st.draft?.url, "https://in-scope.test/api/b");
  // The invariant: what would be sent is the flow shown.
  assert.equal(st.detail?.id, st.selectedId);
});

test("a poll detail for A that arrives after selecting B never lands on B", async () => {
  const machine = loaded("A");
  const pending = deferred<PendingFlowDetail>();
  const poll = applyPollRows(machine, machine.rowsTicket(), [row("A"), row("B")], {
    getDetail: () => pending.promise,
  });
  // While the poll is awaiting A's detail, the person clicks B.
  const pB = deferred<PendingFlowDetail>();
  const selectB = selectFlow(machine, "B", { getDetail: () => pB.promise });
  pB.resolve(detail({ id: "B" }));
  await selectB;
  // The poll's answer for A arrives late.
  pending.resolve(detail({ id: "A", request_body: "from the poll" }));
  await poll;
  const st = machine.getState();
  assert.equal(st.selectedId, "B");
  assert.equal(st.detail?.id, "B");
  assert.equal(st.draft?.body, "amount=10");
});

test("switching A to B and back while A is loading keeps only the newest answer", async () => {
  const machine = createEditorMachine();
  const first = deferred<PendingFlowDetail>();
  const second = deferred<PendingFlowDetail>();
  const s1 = selectFlow(machine, "A", { getDetail: () => first.promise });
  const sB = selectFlow(machine, "B", { getDetail: () => Promise.resolve(detail({ id: "B" })) });
  await sB;
  const s2 = selectFlow(machine, "A", { getDetail: () => second.promise });
  second.resolve(detail({ id: "A", request_body: "new" }));
  await s2;
  first.resolve(detail({ id: "A", request_body: "old" }));
  await s1;
  assert.equal(machine.getState().detail?.request_body, "new");
  assert.equal(machine.getState().draft?.body, "new");
});

// --- A3: one poll at a time; a stale poll never applies or resurrects ----

test("an older poll's rows answer is stale after a selection moved on", async () => {
  const machine = loaded("A");
  const ticket = machine.rowsTicket();
  // Meanwhile the person picks B (its detail loads).
  const pB = deferred<PendingFlowDetail>();
  const sB = selectFlow(machine, "B", { getDetail: () => pB.promise });
  pB.resolve(detail({ id: "B" }));
  await sB;
  // The old poll's rows arrive, still listing only A.
  const effect = machine.rowsUpdated(ticket, [row("A")]);
  assert.equal(effect, null);
  assert.equal(machine.getState().selectedId, "B");
  assert.equal(machine.getState().detail?.id, "B");
});

test("a poll answer never resurrects a flow that was just forwarded", async () => {
  const machine = loaded("B");
  const ticket = machine.rowsTicket();
  const pending = deferred<PendingFlowDetail>();
  // The person forwards B while the poll (which read rows [B, C]) awaits.
  machine.clear("B");
  // Rows answered by the old poll still list B.
  const effect = machine.rowsUpdated(ticket, [row("B"), row("C")]);
  assert.equal(effect, null);
  assert.equal(machine.getState().selectedId, null);
  assert.equal(machine.getState().detail, null);
  pending.resolve(detail({ id: "B" }));
  const st = machine.getState();
  assert.equal(st.selectedId, null);
  assert.equal(st.detail, null);
});

test("clearing for a sent flow keeps a new selection made while sending", async () => {
  const machine = loaded("A");
  // The send of A is in flight; meanwhile the person clicks B.
  const pB = deferred<PendingFlowDetail>();
  const sB = selectFlow(machine, "B", { getDetail: () => pB.promise });
  pB.resolve(detail({ id: "B" }));
  await sB;
  machine.clear("A"); // finished forwarding A: must not wipe B
  assert.equal(machine.getState().selectedId, "B");
  assert.equal(machine.getState().detail?.id, "B");
});

// --- A4: select(A) then select(B): late A must not overwrite B -----------

test("rapid select(A) then select(B): late A never overwrites B", async () => {
  const machine = createEditorMachine();
  const pA = deferred<PendingFlowDetail>();
  const pB = deferred<PendingFlowDetail>();
  const sA = selectFlow(machine, "A", { getDetail: () => pA.promise });
  const sB = selectFlow(machine, "B", { getDetail: () => pB.promise });
  pB.resolve(detail({ id: "B" }));
  await sB;
  pA.resolve(detail({ id: "A" }));
  await sA;
  assert.equal(machine.getState().selectedId, "B");
  assert.equal(machine.getState().detail?.id, "B");
  assert.equal(machine.getState().draft?.body, detail({ id: "B" }).request_body);
});

// --- identical detail rewrites nothing and moves no cursor ----------------

test("an identical detail rewrites no draft and notifies nobody", async () => {
  const machine = loaded("A");
  const notifications = countNotifications(machine);
  const draftBefore = machine.getState().draft;
  const same = detail({ id: "A" });
  assert.equal(sameDetail(machine.getState().detail!, same), true);
  const applied = machine.pollDetail(machine.currentTicket()!, same);
  assert.equal(applied, false);
  assert.equal(notifications(), 0);
  assert.equal(machine.getState().draft, draftBefore); // same object: no re-render, cursor kept
});

test("a changed detail of a clean flow is applied", () => {
  const machine = loaded("A");
  const notifications = countNotifications(machine);
  const fresh = detail({ id: "A", request_body: "amount=20" });
  const applied = machine.pollDetail(machine.currentTicket()!, fresh);
  assert.equal(applied, true);
  assert.equal(notifications(), 1);
  assert.equal(machine.getState().draft?.body, "amount=20");
  assert.equal(machine.getState().dirty, false);
});

// --- C: leaving the queue -------------------------------------------------

test("leaving the queue while clean hands over to the next flow", async () => {
  const machine = loaded("A");
  const pB = deferred<PendingFlowDetail>();
  const effect = machine.rowsUpdated(machine.rowsTicket(), [row("B")]);
  assert.deepEqual(effect, { type: "loadDetail", id: "B" });
  assert.equal(machine.getState().selectedId, "B");
  assert.equal(machine.getState().detail, null);
  assert.equal(machine.getState().dirty, false);
  assert.equal(machine.getState().gone, false);
  // The page then loads B's detail with the ticket it just got.
  const load = loadTicket(machine, machine.currentTicket()!, { getDetail: () => pB.promise });
  pB.resolve(detail({ id: "B" }));
  await load;
  assert.equal(machine.getState().detail?.id, "B");
  assert.equal(machine.getState().draft?.body, "amount=10");
});

test("leaving the queue while clean and the queue is now empty goes to the empty state", () => {
  const machine = loaded("A");
  const effect = machine.rowsUpdated(machine.rowsTicket(), []);
  assert.equal(effect, null);
  assert.equal(machine.getState().selectedId, null);
  assert.equal(machine.getState().detail, null);
  assert.equal(machine.getState().draft, null);
  assert.equal(machine.getState().gone, false);
  assert.equal(machine.getState().dirty, false);
});

test("leaving the queue with unsent edits keeps the text and marks it gone", () => {
  const machine = loaded("A");
  machine.edit({ body: "amount=99 typed" });
  const effect = machine.rowsUpdated(machine.rowsTicket(), [row("B")]);
  assert.equal(effect, null);
  const st = machine.getState();
  assert.equal(st.gone, true);
  assert.equal(st.selectedId, "A");
  assert.equal(st.draft?.body, "amount=99 typed");
  assert.equal(st.detail?.id, "A");
  assert.equal(st.dirty, true);
});

test("an empty queue with nothing selected keeps everything empty", () => {
  const machine = createEditorMachine();
  assert.equal(machine.rowsUpdated(machine.rowsTicket(), []), null);
  assert.deepEqual(machine.getState().selectedId, null);
  assert.deepEqual(machine.getState().detail, null);
});

// --- D: phase that moved under unsent edits -------------------------------

test("a poll seeing another phase while editing keeps the words and notes the move", async () => {
  const machine = loaded("A");
  machine.edit({ body: "amount=99 typed" });
  // The queue row now says the flow is held in its response phase.
  const effect = machine.rowsUpdated(machine.rowsTicket(), [row("A", "response")]);
  assert.equal(effect, null);
  const st = machine.getState();
  assert.equal(st.movedPhase, "response");
  assert.equal(st.draft?.body, "amount=99 typed");
  assert.equal(st.detail?.phase, "request"); // the edits are still against the request
  assert.equal(st.dirty, true);
  assert.equal(st.gone, false);
});

test("a poll detail of another phase while editing notes it without touching the words", async () => {
  const machine = loaded("A");
  machine.edit({ body: "amount=99 typed" });
  const applied = machine.pollDetail(
    machine.currentTicket()!,
    detail({ id: "A", phase: "response", status_code: 200, response_body: "ok" }),
  );
  assert.equal(applied, false);
  assert.equal(machine.getState().movedPhase, "response");
  assert.equal(machine.getState().draft?.body, "amount=99 typed");
});

test("loading the current phase is a fresh selection with its own draft", async () => {
  const machine = loaded("A");
  machine.edit({ body: "amount=99 typed" });
  machine.pollDetail(machine.currentTicket()!, detail({ id: "A", phase: "response", status_code: 200 }));
  assert.equal(machine.getState().movedPhase, "response");
  // The button loads the flow again: new generation, clean draft of that phase.
  const p = deferred<PendingFlowDetail>();
  const s = selectFlow(machine, "A", { getDetail: () => p.promise });
  p.resolve(detail({ id: "A", phase: "response", status_code: 200, response_body: "ok", response_headers: [] }));
  await s;
  const st = machine.getState();
  assert.equal(st.detail?.phase, "response");
  assert.equal(st.movedPhase, null);
  assert.equal(st.dirty, false);
  assert.equal(st.draft?.statusCode, "200");
});

test("non-matching tickets never change the selection or detail", () => {
  const machine = loaded("A");
  const before = machine.getState();
  const stale = { id: "A", generation: before.generation - 1 };
  assert.equal(machine.detailLoaded(stale, detail({ id: "A", request_body: "late" })), false);
  assert.equal(machine.pollDetail(stale, detail({ id: "A", request_body: "late" })), false);
  assert.equal(machine.getState(), before);
  const otherId = { id: "Z", generation: before.generation };
  assert.equal(machine.detailLoaded(otherId, detail({ id: "Z" })), false);
  assert.equal(machine.detailFailed(otherId, "boom"), undefined);
  assert.equal(machine.getState().detailError, null);
});

test("with nothing selected, a poll picks the first row", () => {
  const machine = createEditorMachine();
  const effect = machine.rowsUpdated(machine.rowsTicket(), [row("a"), row("b")]);
  assert.deepEqual(effect, { type: "loadDetail", id: "a" });
  assert.equal(machine.getState().selectedId, "a");
});

test("the selection stays when the queue grows around it", () => {
  const machine = loaded("b");
  const notifications = countNotifications(machine);
  assert.equal(machine.rowsUpdated(machine.rowsTicket(), [row("a"), row("b"), row("c")]), null);
  assert.equal(machine.getState().selectedId, "b");
  assert.equal(machine.getState().detail?.id, "b");
  assert.equal(notifications(), 0);
});

// --- detail load failed: Retry and re-clicking the row are ways out --------

test("a failed detail load is retried by loading the selected flow again", async () => {
  const machine = createEditorMachine();
  await selectFlow(machine, "A", { getDetail: () => Promise.reject(new Error("boom")) });
  assert.deepEqual(
    { selectedId: machine.getState().selectedId, detail: machine.getState().detail, detailError: machine.getState().detailError },
    { selectedId: "A", detail: null, detailError: "boom" },
  );
  // Retry: same selection, fresh ticket, a new request for the same id.
  const ticket = machine.select("A");
  assert.deepEqual({ id: ticket.id, generation: ticket.generation }, { id: "A", generation: 2 });
  machine.detailLoaded(ticket, detail({ id: "A" }));
  assert.deepEqual(
    { detail: machine.getState().detail?.id, detailError: machine.getState().detailError, dirty: machine.getState().dirty },
    { detail: "A", detailError: null, dirty: false },
  );
});

test("a poll with no detail loaded yet does not itself reload; retry is an explicit select", async () => {
  const machine = createEditorMachine();
  await selectFlow(machine, "A", { getDetail: () => Promise.reject(new Error("boom")) });
  const calls: string[] = [];
  await applyPollRows(machine, machine.rowsTicket(), [row("A")], {
    getDetail: (id) => {
      calls.push(id);
      return Promise.reject(new Error("still down"));
    },
  });
  assert.deepEqual(calls, []);
  assert.equal(machine.getState().detailError, "boom");
  assert.equal(machine.getState().selectedId, "A");
});

// --- send is refused while the flow moved to another phase -----------------

test("a flow that moved on while edits are unsent cannot be sent", async () => {
  const machine = loaded("A");
  machine.edit({ body: "amount=99 typed" });
  assert.equal(canSendFlow(machine.getState()), true);
  machine.rowsUpdated(machine.rowsTicket(), [row("A", "response")]);
  assert.equal(machine.getState().movedPhase, "response");
  assert.equal(canSendFlow(machine.getState()), false);
  // Loading the current phase makes it sendable again.
  const p = deferred<PendingFlowDetail>();
  const s = selectFlow(machine, "A", { getDetail: () => p.promise });
  p.resolve(detail({ id: "A", phase: "response", status_code: 200, response_body: "ok", response_headers: [] }));
  await s;
  assert.equal(machine.getState().movedPhase, null);
  assert.equal(canSendFlow(machine.getState()), true);
});

test("canSendFlow is false without a detail, while gone, and true for a clean loaded flow", () => {
  const machine = createEditorMachine();
  assert.equal(canSendFlow(machine.getState()), false);
  const loadedMachine = loaded("A");
  assert.equal(canSendFlow(loadedMachine.getState()), true);
  loadedMachine.edit({ body: "changed" });
  loadedMachine.rowsUpdated(loadedMachine.rowsTicket(), []);
  assert.equal(loadedMachine.getState().gone, true);
  assert.equal(canSendFlow(loadedMachine.getState()), false);
});

// --- reset & detailFailed -------------------------------------------------

test("reset goes back to the loaded detail and clears the dirty flag", () => {
  const machine = loaded("A");
  machine.edit({ body: "changed" });
  assert.equal(machine.getState().dirty, true);
  machine.reset();
  assert.equal(machine.getState().dirty, false);
  assert.equal(machine.getState().draft?.body, "amount=10");
});

test("a failed detail load only marks the error for the current ticket", () => {
  const machine = createEditorMachine();
  const ticket = machine.select("A");
  machine.detailFailed(ticket, "Failed to load the held flow");
  assert.equal(machine.getState().detailError, "Failed to load the held flow");
  machine.select("B");
  assert.equal(machine.getState().detailError, null);
});
