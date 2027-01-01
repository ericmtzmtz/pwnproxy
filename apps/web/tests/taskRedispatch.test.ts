/**
 * Relaunch of a blocked task from its detail panel (contract: `docs/api.md`
 * "Relaunch a blocked task"; server code `pwnproxy/services/pwnagent/
 * redispatch.py` and the route `POST /pwnagent/board/{task_id}/redispatch`).
 *
 * The pure module is exercised too, but the screen rules are measured on the
 * real `TaskDetail` inside the real `WorkspaceView`, with the network stubbed
 * at `apiFetch` (same shape as `taskDiscardDialog.test.ts`):
 *
 * - «Try again» shows ONLY from `can_redispatch === true` on a `blocked` task,
 *   with the short note; while the run is paused the note says it runs on
 *   continue;
 * - a `blocked` task with `can_redispatch === false` shows the server's
 *   `redispatch_blocked_reason` and no button; absent fields show nothing;
 * - a non-blocked task never shows a reason;
 * - «Move to» offers no second `proposed` option for a blocked task with
 *   `can_redispatch === true` (the redispatch path is the one that queues the
 *   turn);
 * - while the request is on the wire the button reads «Trying again…» and is
 *   `aria-disabled`; a double click sends ONE request;
 * - the `200 {task}` lands as the board row, notifies «Task sent back to
 *   Proposed.» and re-reads the board;
 * - a `409 {detail: {code, text}}` shows `detail.text` and re-reads the board;
 * - a late answer of another task or of another run is dropped: no board
 *   write, no notice, no re-read.
 *
 * Invented data only; no fixed waits (every step waits on an observable
 * change).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { Window } from "happy-dom";
import { createRequire, registerHooks } from "node:module";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SRC_BASE = pathToFileURL(ROOT.replace(/\\/g, "/") + "/src/").href;

function withExtension(url: string): string {
  const path = fileURLToPath(url);
  if (!/\.[cm]?[jt]sx?$/.test(path)) {
    for (const ext of [".ts", ".tsx", "/index.ts", "/index.tsx"]) {
      if (existsSync(path + ext)) return url.replace(/\/$/, "") + ext;
    }
  }
  return url;
}

function jsxToJs(url: string): { source: string; format: string; shortCircuit: boolean } | null {
  if (!url.startsWith("file:")) return null;
  const path = fileURLToPath(url);
  if (!path.endsWith(".tsx")) return null;
  const source = readFileSync(path, "utf8");
  const out = ts.transpileModule(source, {
    compilerOptions: {
      jsx: ts.JsxEmit.ReactJSX,
      jsxImportSource: "preact",
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
    },
    fileName: path,
  });
  return { source: out.outputText, format: "module", shortCircuit: true };
}

interface RoutedAnswer {
  method: string;
  path: string;
  status: number;
  body: unknown;
  /** Hold the answer until the gate resolves; the call counts as delivered when handed back. */
  gate?: Promise<void>;
  delivered?: boolean;
  /** Repeatable answer: never consumed (a relay or a notice re-reads it). */
  sticky?: boolean;
}
interface Transport {
  calls: Array<{ method: string; path: string; query: string }>;
  answers: RoutedAnswer[];
  unexpected: string[];
}
const transport: Transport = { calls: [], answers: [], unexpected: [] };
(globalThis as Record<string, unknown>).__taskRedispatchTransport = transport;

const require = createRequire(import.meta.url);
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;
const HOOKS_URL = pathToFileURL(require.resolve("preact/hooks")).href;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "preact/jsx-runtime" || specifier === "preact/jsx-dev-runtime") {
      return next(JSX_RUNTIME_URL, context);
    }
    if (specifier === "preact/hooks") {
      return next(HOOKS_URL, context);
    }
    if (specifier === "@/core") {
      return next(
        "data:text/javascript," +
          encodeURIComponent("export const API_BASE = 'http://127.0.0.1:17171/api/v1';"),
        context,
      );
    }
    if (specifier === "@/api/client") {
      return next(
        "data:text/javascript," +
          encodeURIComponent(
            [
              "export async function apiFetch(input, init) {",
              "  const t = globalThis.__taskRedispatchTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const rel = url.pathname.replace('/api/v1/pwnagent/', '');",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  t.calls.push({ method, path: rel, query: url.search });",
              "  const hit = t.answers.find((a) => a.method === method && (a.path === rel || a.path === bare || a.path === url.pathname));",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  if (hit.gate) await hit.gate;",
              "  if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "  if (hit.delivered) hit.delivered = false, (globalThis.__taskRedispatchDelivered = (globalThis.__taskRedispatchDelivered || 0) + 1);",
              "  return new Response(JSON.stringify(hit.body), {",
              "    status: hit.status,",
              "    headers: { 'Content-Type': 'application/json' },",
              "  });",
              "}",
              "export function getToken() { return 'test-token'; }",
              "export function wsUrl() { return 'ws://127.0.0.1:17171/ws'; }",
            ].join("\n"),
          ),
        context,
      );
    }
    if (specifier.startsWith("@/")) {
      return next(withExtension(new URL(specifier.slice(2), SRC_BASE).href), context);
    }
    if (specifier.startsWith(".") && context.parentURL?.startsWith("file:")) {
      return next(withExtension(new URL(specifier, context.parentURL).href), context);
    }
    return next(specifier, context);
  },
  load(url, context, next) {
    const jsx = jsxToJs(url);
    if (jsx !== null) return jsx;
    return next(url, context);
  },
});

const win = new Window({ url: "http://127.0.0.1:17172/agents" });
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;
(globalThis as Record<string, unknown>).Node = win.Node;

// `node --test` waits for the event loop to drain; a mounted component and a
// held `apiFetch` gate leave handles behind after the assertions already ran.
// The tests themselves are what report pass/fail; a stray handle must never
// hang the runner (`--test` uses one process per file, so exiting here only
// ends THIS file).
process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

const preact = await import("preact");
const { WorkspaceView } = await import(
  pathToFileURL(ROOT + "/src/components/agents/WorkspaceView.tsx").href
);
const redispatchState = await import(
  pathToFileURL(ROOT + "/src/components/agents/redispatchState.ts").href
);
const {
  REDISPATCH_DONE_NOTICE,
  REDISPATCH_NOTE,
  REDISPATCH_NOTE_PAUSED,
  createRedispatchGuard,
  moveOptionsForTask,
  redispatchView,
} = redispatchState as typeof import("../src/components/agents/redispatchState.ts");
const { TASK_MOVE_OPTIONS } = await import(
  pathToFileURL(ROOT + "/src/components/agents/boardModel.ts").href
);

/* ------------------------------------------------------------------------- */
/* Pure module                                                               */
/* ------------------------------------------------------------------------- */

test("redispatchView: the button only from can_redispatch === true on a blocked task", () => {
  assert.deepEqual(redispatchView({ status: "blocked", can_redispatch: true, redispatch_blocked_reason: null }, false), {
    show: true,
    reason: null,
    note: REDISPATCH_NOTE,
  });
  // Paused run: the note says the relaunch waits for Continue.
  assert.deepEqual(redispatchView({ status: "blocked", can_redispatch: true }, true), {
    show: true,
    reason: null,
    note: REDISPATCH_NOTE_PAUSED,
  });
  // The server marked it false with a reason: the reason, never a button.
  assert.deepEqual(
    redispatchView(
      { status: "blocked", can_redispatch: false, redispatch_blocked_reason: "The run is closed" },
      false,
    ),
    { show: false, reason: "The run is closed", note: null },
  );
  // False with no/blank reason: nothing (never an empty note).
  assert.deepEqual(redispatchView({ status: "blocked", can_redispatch: false, redispatch_blocked_reason: "  " }, false), {
    show: false,
    reason: null,
    note: null,
  });
  assert.deepEqual(redispatchView({ status: "blocked", can_redispatch: false }, false), {
    show: false,
    reason: null,
    note: null,
  });
  // Absent fields on an older server: nothing at all, never a guessed button.
  assert.deepEqual(redispatchView({ status: "blocked" }, false), { show: false, reason: null, note: null });
  // A non-blocked task never shows the reason (`can_redispatch: false` is the
  // server's `not_blocked` for any other status): noise, not a message.
  assert.deepEqual(
    redispatchView(
      { status: "proposed", can_redispatch: false, redispatch_blocked_reason: "Task is not blocked" },
      false,
    ),
    { show: false, reason: null, note: null },
  );
  assert.deepEqual(redispatchView({ status: "done", can_redispatch: true }, false), {
    show: false,
    reason: null,
    note: null,
  });
});

test("moveOptionsForTask: no second route to `proposed` for a blocked task that can be relaunched", () => {
  const blockedRelaunchable = moveOptionsForTask(
    { status: "blocked", can_redispatch: true },
    TASK_MOVE_OPTIONS,
  );
  assert.deepEqual(
    blockedRelaunchable.map((o) => o.status),
    ["in_progress", "awaiting_human", "blocked", "done"],
  );
  // Every other task keeps the whole list (same array contents as before).
  assert.deepEqual(
    moveOptionsForTask({ status: "blocked", can_redispatch: false }, TASK_MOVE_OPTIONS),
    TASK_MOVE_OPTIONS,
  );
  assert.deepEqual(
    moveOptionsForTask({ status: "blocked" }, TASK_MOVE_OPTIONS),
    TASK_MOVE_OPTIONS,
  );
  assert.deepEqual(
    moveOptionsForTask({ status: "in_progress", can_redispatch: true }, TASK_MOVE_OPTIONS),
    TASK_MOVE_OPTIONS,
  );
});

test("redispatch guard: one attempt at a time, a reply of a superseded task or run is dropped", () => {
  const guard = createRedispatchGuard();
  assert.equal(guard.begin("task-a", "run-1"), true);
  assert.equal(guard.begin("task-a", "run-1"), false, "a double click sends one request");
  assert.equal(guard.isPending("task-a", "run-1"), true);
  assert.equal(guard.accepts({ taskId: "task-a", runId: "run-1" }, "task-a", "run-1"), true);
  // A reply asked for as another task or from another run is not the current one.
  assert.equal(guard.accepts({ taskId: "task-a", runId: "run-1" }, "task-b", "run-1"), false);
  assert.equal(guard.accepts({ taskId: "task-a", runId: "run-1" }, "task-a", "run-2"), false);
  // Starting another task of the same run supersedes it: the old attempt's
  // late reply is dropped, the new one's is the one the screen waits for.
  assert.equal(guard.begin("task-b", "run-1"), true);
  assert.equal(guard.isPending("task-b", "run-1"), true);
  assert.equal(guard.isPending("task-a", "run-1"), false);
  assert.equal(guard.accepts({ taskId: "task-a", runId: "run-1" }, "task-a", "run-1"), false);
  assert.equal(guard.accepts({ taskId: "task-b", runId: "run-1" }, "task-b", "run-1"), true);
  guard.end("task-b", "run-1");
  assert.equal(guard.isPending("task-b", "run-1"), false);
  assert.equal(guard.accepts({ taskId: "task-b", runId: "run-1" }, "task-b", "run-1"), false, "a reply after it ended is dropped");
  // Ending another attempt does not close the current one.
  assert.equal(guard.begin("task-a", "run-1"), true);
  guard.end("task-b", "run-1");
  assert.equal(guard.isPending("task-a", "run-1"), true);
  // Closing the panel drops whatever is on the wire.
  guard.reset();
  assert.equal(guard.isPending("task-a", "run-1"), false);
  assert.equal(guard.accepts({ taskId: "task-a", runId: "run-1" }, "task-a", "run-1"), false);
});

/* ------------------------------------------------------------------------- */
/* Screen fixtures                                                           */
/* ------------------------------------------------------------------------- */

const UUID = "11111111-2222-3333-4444-555555555555";
const TASK_BLOCKED = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const TASK_OTHER = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";

function task(over: Record<string, unknown> = {}) {
  return {
    id: TASK_BLOCKED,
    run_id: UUID,
    title: "Check the login form",
    role: "api-audit",
    role_version: 1,
    host: null,
    question: null,
    hypothesis: null,
    request: null,
    expected: null,
    budget: null,
    status: "blocked",
    priority: 50,
    parent_id: null,
    created_by: "human",
    created_at: "2026-12-31T00:00:00Z",
    updated_at: "2026-12-31T00:01:00Z",
    closed_at: null,
    summary: "Blocked on the session cookie.",
    summary_truncated: false,
    agent_state: { step: 2 },
    can_redispatch: true,
    redispatch_blocked_reason: null,
    ...over,
  };
}

function other(over: Record<string, unknown> = {}) {
  return task({
    id: TASK_OTHER,
    title: "Second blocked task",
    created_at: "2026-12-31T00:02:00Z",
    updated_at: "2026-12-31T00:03:00Z",
    can_redispatch: true,
    ...over,
  });
}

// A finished run: the 30 s relay only arms while a run is live, and every read
// here must find a stubbed answer (same trick as `taskDiscardDialog.test.ts`).
const RUN: Record<string, unknown> = {
  id: UUID,
  origin: "pwnagent",
  status: "ended",
  started_at: "2026-12-31T00:00:00Z",
  ended_at: "2026-12-31T00:10:00Z",
  model_policy: null,
  host_request_budget: null,
  summary: null,
  last_event_id: null,
};

function stateFor(run: Record<string, unknown> = RUN) {
  return {
    run,
    counts: {},
    pending_approvals: [],
    last_message_id: null,
    participants: [],
  };
}

type WsHandler = (msg: { type: string; session_id?: string; data: unknown }) => void;
let wsHandlers: WsHandler[] = [];
function registerWsHandler(handler: WsHandler): () => void {
  wsHandlers.push(handler);
  return () => {
    wsHandlers = wsHandlers.filter((h) => h !== handler);
  };
}

/**
 * The board the server has: every `GET board` (the first read and any re-read
 * after a write) answers this same list as it stands NOW — the test updates
 * it the way the server would after a write (`setBoard`), so the re-read is
 * the server's truth, not a stale snapshot.
 */
let boardTasks: Array<Record<string, unknown>> = [];
function setBoard(tasks: Array<Record<string, unknown>>): void {
  boardTasks = tasks;
}
function stubBoard(tasks: Array<Record<string, unknown>>): void {
  boardTasks = tasks;
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    get body(): unknown {
      return { data: boardTasks };
    },
    sticky: true,
  });
}
function stubState(run: Record<string, unknown> = RUN): void {
  transport.answers.push({ method: "GET", path: "state", status: 200, body: stateFor(run), sticky: true });
}
function stubTurns(): void {
  transport.answers.push({ method: "GET", path: "turns", status: 200, body: { data: [] }, sticky: true });
}
function stubChat(): void {
  transport.answers.push({ method: "GET", path: "chat", status: 200, body: { data: [] }, sticky: true });
}
function stubAux(runId: string = UUID): void {
  for (const path of [`hunt/runs/${runId}/approvals`, `hunt/runs/${runId}/candidates`]) {
    transport.answers.push({ method: "GET", path, status: 200, body: { approvals: [], candidates: [] }, sticky: true });
  }
  transport.answers.push({
    method: "GET",
    path: `hunt/runs/${runId}/budget`,
    status: 200,
    body: { run_id: runId, budget: null, hosts: [], total_spent: 0 },
    sticky: true,
  });
  transport.answers.push({ method: "GET", path: "agents", status: 200, body: { data: [] }, sticky: true });
}

function resetTransport(): void {
  transport.calls = [];
  transport.answers = [];
  transport.unexpected = [];
  wsHandlers = [];
  (globalThis as Record<string, unknown>).__taskRedispatchDelivered = 0;
}

/**
 * A gate the test releases explicitly. It ALSO resolves on its own after a
 * long cap: every gate here belongs to a reply the test releases before it
 * ends, and the cap only guarantees a mistake leaves no promise hanging the
 * runner forever (the assertions have already run by then). It is never a
 * wait for state: every step still waits on an observable change.
 */
function makeGate(): { gate: Promise<void>; release: () => void } {
  let release: () => void = () => {};
  const gate = new Promise<void>((resolve) => {
    release = resolve;
    const cap = setTimeout(resolve, 10000);
    cap.unref?.();
  });
  return { gate, release: () => release() };
}

async function waitFor(predicate: () => boolean, what: string, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error(`waitFor timed out after ${timeoutMs} ms waiting for: ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

interface Notices {
  notices: string[];
  failures: string[];
}
function mount(opts: { notices?: Notices; runId?: string } = {}): HTMLElement {
  const notices = opts.notices ?? { notices: [], failures: [] };
  stubAux(opts.runId);
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  const props = {
    sessionName: "sess-a",
    runId: opts.runId ?? UUID,
    run: RUN,
    registerWsHandler,
    connected: true,
    onRunsChanged: () => {},
    notify: (message: string) => notices.notices.push(message),
    fail: (message: string) => notices.failures.push(message),
    clearStatus: () => {},
    layout: "board",
    onLayoutChange: () => {},
    onNewRun: () => {},
    onRunState: () => {},
    notice: null,
    error: null,
    onDismissNotice: () => {},
    onDismissError: () => {},
    failureClosedKey: null,
    onDismissFailure: () => {},
    runsError: null,
    onRetryRuns: () => {},
  };
  preact.render(preact.h(WorkspaceView as never, props), host as never);
  return host as unknown as HTMLElement;
}

function unmount(host: HTMLElement): void {
  preact.render(null, host as never);
  host.remove();
}

function taskButton(host: HTMLElement, id: string, part: string): HTMLButtonElement | undefined {
  return Array.from(host.querySelectorAll("button")).find(
    (b) => (b as HTMLElement).getAttribute("data-task-id") === id && (b.textContent ?? "").includes(part),
  ) as HTMLButtonElement | undefined;
}

async function openTask(host: HTMLElement, id: string, part: string): Promise<void> {
  await waitFor(() => taskButton(host, id, part) !== undefined, `the card of ${part}`);
  taskButton(host, id, part)!.click();
  await waitFor(() => host.querySelector("section[aria-label='Task'] p") !== null, `the detail panel of ${part}`);
}

function relaunchTrigger(host: HTMLElement): HTMLButtonElement | null {
  return host.querySelector("[data-relaunch-trigger]") as HTMLButtonElement | null;
}
function relaunchReason(host: HTMLElement): string | null {
  const node = host.querySelector("[data-relaunch-reason]");
  return node === null ? null : (node.textContent ?? "");
}
function relaunchNote(host: HTMLElement): string | null {
  const node = host.querySelector("[data-relaunch-note]");
  return node === null ? null : (node.textContent ?? "");
}
function moveOptionValues(host: HTMLElement): string[] {
  const select = host.querySelector("section[aria-label='Move task'] select") as HTMLSelectElement | null;
  assert.ok(select, "the Move to select is on screen");
  return Array.from(select!.options).map((o) => (o as HTMLOptionElement).value);
}

/* ------------------------------------------------------------------------- */
/* The real panel                                                            */
/* ------------------------------------------------------------------------- */

test("a blocked task with can_redispatch true shows «Try again» as the primary action with the note", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  const notices: Notices = { notices: [], failures: [] };
  const host = mount({ notices });
  await openTask(host, TASK_BLOCKED, "Check the login form");
  const trigger = relaunchTrigger(host);
  assert.ok(trigger, "the relaunch button is on screen");
  assert.equal((trigger!.textContent ?? "").trim(), "Try again");
  assert.equal(trigger!.getAttribute("aria-disabled"), "false");
  assert.equal(relaunchNote(host), "Keeps the saved progress.");
  assert.equal(relaunchReason(host), null, "no reason when it can be relaunched");
  assert.equal(host.querySelector("[data-relaunch]") !== null, true);
  // Discard stays available as a secondary action (it is not the primary one).
  const discard = Array.from(host.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === "Discard task…",
  );
  assert.ok(discard, "discard is still offered");
  assert.equal(discard === trigger, false);
  // No second route to `proposed` in the select: the redispatch path is the one
  // that queues the turn.
  assert.deepEqual(moveOptionValues(host), ["in_progress", "awaiting_human", "blocked", "done"]);
  assert.deepEqual(notices, { notices: [], failures: [] });
  unmount(host);
});

test("a blocked task that cannot be relaunched shows the server's reason and no button", async () => {
  resetTransport();
  stubBoard([
    task({ can_redispatch: false, redispatch_blocked_reason: "The run is closed" }),
  ]);
  stubState();
  stubTurns();
  stubChat();
  const host = mount();
  await openTask(host, TASK_BLOCKED, "Check the login form");
  assert.equal(relaunchTrigger(host), null, "no button when the server says false");
  assert.equal(relaunchReason(host), "The run is closed");
  assert.equal(relaunchNote(host), null);
  // The select keeps its whole list here: there is no relaunch to duplicate.
  assert.deepEqual(moveOptionValues(host), ["proposed", "in_progress", "awaiting_human", "blocked", "done"]);
  unmount(host);
});

test("absent redispatch fields show nothing; a non-blocked task never shows the reason", async () => {
  resetTransport();
  stubBoard([task({ status: "blocked", can_redispatch: undefined, redispatch_blocked_reason: undefined })]);
  stubState();
  stubTurns();
  stubChat();
  const host = mount();
  await openTask(host, TASK_BLOCKED, "Check the login form");
  assert.equal(host.querySelector("[data-relaunch]"), null, "absent fields: nothing at all");
  unmount(host);

  resetTransport();
  stubBoard([
    task({
      status: "in_progress",
      can_redispatch: false,
      redispatch_blocked_reason: "Task is not blocked",
    }),
  ]);
  stubState();
  stubTurns();
  stubChat();
  const host2 = mount();
  await openTask(host2, TASK_BLOCKED, "Check the login form");
  assert.equal(relaunchTrigger(host2), null);
  assert.equal(relaunchReason(host2), null, "the reason of a non-blocked task is not shown");
  assert.equal(host2.querySelector("[data-relaunch]"), null);
  unmount(host2);
});

test("a paused run says the relaunch waits for Continue", async () => {
  resetTransport();
  const pausedRun = {
    ...RUN,
    status: "paused",
    autonomy: {
      state: "paused",
      state_label: "Paused",
      can_pause: false,
      can_resume: true,
      resume_blocked_reason: null,
      pause: { by: "person", reason: "", text: "Paused by a person.", since: null },
      end_reason: null,
      mode: null,
      next_attempt: null,
      limits: null,
      usage: null,
    },
  };
  stubBoard([task()]);
  stubState(pausedRun);
  transport.answers.push({ method: "GET", path: "state", status: 200, body: stateFor(pausedRun), sticky: true });
  stubTurns();
  stubChat();
  const host = mount();
  await openTask(host, TASK_BLOCKED, "Check the login form");
  assert.equal(relaunchNote(host), "Keeps the saved progress. Runs when you continue.");
  assert.equal((relaunchTrigger(host)?.textContent ?? "").trim(), "Try again");
  unmount(host);
});

test("while the request is on the wire the button reads «Trying again…» and a double click sends one request", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  const { gate, release } = makeGate();
  transport.answers.push({
    method: "POST",
    path: `board/${TASK_BLOCKED}/redispatch`,
    status: 200,
    body: { task: task({ status: "proposed", can_redispatch: false, redispatch_blocked_reason: "Task is not blocked" }) },
    gate,
  });
  const notices: Notices = { notices: [], failures: [] };
  const host = mount({ notices });
  await openTask(host, TASK_BLOCKED, "Check the login form");
  const trigger = relaunchTrigger(host)!;
  trigger.click();
  trigger.click();
  await waitFor(
    () => (relaunchTrigger(host)?.textContent ?? "").trim() === "Trying again…",
    "the pending label",
  );
  assert.equal(relaunchTrigger(host)!.getAttribute("aria-disabled"), "true");
  trigger.click();
  await waitFor(
    () => transport.calls.filter((c) => c.method === "POST").length === 1,
    "the relaunch request",
  );
  // A beat with the request held: still exactly one POST (the sync guard).
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(
    transport.calls.filter((c) => c.method === "POST" && c.path === `board/${TASK_BLOCKED}/redispatch`).length,
    1,
  );
  release();
  await waitFor(() => notices.notices.includes(REDISPATCH_DONE_NOTICE), "the done notice");
  unmount(host);
});

test("the landed task is applied to the board, the notice fires and the board is re-read", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({
    method: "POST",
    path: `board/${TASK_BLOCKED}/redispatch`,
    status: 200,
    body: { task: task({ status: "proposed", can_redispatch: false, redispatch_blocked_reason: "Task is not blocked" }) },
  });
  const notices: Notices = { notices: [], failures: [] };
  const host = mount({ notices });
  await openTask(host, TASK_BLOCKED, "Check the login form");
  const readsBefore = transport.calls.filter((c) => c.method === "GET" && c.path === "board").length;
  // The server moved the row: the re-read after the write answers `proposed`.
  setBoard([task({ status: "proposed", can_redispatch: false, redispatch_blocked_reason: "Task is not blocked" })]);
  relaunchTrigger(host)!.click();
  await waitFor(() => notices.notices.includes("Task sent back to Proposed."), "the done notice");
  // The returned task is the board row: the State section now says Proposed...
  await waitFor(
    () => (host.querySelector("section[aria-label='Task'] [data-task-state]")?.getAttribute("data-task-state") ?? "") === "proposed",
    "the task painted as Proposed",
  );
  // ...and the relaunch button is gone (not blocked any more).
  assert.equal(relaunchTrigger(host), null);
  // The board was re-read after the write.
  await waitFor(
    () => transport.calls.filter((c) => c.method === "GET" && c.path === "board").length > readsBefore,
    "the board re-read",
  );
  assert.deepEqual(notices.failures, [], "no failure notice on a 200");
  unmount(host);
});

test("a 409 shows detail.text and re-reads the board (someone moved the task first)", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({
    method: "POST",
    path: `board/${TASK_BLOCKED}/redispatch`,
    status: 409,
    body: { detail: { code: "not_blocked", text: "Task is not blocked" } },
  });
  const notices: Notices = { notices: [], failures: [] };
  const host = mount({ notices });
  await openTask(host, TASK_BLOCKED, "Check the login form");
  const readsBefore = transport.calls.filter((c) => c.method === "GET" && c.path === "board").length;
  relaunchTrigger(host)!.click();
  await waitFor(() => notices.failures.includes("Task is not blocked"), "the server's 409 text");
  assert.equal(notices.notices.includes(REDISPATCH_DONE_NOTICE), false, "no done notice on a 409");
  await waitFor(
    () => transport.calls.filter((c) => c.method === "GET" && c.path === "board").length > readsBefore,
    "the board re-read after the 409",
  );
  // The task row that was on screen is not wiped by the error.
  assert.ok(host.querySelector("section[aria-label='Task'] p"), "the task detail stays on screen");
  unmount(host);
});

test("a late answer of another task or another run is applied to nothing and notifies nothing", async () => {
  // (a) Another task: the panel's task is switched before the reply lands.
  resetTransport();
  stubBoard([task(), other()]);
  stubState();
  stubTurns();
  stubChat();
  const { gate: gateA, release: releaseA } = makeGate();
  transport.answers.push({
    method: "POST",
    path: `board/${TASK_BLOCKED}/redispatch`,
    status: 200,
    body: { task: task({ status: "proposed", can_redispatch: false, redispatch_blocked_reason: "Task is not blocked" }) },
    gate: gateA,
  });
  // Task B's own relaunch answer (the one the screen waits for).
  const { gate: gateB, release: releaseB } = makeGate();
  transport.answers.push({
    method: "POST",
    path: `board/${TASK_OTHER}/redispatch`,
    status: 200,
    body: { task: other({ status: "proposed", can_redispatch: false, redispatch_blocked_reason: "Task is not blocked" }) },
    gate: gateB,
  });
  const notices: Notices = { notices: [], failures: [] };
  const host = mount({ notices });
  await openTask(host, TASK_BLOCKED, "Check the login form");
  relaunchTrigger(host)!.click();
  await waitFor(() => transport.calls.some((c) => c.method === "POST"), "the POST of task A");
  // Switch to task B and relaunch it (its own attempt replaces A's).
  await openTask(host, TASK_OTHER, "Second blocked task");
  relaunchTrigger(host)!.click();
  await waitFor(
    () => transport.calls.filter((c) => c.method === "POST").length === 2,
    "the POST of task B",
  );
  // Task A's reply lands late: it must not be applied nor notify.
  releaseA();
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.deepEqual(notices.notices, [], "a late answer of another task notifies nothing");
  assert.deepEqual(notices.failures, []);
  // Task B's own reply is the one that lands on screen.
  releaseB();
  await waitFor(() => notices.notices.includes(REDISPATCH_DONE_NOTICE), "the done notice once B's reply lands");
  assert.deepEqual(notices.notices, [REDISPATCH_DONE_NOTICE]);
  unmount(host);

  // (b) Another run: the workspace is remounted for run 2 before run 1's reply
  // lands. A reply of the old mount never touches the new run's screen.
  resetTransport();
  const RUN_TWO = "22222222-3333-4444-5555-666666666666";
  const RUN_TWO_ROW = { ...RUN, id: RUN_TWO };
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  const { gate: gateOld, release: releaseOld } = makeGate();
  transport.answers.push({
    method: "POST",
    path: `board/${TASK_BLOCKED}/redispatch`,
    status: 200,
    body: { task: task({ status: "proposed", can_redispatch: false, redispatch_blocked_reason: "Task is not blocked" }) },
    gate: gateOld,
  });
  const noticesOld: Notices = { notices: [], failures: [] };
  const hostOld = mount({ notices: noticesOld });
  await openTask(hostOld, TASK_BLOCKED, "Check the login form");
  relaunchTrigger(hostOld)!.click();
  await waitFor(() => transport.calls.some((c) => c.method === "POST"), "the POST of run 1");

  // Run 2 on screen: the server serves run 2's board (with a blocked task),
  // and its own reads are stubbed before it mounts.
  boardTasks = [task({ id: TASK_OTHER, run_id: RUN_TWO, title: "Run two blocked task" })];
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    get body(): unknown {
      return stateFor(RUN_TWO_ROW);
    },
    sticky: true,
  });
  const hostNew = mount({ notices: noticesOld, runId: RUN_TWO });
  resetWs();
  await openTask(hostNew, TASK_OTHER, "Run two blocked task");
  // Run 1's late reply lands now: nothing of run 2 changes and nothing notifies.
  unmount(hostOld);
  releaseOld();
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.deepEqual(noticesOld.notices, [], "a late reply of another run notifies nothing");
  assert.deepEqual(noticesOld.failures, []);
  assert.equal(
    (hostNew.querySelector("section[aria-label='Task'] [data-task-state]")?.getAttribute("data-task-state") ?? ""),
    "blocked",
    "run 2's task is still blocked",
  );
  assert.ok(relaunchTrigger(hostNew), "run 2's relaunch button is untouched");
  unmount(hostNew);
});

function resetWs(): void {
  wsHandlers = [];
}
