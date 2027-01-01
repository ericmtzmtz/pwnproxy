/**
 * The discard dialog of the task detail panel (`RightPanel.tsx` + the real
 * `DiscardTaskDialog`), mounted for real, with the whole `WorkspaceView`.
 *
 * Measured defect: the panel is mounted with NO `key` and its open state was
 * a bare boolean. Discarding a task with success unmounts the dialog (its
 * task stops being discardable) before `onClose` runs, so the boolean stayed
 * true: opening the NEXT task showed its discard dialog on its own.
 *
 * Covered here:
 * - discarding task A with success and then opening task B leaves the dialog
 *   closed (the defect);
 * - the same when A ends by another path while the dialog is open;
 * - the keyboard focus, dropped to `body` when the dialog was removed, lands
 *   on a control still on screen (the panel's header button when the discard
 *   button is gone with the task);
 * - after that, the dialog opened on task B belongs to B, names B and closes
 *   on Cancel.
 *
 * Invented data only; the network is stubbed at `apiFetch` (same shape as
 * `taskDetailPreview.test.ts`). No fixed waits: every step waits on an
 * observable change.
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
  /** Path after `/api/v1/pwnagent/`, or after `/api/v1/` for the shared reads. */
  path: string;
  status: number;
  body: unknown;
  sticky?: boolean;
}
interface Transport {
  calls: Array<{ method: string; path: string; query: string; body: string }>;
  answers: RoutedAnswer[];
  unexpected: string[];
  /**
   * The board the server holds: a `PATCH /board/{id}` updates the row of that
   * id here, and every later `GET board` answers with these rows (the
   * workspace re-reads the board after a discard, exactly like the real
   * server would answer with the row it just saved).
   */
  board: Array<Record<string, unknown>>;
}
const transport: Transport = { calls: [], answers: [], unexpected: [], board: [] };
(globalThis as Record<string, unknown>).__discardDialogTransport = transport;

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
              "  const t = globalThis.__discardDialogTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const rel = url.pathname.replace('/api/v1/pwnagent/', '');",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  const bodyText = String((init && init.body) || '');",
              "  t.calls.push({ method, path: rel, query: url.search, body: bodyText });",
              "  if (method === 'PATCH' && rel.startsWith('board/')) {",
              "    const id = decodeURIComponent(rel.slice('board/'.length));",
              "    const hit = t.answers.find((a) => a.method === method && a.path === rel);",
              "    if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "    if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "    const updated = typeof hit.body === 'object' && hit.body !== null ? hit.body : {};",
              "    t.board = t.board.map((row) => (row.id === id ? { ...row, ...updated } : row));",
              "    return new Response(JSON.stringify(hit.body), {",
              "      status: hit.status,",
              "      headers: { 'Content-Type': 'application/json' },",
              "    });",
              "  }",
              "  const hit = t.answers.find((a) => a.method === method && (a.path === rel || a.path === bare || a.path === url.pathname));",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "  const body = hit.path === 'board' && hit.method === 'GET' ? { data: t.board } : hit.body;",
              "  return new Response(JSON.stringify(body), {",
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
// `useModalDialog` reads `document.activeElement instanceof HTMLElement` (a
// bare global in the browser), and the DOM classes come from this window.
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;
(globalThis as Record<string, unknown>).Node = win.Node;

// `node --test` waits for the event loop to drain; a mounted component (and
// happy-dom) leave timers behind, so the suite says when it is done and lets
// the runner exit. The tests themselves are what report pass/fail.
process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

const preact = await import("preact");
const { WorkspaceView } = await import(
  pathToFileURL(ROOT + "/src/components/agents/WorkspaceView.tsx").href
);
/* ------------------------------------------------------------------------- */
/* Fixtures and helpers                                                      */
/* ------------------------------------------------------------------------- */

const UUID = "11111111-2222-3333-4444-555555555555";
const TASK_A = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const TASK_B = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";

function task(over: Record<string, unknown> = {}) {
  return {
    id: TASK_A,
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
    status: "proposed",
    priority: 50,
    parent_id: null,
    created_by: "human",
    created_at: "2026-12-31T00:00:00Z",
    updated_at: "2026-12-31T00:01:00Z",
    closed_at: null,
    summary: "A short result.",
    summary_truncated: false,
    agent_state: null,
    ...over,
  };
}

function taskB(over: Record<string, unknown> = {}) {
  return task({
    id: TASK_B,
    title: "Second task to look at",
    created_at: "2026-12-31T00:02:00Z",
    updated_at: "2026-12-31T00:03:00Z",
    ...over,
  });
}

// A FINISHED run: the workspace's 30 s relay only arms while a run is live
// (`useWorkspaceRun`), and every read here must find a stubbed answer.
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

const STATE = {
  run: RUN,
  counts: {},
  pending_approvals: [],
  last_message_id: null,
  participants: [],
};

type WsHandler = (msg: { type: string; session_id?: string; data: unknown }) => void;
let wsHandlers: WsHandler[] = [];

function registerWsHandler(handler: WsHandler): () => void {
  wsHandlers.push(handler);
  return () => {
    wsHandlers = wsHandlers.filter((h) => h !== handler);
  };
}

function pushNotice(type: string, data: unknown): void {
  for (const handler of [...wsHandlers]) handler({ type, session_id: "sess-a", data });
}

/** Hold the board the server has and answer every `GET board` with it. */
function stubBoard(tasks: Array<Record<string, unknown>>): void {
  transport.board = tasks;
  transport.answers.push({ method: "GET", path: "board", status: 200, body: { data: tasks }, sticky: true });
}
function stubState(): void {
  transport.answers.push({ method: "GET", path: "state", status: 200, body: STATE });
}
function stubTurns(): void {
  transport.answers.push({ method: "GET", path: "turns", status: 200, body: { data: [] }, sticky: true });
}
function stubChat(): void {
  transport.answers.push({ method: "GET", path: "chat", status: 200, body: { data: [] }, sticky: true });
}
function stubAux(): void {
  transport.answers.push({
    method: "GET",
    path: `hunt/runs/${UUID}/approvals`,
    status: 200,
    body: { approvals: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: `hunt/runs/${UUID}/candidates`,
    status: 200,
    body: { candidates: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: `hunt/runs/${UUID}/budget`,
    status: 200,
    body: { run_id: UUID, budget: null, hosts: [], total_spent: 0 },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "agents",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
}

function resetTransport(): void {
  transport.calls = [];
  transport.answers = [];
  transport.unexpected = [];
  transport.board = [];
  wsHandlers = [];
}

async function waitFor(
  predicate: () => boolean,
  what: string,
  timeoutMs = 5000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error(`waitFor timed out after ${timeoutMs} ms waiting for: ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function mount(): HTMLElement {
  stubAux();
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  const props = {
    sessionName: "sess-a",
    runId: UUID,
    run: RUN,
    registerWsHandler,
    connected: true,
    onRunsChanged: () => {},
    notify: () => {},
    fail: () => {},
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

/**
 * The discard dialog of the task panel when it is OPEN on screen.
 *
 * The element exists whenever the task can be discarded (`open` false while
 * nobody asked; `data-discard-open` mirrors the `open` prop the panel gave
 * it). A dialog counts as open when the prop says so OR the browser's own
 * `showModal()` flag (`dialog.open`, set by the effect of `useModalDialog`
 * after the paint) says so: a stale `open={true}` handed to a freshly
 * mounted dialog (the defect) is an opened dialog even before that effect
 * runs, and an effect that has not run yet must never make one look closed.
 */
function discardDialog(host: HTMLElement): HTMLDialogElement | null {
  const dialog = host.querySelector("dialog[aria-labelledby='agents-discard-title']") as HTMLDialogElement | null;
  if (dialog === null) return null;
  const propOpen = dialog.getAttribute("data-discard-open") === "true";
  return dialog.open || propOpen ? dialog : null;
}

/** The «Discard task…» button of the task panel, if it is on screen. */
function discardTrigger(host: HTMLElement): HTMLButtonElement | null {
  const found = Array.from(host.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === "Discard task…",
  ) as HTMLButtonElement | undefined;
  return found ?? null;
}

/** Open the panel of a task and wait until its detail section is painted. */
async function openTask(host: HTMLElement, id: string, part: string): Promise<void> {
  await waitFor(() => taskButton(host, id, part) !== undefined, `the card of ${part}`);
  taskButton(host, id, part)!.click();
  await waitFor(
    () => host.querySelector("section[aria-label='Task'] p") !== null,
    `the detail panel of ${part}`,
  );
}

/** Open the dialog from the panel's button and wait until it is on screen. */
async function openDialog(host: HTMLElement): Promise<HTMLDialogElement> {
  await waitFor(() => discardTrigger(host) !== null, "the «Discard task…» button");
  discardTrigger(host)!.click();
  await waitFor(() => discardDialog(host) !== null, "the discard dialog open on screen");
  const dialog = discardDialog(host)!;
  await waitFor(() => (dialog.textContent ?? "").includes("Discard this task?"), "the dialog contents");
  return dialog;
}

/**
 * Submit the dialog's form the way the browser does when its `type="submit"`
 * button is pressed: `requestSubmit()`. A bare `submit` event would not run
 * Preact's `onSubmit` here (that handler is a real listener on the form, and
 * this environment only runs it for a submitted form).
 */
function submitDialog(dialog: HTMLDialogElement): void {
  const form = dialog.querySelector("form") as HTMLFormElement | null;
  assert.ok(form, "the dialog has a form");
  if (typeof form!.requestSubmit === "function") form!.requestSubmit();
  else form!.dispatchEvent(new win.Event("submit", { bubbles: true, cancelable: true }));
}

/* ------------------------------------------------------------------------- */
/* 1. Discarding task A leaves no dialog open for task B                     */
/* ------------------------------------------------------------------------- */
test("discarding task A with success and then opening task B leaves the discard dialog closed", async () => {
  resetTransport();
  stubBoard([task(), taskB()]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({
    method: "PATCH",
    path: `board/${TASK_A}`,
    status: 200,
    body: task({ status: "discarded", closed_at: "2026-12-31T00:05:00Z" }),
  });
  const host = mount();
  await waitFor(
    () => taskButton(host, TASK_A, "Check the login form") !== undefined && taskButton(host, TASK_B, "Second task to look at") !== undefined,
    "both cards painted",
  );
  // Open A, open its discard dialog and discard it with success.
  await openTask(host, TASK_A, "Check the login form");
  const dialog = await openDialog(host);
  submitDialog(dialog);
  // The PATCH was sent and its answer applied: A is discarded, no dialog left.
  await waitFor(
    () => transport.calls.some((c) => c.method === "PATCH" && c.path === `board/${TASK_A}`),
    "the discard PATCH of task A",
  );
  await waitFor(() => discardDialog(host) === null, "the discard dialog is closed once A is discarded");
  assert.equal(discardTrigger(host), null, "a discarded task offers no discard button");
  // Open task B: its discard dialog must NOT appear on its own.
  await openTask(host, TASK_B, "Second task to look at");
  await waitFor(() => discardTrigger(host) !== null, "the «Discard task…» button of task B");
  assert.equal(
    discardDialog(host),
    null,
    "opening another task must not show its discard dialog on its own",
  );
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 2. The task ending another way while the dialog is open                   */
/* ------------------------------------------------------------------------- */

test("a task that ends by another path while its dialog is open leaves the next task with no dialog", async () => {
  resetTransport();
  stubBoard([task(), taskB()]);
  stubState();
  stubTurns();
  stubChat();
  const host = mount();
  await waitFor(
    () => taskButton(host, TASK_A, "Check the login form") !== undefined && taskButton(host, TASK_B, "Second task to look at") !== undefined,
    "both cards painted",
  );
  await openTask(host, TASK_A, "Check the login form");
  await openDialog(host);

  // A live board notice ends A (done) while the dialog is open: the dialog
  // is unmounted with it.
  pushNotice("pwnagent.board", task({ status: "done", closed_at: "2026-12-31T00:06:00Z" }));
  await waitFor(() => discardDialog(host) === null, "the discard dialog is closed once the task is done");
  await waitFor(() => discardTrigger(host) === null, "a done task offers no discard button after the notice");

  await openTask(host, TASK_B, "Second task to look at");
  await waitFor(() => discardTrigger(host) !== null, "the «Discard task…» button of task B");
  assert.equal(discardDialog(host), null, "no discard dialog open on the next task after a task ended by notice");
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 3. The focus dropped by the unmounted dialog lands on a live control      */
/* ------------------------------------------------------------------------- */

test("when the dialog is unmounted by a successful discard, the focus lands on a control still on screen", async () => {
  resetTransport();
  stubBoard([task(), taskB()]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({
    method: "PATCH",
    path: `board/${TASK_A}`,
    status: 200,
    body: task({ status: "discarded", closed_at: "2026-12-31T00:05:00Z" }),
  });
  const host = mount();
  await waitFor(
    () => taskButton(host, TASK_A, "Check the login form") !== undefined && taskButton(host, TASK_B, "Second task to look at") !== undefined,
    "both cards painted",
  );
  await openTask(host, TASK_A, "Check the login form");
  const dialog = await openDialog(host);
  const reason = dialog.querySelector("textarea") as HTMLTextAreaElement | null;
  assert.ok(reason, "the reason box of the dialog");
  reason!.focus();
  submitDialog(dialog);
  // A is discarded and the dialog unmounts while the focus was inside it:
  // the browser drops that focus to `body` with no restore target left.
  await waitFor(() => discardDialog(host) === null, "the discard dialog is closed once A is discarded");
  await waitFor(
    () => win.document.activeElement !== null && win.document.activeElement !== win.document.body,
    "the lost focus moved to a control still on screen",
  );
  const active = win.document.activeElement as HTMLElement | null;
  assert.equal(
    active?.textContent?.trim() ?? "",
    "← Back to chat",
    "the lost focus goes to the panel header's button when the discard button is gone",
  );
  unmount(host);
});

test("a discard dialog opened on task B after A was discarded belongs to B and can be dismissed", async () => {
  resetTransport();
  stubBoard([task(), taskB()]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({
    method: "PATCH",
    path: `board/${TASK_A}`,
    status: 200,
    body: task({ status: "discarded", closed_at: "2026-12-31T00:05:00Z" }),
  });
  const host = mount();
  await waitFor(
    () => taskButton(host, TASK_A, "Check the login form") !== undefined && taskButton(host, TASK_B, "Second task to look at") !== undefined,
    "both cards painted",
  );
  await openTask(host, TASK_A, "Check the login form");
  const dialog = await openDialog(host);
  submitDialog(dialog);
  await waitFor(() => discardDialog(host) === null, "the discard dialog is closed once A is discarded");

  // Move to B and ask for its dialog: it opens, names B and closes on Cancel.
  await openTask(host, TASK_B, "Second task to look at");
  await waitFor(() => discardTrigger(host) !== null, "the «Discard task…» button of task B");
  discardTrigger(host)!.click();
  await waitFor(() => discardDialog(host) !== null, "the dialog opens for task B when asked");
  const forB = discardDialog(host)!;
  assert.equal(forB.querySelector("p")?.textContent, "Second task to look at");
  const cancel = Array.from(forB.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === "Cancel",
  ) as HTMLButtonElement;
  assert.ok(cancel, "the dialog offers Cancel");
  cancel.click();
  await waitFor(() => discardDialog(host) === null, "Cancel closes the dialog of task B");
  unmount(host);
});

