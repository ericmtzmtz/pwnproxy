/**
 * Screen behaviour of the light board in the Agents task panel (rules 2, 3
 * and 4 of the `board-preview-ui` brief), mounted for real:
 *
 * - the panel paints a cut preview at once, asks `GET /pwnagent/board/{id}`
 *   and replaces the text with the whole result when it lands; a complete
 *   task asks nothing;
 * - a failed read keeps the preview, says it is incomplete and offers Retry;
 *   a `404` says the task no longer exists;
 * - a live `pwnagent.board` notice (the whole row) marks the row complete and
 *   clears the truncation; a preview relay that changes nothing never asks
 *   again, and one with a changed result asks again;
 * - switching tasks quickly never paints a late answer of the previous one.
 *
 * The network is stubbed at `apiFetch`; `pwnagent.board` notices are pushed
 * the way `useWorkspaceRun` receives them (the registered WS handler). The
 * real `WorkspaceView` (and its `useTaskDetail` / `useWorkspaceRun`) runs.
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

// Pending work: whoever mounts the workspace and does not unmount leaves the
// scheduler's coalesce timer armed; the tests below always unmount, but the
// suite still ends with a `beforeExit` guard so a stray timer never hangs the
// runner (the assertions already ran).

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
  /** Path suffix (after `/api/v1/pwnagent/`) and method to match, e.g. "board" GET. */
  method: string;
  path: string;
  status: number;
  body: unknown;
  /** Set to hold the answer until the gate resolves; the call counts as delivered when handed back. */
  gate?: Promise<void>;
  delivered?: boolean;
  /** Repeatable answer: never consumed (a relay or a notice re-reads it). */
  sticky?: boolean;
}
interface Transport {
  calls: Array<{ method: string; path: string; query: string }>;
  answers: RoutedAnswer[];
  heldDelivered: number;
  /** Every request the component makes that is not stubbed is an error. */
  unexpected: string[];
}
const transport: Transport = { calls: [], answers: [], heldDelivered: 0, unexpected: [] };
(globalThis as Record<string, unknown>).__taskDetailPreviewTransport = transport;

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
              "  const t = globalThis.__taskDetailPreviewTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const rel = url.pathname.replace('/api/v1/pwnagent/', '');",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  t.calls.push({ method, path: rel, query: url.search });",
              "  const hit = t.answers.find((a) => a.method === method && (a.path === rel || a.path === bare || a.path === url.pathname));",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  if (hit.gate) await hit.gate;",
              "  if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "  if (hit.delivered) t.heldDelivered += 1;",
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
    if (specifier === "@/components/agents/NotificationLayer" || specifier === "preact/compat") {
      // `preact/compat` is only used for `memo` in ChatPanel; keep the real one.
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
const TASK_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const OTHER_TASK_ID = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";
const PREFIX = "x".repeat(300);

function task(over: Record<string, unknown> = {}) {
  return {
    id: TASK_ID,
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
    status: "done",
    priority: 50,
    parent_id: null,
    created_by: "human",
    created_at: "2026-12-31T00:00:00Z",
    updated_at: "2026-12-31T00:01:00Z",
    closed_at: "2026-12-31T00:02:00Z",
    summary: PREFIX,
    summary_truncated: true,
    agent_state: null,
    ...over,
  };
}

function whole(over: Record<string, unknown> = {}) {
  const base = task(over);
  return {
    ...base,
    summary: `${PREFIX} and the whole rest of the result.`,
    summary_truncated: false,
  };
}

const RUN: Record<string, unknown> = {
  id: UUID,
  origin: "pwnagent",
  status: "running",
  started_at: "2026-12-31T00:00:00Z",
  ended_at: null,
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

/**
 * The 30 s relay is a `window.setInterval` in `useWorkspaceRun`: the test
 * captures that callback so a relay can be fired without waiting 30 s.
 */
interface RelayTimer {
  fn: () => void;
  id: unknown;
}
let relayCallbacks: RelayTimer[] = [];
{
  const realSetInterval = win.setInterval.bind(win);
  const realClearInterval = win.clearInterval.bind(win);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (win as any).setInterval = (fn: (...a: unknown[]) => void, ms: number, ...rest: unknown[]) => {
    const id = (realSetInterval as (...a: unknown[]) => unknown)(fn, ms, ...rest);
    relayCallbacks.push({ fn: fn as () => void, id });
    return id;
  };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (win as any).clearInterval = (id: unknown) => {
    relayCallbacks = relayCallbacks.filter((c) => c.id !== id);
    return (realClearInterval as (...a: unknown[]) => void)(id);
  };
}
function relayTick(): void {
  for (const timer of [...relayCallbacks]) timer.fn();
}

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

function stubBoard(tasks: unknown[]): void {
  transport.answers.push({ method: "GET", path: "board", status: 200, body: { data: tasks } });
}
function stubState(): void {
  transport.answers.push({ method: "GET", path: "state", status: 200, body: STATE });
}
function stubTurns(): void {
  transport.answers.push({ method: "GET", path: "turns", status: 200, body: { data: [] } });
}
function stubChat(): void {
  transport.answers.push({ method: "GET", path: "chat", status: 200, body: { data: [] } });
}
function stubAux(): void {
  // Auxiliary reads the workspace makes beside the board: not part of the
  // preview/detail contract. `sticky` answers are never consumed (the relay
  // and every notice re-read them), and they are answered empty so they never
  // count as unexpected.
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
  transport.heldDelivered = 0;
  transport.unexpected = [];
  wsHandlers = [];
  // The previous test unmounted its component; its relay timer must be gone
  // (and is cleared through the same `clearInterval` the hook calls).
  for (const timer of [...relayCallbacks]) win.clearInterval(timer.id);
  relayCallbacks = [];
}

async function waitFor(
  host: HTMLElement,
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
  void host;
}

async function waitForText(host: HTMLElement, fragment: string, timeoutMs = 5000): Promise<void> {
  await waitFor(
    host,
    () => (host.textContent ?? "").includes(fragment),
    `the rendered text to include ${JSON.stringify(fragment)} (got ${JSON.stringify((host.textContent ?? "").slice(0, 400))})`,
    timeoutMs,
  );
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

/** The Result box: its text and its state. */
function resultText(host: HTMLElement): string | null {
  const p = host.querySelector("section[aria-label='Result'] p");
  return p === null ? null : (p.textContent ?? "");
}
function resultStatus(host: HTMLElement): string | null {
  const s = host.querySelector("[data-result-status]");
  return s === null ? null : s.getAttribute("data-result-status");
}

/** Wait until the board read settled and its cards are painted. */
async function waitForBoard(host: HTMLElement, ...parts: string[]): Promise<void> {
  for (const part of parts) await waitForText(host, part);
}

/* ------------------------------------------------------------------------- */
/* 1. Every board load asks `summary=preview`                                */
/* ------------------------------------------------------------------------- */

test("the initial board read asks summary=preview", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  const host = mount();
  await waitForBoard(host, "Check the login form");
  const boardCall = transport.calls.find((c) => c.method === "GET" && c.path === "board");
  assert.ok(boardCall, "a GET board request was made");
  const query = new URLSearchParams(boardCall.query);
  assert.deepEqual([...query.keys()].sort(), ["run_id", "summary"]);
  assert.equal(query.get("summary"), "preview");
  assert.equal(query.get("run_id"), UUID);
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 2. Opening a cut task: preview at once, detail replaces it                */
/* ------------------------------------------------------------------------- */

test("opening a cut task paints the preview at once and replaces it with the whole result", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  let releaseDetail: (() => void) | null = null;
  const gate = new Promise<void>((resolve) => {
    releaseDetail = resolve;
  });
  const detail: RoutedAnswer = {
    method: "GET",
    path: `board/${TASK_ID}`,
    status: 200,
    body: { data: whole() },
    gate,
    delivered: true,
  };
  transport.answers.push(detail);
  const host = mount();
  await waitForBoard(host, "Check the login form");

  // The card shows the cut text with an ellipsis (never as if complete).
  const card = taskButton(host, TASK_ID, "Check the login form");
  assert.ok(card, "the finished card is painted");
  const cardText = card.textContent ?? "";
  assert.equal(cardText.includes(`${PREFIX}…`), true);
  assert.equal(card.querySelector("[data-summary-preview]")?.getAttribute("data-summary-preview"), "true");

  // Open the task: the panel paints the preview immediately and asks the detail.
  card.click();
  await waitFor(host, () => host.querySelector("section[aria-label='Result']") !== null, "the Result section");
  // The cut text is on screen at once — and it ENDS IN «…»: it never reads
  // as the whole result while the detail is on its way.
  assert.equal(resultText(host), `${PREFIX}…`);
  await waitFor(host, () => resultStatus(host) === "loading", "the loading state");
  assert.equal(resultText(host), `${PREFIX}…`);
  assert.equal(transport.calls.some((c) => c.path === `board/${TASK_ID}`), true, "the detail was requested");

  // Release the whole task: the text is replaced, the state settles.
  releaseDetail?.();
  await waitFor(host, () => resultText(host) === `${PREFIX} and the whole rest of the result.`, "the whole result text");
  assert.equal(resultStatus(host), null);
  assert.equal(host.querySelector("[data-result-incomplete]"), null);
  assert.deepEqual(transport.unexpected, [], "no request outside the stubbed contract");
  unmount(host);
});

test("a complete task (not truncated) asks for no detail at all", async () => {
  resetTransport();
  stubBoard([whole()]);
  stubState();
  stubTurns();
  stubChat();
  const host = mount();
  await waitForBoard(host, "Check the login form");
  const card = taskButton(host, TASK_ID, "Check the login form");
  assert.ok(card, "the finished card is painted");
  card.click();
  await waitFor(host, () => host.querySelector("section[aria-label='Result'] p") !== null, "the Result box");
  assert.equal(resultText(host), `${PREFIX} and the whole rest of the result.`);
  assert.equal(resultStatus(host), null);
  // Give the hook a beat: no detail call may appear.
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(
    transport.calls.filter((c) => c.path.startsWith("board/")).length,
    0,
    `no GET /board/{id} for a complete task (calls: ${JSON.stringify(transport.calls.map((c) => c.path))})`,
  );
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 2b. Failure and 404                                                       */
/* ------------------------------------------------------------------------- */

test("a failed detail read keeps the preview, says it is incomplete and Retry asks again", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({ method: "GET", path: `board/${TASK_ID}`, status: 500, body: {} });
  const host = mount();
  await waitForBoard(host, "Check the login form");
  taskButton(host, TASK_ID, "Check the login form")?.click();
  await waitFor(
    host,
    () => host.querySelector("[data-result-incomplete='failed']") !== null,
    "the incomplete notice",
  );
  // The preview text is still on screen, marked incomplete — and still ends
  // in «…» (never a cut text shown as if complete).
  assert.equal(resultText(host), `${PREFIX}…`);
  assert.equal(resultStatus(host), "incomplete");
  const alert = host.querySelector("[data-result-incomplete='failed']");
  assert.equal((alert?.textContent ?? "").includes("could not be loaded in full"), true);
  const retry = Array.from(alert?.querySelectorAll("button") ?? []).find(
    (b) => (b.textContent ?? "") === "Retry",
  );
  assert.ok(retry, "Retry is offered");

  // Retry asks again; this time the read lands.
  transport.answers.push({ method: "GET", path: `board/${TASK_ID}`, status: 200, body: { data: whole() } });
  retry.click();
  await waitFor(host, () => resultText(host) === `${PREFIX} and the whole rest of the result.`, "the whole result after Retry");
  assert.equal(resultStatus(host), null);
  assert.equal(
    transport.calls.filter((c) => c.path === `board/${TASK_ID}`).length,
    2,
    "exactly two detail requests: the first failure and the hand Retry",
  );
  unmount(host);
});

test("a 404 detail says the task no longer exists and offers no Retry", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({
    method: "GET",
    path: `board/${TASK_ID}`,
    status: 404,
    body: { detail: "Task not found" },
  });
  const host = mount();
  await waitForBoard(host, "Check the login form");
  taskButton(host, TASK_ID, "Check the login form")?.click();
  await waitFor(
    host,
    () => host.querySelector("[data-result-incomplete='gone']") !== null,
    "the gone notice",
  );
  const alert = host.querySelector("[data-result-incomplete='gone']");
  assert.equal((alert?.textContent ?? "").includes("This task no longer exists."), true);
  assert.equal(
    (alert?.querySelectorAll("button") ?? []).length,
    0,
    "no Retry for a task that does not exist",
  );
  assert.equal(resultText(host), `${PREFIX}…`);
  assert.equal(resultStatus(host), "incomplete");
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 3. A live notice completes the row; a relay never downgrades              */
/* ------------------------------------------------------------------------- */

test("a live board notice clears the truncation and the panel shows the whole text without asking", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  let releaseDetail: (() => void) | null = null;
  const gate = new Promise<void>((resolve) => {
    releaseDetail = resolve;
  });
  transport.answers.push({
    method: "GET",
    path: `board/${TASK_ID}`,
    status: 200,
    body: { data: whole() },
    gate,
    delivered: true,
  });
  const host = mount();
  await waitForBoard(host, "Check the login form");
  taskButton(host, TASK_ID, "Check the login form")?.click();
  await waitFor(host, () => resultStatus(host) === "loading", "the loading state");
  // The live notice is the WHOLE row (no summary_truncated field at all).
  const live = whole({ updated_at: "2026-12-31T00:05:00Z" });
  const { summary_truncated: _drop, ...liveRow } = live;
  void _drop;
  pushNotice("pwnagent.board", { ...liveRow, summary: `${PREFIX} LIVE AND WHOLE.` });
  await waitFor(host, () => resultText(host) === `${PREFIX} LIVE AND WHOLE.`, "the live whole text");
  assert.equal(resultStatus(host), null);
  // The held detail answer lands late. The live notice is the whole row and
  // the board never goes back to the cut text: the panel keeps the live whole
  // text (settleTaskOverPreview keeps the newer whole row over the older read).
  releaseDetail?.();
  await new Promise((resolve) => setTimeout(resolve, 40));
  assert.equal(resultText(host), `${PREFIX} LIVE AND WHOLE.`);
  assert.equal(resultStatus(host), null);
  unmount(host);
});

test("a relay with an unchanged preview does not ask again and leaves the whole text on screen", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({ method: "GET", path: `board/${TASK_ID}`, status: 200, body: { data: whole() } });
  const host = mount();
  await waitForBoard(host, "Check the login form");
  taskButton(host, TASK_ID, "Check the login form")?.click();
  await waitFor(host, () => resultText(host) === `${PREFIX} and the whole rest of the result.`, "the whole result");
  assert.equal(
    transport.calls.filter((c) => c.path === `board/${TASK_ID}`).length,
    1,
    "exactly one detail read after opening the cut task",
  );

  // The 30 s relay (FULL_WANT): the board read comes back with the SAME
  // preview for the same result (same update stamp, same cut prefix). The
  // panel must keep the whole text and must NOT ask the detail again.
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  relayTick();
  // The board read is a coalesced (full) want; wait until it was answered —
  // the relay settles, the text stays whole.
  await waitFor(
    host,
    () => transport.calls.filter((c) => c.path === "board").length >= 2,
    "the relay board read",
  );
  await new Promise((resolve) => setTimeout(resolve, 60));
  assert.equal(resultText(host), `${PREFIX} and the whole rest of the result.`);
  assert.equal(resultStatus(host), null, "a relay never pulls the panel back to «Preview»");
  assert.equal(
    transport.calls.filter((c) => c.path === `board/${TASK_ID}`).length,
    1,
    "no repeated detail request for an unchanged result",
  );
  assert.deepEqual(transport.unexpected, [], "no request outside the stubbed contract");
  unmount(host);
});

test("a relay with an unchanged result still picks up a new report_id without asking the detail again", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({ method: "GET", path: `board/${TASK_ID}`, status: 200, body: { data: whole() } });
  const host = mount();
  await waitForBoard(host, "Check the login form");
  taskButton(host, TASK_ID, "Check the login form")?.click();
  await waitFor(host, () => resultText(host) === `${PREFIX} and the whole rest of the result.`, "the whole result");
  assert.equal(host.querySelector("section[aria-label='Report']"), null, "no report yet");
  assert.equal(transport.calls.filter((c) => c.path === `board/${TASK_ID}`).length, 1);

  // The relay preview has the SAME update stamp and cut text (the result did
  // not change) but a NEW `report_id`, which the server derives from another
  // table: the row we keep must carry the arriving row's fields, not the old
  // row's. No new detail read is needed: the whole text is still on the board
  // row (settled from the previous one).
  stubBoard([task({ report_id: 7 })]);
  stubState();
  stubTurns();
  stubChat();
  relayTick();
  await waitFor(
    host,
    () => host.querySelector("section[aria-label='Report']") !== null,
    "the Report link from the relay row",
  );
  const link = host.querySelector("section[aria-label='Report'] a");
  assert.equal(link?.getAttribute("href"), "/reports?report=7");
  assert.equal(resultText(host), `${PREFIX} and the whole rest of the result.`);
  assert.equal(resultStatus(host), null);
  assert.equal(
    transport.calls.filter((c) => c.path === `board/${TASK_ID}`).length,
    1,
    "the unchanged result asks no second detail read",
  );
  assert.deepEqual(transport.unexpected, [], "no request outside the stubbed contract");
  unmount(host);
});

test("a relay whose preview shows a changed result asks the detail again", async () => {
  resetTransport();
  stubBoard([task()]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({ method: "GET", path: `board/${TASK_ID}`, status: 200, body: { data: whole() } });
  const host = mount();
  await waitForBoard(host, "Check the login form");
  taskButton(host, TASK_ID, "Check the login form")?.click();
  await waitFor(host, () => resultText(host) === `${PREFIX} and the whole rest of the result.`, "the whole result");
  assert.equal(transport.calls.filter((c) => c.path === `board/${TASK_ID}`).length, 1);

  // The relay carries a NEW result for the same task: a new update stamp and
  // a cut preview that differs from what was shown.
  const NEW_PREFIX = "z".repeat(300);
  stubBoard([
    task({
      updated_at: "2026-12-31T00:09:00Z",
      summary: NEW_PREFIX,
      summary_truncated: true,
    }),
  ]);
  stubState();
  stubTurns();
  stubChat();
  transport.answers.push({
    method: "GET",
    path: `board/${TASK_ID}`,
    status: 200,
    body: { data: { ...whole({ updated_at: "2026-12-31T00:09:00Z" }), summary: `${NEW_PREFIX} NEW WHOLE.` } },
  });
  relayTick();
  await waitFor(
    host,
    () => resultText(host) === `${NEW_PREFIX} NEW WHOLE.`,
    "the new whole result after the changed preview",
  );
  assert.equal(resultStatus(host), null);
  assert.equal(
    transport.calls.filter((c) => c.path === `board/${TASK_ID}`).length,
    2,
    "the changed result asked the detail a second time",
  );
  assert.deepEqual(transport.unexpected, [], "no request outside the stubbed contract");
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 4. Races: a late answer never paints in another task                      */
/* ------------------------------------------------------------------------- */

test("switching to another task drops the previous task's late detail answer", async () => {
  resetTransport();
  stubBoard([
    task(),
    task({ id: OTHER_TASK_ID, title: "Second task", summary: `${"y".repeat(300)}`, updated_at: "2026-12-31T00:01:00Z" }),
  ]);
  stubState();
  stubTurns();
  stubChat();
  let releaseFirst: (() => void) | null = null;
  const firstGate = new Promise<void>((resolve) => {
    releaseFirst = resolve;
  });
  transport.answers.push({
    method: "GET",
    path: `board/${TASK_ID}`,
    status: 200,
    body: { data: { ...whole(), summary: `${"x".repeat(300)} FIRST WHOLE LATE.` } },
    gate: firstGate,
    delivered: true,
  });
  transport.answers.push({
    method: "GET",
    path: `board/${OTHER_TASK_ID}`,
    status: 200,
    body: {
      data: {
        ...whole({ id: OTHER_TASK_ID, title: "Second task", updated_at: "2026-12-31T00:01:00Z" }),
        summary: `${"y".repeat(300)} SECOND WHOLE.`,
      },
    },
  });
  const host = mount();
  await waitForBoard(host, "Check the login form", "Second task");

  taskButton(host, TASK_ID, "Check the login form")?.click();
  await waitFor(host, () => resultStatus(host) === "loading", "the first detail loading");
  taskButton(host, OTHER_TASK_ID, "Second task")?.click();
  await waitFor(
    host,
    () => resultText(host) === `${"y".repeat(300)} SECOND WHOLE.`,
    "the second task's whole result",
  );
  // Release the first task's answer late: it must never paint here.
  releaseFirst?.();
  await new Promise((resolve) => setTimeout(resolve, 40));
  assert.equal(resultText(host), `${"y".repeat(300)} SECOND WHOLE.`);
  assert.equal((host.textContent ?? "").includes("FIRST WHOLE LATE"), false);
  unmount(host);
});
