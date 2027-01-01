/**
 * Screen behaviour of the task detail panel (`RightPanel.tsx` `TaskDetail`),
 * mounted for real with the whole `WorkspaceView` (same harness as
 * `taskDiscardDialog.test.ts`):
 *
 * - a finished task (`done`, `discarded`) is terminal on the server
 *   (`contracts.py`: `_LEGAL_TASK_TRANSITIONS[DONE] = _LEGAL_TASK_TRANSITIONS[
 *   DISCARDED] = set()`), so the «State» section (the «Move to» select and the
 *   «Discard task…» button) is not offered at all — never an empty select
 *   with no option matching the status;
 * - an OPEN task still gets it: the select with its five options and the
 *   discard button (the negative case);
 * - a discarded task whose outcome was `blocked` reads neutral (it is closed
 *   and no longer asks for attention); a blocked outcome on an open task
 *   keeps the warning colour (the negative case).
 *
 * Invented data only; the network is stubbed at `apiFetch`. No fixed waits:
 * every step waits on an observable change.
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
  calls: Array<{ method: string; path: string; query: string }>;
  answers: RoutedAnswer[];
  unexpected: string[];
  board: Array<Record<string, unknown>>;
}
const transport: Transport = { calls: [], answers: [], unexpected: [], board: [] };
(globalThis as Record<string, unknown>).__taskPanelStateTransport = transport;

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
              "  const t = globalThis.__taskPanelStateTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const rel = url.pathname.replace('/api/v1/pwnagent/', '');",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  t.calls.push({ method, path: rel, query: url.search });",
              "  if (method === 'PATCH' && rel.startsWith('board/')) {",
              "    const hit = t.answers.find((a) => a.method === method && a.path === rel);",
              "    if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "    if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "    return new Response(JSON.stringify(hit.body), { status: hit.status, headers: { 'Content-Type': 'application/json' } });",
              "  }",
              "  const hit = t.answers.find((a) => a.method === method && (a.path === rel || a.path === bare || a.path === url.pathname));",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "  const body = hit.path === 'board' && hit.method === 'GET' ? { data: t.board } : hit.body;",
              "  return new Response(JSON.stringify(body), { status: hit.status, headers: { 'Content-Type': 'application/json' } });",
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

type WsHandler = (msg: { type: string; session_id?: string; data: unknown }) => void;
let wsHandlers: WsHandler[] = [];

function registerWsHandler(handler: WsHandler): () => void {
  wsHandlers.push(handler);
  return () => {
    wsHandlers = wsHandlers.filter((h) => h !== handler);
  };
}

function stubBoard(tasks: Array<Record<string, unknown>>): void {
  transport.board = tasks;
  transport.answers.push({ method: "GET", path: "board", status: 200, body: { data: tasks }, sticky: true });
}
function stubState(): void {
  transport.answers.push({ method: "GET", path: "state", status: 200, body: STATE, sticky: true });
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

async function waitFor(predicate: () => boolean, what: string, timeoutMs = 5000): Promise<void> {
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

async function openTask(host: HTMLElement, id: string, part: string): Promise<void> {
  await waitFor(() => taskButton(host, id, part) !== undefined, `the card of ${part}`);
  taskButton(host, id, part)!.click();
  await waitFor(
    () => host.querySelector("section[aria-label='Task'] p") !== null,
    `the detail panel of ${part}`,
  );
}

/** The «State» section of the detail panel (the move select and discard button). */
function stateSection(host: HTMLElement): HTMLElement | null {
  return host.querySelector("section[aria-label='Move task']");
}

/** The outcome paragraph of the detail panel. */
function outcome(host: HTMLElement): HTMLElement | null {
  return host.querySelector("section[aria-label='Outcome'] [data-task-result]");
}

/* ------------------------------------------------------------------------- */
/* 1. A finished task is terminal: no «State» section at all                 */
/* ------------------------------------------------------------------------- */

test("a discarded task shows no «State» section and no move select", async () => {
  resetTransport();
  stubBoard([task({ status: "discarded", closed_at: "2026-12-31T00:05:00Z" })]);
  stubState();
  stubTurns();
  stubChat();
  const host = mount();
  await openTask(host, TASK_A, "Check the login form");
  assert.equal(stateSection(host), null, "no State section for a discarded task");
  assert.equal(
    host.querySelector("select[aria-label^='Move task']"),
    null,
    "no empty «Move to» select for a discarded task",
  );
  assert.equal(
    Array.from(host.querySelectorAll("button")).some((b) => (b.textContent ?? "").trim() === "Discard task…"),
    false,
    "no discard button for a discarded task",
  );
  unmount(host);
});

test("a done task also shows no «State» section", async () => {
  resetTransport();
  stubBoard([task({ status: "done", closed_at: "2026-12-31T00:05:00Z" })]);
  stubState();
  stubTurns();
  stubChat();
  const host = mount();
  await openTask(host, TASK_A, "Check the login form");
  assert.equal(stateSection(host), null, "no State section for a done task");
  assert.equal(host.querySelector("select[aria-label^='Move task']"), null);
  unmount(host);
});

test("an open task keeps the «State» section: select with five options and the discard button", async () => {
  resetTransport();
  stubBoard([task({ status: "proposed" })]);
  stubState();
  stubTurns();
  stubChat();
  const host = mount();
  await openTask(host, TASK_A, "Check the login form");
  const section = stateSection(host);
  assert.ok(section, "the State section is there for an open task");
  const select = section!.querySelector("select") as HTMLSelectElement | null;
  assert.ok(select, "the «Move to» select is there for an open task");
  assert.deepEqual(
    Array.from(select!.querySelectorAll("option")).map((o) => o.getAttribute("value")),
    ["proposed", "in_progress", "awaiting_human", "blocked", "done"],
  );
  assert.equal(select!.value, "proposed");
  assert.equal(
    Array.from(section!.querySelectorAll("button")).some((b) => (b.textContent ?? "").trim() === "Discard task…"),
    true,
    "the discard button is there for an open task",
  );
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 2. Outcome colour: neutral once discarded, warning while blocked and open */
/* ------------------------------------------------------------------------- */

test("a discarded task whose outcome was blocked reads neutral", async () => {
  resetTransport();
  stubBoard([
    task({
      status: "discarded",
      closed_at: "2026-12-31T00:05:00Z",
      result: "blocked",
      discard_reason: "superseded",
    }),
  ]);
  stubState();
  stubTurns();
  stubChat();
  const host = mount();
  await openTask(host, TASK_A, "Check the login form");
  const p = outcome(host);
  assert.ok(p, "the Outcome section is painted");
  assert.equal(p!.getAttribute("data-task-result"), "blocked");
  assert.equal((p!.textContent ?? "").trim(), "Blocked");
  assert.equal(
    (p!.className ?? "").includes("text-warning-300"),
    false,
    "a discarded task's blocked outcome is not painted as a warning",
  );
  assert.equal(p!.className, "mt-1.5 break-words text-neutral-100");
  unmount(host);
});

test("a blocked outcome on an open task keeps the warning colour", async () => {
  resetTransport();
  stubBoard([task({ status: "in_progress", result: "blocked" })]);
  stubState();
  stubTurns();
  stubChat();
  const host = mount();
  await openTask(host, TASK_A, "Check the login form");
  const p = outcome(host);
  assert.ok(p, "the Outcome section is painted");
  assert.equal(p!.getAttribute("data-task-result"), "blocked");
  assert.equal(p!.className, "mt-1.5 break-words text-warning-300");
  unmount(host);
});
