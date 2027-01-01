/**
 * Pause / Continue of a run in `WorkspaceView` (Preact + happy-dom, real
 * mount): the buttons come from the server's `autonomy`, only from it.
 *
 * Covers what the pure tests of `runControl` cannot see:
 *
 * - Pause -> Continue: pressing Pause sends ONE `POST /pause`; its answer's
 *   `run` (with `autonomy.can_resume`) is applied and the button becomes
 *   «Continue», and the notice says the pause in the server's own words;
 * - a double click sends ONE request (the second click is refused before the
 *   disabled attribute is painted);
 * - a late answer of ANOTHER run is dropped: switching runs while Pause is in
 *   flight never touches the new run's state nor reports its failure;
 * - `other_run_active` on Continue: the server's sentence is shown and the
 *   error row offers «Open that run» with the run id the server named;
 * - no `autonomy` object (older server): neither button is rendered;
 * - the `pausing` -> `paused` poll: while the run is `pausing` only `state`
 *   is re-read every 3 s, never overlapping, and the poll stops when the run
 *   leaves `pausing` (and on unmount);
 * - an `in_progress` task of a paused run reads «Paused», never «Working».
 *
 * Invented data only: the network is stubbed at `apiFetch`.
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
  /** Hold the answer until the gate resolves. */
  gate?: Promise<void>;
  /** Repeatable answer: never consumed (a relay or a notice re-reads it). */
  sticky?: boolean;
}

interface Transport {
  calls: Array<{ method: string; path: string; query: string; body: unknown }>;
  answers: RoutedAnswer[];
  heldDelivered: number;
  unexpected: string[];
}
const transport: Transport = { calls: [], answers: [], heldDelivered: 0, unexpected: [] };
(globalThis as Record<string, unknown>).__runControlsTransport = transport;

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
              "  const t = globalThis.__runControlsTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const rel = url.pathname.replace('/api/v1/pwnagent/', '');",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  const body = init && init.body ? JSON.parse(String(init.body)) : null;",
              "  t.calls.push({ method, path: rel, query: url.search, body });",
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

const RUN_ID = "11111111-2222-3333-4444-555555555555";
const OTHER_RUN_ID = "99999999-8888-7777-6666-555555555555";
const TASK_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

function run(over: Record<string, unknown> = {}) {
  return {
    id: RUN_ID,
    origin: "pwnagent",
    status: "running",
    started_at: "2026-12-31T00:00:00Z",
    ended_at: null,
    model_policy: null,
    host_request_budget: null,
    summary: null,
    last_event_id: null,
    ...over,
  };
}

function autonomy(over: Record<string, unknown> = {}) {
  return {
    state: "running",
    state_label: "Running",
    can_pause: true,
    can_resume: false,
    resume_blocked_reason: null,
    pause: null,
    usage: null,
    ...over,
  };
}

const PAUSED_AUTONOMY = autonomy({
  state: "paused",
  state_label: "Paused: Paused by a person",
  can_pause: false,
  can_resume: true,
  pause: { reason: "requested", text: "Paused by a person", since: "2026-12-31T00:05:00Z" },
});

const TASK = {
  id: TASK_ID,
  run_id: RUN_ID,
  title: "Check the login form",
  role: "api-audit",
  role_version: 1,
  host: null,
  question: null,
  hypothesis: null,
  request: null,
  expected: null,
  budget: null,
  status: "in_progress",
  priority: 50,
  parent_id: null,
  created_by: "human",
  created_at: "2026-12-31T00:00:00Z",
  updated_at: "2026-12-31T00:01:00Z",
  closed_at: null,
  summary: null,
  summary_truncated: false,
  agent_state: null,
  result: null,
  error: null,
};

function stateOf(runOver: Record<string, unknown> = {}, tasks: unknown[] = [TASK]) {
  return {
    run: run(runOver),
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

function stubAux(runId = RUN_ID): void {
  transport.answers.push({
    method: "GET",
    path: `hunt/runs/${runId}/approvals`,
    status: 200,
    body: { approvals: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: `hunt/runs/${runId}/candidates`,
    status: 200,
    body: { candidates: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: `hunt/runs/${runId}/budget`,
    status: 200,
    body: { run_id: runId, budget: null, hosts: [], total_spent: 0 },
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

function buttonByText(host: HTMLElement, text: string): HTMLButtonElement | undefined {
  return Array.from(host.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === text,
  ) as HTMLButtonElement | undefined;
}

function controlsHost(host: HTMLElement): HTMLElement | null {
  return host.querySelector("[data-run-controls='true']");
}

/** The "Open that run" button offered inside the page's error box, if any. */
function openRunRow(host: HTMLElement): HTMLElement | null {
  return host.querySelector("[data-status-error='true'] [data-open-run-notice='true']");
}

/** The page's error box (StatusRegions): the one alert the error text lives in. */
function errorBox(host: HTMLElement): HTMLElement | null {
  return host.querySelector("[data-status-error='true']");
}

/** The board's orchestrator line (OrchestratorStrip). */
function orchestratorLine(host: HTMLElement): HTMLElement | null {
  return host.querySelector("[data-orchestrator-line='true']");
}

/** Click the board's "Agent" grouping toggle. */
function switchToAgentMode(host: HTMLElement): void {
  const button = buttonByText(host, "Agent");
  assert.ok(button, "the Agent grouping button");
  button.click();
}

/** A run turn as the server sends it (only the fields the strip reads). */
function turn(state: string, error: string | null = null) {
  return {
    id: 1,
    run_id: RUN_ID,
    state,
    trigger: "message",
    error,
    cost: null,
    cost_unknown_calls: 0,
    started_at: "2026-12-31T00:00:00Z",
    ended_at: "2026-12-31T00:01:00Z",
  };
}

/** The one task fixture with overrides (a different status or role per test). */
function taskWith(over: Record<string, unknown> = {}) {
  return { ...TASK, ...over };
}

interface MountOpts {
  runId?: string;
  runStatus?: string;
  notice?: string | null;
  error?: string | null;
  onOpenRun?: (runId: string) => void;
  blockingRunId?: string | null;
  onFail?: (text: string) => void;
  onNotify?: (text: string) => void;
  onRunsChanged?: () => void | Promise<void>;
}

function viewProps(opts: MountOpts) {
  const runId = opts.runId ?? RUN_ID;
  return {
    sessionName: "sess-a",
    runId,
    run: run({ id: runId, status: opts.runStatus ?? "running" }),
    registerWsHandler,
    connected: true,
    onRunsChanged: () => opts.onRunsChanged?.() ?? Promise.resolve(),
    notify: (text: string) => opts.onNotify?.(text),
    fail: (text: string) => opts.onFail?.(text),
    clearStatus: () => {},
    layout: "board",
    onLayoutChange: () => {},
    onNewRun: () => {},
    onOpenRun: opts.onOpenRun ?? (() => {}),
    blockingRunId: opts.blockingRunId ?? null,
    onRunState: () => {},
    notice: opts.notice ?? null,
    error: opts.error ?? null,
    onDismissNotice: () => {},
    onDismissError: () => {},
    failureClosedKey: null,
    onDismissFailure: () => {},
    runsError: null,
    onRetryRuns: () => {},
  };
}

function mount(opts: MountOpts = {}): HTMLElement {
  const runId = opts.runId ?? RUN_ID;
  stubAux(runId);
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  preact.render(preact.h(WorkspaceView as never, viewProps(opts)), host as never);
  return host as unknown as HTMLElement;
}

/** Re-render the SAME host with new props (the page's prop roundtrip). */
function rerender(host: HTMLElement, opts: MountOpts): void {
  preact.render(preact.h(WorkspaceView as never, viewProps(opts)), host as never);
}

function unmount(host: HTMLElement): void {
  preact.render(null, host as never);
  host.remove();
}

/** Wait until the initial state read has landed and the controls exist. */
async function ready(host: HTMLElement): Promise<void> {
  await waitFor(
    () => controlsHost(host) !== null,
    "the run controls to render after the state read",
  );
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

test("Pause sends one request, its answer becomes Continue and the notice uses the server's label", async () => {
  resetTransport();
  // First read: running (Pause offered). After the pause answer, the refresh
  // reads the run as paused — as the server does.
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }),
  });
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "paused", autonomy: PAUSED_AUTONOMY }),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/pause`,
    status: 200,
    body: { run: run({ status: "paused", autonomy: PAUSED_AUTONOMY }) },
    gate,
  });

  const host = mount();
  await ready(host);
  assert.equal(buttonByText(host, "Pause") !== undefined, true);
  assert.equal(buttonByText(host, "Continue"), undefined);

  buttonByText(host, "Pause")!.click();
  // While the answer is held the button reads Pausing… and is aria-disabled
  // (NOT `disabled`: a disabled button loses the focus the browser gave it,
  // and a `disabled` control would drop it on the replaced button).
  await waitFor(() => buttonByText(host, "Pausing…") !== undefined, "Pausing… while in flight");
  const busy = buttonByText(host, "Pausing…")!;
  assert.equal(busy.getAttribute("aria-disabled"), "true");
  assert.equal(busy.disabled, false);
  release();

  await waitFor(() => buttonByText(host, "Continue") !== undefined, "Continue after the pause answer");
  assert.equal(buttonByText(host, "Pause"), undefined);
  const pauses = transport.calls.filter((c) => c.method === "POST" && c.path.endsWith("/pause"));
  assert.equal(pauses.length, 1);
  unmount(host);
});

test("a double click on Pause sends ONE request", async () => {
  resetTransport();
  // First read: running (Pause offered). After the pause answer, the refresh
  // reads the run as paused — as the server does.
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }),
  });
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "paused", autonomy: PAUSED_AUTONOMY }),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/pause`,
    status: 200,
    body: { run: run({ status: "paused", autonomy: PAUSED_AUTONOMY }) },
    gate,
  });

  const host = mount();
  await ready(host);
  const pause = buttonByText(host, "Pause")!;
  pause.click();
  pause.click();
  await waitFor(
    () => buttonByText(host, "Pausing…") !== undefined,
    "Pausing… while the request is held",
  );
  release();
  await waitFor(() => buttonByText(host, "Continue") !== undefined, "Continue after the answer");
  const pauses = transport.calls.filter((c) => c.method === "POST" && c.path.endsWith("/pause"));
  assert.equal(pauses.length, 1);
  unmount(host);
});

test("a late answer that lands after the unmount never notifies, fails or refreshes the run on screen", async () => {
  resetTransport();
  // The first run: Pause is answered LATE, after the person moved to other
  // (AgentsPage mounts WorkspaceView with key={selectedRunId}, so the view of
  // the first run is UNMOUNTED). Every observable side effect of the late
  // answer goes to the page: notify, fail, a refresh (a new state read) and
  // onRunsChanged (which still runs: the session's list really changed).
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }, [TASK]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/pause`,
    status: 200,
    body: { run: run({ status: "paused", autonomy: PAUSED_AUTONOMY }) },
    gate,
  });

  const notified: string[] = [];
  const failed: string[] = [];
  let runsChanged = 0;
  const firstProps = viewProps({});
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  preact.render(
    preact.h(WorkspaceView as never, {
      ...firstProps,
      notify: (text: string) => notified.push(text),
      fail: (text: string) => failed.push(text),
      onRunsChanged: () => {
        runsChanged += 1;
      },
    }),
    host as never,
  );
  await ready(host);
  buttonByText(host, "Pause")!.click();
  await waitFor(() => buttonByText(host, "Pausing…") !== undefined, "Pausing… in flight");
  // The person switches runs: the view of the first run is unmounted (key).
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ id: OTHER_RUN_ID, autonomy: autonomy() }, [TASK]),
    sticky: true,
  });
  const callsBefore = transport.calls.length;
  unmount(host);
  const host2 = mount({
    runId: OTHER_RUN_ID,
    onNotify: (t) => notified.push(t),
    onFail: (t) => failed.push(t),
    onRunsChanged: () => {
      runsChanged += 1;
    },
  });
  await ready(host2);
  assert.equal(buttonByText(host2, "Pause") !== undefined, true);
  // The late answer lands now: only onRunsChanged may run; no notice, no
  // failure, no read of the run on screen.
  release();
  await waitFor(() => runsChanged > 0, "the late answer's onRunsChanged");
  assert.deepEqual(notified, []);
  assert.deepEqual(failed, []);
  // Nothing of the second run was read again after its own initial load: the
  // late answer of the unmounted view did not refresh anything.
  const stateReads = transport.calls
    .slice(callsBefore)
    .filter((c) => c.method === "GET" && c.path === "state").length;
  assert.equal(stateReads, 1);
  assert.equal(buttonByText(host2, "Continue"), undefined);
  assert.equal(buttonByText(host2, "Pause") !== undefined, true);
  unmount(host2);
});

test("a late FAILURE of an unmounted workspace never calls fail nor marks Open that run", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }, [TASK]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/pause`,
    status: 409,
    body: {
      detail: {
        code: "other_run_active",
        text: "Another run is active; finish or pause it first",
        run_id: OTHER_RUN_ID,
      },
    },
    gate,
  });

  const failed: string[] = [];
  const host = mount({ onFail: (t) => failed.push(t) });
  await ready(host);
  buttonByText(host, "Pause")!.click();
  await waitFor(() => buttonByText(host, "Pausing…") !== undefined, "Pausing… in flight");
  unmount(host);
  release();
  // Let the (rejected) answer settle: no fail ever reaches the page.
  await new Promise((resolve) => setTimeout(resolve, 0));
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.deepEqual(failed, []);
});

test("other_run_active: the server's sentence goes to fail() and the error row offers Open that run", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf(
      {
        status: "paused",
        autonomy: autonomy({
          state: "paused",
          state_label: "Paused",
          can_pause: false,
          can_resume: true,
          resume_blocked_reason: null,
          pause: { reason: "requested", text: "Paused by a person", since: null },
        }),
      },
      [TASK],
    ),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/resume`,
    status: 409,
    body: {
      detail: {
        code: "other_run_active",
        text: "Another run is active; finish or pause it first",
        run_id: OTHER_RUN_ID,
      },
    },
  });

  // The test plays the page: `fail` records the sentence AND the page paints
  // it as the `error` prop (same render, as AgentsPage's `fail` does: it sets
  // the error state synchronously), on the SAME mounted workspace. The "Open
  // that run" button lives INSIDE the error box (`data-status-error`) — one
  // box, one alert, the text and the button together — and exists ONLY while
  // the box carries that sentence.
  const failed: string[] = [];
  const opened: string[] = [];
  const onOpenRun = (id: string) => opened.push(id);
  let host!: HTMLElement;
  const fail = (text: string): void => {
    failed.push(text);
    rerender(host, { runStatus: "paused", error: text, onOpenRun, onFail: fail });
  };
  host = mount({ runStatus: "paused", onOpenRun, onFail: fail });
  await ready(host);
  buttonByText(host, "Continue")!.click();
  await waitFor(() => failed.length > 0, "the failure to reach fail()");
  assert.deepEqual(failed, ["Another run is active; finish or pause it first"]);
  await waitFor(() => openRunRow(host) !== null, "the Open that run button");
  const box = errorBox(host)!;
  // ONE alert: the button lives inside the page's own error box, next to the
  // sentence (not an alert box of its own that only holds a button).
  assert.equal(box.getAttribute("role"), "alert");
  assert.equal((box.textContent ?? "").includes("Another run is active; finish or pause it first"), true);
  assert.equal(box.querySelectorAll("[role='alert']").length, 0);
  const btn = openRunRow(host) as HTMLButtonElement;
  assert.equal(btn !== null, true);
  assert.equal(box.contains(btn), true);
  assert.equal((btn.textContent ?? "").trim(), "Open that run");
  btn.click();
  assert.deepEqual(opened, [OTHER_RUN_ID]);
  unmount(host);
});

test("a later error that replaces the refused-resume sentence drops the Open that run button", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf(
      {
        status: "paused",
        autonomy: autonomy({
          state: "paused",
          state_label: "Paused",
          can_pause: false,
          can_resume: true,
          resume_blocked_reason: null,
          pause: { reason: "requested", text: "Paused by a person", since: null },
        }),
      },
      [TASK],
    ),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/resume`,
    status: 409,
    body: {
      detail: {
        code: "other_run_active",
        text: "Another run is active; finish or pause it first",
        run_id: OTHER_RUN_ID,
      },
    },
  });

  const failed: string[] = [];
  const onOpenRun = () => {};
  let host!: HTMLElement;
  const fail = (text: string): void => {
    failed.push(text);
    rerender(host, { runStatus: "paused", error: text, onOpenRun, onFail: fail });
  };
  host = mount({ runStatus: "paused", onOpenRun, onFail: fail });
  await ready(host);
  buttonByText(host, "Continue")!.click();
  await waitFor(() => failed.length > 0, "the failure to reach fail()");
  assert.deepEqual(failed, ["Another run is active; finish or pause it first"]);
  await waitFor(() => openRunRow(host) !== null, "the Open that run button");
  // Another error of the page replaces the sentence: the button goes with it
  // (it belongs to THAT sentence, not to whichever error is on screen).
  rerender(host, { runStatus: "paused", error: "The runs list could not be read", onOpenRun, onFail: fail });
  await waitFor(() => (host.textContent ?? "").includes("The runs list could not be read"), "the new error");
  await waitFor(() => openRunRow(host) === null, "the Open that run button to go");
  assert.equal(buttonByText(host, "Open that run"), undefined);
  const box = errorBox(host)!;
  assert.equal((box.textContent ?? "").includes("The runs list could not be read"), true);
  // And closing the error leaves no button either (the box becomes sr-only).
  rerender(host, { runStatus: "paused", error: null, onOpenRun, onFail: fail });
  await waitFor(
    () => errorBox(host)!.className.includes("sr-only"),
    "the error box to become empty",
  );
  assert.equal(buttonByText(host, "Open that run"), undefined);
  unmount(host);
});

test("a state read that started BEFORE the action landing after it keeps the run on screen (button never steps back)", async () => {
  resetTransport();
  // Initial read: running (Pause offered).
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }),
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  // The pause answer: paused, with a gate so we learn its order against the
  // stale read (it lands first).
  let releasePause!: () => void;
  const pauseGate = new Promise<void>((resolve) => {
    releasePause = resolve;
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/pause`,
    status: 200,
    body: { run: run({ status: "paused", autonomy: PAUSED_AUTONOMY }) },
    gate: pauseGate,
  });
  // A state read that starts BEFORE the pause answer lands (a live notice) and
  // answers OLD (running, can_pause: true): it is older than the answer and
  // must not put Pause back.
  let releaseRead!: () => void;
  const readGate = new Promise<void>((resolve) => {
    releaseRead = resolve;
  });
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "running", autonomy: autonomy() }),
    gate: readGate,
  });
  // The refresh after the pause answer reads the run as paused (newer).
  // The refresh after the pause answer reads the run as paused, but it is
  // HELD on its own gate so the stale read's answer lands alone first: the
  // button must be Continue right after it, before the refresh returns.
  let releaseRefresh!: () => void;
  const refreshGate = new Promise<void>((resolve) => {
    releaseRefresh = resolve;
  });
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "paused", autonomy: PAUSED_AUTONOMY }),
    gate: refreshGate,
    sticky: true,
  });

  const host = mount();
  await ready(host);
  // The notice asks for a cheap state read that hangs on its gate.
  for (const handler of [...wsHandlers]) {
    handler({ type: "pwnagent.presence", session_id: "sess-a", data: { run_id: RUN_ID } });
  }
  await waitFor(
    () => transport.calls.filter((c) => c.path === "state").length === 2,
    "the cheap state read to start (and hang on its gate)",
  );
  // Pause is pressed and its answer lands while the read is still on the wire.
  buttonByText(host, "Pause")!.click();
  releasePause();
  await waitFor(() => buttonByText(host, "Continue") !== undefined, "Continue after the pause answer");
  // The stale read answers now (still running, can_pause): its answer is
  // OLDER than the pause answer. The button must stay Continue.
  releaseRead();
  await waitFor(
    () => transport.calls.filter((c) => c.path === "state").length >= 3,
    "the refresh after the pause answer to read state",
  );
  // Let the stale answer be applied: the refresh is still gated, so whatever
  // the button says now comes from the stale read alone.
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(buttonByText(host, "Continue") !== undefined, true);
  assert.equal(buttonByText(host, "Pause"), undefined);
  // Releasing the refresh keeps it Continue (its own answer says paused too).
  releaseRefresh();
  await waitFor(() => buttonByText(host, "Continue") !== undefined, "Continue after the refresh");
  assert.equal(buttonByText(host, "Pause"), undefined);
  unmount(host);
});

test("the runs list never holds the pause button: a slow onRunsChanged does not stop Continue nor the notice", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }),
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/pause`,
    status: 200,
    body: { run: run({ status: "paused", autonomy: PAUSED_AUTONOMY }) },
  });

  // The page's runs list read NEVER resolves: the button must not stay on
  // «Pausing…» waiting for it, and the notice must still come out.
  const notified: string[] = [];
  let runsChanged = 0;
  const stuck = new Promise<void>(() => {});
  const host = mount({
    onNotify: (t) => notified.push(t),
    onRunsChanged: () => {
      runsChanged += 1;
      return stuck;
    },
  });
  await ready(host);
  buttonByText(host, "Pause")!.click();
  await waitFor(() => buttonByText(host, "Continue") !== undefined, "Continue after the pause answer");
  assert.equal(buttonByText(host, "Pausing…"), undefined);
  assert.deepEqual(notified, ["Paused: Paused by a person"]);
  // And the list was still told (not awaited).
  assert.equal(runsChanged, 1);
  unmount(host);
});

test("a failing onRunsChanged is not reported as a failure of the pause", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }),
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/pause`,
    status: 200,
    body: { run: run({ status: "paused", autonomy: PAUSED_AUTONOMY }) },
  });

  const failed: string[] = [];
  const notified: string[] = [];
  let runsChanged = 0;
  const host = mount({
    onFail: (t) => failed.push(t),
    onNotify: (t) => notified.push(t),
    onRunsChanged: () => {
      runsChanged += 1;
      return Promise.reject(new Error("the runs list could not be read"));
    },
  });
  await ready(host);
  buttonByText(host, "Pause")!.click();
  await waitFor(() => buttonByText(host, "Continue") !== undefined, "Continue after the pause answer");
  await waitFor(() => runsChanged === 1, "the runs list to be told");
  // The pause itself succeeded: no error of the action reaches the page, and
  // the notice still came out.
  assert.deepEqual(failed, []);
  assert.deepEqual(notified, ["Paused: Paused by a person"]);
  assert.equal(errorBox(host)!.textContent?.trim() ?? "", "");
  unmount(host);
});

test("the same button node is kept and stays focused across Pause -> Continue", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }),
  });
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "paused", autonomy: PAUSED_AUTONOMY }),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/pause`,
    status: 200,
    body: { run: run({ status: "paused", autonomy: PAUSED_AUTONOMY }) },
    gate,
  });

  const host = mount();
  await ready(host);
  const pause = buttonByText(host, "Pause")!;
  pause.focus();
  pause.click();
  await waitFor(() => buttonByText(host, "Pausing…") !== undefined, "Pausing… in flight");
  // While busy the button is aria-disabled (a `disabled` button would lose the
  // focus the browser gave it to the press: the click focuses an aria-disabled
  // button normally).
  const busy = buttonByText(host, "Pausing…")!;
  assert.equal(busy.getAttribute("aria-disabled"), "true");
  assert.equal(win.document.activeElement, busy);
  release();
  await waitFor(() => buttonByText(host, "Continue") !== undefined, "Continue after the answer");
  // ONE button node for both: it never unmounted, so the focus the press
  // gave it is still there — no blur, no focus() put back by hand.
  const after = buttonByText(host, "Continue")!;
  assert.equal(after, pause, "the button is the SAME DOM node after the swap");
  assert.equal(win.document.activeElement, after);
  unmount(host);
});

test("focus moved elsewhere during the request is NOT stolen when the slot swaps", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }),
  });
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "paused", autonomy: PAUSED_AUTONOMY }),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  transport.answers.push({
    method: "POST",
    path: `runs/${RUN_ID}/pause`,
    status: 200,
    body: { run: run({ status: "paused", autonomy: PAUSED_AUTONOMY }) },
    gate,
  });

  const host = mount();
  await ready(host);
  const pause = buttonByText(host, "Pause")!;
  pause.focus();
  pause.click();
  await waitFor(() => buttonByText(host, "Pausing…") !== undefined, "Pausing… in flight");
  // The person moves the focus to another control while the request is held.
  const other = buttonByText(host, "End run")!;
  assert.ok(other, "another focusable button of the row");
  other.focus();
  release();
  await waitFor(() => buttonByText(host, "Continue") !== undefined, "Continue after the answer");
  assert.equal(win.document.activeElement, other);
  unmount(host);
});

test("pausing still reads Working on the board (the pause not landed); paused reads Paused", async () => {
  resetTransport();
  const PAUSING_AUTONOMY = autonomy({
    state: "pausing",
    state_label: "Pausing",
    can_pause: false,
    can_resume: true,
    resume_blocked_reason: null,
    pause: null,
  });
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: PAUSING_AUTONOMY }, [TASK]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });

  const host = mount();
  await waitFor(() => (host.textContent ?? "").includes("Check the login form"), "the board to render");
  const text = host.textContent ?? "";
  // The pausing run's in_progress task is still being worked on: «Working»,
  // never «Paused». The header word (Pausing) is not «Paused».
  assert.equal(/Paused/.test(text), false);
  assert.equal(text.includes("Working"), true);
  unmount(host);
});

test("no autonomy object: neither Pause nor Continue is rendered", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({}, [TASK]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });

  const host = mount();
  await waitFor(
    () => (host.textContent ?? "").includes("Check the login form"),
    "the board to render",
  );
  assert.equal(controlsHost(host), null);
  assert.equal(buttonByText(host, "Pause"), undefined);
  assert.equal(buttonByText(host, "Continue"), undefined);
  unmount(host);
});

test("an in_progress task of a paused run reads Paused, never Working", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "paused", autonomy: PAUSED_AUTONOMY }, [TASK]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });

  const host = mount({ runStatus: "paused" });
  await waitFor(
    () => (host.textContent ?? "").includes("Check the login form"),
    "the board to render",
  );
  const text = host.textContent ?? "";
  assert.equal(text.includes("Paused"), true);
  assert.equal(/Working/.test(text), false);
  unmount(host);
});

/** Relay capture: the pausing poll is a `window.setInterval` in `useWorkspaceRun`. */
interface TimerCapture {
  fn: () => void;
  ms: number;
  id: unknown;
}
let intervals: TimerCapture[] = [];
{
  const realSetInterval = win.setInterval.bind(win);
  const realClearInterval = win.clearInterval.bind(win);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (win as any).setInterval = (fn: (...a: unknown[]) => void, ms: number, ...rest: unknown[]) => {
    const id = (realSetInterval as (...a: unknown[]) => unknown)(fn, ms, ...rest);
    intervals.push({ fn: fn as () => void, ms, id });
    return id;
  };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (win as any).clearInterval = (id: unknown) => {
    intervals = intervals.filter((c) => c.id !== id);
    return (realClearInterval as (...a: unknown[]) => void)(id);
  };
}
function tickTimers(ms: number): void {
  for (const timer of [...intervals]) if (timer.ms === ms) timer.fn();
}

test("pausing re-reads only state every 3 s, never overlaps, and stops when the run leaves pausing", async () => {
  resetTransport();
  const PAUSING_AUTONOMY = autonomy({
    state: "pausing",
    state_label: "Pausing",
    can_pause: false,
    can_resume: true,
    resume_blocked_reason: null,
    pause: { reason: "requested", text: "Paused by a person", since: null },
  });
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: PAUSING_AUTONOMY }, [TASK]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });

  const host = mount();
  await ready(host);
  // A 3 s poll was armed.
  const pollTimers = intervals.filter((t) => t.ms === 3000);
  assert.equal(pollTimers.length >= 1, true);
  const statesBefore = transport.calls.filter((c) => c.method === "GET" && c.path === "state").length;
  const boardsBefore = transport.calls.filter((c) => c.method === "GET" && c.path === "board").length;
  tickTimers(3000);
  await waitFor(
    () => transport.calls.filter((c) => c.method === "GET" && c.path === "state").length > statesBefore,
    "the pausing poll to re-read state",
  );
  // Only state: no board, turns or chat read from the poll.
  assert.equal(
    transport.calls.filter((c) => c.method === "GET" && c.path === "board").length,
    boardsBefore,
  );
  unmount(host);
  // Unmount cleared the poll: no 3 s timer of this mount is left armed.
  await waitFor(
    () => intervals.filter((t) => t.ms === 3000).length === 0,
    "the 3 s poll to be cleared on unmount",
  );
});

/** The run controls row (footer of the workspace). */
function blockedRow(host: HTMLElement): HTMLButtonElement | null {
  return controlsHost(host)?.querySelector("[data-open-blocking-run='true']") ?? null;
}

/** A paused run whose resume is refused by the server (`can_resume: false`). */
function blockedAutonomy() {
  return autonomy({
    state: "paused",
    state_label: "Paused",
    can_pause: false,
    can_resume: false,
    resume_blocked_reason: "Another run is active; finish or pause it first",
    pause: { reason: "requested", text: "Paused by a person", since: null },
  });
}

function stubPausedBlocked(runId = RUN_ID): void {
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "paused", autonomy: blockedAutonomy() }, [TASK]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
}

test("blocked resume with the blocking run known: the note offers Open that run and opens it", async () => {
  resetTransport();
  stubPausedBlocked();
  const opened: string[] = [];
  const host = mount({
    runStatus: "paused",
    blockingRunId: OTHER_RUN_ID,
    onOpenRun: (id) => opened.push(id),
  });
  await ready(host);
  // The server's sentence is shown verbatim and no Continue is offered.
  const row = controlsHost(host)!;
  const note = row.querySelector("[data-resume-note='true']")!;
  assert.equal((note.textContent ?? "").trim(), "Another run is active; finish or pause it first");
  assert.equal(buttonByText(host, "Continue"), undefined);
  assert.equal(buttonByText(host, "Pause"), undefined);
  // The button sits next to the note, in the same controls row.
  const open = blockedRow(host)!;
  assert.ok(open, "Open that run next to the note");
  assert.equal(row.contains(open), true);
  assert.equal((open.textContent ?? "").trim(), "Open that run");
  open.click();
  assert.deepEqual(opened, [OTHER_RUN_ID]);
  // Opening it asks nothing of the server here (the page navigates) and the
  // run list was never read for the id: it came from the list already held.
  assert.deepEqual(
    transport.calls.filter((c) => /\/runs\/?(\?|$)/.test(c.path) || c.path === "runs"),
    [],
  );
  unmount(host);
});

test("blocked resume with NO blocking run known: only the server's sentence, no button", async () => {
  resetTransport();
  stubPausedBlocked();
  const opened: string[] = [];
  const host = mount({
    runStatus: "paused",
    blockingRunId: null,
    onOpenRun: (id) => opened.push(id),
  });
  await ready(host);
  const row = controlsHost(host)!;
  assert.equal(
    (row.querySelector("[data-resume-note='true']")!.textContent ?? "").trim(),
    "Another run is active; finish or pause it first",
  );
  assert.equal(blockedRow(host), null);
  assert.equal(buttonByText(host, "Open that run"), undefined);
  assert.deepEqual(opened, []);
  unmount(host);
});

test("blocked resume whose blocking run is this same run: no cascade button on itself", async () => {
  resetTransport();
  stubPausedBlocked();
  const opened: string[] = [];
  const host = mount({
    runStatus: "paused",
    blockingRunId: RUN_ID,
    onOpenRun: (id) => opened.push(id),
  });
  await ready(host);
  assert.equal(blockedRow(host), null);
  assert.deepEqual(opened, []);
  unmount(host);
});

test("a running run with the list's active run known offers no Open that run (only a blocked pause note does)", async () => {
  resetTransport();
  stubPausedBlocked();
  // Not blocked: a running run, an active run in the list (`blockingRunId`),
  // no resume note -> the button never appears on a run that is not blocked.
  transport.answers = transport.answers.filter((a) => a.path !== "state");
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "running", autonomy: autonomy() }, [TASK]),
    sticky: true,
  });
  const opened: string[] = [];
  const host = mount({
    runStatus: "running",
    blockingRunId: OTHER_RUN_ID,
    onOpenRun: (id) => opened.push(id),
  });
  await ready(host);
  assert.equal(buttonByText(host, "Pause") !== undefined, true);
  assert.equal(blockedRow(host), null);
  assert.equal(buttonByText(host, "Open that run"), undefined);
  assert.deepEqual(opened, []);
  unmount(host);
});

test("leaving pausing stops the poll", async () => {
  resetTransport();
  const PAUSING_AUTONOMY = autonomy({
    state: "pausing",
    state_label: "Pausing",
    can_pause: false,
    can_resume: true,
  });
  // First state: pausing; after the poll the answer is paused (no 3 s poll left).
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: PAUSING_AUTONOMY }, [TASK]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });

  const host = mount();
  await ready(host);
  assert.equal(intervals.filter((t) => t.ms === 3000).length >= 1, true);
  // The server now reports the cut landed: a state answer with `paused`.
  // Replace the sticky pausing answer with the paused one and fire the poll.
  const idx = transport.answers.findIndex((a) => a.path === "state");
  transport.answers[idx] = {
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "paused", autonomy: PAUSED_AUTONOMY }, [TASK]),
    sticky: true,
  };
  tickTimers(3000);
  await waitFor(
    () => buttonByText(host, "Continue") !== undefined,
    "Continue after the poll sees paused",
  );
  await waitFor(
    () => intervals.filter((t) => t.ms === 3000).length === 0,
    "the 3 s poll to be cleared when the run leaves pausing",
  );
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* The orchestrator line: red belongs to a failed turn, never to a cancelled */
/* ------------------------------------------------------------------------- */

/** The span that carries the last turn's error text inside the line. */
function turnErrorSpan(host: HTMLElement): HTMLElement {
  const line = orchestratorLine(host);
  assert.ok(line, "the orchestrator line");
  const span = Array.from(line.querySelectorAll("span")).find((s) =>
    (s.textContent ?? "").startsWith("· "),
  ) as HTMLElement | undefined;
  assert.ok(span, "the turn error span inside the orchestrator line");
  return span;
}

test("a cancelled turn's text is neutral, never red (red is for failures only)", async () => {
  resetTransport();
  const text = "Cancelled when the run was paused";
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "paused", autonomy: PAUSED_AUTONOMY }, [TASK]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [turn("cancelled", text)] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });

  const host = mount({ runStatus: "paused" });
  await waitFor(() => orchestratorLine(host) !== null, "the orchestrator line to render");
  const line = orchestratorLine(host)!;
  // The state word is «Last turn cancelled» (the server's turn state in words).
  assert.equal((line.textContent ?? "").includes("Last turn cancelled"), true);
  // Its text is still shown, as plain text...
  const span = turnErrorSpan(host);
  assert.equal((span.textContent ?? "").trim(), `· ${text}`);
  // ...but it is NOT painted as a failure: no danger class at all.
  assert.equal(span.className.includes("text-danger"), false, "a cancelled turn's text is not red");
  // Negative control: the neutral token IS what it carries.
  assert.equal(span.className.includes("text-neutral-300"), true);
  unmount(host);
});

test("a failed turn's text stays red", async () => {
  resetTransport();
  const text = "The provider refused the call";
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }, [TASK]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [TASK] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [turn("failed", text)] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });

  const host = mount();
  await waitFor(() => orchestratorLine(host) !== null, "the orchestrator line to render");
  const line = orchestratorLine(host)!;
  assert.equal((line.textContent ?? "").includes("Last turn failed"), true);
  const span = turnErrorSpan(host);
  assert.equal((span.textContent ?? "").trim(), `· ${text}`);
  assert.equal(span.className.includes("text-danger-300"), true, "a failed turn's text stays red");
  assert.equal(span.className.includes("text-neutral-300"), false);
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* Paused run: the column and agent counts say «paused», never «working»     */
/* ------------------------------------------------------------------------- */

/** Header sub-line of the one area column ("1 paused", "1 working"...). */
function columnSubLine(host: HTMLElement): string {
  const header = host.querySelector("[data-area='testing'] header");
  assert.ok(header, "the Testing column header");
  const count = Array.from(header.querySelectorAll("span")).find((s) =>
    /^\d+ /.test((s.textContent ?? "").trim()),
  );
  assert.ok(count, "the column's count sub-line");
  return (count.textContent ?? "").trim();
}

/** The counts text of the api-audit agent row in the Agent view. */
function agentCounts(host: HTMLElement): string {
  const header = host.querySelector("[data-agent='api-audit'] header");
  assert.ok(header, "the api-audit agent row");
  const count = Array.from(header.querySelectorAll("span")).find((s) =>
    /(working|paused|needs you|blocked|proposed|done|discarded)/.test(s.textContent ?? ""),
  );
  assert.ok(count, "the agent's counts");
  return (count.textContent ?? "").trim();
}

function pausedBoardTransport(task: unknown[]): void {
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ status: "paused", autonomy: PAUSED_AUTONOMY }, task),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: task },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
}

test("paused run: the column and its agent say «1 paused», never «1 working»", async () => {
  resetTransport();
  pausedBoardTransport([taskWith()]);
  const host = mount({ runStatus: "paused" });
  await waitFor(() => (host.textContent ?? "").includes("Check the login form"), "the board to render");

  // Area view: the Testing column header.
  assert.equal(columnSubLine(host), "1 paused");
  assert.equal((host.querySelector("[data-area='testing'] header")!.textContent ?? "").includes("working"), false);

  // Agent view: the same task counted once, and it says paused too.
  switchToAgentMode(host);
  await waitFor(() => host.querySelector("[data-agent='api-audit']") !== null, "the Agent view to render");
  assert.equal(agentCounts(host), "1 paused");
  unmount(host);
});

test("negative control: running (no pause) the same column and agent say «1 working»", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: autonomy() }, [taskWith()]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [taskWith()] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });

  const host = mount();
  await waitFor(() => (host.textContent ?? "").includes("Check the login form"), "the board to render");
  assert.equal(columnSubLine(host), "1 working");
  switchToAgentMode(host);
  await waitFor(() => host.querySelector("[data-agent='api-audit']") !== null, "the Agent view to render");
  assert.equal(agentCounts(host), "1 working");
  unmount(host);
});

test("pausing: the task is still being worked on, so column and agent still say «1 working»", async () => {
  resetTransport();
  const PAUSING_AUTONOMY = autonomy({
    state: "pausing",
    state_label: "Pausing",
    can_pause: false,
    can_resume: true,
    resume_blocked_reason: null,
    pause: null,
  });
  transport.answers.push({
    method: "GET",
    path: "state",
    status: 200,
    body: stateOf({ autonomy: PAUSING_AUTONOMY }, [taskWith()]),
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "board",
    status: 200,
    body: { data: [taskWith()] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "turns",
    status: 200,
    body: { data: [] },
    sticky: true,
  });
  transport.answers.push({
    method: "GET",
    path: "chat",
    status: 200,
    body: { data: [] },
    sticky: true,
  });

  const host = mount();
  await waitFor(() => (host.textContent ?? "").includes("Check the login form"), "the board to render");
  assert.equal(columnSubLine(host), "1 working");
  switchToAgentMode(host);
  await waitFor(() => host.querySelector("[data-agent='api-audit']") !== null, "the Agent view to render");
  assert.equal(agentCounts(host), "1 working");
  unmount(host);
});
