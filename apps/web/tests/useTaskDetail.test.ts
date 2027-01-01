/**
 * `useTaskDetail` (`components/agents/useTaskDetail.ts`), mounted for real
 * with Preact + happy-dom.
 *
 * Rule 2 of the light-board brief: an opened task whose row is a cut preview
 * asks `GET /pwnagent/board/{task_id}` once; a complete row asks nothing.
 * Rule 3: a relay preview of the SAME result never asks again.
 *
 * The bug this guards: a task read successfully, then the board loses the row
 * (`task` null: another run opened and the first one reopened, a session
 * switch and back) and comes back with the very same preview. The row's
 * identity is unchanged, so the hook MUST ask again — a cached «last asked
 * key» made it skip the request and the panel stayed on «Preview» for ever.
 *
 * The network is stubbed at `apiFetch`; the real hook (and its
 * `getPwnAgentTask` call) runs.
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

interface Answer {
  status: number;
  body: unknown;
}
interface Transport {
  calls: string[];
  answers: Answer[];
  unexpected: string[];
}
const transport: Transport = { calls: [], answers: [], unexpected: [] };
(globalThis as Record<string, unknown>).__useTaskDetailTransport = transport;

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
              "  const t = globalThis.__useTaskDetailTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  t.calls.push(method + ' ' + url.pathname);",
              "  const hit = t.answers.find((a) => a.method === method && a.path === url.pathname);",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + url.pathname); }",
              "  t.answers = t.answers.filter((a) => a !== hit);",
              "  return new Response(JSON.stringify(hit.body), {",
              "    status: hit.status,",
              "    headers: { 'Content-Type': 'application/json' },",
              "  });",
              "}",
              "export function getToken() { return 'test-token'; }",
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

const preact = await import("preact");
const { useTaskDetail } = await import(
  pathToFileURL(ROOT + "/src/components/agents/useTaskDetail.ts").href
);

/* ------------------------------------------------------------------------- */
/* Fixtures                                                                  */
/* ------------------------------------------------------------------------- */

const TASK_ID = "task-1";
const RUN_A = "run-a";
const RUN_B = "run-b";
const PREFIX = "x".repeat(300);

function preview(over: Record<string, unknown> = {}) {
  return {
    id: TASK_ID,
    run_id: RUN_A,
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
  return { ...preview(over), summary: `${PREFIX} and the whole rest of the result.`, summary_truncated: false };
}

interface Props {
  sessionName: string;
  runId: string;
  taskId: string | null;
  task: unknown;
  onWholeTask: (task: unknown) => void;
}

/** The state the hook reports on screen: the test reads it straight. */
let shown: { state: string; retry: () => void } = { state: "", retry: () => {} };

function Probe(props: Props) {
  const detail = useTaskDetail(props as never);
  shown = { state: detail.state, retry: detail.retry };
  return null;
}

function render(props: Props): HTMLElement {
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  preact.render(preact.h(Probe as never, props), host as never);
  return host as unknown as HTMLElement;
}

function rerender(host: HTMLElement, props: Props): void {
  preact.render(preact.h(Probe as never, props), host as never);
}

function unmount(host: HTMLElement): void {
  preact.render(null, host as never);
  host.remove();
}

function reset(): void {
  transport.calls = [];
  transport.answers = [];
  transport.unexpected = [];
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

function detailCalls(): number {
  return transport.calls.filter((c) => c === `GET /api/v1/pwnagent/board/${TASK_ID}`).length;
}

function props(over: Partial<Props> = {}): Props {
  return {
    sessionName: "sess-a",
    runId: RUN_A,
    taskId: TASK_ID,
    task: preview(),
    onWholeTask: () => {},
    ...over,
  };
}

/* ------------------------------------------------------------------------- */
/* 1. A cut preview asks once; a complete row asks nothing                   */
/* ------------------------------------------------------------------------- */

test("a cut preview asks the detail once and goes idle once the task was merged", async () => {
  reset();
  transport.answers.push({
    method: "GET",
    path: `/api/v1/pwnagent/board/${TASK_ID}`,
    status: 200,
    body: { data: whole() },
  });
  const merged: unknown[] = [];
  const host = render(props({ onWholeTask: (t) => merged.push(t) }));
  await waitFor(() => merged.length === 1, "the merged whole task");
  await waitFor(() => shown.state === "idle", "the settled state");
  assert.equal(detailCalls(), 1);
  assert.deepEqual(merged, [whole()]);
  unmount(host);
});

test("a complete row asks nothing at all", async () => {
  reset();
  const host = render(props({ task: whole() }));
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(shown.state, "idle");
  assert.equal(detailCalls(), 0);
  assert.deepEqual(transport.unexpected, []);
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 2. Losing the row and getting the same preview back asks again            */
/* ------------------------------------------------------------------------- */

test("the same preview read again after the row left the board asks a second time", async () => {
  reset();
  transport.answers.push({
    method: "GET",
    path: `/api/v1/pwnagent/board/${TASK_ID}`,
    status: 200,
    body: { data: whole() },
  });
  const merged: unknown[] = [];
  const onWholeTask = (t: unknown): void => {
    merged.push(t);
  };
  const host = render(props({ onWholeTask }));
  await waitFor(() => merged.length === 1, "the first whole task");
  await waitFor(() => shown.state === "idle", "the settled state");
  assert.equal(detailCalls(), 1);

  // The board loses the row: another run was opened (task null) — the whole
  // panel is gone, so nothing is on screen. Coming back to the first run is a
  // NEW open of the same preview: it must ask again.
  rerender(host, props({ task: null, runId: RUN_B, onWholeTask }));
  await waitFor(() => shown.state === "idle", "idle while the task is gone");
  assert.equal(detailCalls(), 1, "no request without a task");

  transport.answers.push({
    method: "GET",
    path: `/api/v1/pwnagent/board/${TASK_ID}`,
    status: 200,
    body: { data: whole() },
  });
  rerender(host, props({ onWholeTask }));
  await waitFor(() => detailCalls() === 2, "the second detail read after coming back");
  await waitFor(() => merged.length === 2, "the second merged whole task");
  await waitFor(() => shown.state === "idle", "the settled state again");
  assert.deepEqual(merged, [whole(), whole()]);
  assert.deepEqual(transport.unexpected, []);
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 3. A relay of the same preview does not ask again                         */
/* ------------------------------------------------------------------------- */

test("a relay re-render with the same preview (same stamp) does not ask again", async () => {
  reset();
  transport.answers.push({
    method: "GET",
    path: `/api/v1/pwnagent/board/${TASK_ID}`,
    status: 200,
    body: { data: whole() },
  });
  const merged: unknown[] = [];
  const host = render(props({ onWholeTask: (t) => merged.push(t) }));
  await waitFor(() => merged.length === 1, "the first whole task");
  await waitFor(() => shown.state === "idle", "the settled state");

  // Two more renders carrying the SAME preview object (a relay that changed
  // nothing: the board list was reconciled and kept the same row).
  rerender(host, props());
  rerender(host, props());
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(detailCalls(), 1, "no repeated detail read for an unchanged preview");
  assert.equal(merged.length, 1);
  assert.deepEqual(transport.unexpected, []);
  unmount(host);
});
