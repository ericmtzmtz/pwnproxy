/**
 * "Steps" of the task detail (`TaskSteps.tsx` + `useTaskSteps.ts` +
 * `taskStepsModel.ts`), mounted for real with Preact + happy-dom, network
 * stubbed at `apiFetch`.
 *
 * Contract: `GET /pwnagent/board/{task_id}/steps?after=&limit=100`
 * `{"data":[{"seq","attempt","step","at","text","calls":[{"tool","arguments",
 * "status","result","result_truncated"}]}],"has_more":false}`.
 *
 * Covered: the pure model (merge by seq, cursor with a pending call, attempts,
 * argument formatting, status words), and the mounted section: a pending call
 * answered under the same seq re-asks from `seq - 1`, two attempts, `text:
 * null`, HTML shown as text, pagination, the 10-page cap, a cursor that does
 * not move, a late answer of another task, a closed section asking nothing,
 * 404, 500 with Retry, a failed re-read keeping the steps, a call's own
 * <details> surviving a re-read, and the 5 s timer running only while
 * `in_progress` and stopped on unmount and when the task ends.
 *
 * Invented data only. No fixed waits: every step waits on an observable
 * change (or on a real clock the test controls).
 */

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { Window } from "happy-dom";
import { createRequire, registerHooks } from "node:module";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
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
  /** Path after `/api/v1/pwnagent/` (e.g. `board/<id>/steps`). */
  path: string;
  status: number;
  body: unknown;
  /** Hold the answer until the gate resolves. */
  gate?: Promise<void>;
  /** Repeatable answer: never consumed. */
  sticky?: boolean;
}

interface TransportState {
  calls: Array<{ method: string; path: string; query: string }>;
  answers: RoutedAnswer[];
  unexpected: string[];
}

const transport: TransportState = { calls: [], answers: [], unexpected: [] };
(globalThis as Record<string, unknown>).__taskStepsTransport = transport;

const require = createRequire(import.meta.url);
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;
const HOOKS_URL = pathToFileURL(require.resolve("preact/hooks")).href;
const PREACT_DIST = pathToFileURL(require.resolve("preact/package.json")).href.replace(/\/package\.json$/, "");

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "preact/jsx-runtime" || specifier === "preact/jsx-dev-runtime") {
      return next(JSX_RUNTIME_URL, context);
    }
    if (specifier === "preact") {
      return next(`${PREACT_DIST}/dist/preact.mjs`, context);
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
              "  const t = globalThis.__taskStepsTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const rel = url.pathname.replace('/api/v1/pwnagent/', '');",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  t.calls.push({ method, path: rel, query: url.search });",
              "  const hit = t.answers.find((a) => a.method === method && (a.path === rel || a.path === bare || a.path === url.pathname));",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  const bodyOfHit = hit.body;",
              "  if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "  if (hit.gate) await hit.gate;",
              "  return new Response(JSON.stringify(bodyOfHit), {",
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
(globalThis as Record<string, unknown>).Node = win.Node;
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;

process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

const preact = await import("preact");
const { TaskSteps } = await import(
  pathToFileURL(ROOT + "/src/components/agents/TaskSteps.tsx").href
);
const model = await import(
  pathToFileURL(ROOT + "/src/components/agents/taskStepsModel.ts").href
);

/* ------------------------------------------------------------------------- */
/* Fixtures and helpers                                                      */
/* ------------------------------------------------------------------------- */

function step(over: Record<string, unknown> = {}) {
  return {
    seq: 1,
    attempt: 1,
    step: 1,
    at: "2026-12-31T10:00:00Z",
    text: "Started the task.",
    calls: [],
    ...over,
  };
}

function call(over: Record<string, unknown> = {}) {
  return {
    tool: "replay_flow",
    arguments: '{"path":"/me","method":"GET"}',
    status: "ok",
    result: "200 OK",
    result_truncated: false,
    ...over,
  };
}

function reset(): void {
  transport.calls = [];
  transport.answers = [];
  transport.unexpected = [];
}

function answer(path: string, body: unknown, status = 200, extra: Partial<RoutedAnswer> = {}): void {
  transport.answers.push({ method: "GET", path, status, body, ...extra });
}

async function waitFor(what: string, predicate: () => boolean, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error(`waitFor timed out after ${timeoutMs} ms waiting for: ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/** A promise the test resolves by hand (to hold one answer on the wire). */
function hold(): { gate: Promise<void>; release: () => void } {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { gate, release };
}

/**
 * Take over `window.setInterval`/`clearInterval` so the test fires the 5 s
 * timer by hand (no real 5 s wait) and sees it cleared. The hook calls
 * `window.setInterval` explicitly (the page's own pair, not the bare global),
 * so patching `window` is what the section sees.
 */
let restorers: Array<() => void> = [];

function installIntervalSpy(captured: Array<{ fn: () => void; ms: number; id: number }>): {
  cleared: number[];
  restore: () => void;
} {
  const w = win as unknown as {
    setInterval: (fn: () => void, ms: number) => number;
    clearInterval: (id: number) => void;
  };
  const realSet = w.setInterval;
  const realClear = w.clearInterval;
  const cleared: number[] = [];
  let next = 1000;
  Object.defineProperty(win, "setInterval", {
    configurable: true,
    writable: true,
    value: (fn: () => void, ms: number): number => {
      next += 1;
      captured.push({ fn, ms, id: next });
      return next;
    },
  });
  Object.defineProperty(win, "clearInterval", {
    configurable: true,
    writable: true,
    value: (id: number): void => {
      // Only the ids this spy handed out are its business: a cleanup of a
      // real timer left by another mount (a Timeout object) goes to the real
      // pair, so nothing is leaked and the count stays about this spy.
      if (captured.some((c) => c.id === id)) {
        cleared.push(id);
        return;
      }
      realClear.call(win, id);
    },
  });
  let done = false;
  const restore = (): void => {
    if (done) return;
    done = true;
    Object.defineProperty(win, "setInterval", { configurable: true, writable: true, value: realSet });
    Object.defineProperty(win, "clearInterval", { configurable: true, writable: true, value: realClear });
  };
  restorers.push(restore);
  return { cleared, restore };
}

/** Set `document.visibilityState` (a getter in happy-dom) for one test. */
function setVisibility(state: "visible" | "hidden"): void {
  Object.defineProperty(win.document, "visibilityState", {
    configurable: true,
    get: () => state,
  });
}

let hosts: HTMLElement[] = [];

function mount(props: { taskId: string; updatedAt: string | null; status: string }): HTMLElement {
  const host = win.document.createElement("div") as unknown as HTMLElement;
  win.document.body.appendChild(host as never);
  hosts.push(host);
  preact.render(preact.h(TaskSteps as never, props as never), host as never);
  return host;
}

function unmount(host: HTMLElement): void {
  preact.render(null, host as never);
  host.remove();
  hosts = hosts.filter((h) => h !== host);
}

afterEach(() => {
  // Unmount everything first (it clears the section's timers), then put the
  // window's own timer pair back even when a test failed before restoring it,
  // so a broken timer stub never leaks into the next test.
  for (const host of hosts) {
    preact.render(null, host as never);
    host.remove();
  }
  hosts = [];
  win.document.body.innerHTML = "";
  setVisibility("visible");
  for (const restore of restorers.splice(0)) restore();
});

/** Text of every step's text block, in order (booleans/strings only). */
function stepTexts(host: HTMLElement): string[] {
  return Array.from(host.querySelectorAll("[data-step-text='true']")).map(
    (el) => (el.textContent ?? "").trim(),
  );
}

function stepSeqs(host: HTMLElement): string[] {
  return Array.from(host.querySelectorAll("[data-step-seq]")).map((el) =>
    el.getAttribute("data-step-seq") ?? "",
  );
}

function summaryText(host: HTMLElement): string {
  return (host.querySelector("summary")?.textContent ?? "").trim();
}

/** The `after` value each request carried, in order (null when none). */
function afters(): Array<number | null> {
  return transport.calls.map((c) => {
    const value = new URLSearchParams(c.query).get("after");
    return value === null ? null : Number(value);
  });
}

/* ------------------------------------------------------------------------- */
/* 1. Pure model                                                             */
/* ------------------------------------------------------------------------- */

test("model: mergeSteps orders by seq, replaces by seq and keeps the same array when nothing changed", () => {
  const a = step({ seq: 3, text: "three" });
  const b = step({ seq: 1, text: "one" });
  const first = model.mergeSteps([], [a]);
  const second = model.mergeSteps(first, [b]);
  assert.deepEqual(
    second.map((s: { seq: number; text: string | null }) => [s.seq, s.text]),
    [
      [1, "one"],
      [3, "three"],
    ],
  );
  // Same content again: the very same array comes back.
  assert.equal(model.mergeSteps(second, [b]), second);
  // A pending call answered under the same seq replaces that step.
  const pending = step({ seq: 5, text: null, calls: [call({ status: "pending", result: null })] });
  const done = step({ seq: 5, text: null, calls: [call({ status: "ok", result: "200 OK" })] });
  const withPending = model.mergeSteps(second, [pending]);
  const resolved = model.mergeSteps(withPending, [done]);
  assert.notEqual(resolved, withPending);
  assert.deepEqual(
    resolved.map((s: { seq: number; calls: Array<{ status: string }> }) => [s.seq, s.calls.map((c: { status: string }) => c.status)]),
    [
      [1, []],
      [3, []],
      [5, ["ok"]],
    ],
  );
});

test("model: resumeCursor is the step before the oldest pending call, else the highest seq", () => {
  assert.equal(model.resumeCursor([]), 0);
  const plain = [step({ seq: 4 }), step({ seq: 9 })];
  assert.equal(model.resumeCursor(plain), 9);
  const withPending = [
    step({ seq: 2 }),
    step({ seq: 5, calls: [call({ status: "pending", result: null })] }),
    step({ seq: 8, calls: [call({ status: "pending", result: null })] }),
  ];
  // Oldest pending is seq 5 -> re-read from 4.
  assert.equal(model.resumeCursor(withPending), 4);
  // Pending at seq 1 -> after 0 (never negative).
  assert.equal(
    model.resumeCursor([step({ seq: 1, calls: [call({ status: "pending", result: null })] })]),
    0,
  );
});

test("model: groupByAttempt labels only with more than one attempt", () => {
  const single = model.groupByAttempt([step({ seq: 1, attempt: 1 })]);
  assert.deepEqual(
    single.map((g: { id: number; label: string | null; steps: unknown[] }) => [g.id, g.label, g.steps.length]),
    [[1, null, 1]],
  );
  const two = model.groupByAttempt([
    step({ seq: 4, attempt: 2 }),
    step({ seq: 1, attempt: 1 }),
    step({ seq: 2, attempt: 1 }),
  ]);
  assert.deepEqual(
    two.map((g: { id: number; label: string | null; steps: Array<{ seq: number }> }) => [
      g.id,
      g.label,
      g.steps.map((s) => s.seq),
    ]),
    [
      [1, "Attempt 1", [1, 2]],
      [2, "Attempt 2", [4]],
    ],
  );
});

test("model: formatArguments indents JSON and leaves non-JSON text untouched, never throwing", () => {
  assert.equal(model.formatArguments('{"a":1,"b":[2]}'), '{\n  "a": 1,\n  "b": [\n    2\n  ]\n}');
  assert.equal(model.formatArguments("not json at all"), "not json at all");
  assert.equal(model.formatArguments(""), "");
});

test("model: status words are Done, Failed, Running; an unknown one keeps the server text", () => {
  assert.deepEqual(model.callStatusView("ok"), { tone: "ok", label: "Done" });
  assert.deepEqual(model.callStatusView("error"), { tone: "error", label: "Failed" });
  assert.deepEqual(model.callStatusView("pending"), { tone: "pending", label: "Running" });
  assert.deepEqual(model.callStatusView("throttled"), { tone: "unknown", label: "throttled" });
  assert.deepEqual(model.callStatusView(""), { tone: "unknown", label: "No status" });
});

test("model: stepsStateFor picks the state from what was read", () => {
  const base = { loaded: false, count: 0, failed: false, unavailable: false, inProgress: false };
  assert.equal(model.stepsStateFor(base), "loading");
  assert.equal(model.stepsStateFor({ ...base, loaded: true, inProgress: true }), "empty");
  assert.equal(model.stepsStateFor({ ...base, loaded: true }), "empty-done");
  assert.equal(model.stepsStateFor({ ...base, failed: true }), "failed");
  assert.equal(model.stepsStateFor({ ...base, unavailable: true }), "unavailable");
  assert.equal(model.stepsStateFor({ ...base, loaded: true, count: 3, failed: true }), "list");
});

/* ------------------------------------------------------------------------- */
/* 2. Mounted: a pending call answered under the same seq                    */
/* ------------------------------------------------------------------------- */

test("a pending call is re-read from the step before it and replaced by seq", async () => {
  reset();
  const path = "board/t-1/steps";
  // First read: steps 1..3, step 2 carries a pending call.
  answer(path, {
    data: [
      step({ seq: 1, text: "First." }),
      step({ seq: 2, text: null, calls: [call({ status: "pending", result: null })] }),
      step({ seq: 3, text: "Third." }),
    ],
    has_more: false,
  });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the first read", () => stepSeqs(host).length === 3);
  assert.equal(host.querySelector("[data-call-status='pending']") !== null, true);
  assert.equal(
    (host.querySelector("[data-call-result='waiting']")?.textContent ?? "").trim(),
    "Waiting for the result…",
  );

  // Re-read (updated_at moved): the pending call now has its result, same seq.
  answer(path, {
    data: [
      step({ seq: 2, text: null, calls: [call({ status: "ok", result: "200 OK" })] }),
    ],
    has_more: false,
  });
  const again = mount; // keep the same host; re-render with a new updated_at instead
  void again;
  preact.render(
    preact.h(TaskSteps as never, { taskId: "t-1", updatedAt: "u2", status: "in_progress" } as never),
    host as never,
  );
  await waitFor("the re-read", () => host.querySelector("[data-call-status='pending']") === null);
  const calls = transport.calls;
  // First read from 0; the re-read from the step BEFORE the pending one (2 - 1).
  assert.deepEqual(afters(), [0, 1]);
  assert.equal(new URLSearchParams(calls[1].query).get("limit"), "100");
  assert.deepEqual(stepSeqs(host), ["1", "2", "3"]);
  assert.deepEqual(stepTexts(host), ["First.", "Third."]);
  assert.equal(
    (host.querySelector("[data-call-result='text']")?.textContent ?? "").trim(),
    "200 OK",
  );
});

/* ------------------------------------------------------------------------- */
/* 3. Two attempts, text null and HTML as text                               */
/* ------------------------------------------------------------------------- */

test("two attempts are grouped with headings; text null shows the call with no gap", async () => {
  reset();
  const path = "board/t-1/steps";
  answer(path, {
    data: [
      step({ seq: 1, attempt: 1, text: "Attempt one." }),
      step({ seq: 2, attempt: 2, text: null, calls: [call({ status: "error", result: null })] }),
    ],
    has_more: false,
  });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "done" });
  // Closed by default for a done task: open it by hand.
  await waitFor("the closed section", () => summaryText(host) === "Steps");
  const details = host.querySelector("details") as HTMLDetailsElement;
  details.open = true;
  details.dispatchEvent(new win.Event("toggle") as never);
  await waitFor("the read after opening", () => stepSeqs(host).length === 2);
  assert.deepEqual(
    Array.from(host.querySelectorAll("[data-step-attempt]")).map((el) => el.getAttribute("data-step-attempt")),
    ["1", "2"],
  );
  assert.deepEqual(
    Array.from(host.querySelectorAll("h4")).map((el) => (el.textContent ?? "").trim()),
    ["Attempt 1", "Attempt 2"],
  );
  // The attempt 2 step has no text: no text block for it, the call is there.
  assert.deepEqual(stepTexts(host), ["Attempt one."]);
  assert.equal(
    (host.querySelector("[data-step-seq='2'] [data-call-result='none']")?.textContent ?? "").trim(),
    "No result",
  );
  assert.equal(host.querySelector("[data-call-status='error']") !== null, true);
});

test("target HTML is printed as text, never as markup", async () => {
  reset();
  const path = "board/t-1/steps";
  answer(path, {
    data: [
      step({
        seq: 1,
        text: '<img src=x onerror="alert(1)"> wrote this',
        calls: [call({ result: "<script>alert(2)</script> ok" })],
      }),
    ],
    has_more: false,
  });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the read", () => stepTexts(host).length === 1);
  assert.equal(host.querySelector("img") === null, true);
  assert.equal(host.querySelector("script") === null, true);
  assert.deepEqual(stepTexts(host), ['<img src=x onerror="alert(1)"> wrote this']);
  assert.equal(
    (host.querySelector("[data-call-result='text']")?.textContent ?? "").trim(),
    "<script>alert(2)</script> ok",
  );
});

/* ------------------------------------------------------------------------- */
/* 4. Pagination, the 10-page cap and a cursor that does not move            */
/* ------------------------------------------------------------------------- */

test("a read pages until has_more is false and stops at 10 pages, offering Load more steps", async () => {
  reset();
  const path = "board/t-1/steps";
  // 25 pages of 1 step each, all saying has_more: only 10 may be read.
  for (let i = 1; i <= 25; i += 1) {
    answer(path, { data: [step({ seq: i, text: `s${i}` })], has_more: true });
  }
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("ten pages read", () => transport.calls.length === 10, 10000);
  await waitFor("the list painted", () => stepSeqs(host).length === 10);
  // The cursor advanced page by page: after 0, 1, 2 ... 9.
  assert.deepEqual(afters(), [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
  assert.equal(host.querySelector("[data-steps-more='true']") !== null, true);
  // No 11th page was asked.
  await waitFor("still ten calls", () => transport.calls.length === 10, 200);
});

test("a page that does not move the cursor stops the read", async () => {
  reset();
  const path = "board/t-1/steps";
  // Page 1 moves the cursor (seq 7). Page 2 answers a step ALREADY read with
  // has_more true: the cursor stays at 7, so the read must stop there.
  answer(path, { data: [step({ seq: 7, text: "same" })], has_more: true });
  answer(path, { data: [step({ seq: 7, text: "same" })], has_more: true, sticky: true });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "done" });
  const details = host.querySelector("details") as HTMLDetailsElement;
  details.open = true;
  details.dispatchEvent(new win.Event("toggle") as never);
  await waitFor("the step painted", () => stepSeqs(host).length === 1);
  await waitFor("two pages read", () => transport.calls.length >= 2, 3000);
  // Give the loop a real chance to keep going if it were broken.
  await new Promise((resolve) => setTimeout(resolve, 60));
  assert.deepEqual(afters(), [0, 7]);
});

/* ------------------------------------------------------------------------- */
/* 5. Races, closed section, 404, 500 and a failed re-read                   */
/* ------------------------------------------------------------------------- */

test("a late answer of another task is dropped", async () => {
  reset();
  const gated = hold();
  answer("board/t-a/steps", { data: [step({ seq: 1, text: "from A" })], has_more: false }, 200, {
    gate: gated.gate,
  });
  const host = mount({ taskId: "t-a", updatedAt: "u1", status: "in_progress" });
  await waitFor("A's request on the wire", () => transport.calls.length === 1);
  // Another task takes over the section (its own component instance).
  unmount(host);
  const hostB = mount({ taskId: "t-b", updatedAt: "u1", status: "in_progress" });
  answer("board/t-b/steps", { data: [step({ seq: 1, text: "from B" })], has_more: false });
  await waitFor("B's step painted", () => stepTexts(hostB).includes("from B"));
  gated.release();
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(stepTexts(hostB).includes("from A"), false);
  assert.deepEqual(stepTexts(hostB), ["from B"]);
});

test("a closed section asks nothing", async () => {
  reset();
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "done" });
  await waitFor("the closed summary", () => summaryText(host) === "Steps");
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(transport.calls.length, 0);
  assert.equal(transport.unexpected.length, 0);
});

test("404 reads as not available and asks nothing again", async () => {
  reset();
  const path = "board/t-1/steps";
  answer(path, { detail: "Task not found" }, 404, { sticky: true });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the not-available note", () => host.querySelector("[data-steps-state='unavailable']") !== null);
  assert.equal(
    (host.querySelector("[data-steps-state='unavailable']")?.textContent ?? "").trim(),
    "Steps are not available for this task.",
  );
  // A row change asks nothing again (a 404 is final for this task).
  preact.render(
    preact.h(TaskSteps as never, { taskId: "t-1", updatedAt: "u2", status: "in_progress" } as never),
    host as never,
  );
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(transport.calls.length, 1);
  assert.equal(host.querySelector("[data-steps-state='failed']") === null, true);
});

test("500 shows Could not load the steps. and Retry reads again", async () => {
  reset();
  const path = "board/t-1/steps";
  answer(path, { detail: "boom" }, 500);
  answer(path, { data: [step({ seq: 1, text: "after retry" })], has_more: false });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "done" });
  const details = host.querySelector("details") as HTMLDetailsElement;
  details.open = true;
  details.dispatchEvent(new win.Event("toggle") as never);
  await waitFor("the failed note", () => host.querySelector("[data-steps-state='failed']") !== null);
  assert.equal(
    (host.querySelector("[data-steps-state='failed']")?.textContent ?? "").includes(
      "Could not load the steps.",
    ),
    true,
  );
  const retry = Array.from(host.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === "Retry",
  ) as HTMLButtonElement | undefined;
  assert.ok(retry, "the Retry button is there");
  retry!.click();
  await waitFor("the steps after Retry", () => stepTexts(host).includes("after retry"));
  assert.deepEqual(stepTexts(host), ["after retry"]);
});

test("a failed re-read keeps the steps already painted and offers Retry", async () => {
  reset();
  const path = "board/t-1/steps";
  answer(path, { data: [step({ seq: 1, text: "kept" })], has_more: false });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the first step", () => stepTexts(host).includes("kept"));
  answer(path, { detail: "boom" }, 500);
  preact.render(
    preact.h(TaskSteps as never, { taskId: "t-1", updatedAt: "u2", status: "in_progress" } as never),
    host as never,
  );
  await waitFor("the stale note", () => host.querySelector("[data-steps-stale='failed']") !== null);
  // The painted step is still there, never replaced by the error.
  assert.deepEqual(stepTexts(host), ["kept"]);
  assert.equal(host.querySelector("[data-steps-state='failed']") === null, true);
  assert.equal(
    (host.querySelector("[data-steps-stale='failed']")?.textContent ?? "").includes(
      "Could not load the steps.",
    ),
    true,
  );
});

/* ------------------------------------------------------------------------- */
/* 6. A re-read never folds a call's own block                               */
/* ------------------------------------------------------------------------- */

test("a re-read does not close a call block the person opened", async () => {
  reset();
  const path = "board/t-1/steps";
  answer(path, { data: [step({ seq: 1, calls: [call({ result: "first" })] })], has_more: false });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the call block", () => host.querySelector("[data-step-call] details") !== null);
  const callDetails = host.querySelector("[data-step-call] details") as HTMLDetailsElement;
  callDetails.open = true;
  callDetails.dispatchEvent(new win.Event("toggle") as never);
  answer(path, {
    data: [step({ seq: 1, calls: [call({ result: "first" })] })],
    has_more: false,
  });
  preact.render(
    preact.h(TaskSteps as never, { taskId: "t-1", updatedAt: "u2", status: "in_progress" } as never),
    host as never,
  );
  await waitFor("the re-read asked", () => transport.calls.length === 2);
  // The same block (keyed by seq) is still open, and still the same element.
  const after = host.querySelector("[data-step-call] details") as HTMLDetailsElement;
  assert.equal(after.open, true);
  assert.equal(after === callDetails, true);
});

/* ------------------------------------------------------------------------- */
/* 6b. A call summary shows its own chevron and keeps its words               */
/* ------------------------------------------------------------------------- */

test("every call summary carries a decorative chevron and reads the same words as before", async () => {
  reset();
  const path = "board/t-1/steps";
  answer(path, {
    data: [
      step({
        seq: 1,
        calls: [
          call({ tool: "replay_flow", status: "ok" }),
          call({ tool: "get_scope", status: "error", result: null }),
        ],
      }),
    ],
    has_more: false,
  });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the two calls", () => host.querySelectorAll("[data-step-call] summary").length === 2);

  const summaries = Array.from(host.querySelectorAll("[data-step-call] summary"));
  // Exactly one chevron per call summary, and it is hidden from assistive tech
  // so the accessible name stays the tool name plus its status word.
  assert.deepEqual(
    summaries.map((summary) => {
      const chevrons = Array.from(summary.querySelectorAll("svg[data-call-chevron]"));
      return [
        chevrons.length,
        chevrons.map((chevron) => chevron.getAttribute("aria-hidden")).join(","),
        chevrons.length === 0 ? 0 : Array.from(chevrons[0].querySelectorAll("path")).length,
      ];
    }),
    [
      [1, "true", 1],
      [1, "true", 1],
    ],
  );
  // No other svg lives in a call summary: the mark adds no words.
  assert.deepEqual(
    summaries.map((summary) => summary.querySelectorAll("svg").length),
    [1, 1],
  );
  // The words of the summary are the tool name and the status word, in order:
  // the chevron contributes nothing to `textContent` (flex gaps are layout,
  // not text).
  assert.deepEqual(
    summaries.map((summary) => (summary.textContent ?? "").replace(/\s+/g, " ").trim()),
    ["replay_flow✓Done", "get_scope✕Failed"],
  );
  // The section's own summary keeps its native triangle: no chevron there.
  assert.equal(host.querySelector("section > details > summary svg") === null, true);
});

test("a call summary turns its chevron on its own named group, not the section's", async () => {
  reset();
  const path = "board/t-1/steps";
  answer(path, {
    data: [step({ seq: 1, calls: [call({ status: "ok" })] })],
    has_more: false,
  });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the call", () => host.querySelector("[data-step-call] summary") !== null);
  const callDetails = host.querySelector("[data-step-call] details") as HTMLDetailsElement;
  const chevron = callDetails.querySelector("summary svg[data-call-chevron]") as SVGElement | null;
  const classes = chevron === null ? [] : [...chevron.classList];
  // A named group is what keeps the turn tied to THIS details: the section's
  // parent <details> carries no `group/call`, so opening it turns nothing.
  assert.equal(callDetails.classList.contains("group/call"), true);
  assert.equal(
    (host.querySelector("section > details") as HTMLElement).classList.contains("group/call"),
    false,
  );
  assert.deepEqual(classes, [
    "h-3",
    "w-3",
    "flex-none",
    "self-center",
    "text-muted-500",
    "transition-transform",
    "duration-150",
    "group-open/call:rotate-90",
    "motion-reduce:transition-none",
  ]);
});

/* ------------------------------------------------------------------------- */
/* 7. Timers: 5 s only while in_progress, cleared on unmount and at the end */
/* ------------------------------------------------------------------------- */

test("the 5 s timer re-reads while in_progress and stops when the task ends", async () => {
  reset();
  const path = "board/t-1/steps";
  const captured: Array<{ fn: () => void; ms: number; id: number }> = [];
  const clearSpy = installIntervalSpy(captured);
  answer(path, { data: [step({ seq: 1, text: "one" })], has_more: false, sticky: true });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the timer installed", () => captured.length === 1);
  assert.equal(captured[0].ms, 5000);
  await waitFor("the first read", () => stepTexts(host).includes("one"));
  const before = transport.calls.length;
  captured[0].fn();
  await waitFor("the polled read", () => transport.calls.length === before + 1);

  // A hidden page does not read.
  setVisibility("hidden");
  captured[0].fn();
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(transport.calls.length, before + 1);
  setVisibility("visible");

  // The task ends: the timer is cleared and ONE last read runs (never two
  // identical reads back to back: the row effect and the "task ended" effect
  // together ask exactly once).
  preact.render(
    preact.h(TaskSteps as never, { taskId: "t-1", updatedAt: "u1", status: "done" } as never),
    host as never,
  );
  await waitFor("the timer cleared", () => clearSpy.cleared.includes(captured[0].id), 1000);
  await waitFor("the last read", () => transport.calls.length === before + 2);
  await new Promise((resolve) => setTimeout(resolve, 60));
  // Exactly ONE extra read for the ending (never two identical reads).
  assert.equal(transport.calls.length, before + 2, `calls ${JSON.stringify(afters())}`);
  assert.deepEqual(afters(), [0, 1, 1]);
  // No timer is installed for the finished task: a second render of the same
  // finished task installs no timer.
  preact.render(
    preact.h(TaskSteps as never, { taskId: "t-1", updatedAt: "u2", status: "done" } as never),
    host as never,
  );
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(captured.length, 1);
  assert.deepEqual(clearSpy.cleared, [captured[0].id]);
  clearSpy.restore();
});

test("unmounting clears the running timer", async () => {
  reset();
  const path = "board/t-1/steps";
  const captured: Array<{ fn: () => void; id: number }> = [];
  const clearSpy = installIntervalSpy(captured);
  answer(path, { data: [step({ seq: 1, text: "one" })], has_more: false, sticky: true });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the timer installed", () => captured.length === 1);
  assert.equal(captured[0].ms, 5000);
  unmount(host);
  // The hook clears the timer it installed: the same id, once.
  await waitFor("the timer cleared", () => clearSpy.cleared.length === 1, 1000);
  assert.deepEqual(clearSpy.cleared, [captured[0].id]);
  clearSpy.restore();
});

/* ------------------------------------------------------------------------- */
/* 8. Summary count and states                                               */
/* ------------------------------------------------------------------------- */

test("the summary shows the count once read, and the empty state depends on the task state", async () => {
  reset();
  const path = "board/t-1/steps";
  answer(path, { data: [], has_more: false });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the empty running note", () => host.querySelector("[data-steps-state='empty']") !== null);
  assert.equal(summaryText(host), "Steps · 0");
  assert.equal(
    (host.querySelector("[data-steps-state='empty']")?.textContent ?? "").trim(),
    "No steps yet.",
  );
  unmount(host);

  answer(path, { data: [], has_more: false });
  const host2 = mount({ taskId: "t-1", updatedAt: "u1", status: "done" });
  const details = host2.querySelector("details") as HTMLDetailsElement;
  details.open = true;
  details.dispatchEvent(new win.Event("toggle") as never);
  await waitFor("the empty done note", () => host2.querySelector("[data-steps-state='empty-done']") !== null);
  assert.equal(
    (host2.querySelector("[data-steps-state='empty-done']")?.textContent ?? "").trim(),
    "No steps were recorded for this task.",
  );
  // A truncated result says so; the list carries no aria-live.
  unmount(host2);
  answer(path, {
    data: [step({ seq: 1, calls: [call({ result_truncated: true })] })],
    has_more: false,
  });
  const host3 = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the truncated note", () => host3.querySelector("[data-call-truncated='true']") !== null);
  assert.equal(
    (host3.querySelector("[data-call-truncated='true']")?.textContent ?? "").trim(),
    "Result shortened.",
  );
  assert.equal(host3.querySelector("[aria-live]") === null, true);
  unmount(host3);
});

/* ------------------------------------------------------------------------- */
/* 9. "Load more", Retry, the page cursor inside one read, a re-read asked   */
/*    while one runs, closing half-way and unmounting                        */
/* ------------------------------------------------------------------------- */

test("Load more steps continues from the highest seq read and keeps what is painted", async () => {
  reset();
  const path = "board/t-1/steps";
  // Ten pages of one step each, all has_more: the 10-page cap stops the read.
  for (let i = 1; i <= 30; i += 1) {
    answer(path, { data: [step({ seq: i, text: `s${i}` })], has_more: true });
  }
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("ten pages read", () => transport.calls.length === 10, 10000);
  await waitFor("the list painted", () => stepSeqs(host).length === 10);
  assert.deepEqual(afters(), [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);

  // "Load more steps": the next read starts at the highest seq on screen (10)
  // and keeps everything already painted.
  const more = host.querySelector("[data-steps-more='true']") as HTMLButtonElement;
  more.click();
  await waitFor("ten more pages", () => transport.calls.length === 20, 10000);
  await waitFor("twenty steps painted", () => stepSeqs(host).length === 20);
  assert.deepEqual(
    afters().slice(10),
    [10, 11, 12, 13, 14, 15, 16, 17, 18, 19],
  );
  assert.deepEqual(stepSeqs(host).slice(0, 3), ["1", "2", "3"]);
  assert.deepEqual(stepSeqs(host).slice(-1), ["20"]);
});

test("Load more starts at the highest seq read, not at a pending step older than it", async () => {
  reset();
  const path = "board/t-1/steps";
  // First read: step 1 carries a pending call, then steps 2..10 follow with
  // has_more true; the cap of 10 pages stops at seq 10.
  answer(path, {
    data: [step({ seq: 1, text: null, calls: [call({ status: "pending", result: null })] })],
    has_more: true,
  });
  for (let i = 2; i <= 30; i += 1) {
    answer(path, { data: [step({ seq: i, text: `s${i}` })], has_more: true });
  }
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("ten pages read", () => transport.calls.length === 10, 10000);
  await waitFor("the list painted", () => stepSeqs(host).length === 10);
  assert.deepEqual(afters(), [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);

  // "Load more steps" must continue at 10 (the highest seq read), never at 0
  // or 1 (the pending step's cursor).
  const more = host.querySelector("[data-steps-more='true']") as HTMLButtonElement;
  more.click();
  await waitFor("the next ten pages", () => transport.calls.length === 20, 10000);
  assert.deepEqual(afters().slice(10), [10, 11, 12, 13, 14, 15, 16, 17, 18, 19]);
  await waitFor("twenty steps painted", () => stepSeqs(host).length === 20);
});

test("a pending step older than 100 steps behind does not pin the page cursor", async () => {
  reset();
  const path = "board/t-1/steps";
  // Page 1: step 1 is pending and 99 steps follow it (seq 1..100), has_more.
  const page1 = [step({ seq: 1, text: null, calls: [call({ status: "pending", result: null })] })];
  for (let i = 2; i <= 100; i += 1) page1.push(step({ seq: i, text: `s${i}` }));
  answer(path, { data: page1, has_more: true });
  answer(path, { data: [step({ seq: 101, text: "s101" })], has_more: false });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the pages read", () => transport.calls.length === 2, 5000);
  await waitFor("the last step painted", () => stepSeqs(host).includes("101"));
  // Page 2 was asked from 100 (the highest seq of page 1), not from 0 (the
  // cursor `resumeCursor` would give for the pending step 1).
  assert.deepEqual(afters(), [0, 100]);
});

test("Retry keeps the steps already painted; Loading only shows while nothing was read", async () => {
  reset();
  const path = "board/t-1/steps";
  // First read paints step 1. The task is running, so a row change re-reads.
  answer(path, { data: [step({ seq: 1, text: "kept" })], has_more: false });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the first step", () => stepSeqs(host).length === 1);

  // The re-read fails with 500: the painted step stays, with a stale note.
  answer(path, { detail: "boom" }, 500);
  preact.render(
    preact.h(TaskSteps as never, { taskId: "t-1", updatedAt: "u2", status: "in_progress" } as never),
    host as never,
  );
  await waitFor("the stale note", () => host.querySelector("[data-steps-stale='failed']") !== null);
  assert.deepEqual(stepTexts(host), ["kept"]);

  // Retry: the panel is never emptied, and "Loading steps…" never appears.
  answer(path, { data: [step({ seq: 1, text: "kept" }), step({ seq: 2, text: "read again" })], has_more: false });
  const retry = host.querySelector("[data-steps-stale='failed'] button") as HTMLButtonElement;
  retry.click();
  assert.equal(host.querySelector("[data-steps-state='loading']") === null, true);
  await waitFor("the retry read", () => stepTexts(host).includes("read again"));
  assert.deepEqual(stepTexts(host), ["kept", "read again"]);
  assert.deepEqual(afters(), [0, 1, 1]);
});

test("Retry after a 404 is not offered, and no read happens again", async () => {
  reset();
  const path = "board/t-1/steps";
  answer(path, { detail: "Task not found" }, 404, { sticky: true });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the not-available note", () => host.querySelector("[data-steps-state='unavailable']") !== null);
  assert.equal(host.querySelector("button") === null, true);
  assert.equal(transport.calls.length, 1);
  // A row change asks nothing again.
  preact.render(
    preact.h(TaskSteps as never, { taskId: "t-1", updatedAt: "u2", status: "done" } as never),
    host as never,
  );
  await new Promise((resolve) => setTimeout(resolve, 40));
  assert.deepEqual(afters(), [0]);
});

test("a row change that lands while a read is running is not lost: it runs after, never overlapping", async () => {
  reset();
  const path = "board/t-1/steps";
  // The 5 s timer is taken over so only the row changes ask: the test is
  // about the re-reads asked while one read is on the wire.
  const captured: Array<{ fn: () => void; ms: number; id: number }> = [];
  installIntervalSpy(captured);
  const gated = hold();
  answer(path, { data: [step({ seq: 1, text: "first" })], has_more: false }, 200, {
    gate: gated.gate,
  });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("the timer installed", () => captured.length === 1);
  await waitFor("the first read on the wire", () => transport.calls.length === 1);

  // A re-read is asked while the first read is still on the wire (the 5 s
  // timer fires). It must not be lost: it runs once the first read ends.
  answer(path, {
    data: [step({ seq: 1, text: "first" }), step({ seq: 2, text: "second" })],
    has_more: false,
  });
  captured[0].fn();
  await new Promise((resolve) => setTimeout(resolve, 20));
  // Still one read on the wire: the re-read waits.
  assert.equal(transport.calls.length, 1);

  gated.release();
  await waitFor("the remembered re-read ran", () => transport.calls.length === 2, 5000);
  await waitFor("the new step painted", () => stepTexts(host).includes("second"));
  // The remembered read started at the highest step read so far (1), never
  // from 0, and only one extra read ran.
  await new Promise((resolve) => setTimeout(resolve, 60));
  assert.equal(transport.calls.length, 2);
  assert.deepEqual(afters(), [0, 1]);
  assert.deepEqual(stepSeqs(host), ["1", "2"]);
});

test("a remembered re-read is dropped when the task changed or the section was unmounted", async () => {
  reset();
  const gated = hold();
  answer("board/t-a/steps", { data: [step({ seq: 1, text: "from A" })], has_more: false }, 200, {
    gate: gated.gate,
  });
  const host = mount({ taskId: "t-a", updatedAt: "u1", status: "in_progress" });
  await waitFor("A's read on the wire", () => transport.calls.length === 1);
  preact.render(
    preact.h(TaskSteps as never, { taskId: "t-a", updatedAt: "u2", status: "in_progress" } as never),
    host as never,
  );
  // Unmount with the read still on the wire: the late answer paints nothing
  // and the remembered re-read never runs.
  unmount(host);
  gated.release();
  await new Promise((resolve) => setTimeout(resolve, 60));
  assert.equal(transport.calls.length, 1);
  assert.deepEqual(afters(), [0]);
});

test("closing the section half-way through a read stops it; reopening reads again", async () => {
  reset();
  const path = "board/t-1/steps";
  // A read that pages: page 1 held on the wire so the close lands mid-read.
  const gated = hold();
  answer(path, { data: [step({ seq: 1, text: "s1" })], has_more: true }, 200, { gate: gated.gate });
  answer(path, { data: [step({ seq: 2, text: "s2" })], has_more: true, sticky: true });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "done" });
  // Open by hand (a done task starts closed).
  const details = host.querySelector("details") as HTMLDetailsElement;
  details.open = true;
  details.dispatchEvent(new win.Event("toggle") as never);
  await waitFor("the first page on the wire", () => transport.calls.length === 1);

  // Close while page 1 is still in flight: its answer must not be painted and
  // page 2 must never be asked.
  details.open = false;
  details.dispatchEvent(new win.Event("toggle") as never);
  gated.release();
  await new Promise((resolve) => setTimeout(resolve, 60));
  // No second page was asked and nothing was painted.
  assert.equal(transport.calls.length, 1);
  assert.equal(stepSeqs(host).length, 0);

  // Reopen: the row is read again from 0 (the poison page-2 answer is gone).
  transport.answers.length = 0;
  answer(path, { data: [step({ seq: 9, text: "s9" })], has_more: false });
  details.open = true;
  details.dispatchEvent(new win.Event("toggle") as never);
  await waitFor("a read after reopening", () => transport.calls.length === 2, 5000);
  await waitFor("the reopened step painted", () => stepTexts(host).includes("s9"));
  assert.deepEqual(afters(), [0, 0]);
});

test("a late page after unmount paints nothing and asks no more pages", async () => {
  reset();
  const path = "board/t-1/steps";
  const gated = hold();
  answer(path, { data: [step({ seq: 1, text: "s1" })], has_more: true }, 200, { gate: gated.gate });
  answer(path, { data: [step({ seq: 2, text: "s2" })], has_more: false, sticky: true });
  const host = mount({ taskId: "t-1", updatedAt: "u1", status: "in_progress" });
  await waitFor("page one on the wire", () => transport.calls.length === 1);
  unmount(host);
  gated.release();
  await new Promise((resolve) => setTimeout(resolve, 60));
  // No second page was asked after the teardown.
  assert.equal(transport.calls.length, 1);
  assert.deepEqual(afters(), [0]);
});

test("model: a finished call with an empty or blank result reads No result, never a blank block", () => {
  assert.deepEqual(model.callResultView(call({ status: "ok", result: "" })), {
    text: "No result",
    waiting: false,
    none: true,
  });
  assert.deepEqual(model.callResultView(call({ status: "error", result: "   \n " })), {
    text: "No result",
    waiting: false,
    none: true,
  });
  // A pending call with no result waits; a pending call that already has text
  // shows that text.
  assert.deepEqual(model.callResultView(call({ status: "pending", result: null })), {
    text: "Waiting for the result…",
    waiting: true,
    none: false,
  });
  // Real content is kept exactly as it came.
  assert.deepEqual(model.callResultView(call({ status: "ok", result: "200 OK" })), {
    text: "200 OK",
    waiting: false,
    none: false,
  });
  assert.deepEqual(model.callResultView(call({ status: "ok", result: " padded " })), {
    text: " padded ",
    waiting: false,
    none: false,
  });
});


