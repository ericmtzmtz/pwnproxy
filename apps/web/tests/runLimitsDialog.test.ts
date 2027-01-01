/**
 * DOM behaviour of the «Change limits» dialog of a run (Preact + happy-dom,
 * real mount). Contract: `docs/api.md` "Run limits and mode", section "PATCH
 * /pwnagent/runs/{run_id}/limits".
 *
 * Covers what the pure model cannot see:
 *
 * - the PATCH body of both buttons (exact `limits` + `resume`), hours → seconds;
 * - a run's own limits win over the saved defaults; a `null` field starts
 *   empty and neither travels nor fails untouched;
 * - «Save limits» alone on a running run, «Save and continue» as the primary
 *   button only on a paused one;
 * - both disabled with nothing changed; a double click sends one request;
 * - invalid input sends nothing and focuses the first refused field;
 * - a `422 {detail:{field, message}}` lands on its field (now enabled) with
 *   focus there, keeping what was typed;
 * - `409 other_run_active` offers «Open that run» with the server's text;
 * - a failed `GET /limits` shows its notice and a working Retry;
 * - a live `autonomy` update while open never overwrites what was typed;
 * - a late answer of a run the workspace left behind is dropped.
 *
 * Invented data only: the network is stubbed at `apiFetch`.
 */

import { afterEach, test } from "node:test";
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
  gate?: Promise<void>;
  sticky?: boolean;
}

interface TransportState {
  calls: Array<{ method: string; path: string; body: unknown }>;
  answers: RoutedAnswer[];
  unexpected: string[];
  delivered: number;
  gated: number;
}

const transport: TransportState = { calls: [], answers: [], unexpected: [], delivered: 0, gated: 0 };
(globalThis as Record<string, unknown>).__runLimitsTransport = transport;

const require = createRequire(import.meta.url);
const PREACT_DIST = pathToFileURL(require.resolve("preact/package.json")).href.replace(/\/package\.json$/, "");
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;
const HOOKS_URL = pathToFileURL(require.resolve("preact/hooks")).href;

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
              "  const t = globalThis.__runLimitsTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const rel = url.pathname.replace('/api/v1/pwnagent/', '');",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  const hasBody = Boolean(init && init.body);",
              "  const body = hasBody ? JSON.parse(String(init.body)) : null;",
              "  t.calls.push({ method, path: rel, body });",
              "  const hit = t.answers.find((a) => a.method === method && (a.path === rel || a.path === bare || a.path === url.pathname));",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  const bodyOfHit = hit.body;",
              "  if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "  if (hit.gate) { t.gated += 1; await hit.gate; }",
              "  t.delivered += 1;",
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
const { RunLimitsDialog } = await import(
  pathToFileURL(ROOT + "/src/components/agents/RunLimitsDialog.tsx").href
);

/* ------------------------------------------------------------------------- */
/* Fixtures and helpers                                                      */
/* ------------------------------------------------------------------------- */

/** The catalogue `GET /limits`: saved defaults are NOT the run's own values. */
const LIMITS = {
  mode: "ask_me",
  modes: [
    { id: "ask_me", label: "Ask me" },
    { id: "yolo", label: "YOLO" },
  ],
  limits: [
    { key: "cost_usd", label: "Cost", unit: "usd", value: 5, default: 5, min: 0.5, max: 500, required_in: ["ask_me", "yolo"] },
    { key: "duration_s", label: "Duration", unit: "seconds", value: 14400, default: 14400, min: 600, max: 259200, required_in: ["ask_me", "yolo"] },
    { key: "llm_calls", label: "Model calls", unit: "calls", value: 1000, default: 1000, min: 10, max: 50000, required_in: ["ask_me", "yolo"] },
    { key: "requests_per_host", label: "Requests per host", unit: "requests", value: 1000, default: 1000, min: 1, max: 100000, required_in: ["ask_me", "yolo"] },
    { key: "idle_turns", label: "Turns without progress", unit: "turns", value: 5, default: 5, min: 1, max: 50, required_in: ["ask_me", "yolo"] },
  ],
};

/** A run whose own limits differ from the saved defaults, one of them unset. */
function runWith(over: Record<string, unknown> = {}, state = "running"): Record<string, unknown> {
  return {
    id: "r-one",
    status: state === "paused" ? "paused" : "running",
    started_at: "2027-01-01T10:00:00Z",
    ended_at: null,
    model_policy: null,
    host_request_budget: null,
    summary: null,
    last_event_id: 1,
    autonomy: {
      state,
      state_label: state === "paused" ? "Paused" : "Running",
      can_pause: true,
      can_resume: state === "paused",
      resume_blocked_reason: null,
      pause: null,
      mode: "ask_me",
      limits: {
        cost_usd: 2,
        duration_s: 3600,
        llm_calls: 100,
        requests_per_host: 50,
        idle_turns: null,
      },
      usage: {
        cost_usd: 1.25,
        duration_s: 1860,
        llm_calls: 42,
        requests: [{ host: "api.example.test", sent: 7, exhausted: false }],
        idle_turns: 1,
      },
    },
    ...over,
  };
}

/** The `200 {run}` an accepted PATCH answers. */
const SAVED_RUN = {
  run: { ...runWith({ id: "r-one" }), autonomy: { ...(runWith().autonomy as object), state: "running" } },
};

function reset(): void {
  transport.calls = [];
  transport.answers = [];
  transport.unexpected = [];
  transport.delivered = 0;
  transport.gated = 0;
  focusRecords = [];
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

function answer(method: string, path: string, body: unknown, status = 200, extra: Partial<RoutedAnswer> = {}): void {
  transport.answers.push({ method, path, status, body, ...extra });
}

function stubLimits(body: unknown = LIMITS, status = 200, extra: Partial<RoutedAnswer> = {}): void {
  answer("GET", "limits", body, status, extra);
}

/** The PATCH of `r-one`'s limits: the path as the transport strips the API prefix. */
function stubPatch(body: unknown = SAVED_RUN, status = 200, extra: Partial<RoutedAnswer> = {}): void {
  answer("PATCH", "runs/r-one/limits", body, status, extra);
}

interface DialogProps {
  open: boolean;
  onClose: () => void;
  run: Record<string, unknown>;
  isCurrentRun: () => boolean;
  onSaved: (run: unknown, resumed: boolean) => void;
  onOpenRun: (runId: string) => void;
}

function props(over: Partial<DialogProps> = {}): DialogProps {
  return {
    open: true,
    onClose: () => {},
    run: runWith(),
    isCurrentRun: () => true,
    onSaved: () => {},
    onOpenRun: () => {},
    ...over,
  };
}

let host: HTMLElement | null = null;

function mount(p: DialogProps): HTMLElement {
  host = win.document.createElement("div") as unknown as HTMLElement;
  win.document.body.appendChild(host as never);
  preact.render(preact.h(RunLimitsDialog as never, p as never), host as never);
  return host;
}

/** Render again into the same host (a new `autonomy` from a live update, say). */
function rerender(p: DialogProps): void {
  preact.render(preact.h(RunLimitsDialog as never, p as never), host as never);
}

afterEach(() => {
  if (host !== null) {
    preact.render(null, host as never);
    host.remove();
    host = null;
  }
  reset();
});

async function flushRender(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
}

function el(root: HTMLElement, selector: string): HTMLElement {
  const found = root.querySelector(selector);
  assert.ok(found, `expected ${selector}`);
  return found as unknown as HTMLElement;
}

function field(root: HTMLElement, key: string): HTMLInputElement {
  return el(root, `input[id="agents-run-limits-${key}"]`) as unknown as HTMLInputElement;
}

function button(root: HTMLElement, label: string): HTMLButtonElement {
  const found = Array.from(root.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === label,
  );
  assert.ok(found, `the ${label} button`);
  return found as unknown as HTMLButtonElement;
}

function hasButton(root: HTMLElement, label: string): boolean {
  return Array.from(root.querySelectorAll("button")).some(
    (b) => (b.textContent ?? "").trim() === label,
  );
}

/** Wait until `GET /limits` is decided and the fields are rendered. */
async function ready(root: HTMLElement): Promise<void> {
  await waitFor("the limits read to settle (fields or unavailable notice)", () =>
    root.querySelector('input[id="agents-run-limits-cost_usd"]') !== null ||
    root.querySelector("[data-limits-unavailable]") !== null,
  );
}

interface FocusRecord {
  id: string;
  disabled: boolean;
}
let focusRecords: FocusRecord[] = [];
{
  const proto = win.HTMLElement.prototype as unknown as { focus: () => void };
  const realFocus = proto.focus;
  proto.focus = function focus(this: HTMLElement): void {
    focusRecords.push({
      id: (this as HTMLInputElement).id ?? "",
      disabled: this.hasAttribute("disabled"),
    });
    realFocus.call(this);
  };
}
function focusLog(): FocusRecord[] {
  return focusRecords;
}

function fire(target: Element, type: string): void {
  const Ctor = type === "click" ? win.MouseEvent : win.Event;
  target.dispatchEvent(new Ctor(type, { bubbles: true, cancelable: true }) as never);
}

async function typeInto(root: HTMLElement, key: string, text: string): Promise<void> {
  const input = field(root, key);
  input.focus();
  input.value = text;
  fire(input, "input");
  await waitFor(`the ${key} field to render ${JSON.stringify(text)}`, () => input.value === text);
  await flushRender();
}

function patchCalls(): Array<{ method: string; path: string; body: unknown }> {
  return transport.calls.filter((c) => c.method === "PATCH" && c.path === "runs/r-one/limits");
}

function patchCall(): { method: string; path: string; body: unknown } {
  const all = patchCalls();
  assert.equal(all.length, 1, "exactly one PATCH");
  return all[0]!;
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

test("the fields start from the run's own limits, not the saved defaults", async () => {
  stubLimits();
  const root = mount(props());
  await ready(root);
  // The catalogue says 5 usd / 14400 s / 1000 calls; the run's own are 2 / 1 h / 100.
  assert.equal(field(root, "cost_usd").value, "2");
  assert.equal(field(root, "duration_s").value, "1");
  assert.equal(field(root, "llm_calls").value, "100");
  assert.equal(field(root, "requests_per_host").value, "50");
  // `idle_turns: null` starts empty.
  assert.equal(field(root, "idle_turns").value, "");
  // No mode radios: the mode is fixed at kick.
  assert.equal(root.querySelector('input[type="radio"]'), null);
  const text = (root.textContent ?? "").replace(/\s+/g, " ");
  assert.ok(text.includes("The mode cannot be changed after the run starts."));
});

test("each field shows what has been used so far", async () => {
  stubLimits();
  const root = mount(props());
  await ready(root);
  assert.equal(el(root, '[data-used-for="cost_usd"]').textContent?.trim(), "Used so far: $1.25");
  assert.equal(el(root, '[data-used-for="llm_calls"]').textContent?.trim(), "Used so far: 42");
  assert.equal(el(root, '[data-used-for="duration_s"]').textContent?.trim(), "Used so far: 31m 00s");
});

test("both buttons are disabled while nothing changed", async () => {
  stubLimits();
  const root = mount(props({ run: runWith({}, "paused") }));
  await ready(root);
  assert.equal(button(root, "Save limits").disabled, true);
  assert.equal(button(root, "Save and continue").disabled, true);
});

test("Save limits sends only the changed keys with resume:false, hours to seconds", async () => {
  stubLimits();
  stubPatch();
  let saved: { run: unknown; resumed: boolean } | null = null;
  let closed = false;
  const root = mount(
    props({
      onSaved: (run, resumed) => {
        saved = { run, resumed };
      },
      onClose: () => {
        closed = true;
      },
    }),
  );
  await ready(root);
  await typeInto(root, "cost_usd", "3.5");
  await typeInto(root, "duration_s", "2.5");
  assert.equal(button(root, "Save limits").disabled, false);
  fire(button(root, "Save limits"), "click");
  await waitFor("the PATCH to be sent", () => patchCalls().length === 1);
  assert.deepEqual(patchCall().body, {
    limits: { cost_usd: 3.5, duration_s: 9000 },
    resume: false,
  });
  await waitFor("the save to be reported", () => saved !== null);
  assert.equal(saved!.resumed, false);
  assert.equal(closed, true, "the dialog closes on a saved change");
});

test("Save and continue is offered only when paused, and sends resume:true as the primary button", async () => {
  stubLimits();
  const running = mount(props());
  await ready(running);
  assert.equal(hasButton(running, "Save and continue"), false, "no Continue on a running run");
  preact.render(null, host as never);
  host?.remove();
  host = null;
  reset();

  stubLimits();
  stubPatch();
  const paused = mount(props({ run: runWith({}, "paused") }));
  await ready(paused);
  assert.equal(hasButton(paused, "Save and continue"), true);
  await typeInto(paused, "llm_calls", "200");
  fire(button(paused, "Save and continue"), "click");
  await waitFor("the PATCH to be sent", () => patchCalls().length === 1);
  assert.deepEqual(patchCall().body, { limits: { llm_calls: 200 }, resume: true });
});

test("an untouched null limit is neither sent nor an error", async () => {
  stubLimits();
  stubPatch();
  const root = mount(props());
  await ready(root);
  assert.equal(field(root, "idle_turns").value, "");
  await typeInto(root, "cost_usd", "4");
  fire(button(root, "Save limits"), "click");
  await waitFor("the PATCH to be sent", () => patchCalls().length === 1);
  assert.deepEqual(patchCall().body, { limits: { cost_usd: 4 }, resume: false });
});

test("an invalid field blocks the save and focuses the first refused field", async () => {
  stubLimits();
  stubPatch();
  const root = mount(props());
  await ready(root);
  await typeInto(root, "llm_calls", "50001");
  focusRecords = [];
  fire(button(root, "Save limits"), "click");
  await waitFor("the refused field to be marked invalid", () =>
    field(root, "llm_calls").getAttribute("aria-invalid") === "true",
  );
  await waitFor("the focus to land on the refused field", () => focusLog().length === 1);
  assert.equal(patchCalls().length, 0, "nothing was sent");
  assert.deepEqual(focusLog()[0], { id: "agents-run-limits-llm_calls", disabled: false });
  assert.equal(win.document.activeElement, field(root, "llm_calls"));
});

test("a 422 puts the server's sentence on its field and focuses it, keeping what was typed", async () => {
  stubLimits();
  stubPatch(
    { detail: { field: "limits.cost_usd", message: "cost_usd must be greater than the 1.25 used." } },
    422,
  );
  const root = mount(props());
  await ready(root);
  await typeInto(root, "cost_usd", "1");
  focusRecords = [];
  fire(button(root, "Save limits"), "click");
  await waitFor("the server's message on the refused field", () =>
    (root.textContent ?? "").includes("cost_usd must be greater than the 1.25 used."),
  );
  await waitFor("the focus to land on the refused field", () => focusLog().length === 1);
  assert.equal(field(root, "cost_usd").value, "1", "nothing typed is lost");
  assert.equal(field(root, "cost_usd").getAttribute("aria-invalid"), "true");
  assert.deepEqual(focusLog()[0], { id: "agents-run-limits-cost_usd", disabled: false });
  assert.equal(win.document.activeElement, field(root, "cost_usd"));
  assert.deepEqual(patchCall().body, { limits: { cost_usd: 1 }, resume: false });
});

test("a 409 other_run_active shows the server's text and offers to open that run", async () => {
  stubLimits();
  stubPatch(
    {
      detail: {
        code: "other_run_active",
        text: "Another run is active: r-other.",
        run_id: "r-other",
      },
    },
    409,
  );
  let opened: string | null = null;
  let closed = false;
  const root = mount(
    props({
      onOpenRun: (id) => {
        opened = id;
      },
      onClose: () => {
        closed = true;
      },
    }),
  );
  await ready(root);
  await typeInto(root, "cost_usd", "4");
  fire(button(root, "Save limits"), "click");
  await waitFor("the conflict sentence", () => (root.textContent ?? "").includes("Another run is active: r-other."));
  const open = button(root, "Open that run");
  fire(open, "click");
  await waitFor("the other run to be opened", () => opened !== null);
  assert.equal(opened, "r-other");
  assert.equal(closed, true);
});

test("a failed GET /limits shows its notice and Retry reads again", async () => {
  stubLimits({ detail: "boom" }, 500);
  const root = mount(props());
  await ready(root);
  assert.ok(root.querySelector("[data-limits-unavailable]"));
  assert.equal(root.querySelector('input[id="agents-run-limits-cost_usd"]'), null, "no fields yet");
  stubLimits();
  const answersBefore = transport.delivered;
  fire(button(root, "Retry"), "click");
  await waitFor("the retry's answer to be delivered", () => transport.delivered > answersBefore);
  await ready(root);
  assert.equal(root.querySelector("[data-limits-unavailable]"), null);
  assert.equal(field(root, "cost_usd").value, "2");
});

test("a live autonomy update while open never overwrites what was typed", async () => {
  stubLimits();
  const root = mount(props({ run: runWith() }));
  await ready(root);
  await typeInto(root, "cost_usd", "9");
  // The run changed elsewhere (usage grew, limits re-read): a new autonomy
  // object with other limits arrives while the dialog is open.
  const live = runWith();
  (live.autonomy as { limits: Record<string, unknown> }).limits = {
    cost_usd: 77,
    duration_s: 7200,
    llm_calls: 900,
    requests_per_host: 50,
    idle_turns: null,
  };
  (live.autonomy as { usage: Record<string, unknown> }).usage = { cost_usd: 5 };
  rerender(props({ run: live }));
  await flushRender();
  assert.equal(field(root, "cost_usd").value, "9", "what was typed stays");
  assert.equal(field(root, "llm_calls").value, "100", "the draft is not refilled");
});

test("a double click sends a single PATCH", async () => {
  stubLimits();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  stubPatch(SAVED_RUN, 200, { gate });
  const root = mount(props());
  await ready(root);
  await typeInto(root, "cost_usd", "4");
  const save = button(root, "Save limits");
  fire(save, "click");
  // The second click lands before the button re-rendered disabled.
  fire(save, "click");
  await waitFor("the held PATCH to be waiting at its gate", () => transport.gated === 1);
  assert.equal(patchCalls().length, 1, "one request only");
  release();
});

test("a late PATCH answer of a run the workspace left behind is dropped", async () => {
  stubLimits();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  stubPatch(SAVED_RUN, 200, { gate });
  let saved = 0;
  let closed = 0;
  let current = true;
  const root = mount(
    props({
      isCurrentRun: () => current,
      onSaved: () => {
        saved += 1;
      },
      onClose: () => {
        closed += 1;
      },
    }),
  );
  await ready(root);
  await typeInto(root, "cost_usd", "4");
  fire(button(root, "Save limits"), "click");
  await waitFor("the held PATCH to be waiting at its gate", () => transport.gated === 1);
  // The workspace switched runs before the answer landed.
  current = false;
  const deliveredBefore = transport.delivered;
  release();
  await waitFor("the held answer to be delivered", () => transport.delivered === deliveredBefore + 1);
  await flushRender();
  assert.equal(saved, 0, "the stale answer never reported a save");
  assert.equal(closed, 0, "the stale answer never closed the dialog");
  assert.equal(patchCalls().length, 1);
});

test("the form has exactly one submit, and it is Save limits", async () => {
  stubLimits();
  stubPatch();
  const root = mount(props({ run: runWith({}, "paused") }));
  await ready(root);
  const submits = Array.from(root.querySelectorAll('button[type="submit"]'));
  assert.equal(submits.length, 1, "one submit only");
  assert.equal((submits[0]!.textContent ?? "").trim(), "Save limits");
  // With a paused run both buttons exist; the other one is a plain button.
  assert.equal(button(root, "Save and continue").getAttribute("type"), "button");
  await typeInto(root, "cost_usd", "4");
  const form = el(root, "form");
  form.dispatchEvent(new win.Event("submit", { bubbles: true, cancelable: true }) as never);
  await waitFor("the PATCH to be sent", () => patchCalls().length === 1);
  assert.deepEqual(patchCall().body, { limits: { cost_usd: 4 }, resume: false });
});

test("a run that goes pausing then paused while open keeps the draft and offers Save and continue", async () => {
  stubLimits();
  stubPatch(SAVED_RUN);
  const root = mount(props({ run: runWith() }));
  await ready(root);
  await typeInto(root, "cost_usd", "4");
  assert.equal(hasButton(root, "Save and continue"), false);
  // It reaches a limit: the run goes `pausing` with the dialog still open.
  const pausing = runWith({}, "pausing");
  rerender(props({ run: pausing }));
  await flushRender();
  assert.equal(field(root, "cost_usd").value, "4", "what was typed survives pausing");
  assert.equal(hasButton(root, "Save and continue"), false, "not paused yet");
  // The in-flight turn is cut: `paused` arrives, the draft is still there.
  rerender(props({ run: runWith({}, "paused") }));
  await waitFor("Save and continue to appear", () => hasButton(root, "Save and continue"));
  assert.equal(field(root, "cost_usd").value, "4", "what was typed survives into paused");
  fire(button(root, "Save and continue"), "click");
  await waitFor("the PATCH to be sent", () => patchCalls().length === 1);
  assert.deepEqual(patchCall().body, { limits: { cost_usd: 4 }, resume: true });
});

test("the changeLimitsVisibility rule keeps the dialog mounted while open, whatever the state", async () => {
  const { changeLimitsVisibility } = await import(
    pathToFileURL(ROOT + "/src/components/agents/runChangeModel.ts").href
  );
  const limits = { cost_usd: 5 };
  // Running, with limits: button shown, dialog mounted.
  assert.deepEqual(changeLimitsVisibility({ state: "running", limits }, false), {
    showButton: true,
    mountDialog: true,
  });
  // No limits (older server, external run): no button, no dialog.
  assert.deepEqual(changeLimitsVisibility({ state: "running", limits: null }, false), {
    showButton: false,
    mountDialog: false,
  });
  assert.deepEqual(changeLimitsVisibility(null, false), { showButton: false, mountDialog: false });
  // `pausing` and `closed`: the BUTTON goes, but an open dialog stays mounted
  // so what was typed is not thrown away (the server answers its own 409).
  assert.deepEqual(changeLimitsVisibility({ state: "pausing", limits }, false), {
    showButton: false,
    mountDialog: false,
  });
  assert.deepEqual(changeLimitsVisibility({ state: "pausing", limits }, true), {
    showButton: false,
    mountDialog: true,
  });
  assert.deepEqual(changeLimitsVisibility({ state: "closed", limits }, true), {
    showButton: false,
    mountDialog: true,
  });
  // Paused: the button is back.
  assert.deepEqual(changeLimitsVisibility({ state: "paused", limits }, true), {
    showButton: true,
    mountDialog: true,
  });
});

test("only the button pressed reads Saving… while the change is in flight", async () => {
  stubLimits();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  stubPatch(SAVED_RUN, 200, { gate });
  const root = mount(props({ run: runWith({}, "paused") }));
  await ready(root);
  await typeInto(root, "cost_usd", "4");
  fire(button(root, "Save and continue"), "click");
  await waitFor("the held PATCH to be waiting at its gate", () => transport.gated === 1);
  await waitFor("the pressed button to read Saving…", () => hasButton(root, "Saving…"));
  assert.equal(hasButton(root, "Saving…"), true);
  assert.equal(hasButton(root, "Save limits"), true, "the other keeps its text");
  assert.equal(hasButton(root, "Save and continue"), false, "the pressed one changed");
  release();
  await waitFor("the save to be reported", () => patchCalls().length === 1);
});

test("a late success of an earlier open reports the save but does not close the re-opened dialog", async () => {
  stubLimits();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  stubPatch(SAVED_RUN, 200, { gate });
  let saved = 0;
  let closed = 0;
  const root = mount(
    props({
      onSaved: () => {
        saved += 1;
      },
      onClose: () => {
        closed += 1;
      },
    }),
  );
  await ready(root);
  await typeInto(root, "cost_usd", "4");
  fire(button(root, "Save limits"), "click");
  await waitFor("the held PATCH to be waiting at its gate", () => transport.gated === 1);
  // Closed and opened again while the change is in flight: a NEW open.
  rerender(props({ open: false, onSaved: () => { saved += 1; }, onClose: () => { closed += 1; } }));
  await waitFor("the dialog to report closed", () => root.querySelector("dialog")?.hasAttribute("open") === false);
  stubLimits();
  const answersBefore = transport.delivered;
  rerender(
    props({
      open: true,
      onSaved: () => {
        saved += 1;
      },
      onClose: () => {
        closed += 1;
      },
    }),
  );
  await waitFor("the reopened read to be delivered", () => transport.delivered > answersBefore);
  await ready(root);
  const deliveredBefore = transport.delivered;
  release();
  await waitFor("the held answer to be delivered", () => transport.delivered === deliveredBefore + 1);
  await flushRender();
  assert.equal(saved, 1, "the change did happen and is reported");
  assert.equal(closed, 0, "the new open is not closed by the old answer");
  assert.equal(root.querySelector("dialog")?.hasAttribute("open"), true, "the dialog is still open");
  assert.equal(field(root, "cost_usd").value, "2", "the new open kept its own draft");
});

test("a late failure of an earlier open paints nothing on the re-opened dialog", async () => {
  stubLimits();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  stubPatch({ detail: { field: "limits.cost_usd", message: "cost_usd must exceed the 1.25 used." } }, 422, { gate });
  const root = mount(props());
  await ready(root);
  await typeInto(root, "cost_usd", "1");
  fire(button(root, "Save limits"), "click");
  await waitFor("the held PATCH to be waiting at its gate", () => transport.gated === 1);
  rerender(props({ open: false }));
  await waitFor("the dialog to report closed", () => root.querySelector("dialog")?.hasAttribute("open") === false);
  stubLimits();
  const answersBefore = transport.delivered;
  rerender(props({ open: true }));
  await waitFor("the reopened read to be delivered", () => transport.delivered > answersBefore);
  await ready(root);
  const deliveredBefore = transport.delivered;
  release();
  await waitFor("the held answer to be delivered", () => transport.delivered === deliveredBefore + 1);
  await flushRender();
  const text = root.textContent ?? "";
  assert.equal(text.includes("cost_usd must exceed the 1.25 used."), false, "no error painted on the new open");
  assert.equal(field(root, "cost_usd").value, "2", "the new open kept its own draft");
  assert.equal(field(root, "cost_usd").getAttribute("aria-invalid"), null);
});
