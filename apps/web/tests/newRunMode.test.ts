/**
 * DOM behaviour of the mode and limits fields of «New run» (Preact +
 * happy-dom, real mount). Contract: `docs/api.md` "Run limits and mode".
 *
 * Covers what the pure model cannot see:
 *
 * - the YOLO radio chosen reaches the kick body as `mode: "yolo"`;
 * - a run with nothing touched sends no `mode` and no `limits`;
 * - an out-of-range limit blocks the kick and shows its error next to it;
 * - a `422 {detail: {field, message}}` opens Limits and puts the server's
 *   message on its field, keeping what was typed;
 * - a failed `GET /limits` still lets the run start with no mode/limits;
 * - a late answer of an earlier open is dropped;
 * - reopening the dialog never keeps YOLO chosen.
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
  /** Hold the answer until the gate resolves. */
  gate?: Promise<void>;
  /** Repeatable answer: never consumed (a re-read re-reads it). */
  sticky?: boolean;
}

interface TransportState {
  calls: Array<{ method: string; path: string; body: unknown }>;
  answers: RoutedAnswer[];
  unexpected: string[];
}

const transport: TransportState = { calls: [], answers: [], unexpected: [] };
(globalThis as Record<string, unknown>).__newRunTransport = transport;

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
              "  const t = globalThis.__newRunTransport;",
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

// `node --test` waits for the event loop to drain; a mounted component and
// happy-dom leave timers behind, so the suite says when it is done.
process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

const preact = await import("preact");
const { NewRunDialog } = await import(
  pathToFileURL(ROOT + "/src/components/agents/NewRunDialog.tsx").href
);

/* ------------------------------------------------------------------------- */
/* Fixtures and helpers                                                      */
/* ------------------------------------------------------------------------- */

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

const READINESS = {
  roles: [
    { key: "orchestrator", status: "ok", text: null },
    { key: "reviewer", status: "ok", text: null },
  ],
};

const KICK = {
  run: { id: "r-new", origin: "pwnagent", status: "running" },
  turn: { id: "t-1", state: "queued" },
};

/** Nothing is answered unless the test says so: a surprise is a failure. */
function reset(): void {
  transport.calls = [];
  transport.answers = [];
  transport.unexpected = [];
  focusRecords = [];
}

function answer(method: string, path: string, body: unknown, status = 200, extra: Partial<RoutedAnswer> = {}): void {
  transport.answers.push({ method, path, status, body, ...extra });
}

function stubLimits(body: unknown = LIMITS, status = 200, extra: Partial<RoutedAnswer> = {}): void {
  answer("GET", "limits", body, status, extra);
}

function stubReadiness(): void {
  answer("GET", "readiness", READINESS, 200, { sticky: true });
}

function stubKick(body: unknown = KICK, status = 201): void {
  answer("POST", "kick", body, status);
}

interface DialogProps {
  open: boolean;
  onClose: () => void;
  activeRun: null;
  onStarted: (runId: string) => Promise<void>;
  onOpenActive: (runId: string) => void;
  onReloadRuns: () => Promise<void>;
  notify: (message: string) => void;
}

function props(over: Partial<DialogProps> = {}): DialogProps {
  return {
    open: true,
    onClose: () => {},
    activeRun: null,
    onStarted: async () => {},
    onOpenActive: () => {},
    onReloadRuns: async () => {},
    notify: () => {},
    ...over,
  };
}

let host: HTMLElement | null = null;

function mount(p: DialogProps): HTMLElement {
  host = win.document.createElement("div") as unknown as HTMLElement;
  win.document.body.appendChild(host as never);
  preact.render(preact.h(NewRunDialog as never, p as never), host as never);
  return host;
}

afterEach(() => {
  if (host !== null) {
    preact.render(null, host as never);
    host.remove();
    host = null;
  }
  reset();
});

/** Flush the pending promises of a fetch chain and the Preact re-render. */
async function settle(): Promise<void> {
  for (let i = 0; i < 6; i += 1) await new Promise((r) => setTimeout(r, 5));
}

/**
 * Spy every `focus()` call of the document: records the element's id and what
 * the element looked like at that very moment (disabled? inside an open
 * `<details>`?). A focus made before the render that enabled it or opened the
 * `<details>` would be lost in a real browser.
 */
interface FocusRecord {
  id: string;
  disabled: boolean;
  detailsOpen: boolean;
}
let focusRecords: FocusRecord[] = [];
{
  const proto = win.HTMLElement.prototype as unknown as { focus: () => void };
  const realFocus = proto.focus;
  proto.focus = function focus(this: HTMLElement): void {
    const details = this.closest("details");
    focusRecords.push({
      id: (this as HTMLInputElement).id ?? "",
      disabled: this.hasAttribute("disabled"),
      detailsOpen: details === null ? false : details.hasAttribute("open"),
    });
    realFocus.call(this);
  };
}
function focusLog(): FocusRecord[] {
  return focusRecords;
}

function fire(target: Element, type: string, init: Record<string, unknown> = {}): void {
  // A real Event of this window: `event.currentTarget` and the `change`
  // listener both come from the window's own event classes.
  const Ctor = type === "click" ? win.MouseEvent : win.Event;
  target.dispatchEvent(new Ctor(type, { bubbles: true, cancelable: true, ...init }) as never);
}

/** Dispatch on the input and let Preact re-render before the next step. */
async function fireAndSettle(target: Element, type: string): Promise<void> {
  fire(target, type);
  await settle();
}

async function choose(root: HTMLElement, id: string): Promise<void> {
  // A person clicks the radio inside its label: happy-dom fires `click` on it.
  const input = radio(root, id);
  input.focus();
  input.click();
  await settle();
}

function el(root: HTMLElement, selector: string): HTMLElement {
  const found = root.querySelector(selector);
  assert.ok(found, `expected ${selector}`);
  return found as unknown as HTMLElement;
}

function radio(root: HTMLElement, id: string): HTMLInputElement {
  return el(root, `input[type="radio"][id="${id}"]`) as unknown as HTMLInputElement;
}

function startButton(root: HTMLElement): HTMLButtonElement {
  const button = Array.from(root.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === "Start run" || (b.textContent ?? "").trim() === "Starting…",
  );
  assert.ok(button, "the Start run button");
  return button as unknown as HTMLButtonElement;
}

async function submit(root: HTMLElement): Promise<void> {
  const form = el(root, "form");
  form.dispatchEvent(new win.Event("submit", { bubbles: true, cancelable: true }) as never);
  await settle();
}

function kickCall(): { method: string; path: string; body: unknown } {
  const found = transport.calls.find((c) => c.method === "POST" && c.path === "kick");
  assert.ok(found, "a POST kick was sent");
  return found;
}

async function typeInto(root: HTMLElement, id: string, text: string): Promise<void> {
  const input = el(root, `input[id="${id}"]`) as unknown as HTMLInputElement;
  input.focus();
  input.value = text;
  fire(input, "input");
  await settle();
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

test("choosing YOLO sends mode yolo in the kick body, with no limits", async () => {
  stubReadiness();
  stubLimits();
  stubKick();
  const root = mount(props());
  await settle();
  assert.equal(radio(root, "agents-new-run-mode-ask_me").checked, true);
  assert.equal(radio(root, "agents-new-run-mode-yolo").checked, false);
  assert.equal(root.querySelector("[data-yolo-warning]"), null, "no warning while Ask me is chosen");
  await choose(root, "agents-new-run-mode-yolo");
  await settle();
  assert.equal(radio(root, "agents-new-run-mode-yolo").checked, true);
  assert.equal(el(root, "[data-yolo-warning]").textContent?.trim(), "Actions run without asking you. Limits and scope still apply.");
  await submit(root);
  assert.deepEqual(kickCall().body, { mode: "yolo" });
});

test("the mode notes and the immutable sentence are shown", async () => {
  stubReadiness();
  stubLimits();
  const root = mount(props());
  await settle();
  const text = (root.textContent ?? "").replace(/\s+/g, " ");
  assert.ok(text.includes("The orchestrator decides what it can. Actions that need a person wait for you."));
  assert.ok(text.includes("Nobody is asked. The orchestrator approves or rejects each request; actions that require a person are rejected."));
  assert.ok(text.includes("The mode cannot be changed after the run starts."));
});

test("nothing touched sends the shown mode and no limits", async () => {
  stubReadiness();
  stubLimits();
  stubKick();
  const root = mount(props());
  await settle();
  await submit(root);
  // The mode ALWAYS travels when the limits loaded: the saved default could
  // have changed in another window since it was read.
  assert.deepEqual(kickCall().body, { mode: "ask_me" });
});

test("a changed limit is sent; unchanged ones are not; hours become seconds", async () => {
  stubReadiness();
  stubLimits();
  stubKick();
  const root = mount(props());
  await settle();
  // Limits starts closed.
  assert.equal(el(root, "details").hasAttribute("open"), false);
  // Opening it (a person's click) is what makes its fields editable.
  const summary = el(root, "summary");
  (summary as unknown as HTMLElement).click();
  await settle();
  await typeInto(root, "agents-new-run-cost_usd", "2.5");
  await typeInto(root, "agents-new-run-duration_s", "2.5");
  await settle();
  await submit(root);
  assert.deepEqual(kickCall().body, { mode: "ask_me", limits: { cost_usd: 2.5, duration_s: 9000 } });
});

test("the duration field takes decimals on a keyboard", async () => {
  stubReadiness();
  stubLimits();
  const root = mount(props());
  await settle();
  assert.equal(el(root, "input[id='agents-new-run-duration_s']").getAttribute("inputmode"), "decimal");
  assert.equal(el(root, "input[id='agents-new-run-llm_calls']").getAttribute("inputmode"), "numeric");
});

test("an out-of-range limit blocks the kick and shows its error next to the field", async () => {
  stubReadiness();
  stubLimits();
  stubKick();
  const root = mount(props());
  await settle();
  await typeInto(root, "agents-new-run-llm_calls", "50001");
  await settle();
  focusRecords = [];
  await submit(root);
  const focused = focusLog();
  assert.equal(transport.calls.some((c) => c.path === "kick"), false, "nothing was sent");
  const field = el(root, "input[id='agents-new-run-llm_calls']");
  assert.equal(field.getAttribute("aria-invalid"), "true");
  const errorId = field.getAttribute("aria-describedby")?.split(" ")[1];
  assert.ok(errorId, "the field names its error element");
  assert.match(el(root, `[id="${errorId}"]`).textContent ?? "", /Model calls must be a whole number/);
  assert.equal(el(root, "details").hasAttribute("open"), true, "Limits opened to show the error");
  // The focus only happened once the field could take it.
  assert.equal(focused.length, 1, "exactly one focus call");
  assert.deepEqual(focused[0], {
    id: "agents-new-run-llm_calls",
    disabled: false,
    detailsOpen: true,
  });
});

test("a whole limit with a decimal is refused before any request", async () => {
  stubReadiness();
  stubLimits();
  stubKick();
  const root = mount(props());
  await settle();
  await typeInto(root, "agents-new-run-idle_turns", "2.5");
  await settle();
  await submit(root);
  assert.equal(transport.calls.some((c) => c.path === "kick"), false);
  assert.equal(el(root, "input[id='agents-new-run-idle_turns']").getAttribute("aria-invalid"), "true");
});

test("a 422 field opens Limits, puts the server message on its field and keeps the draft", async () => {
  stubReadiness();
  stubLimits();
  stubKick({ detail: { field: "limits.cost_usd", message: "cost_usd must be between 0.5 and 500 usd" } }, 422);
  const root = mount(props());
  await settle();
  // The field is edited inside the opened Limits, like a person does.
  const summary = el(root, "summary") as unknown as HTMLElement;
  summary.click();
  await settle();
  await typeInto(root, "agents-new-run-cost_usd", "7");
  await settle();
  // Close Limits again so the 422 has to reopen it before focusing.
  (el(root, "summary") as unknown as HTMLElement).click();
  await settle();
  assert.equal(el(root, "details").hasAttribute("open"), false);
  focusRecords = [];
  await submit(root);
  assert.deepEqual(kickCall().body, { mode: "ask_me", limits: { cost_usd: 7 } });
  const field = el(root, "input[id='agents-new-run-cost_usd']") as unknown as HTMLInputElement;
  assert.equal(el(root, "details").hasAttribute("open"), true);
  assert.equal(field.value, "7", "nothing typed is lost");
  assert.equal(field.getAttribute("aria-invalid"), "true");
  const text = root.textContent ?? "";
  assert.ok(text.includes("cost_usd must be between 0.5 and 500 usd"));
  // The focus happened after the `<details>` opened and after busy cleared.
  assert.equal(focusLog().length, 1, "exactly one focus call");
  assert.deepEqual(focusLog()[0], {
    id: "agents-new-run-cost_usd",
    disabled: false,
    detailsOpen: true,
  });
  assert.equal(win.document.activeElement, field, "focus moved to the refused field");
});

test("a 422 with no field is shown as the dialog's own error", async () => {
  stubReadiness();
  stubLimits();
  stubKick({ detail: "something else" }, 422);
  const root = mount(props());
  await settle();
  await submit(root);
  assert.equal(el(root, "details").hasAttribute("open"), false);
  assert.match(root.textContent ?? "", /something else/);
});

test("a 422 naming a field that is not on screen is the dialog's own error", async () => {
  stubReadiness();
  stubLimits();
  stubKick({ detail: { field: "limits.paused", message: "Unknown limit 'paused'" } }, 422);
  const root = mount(props());
  await settle();
  await submit(root);
  assert.equal(el(root, "details").hasAttribute("open"), false, "no field to open for");
  assert.match(root.textContent ?? "", /Unknown limit 'paused'/);
  assert.equal(focusLog().length, 0, "nothing to focus");
});

test("a 422 naming a limit when the limits never loaded is the dialog's own error", async () => {
  stubReadiness();
  stubLimits({ detail: "boom" }, 500);
  stubKick({ detail: { field: "limits.cost_usd", message: "cost_usd must be between 0.5 and 500 usd" } }, 422);
  const root = mount(props());
  await settle();
  await submit(root);
  assert.match(root.textContent ?? "", /cost_usd must be between 0.5 and 500 usd/);
  assert.equal(root.querySelector("details"), null, "no fields were rendered");
});

test("a failed GET /limits still lets the run start, with no mode and no limits", async () => {
  stubReadiness();
  stubLimits({ detail: "boom" }, 500);
  stubKick();
  const root = mount(props());
  await settle();
  assert.equal(
    el(root, "[data-limits-unavailable]").textContent?.includes(
      "Could not load mode and limits. The run uses the saved defaults.",
    ),
    true,
  );
  assert.equal(startButton(root).disabled, false, "Start run is enabled after the failure");
  await submit(root);
  assert.deepEqual(kickCall().body, {});
});

test("Start run waits while limits load", async () => {
  stubReadiness();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  stubLimits(LIMITS, 200, { gate });
  const root = mount(props());
  await settle();
  assert.equal(startButton(root).disabled, true, "no mode was shown yet");
  release();
  await settle();
  assert.equal(startButton(root).disabled, false);
});

test("Retry asks for the limits again after a failed read", async () => {
  stubReadiness();
  stubLimits({ detail: "boom" }, 500);
  const root = mount(props());
  await settle();
  assert.ok(root.querySelector("[data-limits-unavailable]"));
  stubLimits();
  const retry = Array.from(root.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === "Retry",
  );
  assert.ok(retry, "a Retry button");
  (retry as unknown as HTMLButtonElement).click();
  await settle();
  assert.ok(radio(root, "agents-new-run-mode-ask_me"), "the fields are back");
  assert.equal(root.querySelector("[data-limits-unavailable]"), null);
});

test("a late answer from an earlier open is dropped", async () => {
  stubReadiness();
  let releaseFirst!: () => void;
  const firstGate = new Promise<void>((resolve) => {
    releaseFirst = resolve;
  });
  stubLimits({ ...LIMITS, mode: "yolo" }, 200, { gate: firstGate });
  const root = mount(props({ open: true }));
  await settle();
  // Close and open again while the first answer is still in flight.
  preact.render(preact.h(NewRunDialog as never, props({ open: false }) as never), host as never);
  await settle();
  stubLimits();
  preact.render(preact.h(NewRunDialog as never, props({ open: true }) as never), host as never);
  await settle();
  releaseFirst();
  await settle();
  const askMe = root.querySelector('input[id="agents-new-run-mode-ask_me"]') as unknown as HTMLInputElement | null;
  const yolo = root.querySelector('input[id="agents-new-run-mode-yolo"]') as unknown as HTMLInputElement | null;
  assert.ok(askMe && yolo, "the radios are in the DOM");
  assert.equal(askMe!.checked, true);
  assert.equal(yolo!.checked, false, "the stale answer did not choose YOLO");
  assert.equal(root.querySelector("[data-yolo-warning]"), null);
});

test("reopening the dialog starts from the server defaults: YOLO is not kept", async () => {
  stubReadiness();
  stubLimits();
  const root = mount(props({ open: true }));
  await settle();
  await choose(root, "agents-new-run-mode-yolo");
  await settle();
  assert.equal(radio(root, "agents-new-run-mode-yolo").checked, true);
  // Close, then open again with a fresh answer.
  preact.render(preact.h(NewRunDialog as never, props({ open: false }) as never), host as never);
  await settle();
  stubLimits();
  preact.render(preact.h(NewRunDialog as never, props({ open: true }) as never), host as never);
  await settle();
  assert.equal(radio(root, "agents-new-run-mode-ask_me").checked, true);
  assert.equal(radio(root, "agents-new-run-mode-yolo").checked, false);
});

test("the Servers' 409 conflict still shows the plain notice", async () => {
  stubReadiness();
  stubLimits();
  stubKick({ detail: "A run is already active" }, 409);
  const root = mount(props());
  await settle();
  await submit(root);
  assert.match(root.textContent ?? "", /An agent run is still open\. End it before starting a new one\./);
});
