/**
 * The Schedules page in the browser (Preact + happy-dom, real mount of
 * `SchedulesPage`): the parts `schedulesModel` cannot see by itself.
 *
 * - the list shows each schedule in words, its next/last run and the
 *   server's `last_result` verbatim, with NO id anywhere in the page;
 * - the Enabled switch sends `PATCH /schedules/{id}` with `{enabled}` only;
 * - Create: a `422` keeps everything typed and shows the server's text; when
 *   the text names the time zone it offers «Use UTC», which swaps only the
 *   zone, and the retry sends the exact body with `tz: "UTC"`;
 * - Edit: the request body is the four definition fields, never `enabled`,
 *   never `next_run_at` or `last_result`;
 * - Delete asks in a dialog first and sends `DELETE` only after «Delete
 *   schedule»;
 * - a double click sends ONE request (create and delete);
 * - an `agent` token (whoAmI) shows the page read-only with its note; a
 *   `whoAmI()` that fails says «Could not check your permissions» with Retry
 *   (never the read-only text);
 * - a `409` (no active session) / `503` shows the server's own sentence.
 * - a write that lands after a delete of the same row leaves that row gone
 *   (a toggle in flight while the row is deleted), and a toggle's busy state
 *   clears on its own even when a save ran meanwhile;
 * - a visible tab re-reads every 30 s and on return; a failed re-read keeps
 *   the list and says «Could not refresh.»; a read started before a write
 *   never overwrites that write's answer;
 * - a local validation refusal marks its field (`aria-invalid`,
 *   `aria-describedby`) and focuses it;
 * - after a delete, focus goes to the row that took its place, the one
 *   before it, or «New schedule»; the write notices carry `role="status"`.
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
  /** Path relative to `/api/v1` (`pwnagent/schedules`). */
  path: string;
  status: number;
  body: unknown;
  /** Hold the answer until this gate resolves. */
  gate?: Promise<void>;
  /** Never consumed (a list read repeated by a test). */
  sticky?: boolean;
}

interface Transport {
  calls: Array<{ method: string; path: string; body: unknown }>;
  answers: RoutedAnswer[];
  unexpected: string[];
}
const transport: Transport = { calls: [], answers: [], unexpected: [] };
(globalThis as Record<string, unknown>).__schedulesPageTransport = transport;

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
              "  const t = globalThis.__schedulesPageTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const rel = url.pathname.replace('/api/v1/', '');",
              "  const body = init && init.body ? JSON.parse(String(init.body)) : null;",
              "  t.calls.push({ method, path: rel, body });",
              "  const hit = t.answers.find((a) => a.method === method && a.path === rel);",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "  if (hit.gate) await hit.gate;",
              "  if (hit.status === 204) return new Response(null, { status: 204 });",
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

const win = new Window({ url: "http://127.0.0.1:17172/agents/schedules" });
// happy-dom's HTMLDialogElement has no showModal(): the hook uses the
// `open` attribute fallback, and the tests assert the dialog is up by it.
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;
// `useModalDialog` reads `document.activeElement instanceof HTMLElement` (a
// bare global in the browser): the DOM classes come from this window.
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;

process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

const preact = await import("preact");
const { SchedulesPage } = await import(
  pathToFileURL(ROOT + "/src/components/pwnagent/SchedulesPage.tsx").href
);

/* ── Fixtures and helpers ──────────────────────────────────────────────── */

const ID_A = "11111111-1111-1111-1111-111111111111";
const ID_B = "22222222-2222-2222-2222-222222222222";
const ID_NEW = "33333333-3333-3333-3333-333333333333";

function schedule(over: Record<string, unknown> = {}) {
  return {
    id: ID_A,
    kind: "interval",
    spec: { minutes: 30 },
    tz: "UTC",
    action: "turn",
    enabled: true,
    next_run_at: "2026-12-31T12:00:00+00:00",
    last_result: null,
    last_run_at: null,
    created_at: "2026-12-31T10:00:00+00:00",
    updated_at: "2026-12-31T10:00:00+00:00",
    ...over,
  };
}

const INTERVAL_TURN = schedule();
const WEEKLY_CARTOGRAPHER = schedule({
  id: ID_B,
  kind: "weekly",
  spec: { time: "09:00", weekdays: [1, 3] },
  tz: "Europe/Madrid",
  action: "cartographer",
  enabled: false,
  next_run_at: null,
  last_result: "skipped: a cartographer run is already active",
  last_run_at: "2026-12-31T09:00:00+00:00",
});

function resetTransport(): void {
  transport.calls = [];
  transport.answers = [];
  transport.unexpected = [];
}

async function waitFor(predicate: () => boolean, what: string, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`waitFor timed out after ${timeoutMs} ms waiting for: ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function flush(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

const mountedHosts = new Set<HTMLElement>();

function mount(): HTMLElement {
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  mountedHosts.add(host as unknown as HTMLElement);
  preact.render(preact.h(SchedulesPage as never, {}), host as never);
  return host as unknown as HTMLElement;
}

/** Safe to call twice: a test's own `unmount` and the `afterEach` sweep. */
function unmount(host: HTMLElement): void {
  mountedHosts.delete(host);
  if (!host.isConnected) return;
  preact.render(null, host as never);
  host.remove();
}

// A failing test skips its `unmount`: the leaked page would keep listening to
// `visibilitychange` and eat the next test's answers. Unmount whatever is
// left, and put the tab back to visible without firing the event.
afterEach(() => {
  for (const host of [...mountedHosts]) unmount(host);
  Object.defineProperty(win.document, "visibilityState", { value: "visible", configurable: true });
});

function buttons(host: HTMLElement): HTMLButtonElement[] {
  return Array.from(host.querySelectorAll("button")) as unknown as HTMLButtonElement[];
}

function buttonByText(host: HTMLElement, text: string): HTMLButtonElement | undefined {
  return buttons(host).find((b) => (b.textContent ?? "").trim() === text);
}

function rows(host: HTMLElement): HTMLElement[] {
  return Array.from(host.querySelectorAll("li")) as unknown as HTMLElement[];
}

function dialogOf(host: HTMLElement): HTMLDialogElement {
  return host.querySelector("dialog") as unknown as HTMLDialogElement;
}

function field<T extends HTMLElement = HTMLInputElement>(host: HTMLElement, selector: string): T {
  const el = host.querySelector(selector) as unknown as T | null;
  assert.ok(el, `element ${selector}`);
  return el;
}

/**
 * Type into a field the way a person does: set the value and fire the event
 * its handler listens to. A `<select>`/checkbox listens to `change` (Preact
 * maps `onChange` there to the native `change`); a text/number/time input
 * listens to `onInput`, which Preact wires to the native `input` event.
 * happy-dom's Event is a different class from the global one, so the event
 * comes from `win.Event`; it bubbles, so `currentTarget` is the handler's
 * element.
 */
async function setValue(el: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement, value: string): Promise<void> {
  el.value = value;
  const type = el.tagName === "SELECT" ? "change" : "input";
  el.dispatchEvent(new win.Event(type, { bubbles: true }) as unknown as Event);
  // One tick for Preact to run the handler and repaint before the next step.
  await new Promise((resolve) => setTimeout(resolve, 20));
}

/** Wait for the first matching element (a field that appears after a kind change). */
async function waitField<T extends HTMLElement = HTMLInputElement>(host: HTMLElement, selector: string): Promise<T> {
  await waitFor(() => host.querySelector(selector) !== null, `element ${selector}`);
  return field<T>(host, selector);
}

/**
 * Submit the dialog's form the way the submit button does (Preact's onSubmit
 * runs). `noValidate` is set first because happy-dom's constraint validation
 * would reject the native `min=15` on the number input BEFORE the page's own
 * validation runs — the refusal under test is the page's sentence, not the
 * browser's tooltip.
 */
function submitDialog(host: HTMLElement, label: string): void {
  const button = buttonByText(host, label);
  assert.ok(button, `the «${label}» button`);
  const form = button!.closest("form") as HTMLFormElement | null;
  assert.ok(form, "the button lives in a form");
  (form as unknown as HTMLFormElement).noValidate = true;
  // Two clicks in the same tick: the double-click guard must let one through.
  (form as unknown as HTMLFormElement).requestSubmit();
  (form as unknown as HTMLFormElement).requestSubmit();
}

async function createdHost(list: unknown[], scope: "full" | "agent" = "full"): Promise<HTMLElement> {
  resetTransport();
  transport.answers.push({ method: "GET", path: "auth/whoami", status: 200, body: { scope } });
  transport.answers.push({ method: "GET", path: "pwnagent/schedules", status: 200, body: { data: list }, sticky: true });
  const host = mount();
  await waitFor(() => host.textContent?.includes("New schedule") === true, "the page to render");
  return host;
}

/** Mount with a `whoAmI()` that FAILS (the page must not claim read-only). */
async function createdHostNoScope(list: unknown[]): Promise<HTMLElement> {
  resetTransport();
  transport.answers.push({ method: "GET", path: "auth/whoami", status: 500, body: {} });
  transport.answers.push({ method: "GET", path: "pwnagent/schedules", status: 200, body: { data: list }, sticky: true });
  const host = mount();
  await waitFor(() => rows(host).length === list.length, "the list to render");
  return host;
}

/** The row of a list by its visible words. */
function rowByWords(host: HTMLElement, words: string): HTMLElement {
  const row = rows(host).find((el) => (el.textContent ?? "").includes(words));
  assert.ok(row, `row «${words}»`);
  return row!;
}

/** Fire a `visibilitychange` on the document after setting `visibilityState`. */
function showTab(state: "visible" | "hidden"): void {
  Object.defineProperty(win.document, "visibilityState", { value: state, configurable: true });
  win.document.dispatchEvent(new win.Event("visibilitychange") as unknown as Event);
}

/* ── Tests ─────────────────────────────────────────────────────────────── */

test("the list shows each schedule in words, its zone, next/last run and last_result verbatim — no id", async () => {
  const host = await createdHost([INTERVAL_TURN, WEEKLY_CARTOGRAPHER]);
  await waitFor(() => rows(host).length === 2, "both rows");

  const text = host.textContent ?? "";
  assert.ok(text.includes("Every 30 minutes"), "interval words");
  assert.ok(text.includes("Run a turn on the active run"), "turn words");
  assert.ok(text.includes("UTC"), "the interval zone");
  assert.ok(text.includes("Mon, Wed at 09:00"), "weekly words");
  assert.ok(text.includes("Map the app"), "cartographer words");
  assert.ok(text.includes("Europe/Madrid"), "the weekly zone");
  assert.ok(
    text.includes("skipped: a cartographer run is already active"),
    "last_result exactly as the server sent it",
  );
  // The id is never rendered (parameterised by the calls, never by the view).
  assert.equal(text.includes(ID_A), false);
  assert.equal(text.includes(ID_B), false);
  assert.equal(host.innerHTML.includes(ID_A), false);
  assert.equal(host.innerHTML.includes(ID_B), false);
  // The page states the on+active-session rule once and the kick warning is
  // not shown until a kick form is open.
  assert.equal(text.split("Schedules only run while pwnproxy is on").length - 1, 1);
  // A disabled row reads so, and a null next run is «Not scheduled».
  assert.ok(text.includes("Disabled"));
  assert.ok(text.includes("Not scheduled"));
  // A row with no last result/run reads «No data», never 0.
  assert.ok(text.includes("No data"));
  unmount(host);
});

test("the Enabled switch sends PATCH with {enabled} only and paints the answer", async () => {
  const host = await createdHost([INTERVAL_TURN]);
  await waitFor(() => rows(host).length === 1, "the row");
  transport.answers.push({
    method: "PATCH",
    path: `pwnagent/schedules/${ID_A}`,
    status: 200,
    body: schedule({ enabled: false, next_run_at: null }),
  });
  const toggle = field<HTMLInputElement>(rows(host)[0], 'input[type="checkbox"]');
  assert.equal(toggle.checked, true);
  toggle.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
  await waitFor(() => (host.textContent ?? "").includes("Not scheduled"), "the answer painted");
  assert.deepEqual(transport.calls.filter((c) => c.method === "PATCH"), [
    { method: "PATCH", path: `pwnagent/schedules/${ID_A}`, body: { enabled: false } },
  ]);
  unmount(host);
});

test("a 422 naming the time zone keeps what was typed, offers «Use UTC», and the retry sends tz UTC", async () => {
  const host = await createdHost([]);
  await waitFor(() => (host.textContent ?? "").includes("No schedules in this session yet."), "the empty state with its button");

  // The empty state offers the button to create the first one.
  buttonByText(host, "New schedule")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the dialog open");

  await setValue(field(host, "#schedule-kind") as unknown as HTMLSelectElement, "daily");
  // The minutes field is replaced by the time field once the kind is daily.
  await setValue(await waitField(host, "#schedule-time"), "09:00");
  await setValue(field(host, "#schedule-tz") as unknown as HTMLInputElement, "Europe/Madrid");

  const detail =
    "Unknown or unavailable time zone: 'Europe/Madrid' (install the 'tzdata' package on Windows to use named zones)";
  transport.answers.push({ method: "POST", path: "pwnagent/schedules", status: 422, body: { detail } });

  submitDialog(host, "Create schedule");
  await waitFor(() => (host.textContent ?? "").includes(detail), "the server's 422 text in the form");

  // What was typed is still there.
  assert.equal((field(host, "#schedule-kind") as unknown as HTMLSelectElement).value, "daily");
  assert.equal((field(host, "#schedule-time") as unknown as HTMLInputElement).value, "09:00");
  assert.equal((field(host, "#schedule-tz") as unknown as HTMLInputElement).value, "Europe/Madrid");
  // The dialog is still open (the form was not dropped).
  assert.equal(dialogOf(host).hasAttribute("open"), true);

  // «Use UTC» swaps only the zone.
  const useUtc = buttonByText(host, "Use UTC");
  assert.ok(useUtc, "the Use UTC button");
  useUtc!.click();
  await waitFor(() => (field(host, "#schedule-tz") as unknown as HTMLInputElement).value === "UTC", "the zone swapped to UTC");
  assert.equal((field(host, "#schedule-kind") as unknown as HTMLSelectElement).value, "daily");
  assert.equal((field(host, "#schedule-time") as unknown as HTMLInputElement).value, "09:00");

  transport.answers.push({
    method: "POST",
    path: "pwnagent/schedules",
    status: 201,
    body: schedule({ id: ID_NEW, kind: "daily", spec: { time: "09:00" }, tz: "UTC", action: "turn" }),
  });
  submitDialog(host, "Create schedule");
  await waitFor(() => dialogOf(host).hasAttribute("open") === false, "the dialog closed on success");

  assert.deepEqual(
    transport.calls.filter((c) => c.method === "POST"),
    [
      {
        method: "POST",
        path: "pwnagent/schedules",
        body: {
          kind: "daily",
          spec: { time: "09:00" },
          tz: "Europe/Madrid",
          action: "turn",
          enabled: true,
        },
      },
      {
        method: "POST",
        path: "pwnagent/schedules",
        body: { kind: "daily", spec: { time: "09:00" }, tz: "UTC", action: "turn", enabled: true },
      },
    ],
  );
  // The created row lands in the list.
  assert.ok(rows(host).some((row) => (row.textContent ?? "").includes("Daily at 09:00")));
  unmount(host);
});

test("a double click on Create sends ONE request", async () => {
  const host = await createdHost([]);
  await waitFor(() => (host.textContent ?? "").includes("No schedules in this session yet."), "the empty state");
  buttonByText(host, "New schedule")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the dialog open");

  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  transport.answers.push({
    method: "POST",
    path: "pwnagent/schedules",
    status: 201,
    body: schedule({ id: ID_NEW }),
    gate,
  });
  // Two submits in the same tick, before the busy state repaints.
  submitDialog(host, "Create schedule");
  await flush();
  release();
  await waitFor(() => dialogOf(host).hasAttribute("open") === false, "the dialog closed");
  assert.equal(transport.calls.filter((c) => c.method === "POST").length, 1);
  unmount(host);
});

test("a kick form warns it spends without a person and refuses when a run is active", async () => {
  const host = await createdHost([]);
  await waitFor(() => (host.textContent ?? "").includes("No schedules in this session yet."), "the empty state");
  buttonByText(host, "New schedule")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the dialog open");
  assert.equal((host.textContent ?? "").includes("with nobody watching"), false);
  await setValue(field(host, "#schedule-action") as unknown as HTMLSelectElement, "kick");
  await waitFor(() => (host.textContent ?? "").includes("with nobody watching"), "the kick warning");
  assert.ok((host.textContent ?? "").includes("does not start if a run is already active"));
  unmount(host);
});

test("Edit sends PATCH with the four definition fields and never server fields or enabled", async () => {
  const host = await createdHost([INTERVAL_TURN]);
  await waitFor(() => rows(host).length === 1, "the row");
  buttonByText(rows(host)[0], "Edit")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the dialog open");
  // Opens with the server's own values.
  assert.equal((field(host, "#schedule-kind") as unknown as HTMLSelectElement).value, "interval");
  assert.equal((field(host, "#schedule-minutes") as unknown as HTMLInputElement).value, "30");

  await setValue(field(host, "#schedule-minutes") as unknown as HTMLInputElement, "45");
  await setValue(field(host, "#schedule-action") as unknown as HTMLSelectElement, "cartographer");
  transport.answers.push({
    method: "PATCH",
    path: `pwnagent/schedules/${ID_A}`,
    status: 200,
    body: schedule({ kind: "interval", spec: { minutes: 45 }, action: "cartographer" }),
  });
  submitDialog(host, "Save schedule");
  await waitFor(() => dialogOf(host).hasAttribute("open") === false, "the dialog closed");
  assert.deepEqual(transport.calls.filter((c) => c.method === "PATCH"), [
    {
      method: "PATCH",
      path: `pwnagent/schedules/${ID_A}`,
      body: {
        kind: "interval",
        spec: { minutes: 45 },
        tz: "UTC",
        action: "cartographer",
      },
    },
  ]);
  assert.ok((host.textContent ?? "").includes("Every 45 minutes"));
  unmount(host);
});

test("Delete asks first, sends DELETE once after confirming, and the row leaves the list", async () => {
  const host = await createdHost([INTERVAL_TURN]);
  await waitFor(() => rows(host).length === 1, "the row");
  buttonByText(rows(host)[0], "Delete")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the confirmation dialog");
  assert.ok((host.textContent ?? "").includes("Delete this schedule?"));
  // Nothing was sent yet.
  assert.equal(transport.calls.filter((c) => c.method === "DELETE").length, 0);

  transport.answers.push({ method: "DELETE", path: `pwnagent/schedules/${ID_A}`, status: 204, body: null });
  const confirm = buttonByText(host, "Delete schedule")!;
  confirm.click();
  confirm.click();
  await waitFor(() => dialogOf(host).hasAttribute("open") === false, "the dialog closed");
  assert.equal(transport.calls.filter((c) => c.method === "DELETE").length, 1);
  await waitFor(() => rows(host).length === 0, "the row removed");
  assert.ok((host.textContent ?? "").includes("No schedules in this session yet."));
  unmount(host);
});

test("an agent token shows the page read-only with its note and no way to write", async () => {
  const host = await createdHost([INTERVAL_TURN, WEEKLY_CARTOGRAPHER], "agent");
  await waitFor(() => (host.textContent ?? "").includes("read-only"), "the read-only note");
  // The list is visible (a read accepts any token).
  await waitFor(() => rows(host).length === 2, "both rows");
  // No control can write.
  const newButton = buttonByText(host, "New schedule");
  if (newButton) assert.equal(newButton.disabled, true);
  for (const row of rows(host)) {
    const edit = buttonByText(row, "Edit");
    const del = buttonByText(row, "Delete");
    const toggle = field<HTMLInputElement>(row, 'input[type="checkbox"]');
    assert.equal(edit?.disabled, true);
    assert.equal(del?.disabled, true);
    assert.equal(toggle.disabled, true);
  }
  assert.equal(transport.calls.filter((c) => c.method !== "GET").length, 0);
  unmount(host);
});

test("a 409 (no active session) and a 503 show the server's own sentence when a write is refused", async () => {
  const host = await createdHost([INTERVAL_TURN]);
  await waitFor(() => rows(host).length === 1, "the row");
  transport.answers.push({
    method: "PATCH",
    path: `pwnagent/schedules/${ID_A}`,
    status: 409,
    body: { detail: "No active session — select or create a session first" },
  });
  const toggle = field<HTMLInputElement>(rows(host)[0], 'input[type="checkbox"]');
  toggle.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
  await waitFor(
    () => (host.textContent ?? "").includes("No active session — select or create a session first"),
    "the 409 sentence",
  );
  // The error did not erase the list that was already showing.
  assert.equal(rows(host).length, 1);

  transport.answers.push({
    method: "PATCH",
    path: `pwnagent/schedules/${ID_A}`,
    status: 503,
    body: { detail: "Pwnagent storage engine not available" },
  });
  toggle.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
  await waitFor(
    () => (host.textContent ?? "").includes("Pwnagent storage engine not available"),
    "the 503 sentence",
  );
  unmount(host);
});

test("a list that failed to load shows the error with Retry, and Retry reloads it", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "auth/whoami", status: 200, body: { scope: "full" } });
  transport.answers.push({
    method: "GET",
    path: "pwnagent/schedules",
    status: 503,
    body: { detail: "Pwnagent storage engine not available" },
  });
  const host = mount();
  await waitFor(
    () => (host.textContent ?? "").includes("Could not load schedules"),
    "the list error",
  );
  assert.ok((host.textContent ?? "").includes("Pwnagent storage engine not available"));
  const retry = buttonByText(host, "Retry");
  assert.ok(retry, "the Retry button");

  transport.answers.push({ method: "GET", path: "pwnagent/schedules", status: 200, body: { data: [INTERVAL_TURN] } });
  retry!.click();
  await waitFor(() => rows(host).length === 1, "the list after Retry");
  assert.ok((host.textContent ?? "").includes("Every 30 minutes"));
  assert.equal((host.textContent ?? "").includes("Could not load schedules"), false);
  unmount(host);
});

test("closing the form hands focus back to the control that opened it", async () => {
  const host = await createdHost([]);
  await waitFor(() => (host.textContent ?? "").includes("No schedules in this session yet."), "the empty state");
  const opener = buttonByText(host, "+ New schedule")!;
  opener.focus();
  opener.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the dialog open");
  // Escape closes (the `cancel` handler) and focus lands back on the opener.
  dialogOf(host).dispatchEvent(new win.Event("cancel", { cancelable: true }) as unknown as Event);
  await waitFor(() => dialogOf(host).hasAttribute("open") === false, "the dialog closed");
  assert.ok(win.document.activeElement === (opener as unknown as typeof win.document.activeElement), "focus is back on the opener");
  unmount(host);
});

/* ── Correction 1: one toggle in flight while the row is saved or deleted ── */

test("a toggle in flight while its row is deleted is dropped: the row never comes back", async () => {
  // Two rows: the delete dialog is opened on row A BEFORE the toggle starts, so
  // the in-flight switch does not sit on a button that is disabled while busy.
  const host = await createdHost([INTERVAL_TURN, WEEKLY_CARTOGRAPHER]);
  await waitFor(() => rows(host).length === 2, "two rows");

  const rowA = rowByWords(host, "Every 30 minutes");
  buttonByText(rowA, "Delete")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the delete dialog");

  // The switch is answered late (held by a gate); the delete answers at once.
  let releaseToggle!: () => void;
  const gate = new Promise<void>((resolve) => {
    releaseToggle = resolve;
  });
  transport.answers.push({
    method: "PATCH",
    path: `pwnagent/schedules/${ID_A}`,
    status: 200,
    body: schedule({ id: ID_A, enabled: false, next_run_at: null }),
    gate,
  });
  const toggle = field<HTMLInputElement>(rowA, 'input[type="checkbox"]');
  toggle.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
  await flush(); // the toggle request is now in flight

  transport.answers.push({ method: "DELETE", path: `pwnagent/schedules/${ID_A}`, status: 204, body: null });
  buttonByText(host, "Delete schedule")!.click();
  await waitFor(() => rows(host).length === 1, "the row removed");

  // Now the toggle's answer lands (a stale enabled:false row). It must NOT return.
  releaseToggle();
  await flush();
  await flush();
  assert.equal(rows(host).length, 1, "the deleted row was not re-added");
  assert.equal((host.textContent ?? "").includes("Every 30 minutes"), false);
  assert.ok((host.textContent ?? "").includes("Mon, Wed at 09:00"), "the other row stays");
  unmount(host);
});

test("a save that lands while a toggle is in flight still clears the toggle's own busy state", async () => {
  // Two rows: the edit dialog opens on row A BEFORE the toggle, so the switch
  // being in flight does not disable the Edit button that opened it.
  const host = await createdHost([INTERVAL_TURN, WEEKLY_CARTOGRAPHER]);
  await waitFor(() => rows(host).length === 2, "two rows");

  const rowA = rowByWords(host, "Every 30 minutes");
  buttonByText(rowA, "Edit")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the edit dialog");

  let releaseToggle!: () => void;
  const gate = new Promise<void>((resolve) => {
    releaseToggle = resolve;
  });
  // The server processed the toggle FIRST (`updated_at` 10:00:01) and the save
  // AFTER it (`updated_at` 10:00:02), but the toggle's answer is the one that
  // arrives late: the row with the newest `updated_at` wins, not the last one
  // to land.
  transport.answers.push({
    method: "PATCH",
    path: `pwnagent/schedules/${ID_A}`,
    status: 200,
    body: schedule({
      id: ID_A,
      enabled: false,
      next_run_at: null,
      updated_at: "2026-12-31T10:00:01+00:00",
    }),
    gate,
  });
  const toggle = field<HTMLInputElement>(rowA, 'input[type="checkbox"]');
  toggle.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
  await flush(); // the toggle request is now in flight

  await setValue(field(host, "#schedule-minutes") as unknown as HTMLInputElement, "45");
  transport.answers.push({
    method: "PATCH",
    path: `pwnagent/schedules/${ID_A}`,
    status: 200,
    body: schedule({
      id: ID_A,
      kind: "interval",
      spec: { minutes: 45 },
      enabled: false,
      next_run_at: null,
      updated_at: "2026-12-31T10:00:02+00:00",
    }),
  });
  submitDialog(host, "Save schedule");
  await waitFor(() => dialogOf(host).hasAttribute("open") === false, "the edit saved");

  // The save answered the row with the newer `updated_at`; the late toggle
  // reply is older and must not roll the row back, nor leave its switch held
  // forever.
  releaseToggle();
  await flush();
  await flush();
  const after = field<HTMLInputElement>(rowByWords(host, "Every 45 minutes"), 'input[type="checkbox"]');
  assert.equal(after.disabled, false, "the switch is no longer stuck busy");
  assert.equal((host.textContent ?? "").includes("Every 30 minutes"), false, "the older toggle reply did not roll the row back");
  assert.equal(after.checked, false, "the switch is still unchecked (the save kept enabled:false)");
  assert.ok((host.textContent ?? "").includes("Every 45 minutes"), "the save's row stays");
  unmount(host);
});

test("a toggle answered after the save still applies when the server's toggle is newer", async () => {
  // Two rows: the edit dialog opens on row A BEFORE the toggle, so the switch
  // being in flight does not disable the Edit button that opened it.
  const host = await createdHost([INTERVAL_TURN, WEEKLY_CARTOGRAPHER]);
  await waitFor(() => rows(host).length === 2, "two rows");

  const rowA = rowByWords(host, "Every 30 minutes");
  buttonByText(rowA, "Edit")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the edit dialog");

  // The toggle request is held by a gate; the save answers at once. On the
  // server the save ran FIRST (`updated_at` 10:00:01) and the toggle ran AFTER
  // it (`updated_at` 10:00:02), so the toggle's late answer is the newer write
  // and must be applied.
  let releaseToggle!: () => void;
  const gate = new Promise<void>((resolve) => {
    releaseToggle = resolve;
  });
  transport.answers.push({
    method: "PATCH",
    path: `pwnagent/schedules/${ID_A}`,
    status: 200,
    body: schedule({
      id: ID_A,
      kind: "interval",
      spec: { minutes: 45 },
      enabled: false,
      next_run_at: null,
      updated_at: "2026-12-31T10:00:02+00:00",
    }),
    gate,
  });
  const toggle = field<HTMLInputElement>(rowA, 'input[type="checkbox"]');
  toggle.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
  await flush(); // the toggle request is now in flight

  await setValue(field(host, "#schedule-minutes") as unknown as HTMLInputElement, "45");
  transport.answers.push({
    method: "PATCH",
    path: `pwnagent/schedules/${ID_A}`,
    status: 200,
    body: schedule({
      id: ID_A,
      kind: "interval",
      spec: { minutes: 45 },
      enabled: true,
      updated_at: "2026-12-31T10:00:01+00:00",
    }),
  });
  submitDialog(host, "Save schedule");
  await waitFor(() => dialogOf(host).hasAttribute("open") === false, "the edit saved");
  // The save's answer painted: the 45-minute row, still enabled.
  assert.ok((host.textContent ?? "").includes("Every 45 minutes"), "the save's row painted");
  const saved = field<HTMLInputElement>(rowByWords(host, "Every 45 minutes"), 'input[type="checkbox"]');
  assert.equal(saved.checked, true, "the save's row is enabled until the toggle answers");

  // Now the toggle's answer lands: it is the newer write and must apply.
  releaseToggle();
  await waitFor(
    () => field<HTMLInputElement>(rowByWords(host, "Every 45 minutes"), 'input[type="checkbox"]').checked === false,
    "the toggle's newer answer applied",
  );
  assert.ok((host.textContent ?? "").includes("Every 45 minutes"), "the 45-minute row stays");
  assert.ok((host.textContent ?? "").includes("Not scheduled"), "the toggle's next_run_at:null painted");
  unmount(host);
});

/* ── Correction 2: silent back-ground re-read ───────────────────────────── */

test("a visible tab re-reads the list (next/last/last_result) on return, hidden does not, and a failure keeps the list", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "auth/whoami", status: 200, body: { scope: "full" } });
  transport.answers.push({ method: "GET", path: "pwnagent/schedules", status: 200, body: { data: [INTERVAL_TURN] } });
  const host = mount();
  await waitFor(() => rows(host).length === 1, "the row");

  // The server now reports a fresh next run and a last result.
  transport.answers.push({
    method: "GET",
    path: "pwnagent/schedules",
    status: 200,
    body: { data: [schedule({ last_result: "ok", next_run_at: "2026-12-31T13:00:00+00:00" })] },
  });
  showTab("hidden");
  await flush();
  assert.equal(transport.calls.filter((c) => c.method === "GET").length, 2, "hidden tab does not re-read");

  showTab("visible");
  await waitFor(() => (host.textContent ?? "").includes("ok"), "the re-read painted");
  // The next run is formatted by the page's own formatter; assert on the date
  // (stable across locales) rather than the raw ISO string.
  assert.ok((host.textContent ?? "").includes("31/12/2026") || (host.textContent ?? "").includes("12/31/2026"), "the fresh next run");

  // A failing re-read keeps the list and shows the short note.
  transport.answers.push({ method: "GET", path: "pwnagent/schedules", status: 503, body: { detail: "down" } });
  showTab("visible");
  await waitFor(() => (host.textContent ?? "").includes("Could not refresh."), "the refresh failure note");
  assert.equal(rows(host).length, 1, "the list was kept");
  assert.ok((host.textContent ?? "").includes("ok"), "the list's cells were kept");

  // A later good re-read clears the note.
  transport.answers.push({
    method: "GET",
    path: "pwnagent/schedules",
    status: 200,
    body: { data: [schedule({ last_result: "fired again", next_run_at: "2026-12-31T14:00:00+00:00" })] },
  });
  showTab("visible");
  await waitFor(() => (host.textContent ?? "").includes("fired again"), "the recovery");
  assert.equal((host.textContent ?? "").includes("Could not refresh."), false);
  unmount(host);
});

test("a re-read started before a write does not overwrite the write's answer", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "auth/whoami", status: 200, body: { scope: "full" } });
  transport.answers.push({ method: "GET", path: "pwnagent/schedules", status: 200, body: { data: [INTERVAL_TURN] } });
  const host = mount();
  await waitFor(() => rows(host).length === 1, "the row");

  // A re-read that will answer LATE with the OLD enabled:true row.
  let releaseRead!: () => void;
  const gate = new Promise<void>((resolve) => {
    releaseRead = resolve;
  });
  transport.answers.push({
    method: "GET",
    path: "pwnagent/schedules",
    status: 200,
    body: { data: [schedule({ enabled: true })] },
    gate,
  });
  showTab("visible");
  await flush(); // the read is in flight

  // Meanwhile the switch writes enabled:false and answers at once.
  transport.answers.push({
    method: "PATCH",
    path: `pwnagent/schedules/${ID_A}`,
    status: 200,
    body: schedule({ enabled: false, next_run_at: null }),
  });
  const toggle = field<HTMLInputElement>(rows(host)[0], 'input[type="checkbox"]');
  toggle.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
  await waitFor(() => (host.textContent ?? "").includes("Not scheduled"), "the toggle painted");

  // Now the stale read answers; it must be dropped (the toggle's answer stands).
  releaseRead();
  await flush();
  await flush();
  const row = rows(host)[0];
  assert.equal((row.textContent ?? "").includes("Not scheduled"), true, "the write's row is kept");
  assert.equal(field<HTMLInputElement>(row, 'input[type="checkbox"]').checked, false);
  unmount(host);
});

test("a read started before a delete does not bring the deleted row back", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "auth/whoami", status: 200, body: { scope: "full" } });
  transport.answers.push({ method: "GET", path: "pwnagent/schedules", status: 200, body: { data: [INTERVAL_TURN] } });
  const host = mount();
  await waitFor(() => rows(host).length === 1, "the row");

  let releaseRead!: () => void;
  const gate = new Promise<void>((resolve) => {
    releaseRead = resolve;
  });
  transport.answers.push({
    method: "GET",
    path: "pwnagent/schedules",
    status: 200,
    body: { data: [schedule({ id: ID_A })] },
    gate,
  });
  showTab("visible");
  await flush(); // the stale read is in flight

  transport.answers.push({ method: "DELETE", path: `pwnagent/schedules/${ID_A}`, status: 204, body: null });
  buttonByText(rows(host)[0], "Delete")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the delete dialog");
  buttonByText(host, "Delete schedule")!.click();
  await waitFor(() => rows(host).length === 0, "the row removed");

  releaseRead();
  await flush();
  await flush();
  assert.equal(rows(host).length, 0, "the stale read did not resurrect the row");
  unmount(host);
});

/* ── Correction 3: whoAmI() failure is not "read-only" ───────────────────── */

test("a whoAmI() that fails says «Could not check your permissions» with Retry, never the read-only text", async () => {
  const host = await createdHostNoScope([INTERVAL_TURN]);
  await waitFor(
    () => (host.textContent ?? "").includes("Could not check your permissions."),
    "the permission-check failure note",
  );
  const text = host.textContent ?? "";
  assert.equal(text.includes("read-only"), false, "no false read-only claim");
  const newButton = buttonByText(host, "+ New schedule")!;
  assert.equal(newButton.disabled, true, "writes stay off until the scope is known");
  assert.equal(newButton.getAttribute("title"), null, "no read-only title on a failed check");

  // Retry: the scope now answers `full`, the note goes and the button works.
  transport.answers.push({ method: "GET", path: "auth/whoami", status: 200, body: { scope: "full" } });
  buttonByText(host, "Retry")!.click();
  await waitFor(
    () => (host.textContent ?? "").includes("Could not check your permissions.") === false,
    "the note cleared",
  );
  await waitFor(() => buttonByText(host, "+ New schedule")!.disabled === false, "the button enabled");
  assert.equal(buttonByText(host, "+ New schedule")!.getAttribute("title"), null);
  unmount(host);
});

/* ── Correction 7: focus after a delete ─────────────────────────────────── */

test("after a delete, focus lands on the row that took its place, or «New schedule» when none is left", async () => {
  // Three rows: delete the middle one; the row that slides into its index gets focus.
  const host = await createdHost([
    INTERVAL_TURN,
    WEEKLY_CARTOGRAPHER,
    schedule({
      id: ID_NEW,
      kind: "daily",
      spec: { time: "07:00" },
      tz: "UTC",
      action: "kick",
    }),
  ]);
  await waitFor(() => rows(host).length === 3, "three rows");
  const middle = rowByWords(host, "Mon, Wed at 09:00");
  buttonByText(middle, "Delete")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the delete dialog");
  transport.answers.push({ method: "DELETE", path: `pwnagent/schedules/${ID_B}`, status: 204, body: null });
  buttonByText(host, "Delete schedule")!.click();
  await waitFor(() => rows(host).length === 2, "the middle row removed");
  // Focus lands on the Edit control of the row that took its place (the one
  // that slid into the deleted row's index, now second: «Daily at 07:00»).
  const rowThatTookItsPlace = rowByWords(host, "Daily at 07:00");
  const expected = buttonByText(rowThatTookItsPlace, "Edit") as unknown as typeof win.document.activeElement;
  assert.ok(expected !== null && expected !== undefined, "the Edit control of the row that took its place");
  await waitFor(
    () => win.document.activeElement === expected,
    "focus on the Edit control of the row that took its place",
  );
  assert.ok(
    (win.document.activeElement as unknown as HTMLElement).closest("li") === (rowThatTookItsPlace as unknown as HTMLElement),
    "focus is inside the row that took the deleted row's place",
  );

  // Deleting the last remaining row: focus goes to «New schedule».
  const rowsNow = rows(host);
  buttonByText(rowByWords(host, "Daily at 07:00"), "Delete")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the second delete dialog");
  transport.answers.push({ method: "DELETE", path: `pwnagent/schedules/${ID_NEW}`, status: 204, body: null });
  buttonByText(host, "Delete schedule")!.click();
  await waitFor(() => rows(host).length === 1, "one row left");
  buttonByText(rowByWords(host, "Every 30 minutes"), "Delete")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the third delete dialog");
  transport.answers.push({ method: "DELETE", path: `pwnagent/schedules/${ID_A}`, status: 204, body: null });
  buttonByText(host, "Delete schedule")!.click();
  await waitFor(() => rows(host).length === 0, "the last row removed");
  await waitFor(
    () => win.document.activeElement === buttonByText(host, "+ New schedule"),
    "focus on «New schedule»",
  );
  // `rowsNow` only exists to prove the list shrank; nothing else to assert.
  assert.equal(rowsNow.length, 2);
  unmount(host);
});

/* ── Correction 8: a local validation refusal marks and focuses its field ── */

test("a local validation refusal sets aria-invalid, aria-describedby and focuses the field (no request sent)", async () => {
  const host = await createdHost([]);
  await waitFor(() => (host.textContent ?? "").includes("No schedules in this session yet."), "the empty state");
  buttonByText(host, "New schedule")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the dialog open");

  // An interval of 5 minutes is under the floor: refused locally.
  await setValue(field(host, "#schedule-minutes") as unknown as HTMLInputElement, "5");
  submitDialog(host, "Create schedule");
  await waitFor(
    () => (host.textContent ?? "").includes("The shortest interval is 15 minutes."),
    "the local refusal sentence",
  );
  assert.equal(transport.calls.filter((c) => c.method === "POST").length, 0, "nothing was sent");
  const minutes = field(host, "#schedule-minutes");
  assert.equal(minutes.getAttribute("aria-invalid"), "true");
  assert.equal(minutes.getAttribute("aria-describedby"), "schedule-minutes-hint schedule-form-error");
  // The focus moves in a Preact effect, after the refusal text is painted.
  await waitFor(() => win.document.activeElement === (minutes as unknown as typeof win.document.activeElement), "focus on the minutes field");
  // The dialog is still open and what was typed is still there.
  assert.equal(dialogOf(host).hasAttribute("open"), true);
  assert.equal((minutes as unknown as HTMLInputElement).value, "5");

  // Weekly with every day cleared: the fieldset is marked and focused.
  await setValue(field(host, "#schedule-kind") as unknown as HTMLSelectElement, "weekly");
  await waitFor(() => host.querySelector("#schedule-weekdays") !== null, "the weekdays fieldset");
  const checkedBoxes = Array.from(host.querySelectorAll('#schedule-weekdays input[type="checkbox"]')) as unknown as HTMLInputElement[];
  const on = checkedBoxes.filter((box) => box.checked);
  for (const box of on) box.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
  await flush();
  submitDialog(host, "Create schedule");
  await waitFor(() => (host.textContent ?? "").includes("Pick at least one day."), "the weekday refusal");
  const fieldset = field(host, "#schedule-weekdays");
  assert.equal(fieldset.getAttribute("aria-invalid"), "true");
  assert.equal(fieldset.getAttribute("aria-describedby"), "schedule-form-error");
  await waitFor(() => win.document.activeElement === (fieldset as unknown as typeof win.document.activeElement), "focus on the weekdays fieldset");
  unmount(host);
});

/* ── Correction 6: role="status" on the notices ─────────────────────────── */

test("the created/saved/deleted notices carry role=\"status\"", async () => {
  const host = await createdHost([]);
  await waitFor(() => (host.textContent ?? "").includes("No schedules in this session yet."), "the empty state");
  buttonByText(host, "New schedule")!.click();
  await waitFor(() => dialogOf(host).hasAttribute("open"), "the dialog open");
  transport.answers.push({
    method: "POST",
    path: "pwnagent/schedules",
    status: 201,
    body: schedule({ id: ID_NEW, kind: "interval", spec: { minutes: 60 } }),
  });
  submitDialog(host, "Create schedule");
  await waitFor(() => dialogOf(host).hasAttribute("open") === false, "the dialog closed");
  const status = host.querySelector('[role="status"]');
  assert.ok(status, "a role=status element for the notice");
  assert.ok((status!.textContent ?? "").includes("Schedule created."));
  unmount(host);
});
