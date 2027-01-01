/**
 * DOM behaviour of the "Agent run defaults" section in Settings (Preact +
 * happy-dom, real mount). Contract: `docs/api.md`, "Run limits and mode"
 * (`GET`/`PUT /api/v1/pwnagent/limits`).
 *
 * Covers what the pure model cannot see:
 *
 * - choosing YOLO and saving sends `{mode: "yolo"}` and NOTHING else;
 * - changing one limit sends only that limit;
 * - a value out of range is reported next to its field and the API is not
 *   called at all;
 * - a `422` naming `limits.cost_usd` puts the server's sentence on that field
 *   and the focus there, and nothing of what was typed is cleared;
 * - a `403` says that saving needs the full access token;
 * - a failed load shows the error and a Retry that reads again;
 * - "Restore factory limits" (after its confirmation) sends the five keys as
 *   `null` and never a `mode`;
 * - with nothing changed, Save is disabled;
 * - the saved answer of the PUT is what gets painted, except text typed while
 *   the PUT was in flight.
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

interface Transport {
  calls: Array<{ method: string; path: string; body: unknown }>;
  answers: RoutedAnswer[];
  unexpected: string[];
}

const transport: Transport = { calls: [], answers: [], unexpected: [] };
(globalThis as Record<string, unknown>).__runDefaultsTransport = transport;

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
              "  const t = globalThis.__runDefaultsTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const rel = url.pathname.replace('/api/v1/pwnagent/', '');",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  const body = init && init.body ? JSON.parse(String(init.body)) : null;",
              "  t.calls.push({ method, path: rel, body });",
              "  const hit = t.answers.find((a) => a.method === method && (a.path === rel || a.path === bare || a.path === url.pathname));",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  if (hit.gate) await hit.gate;",
              "  if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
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

const win = new Window({ url: "http://127.0.0.1:17172/settings" });
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;
(globalThis as Record<string, unknown>).Node = win.Node;
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;

process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

const preact = await import(`${PREACT_DIST}/dist/preact.mjs`);
const { RunDefaultsSection } = await import(
  pathToFileURL(ROOT + "/src/components/settings/RunDefaultsSection.tsx").href
);

/* ------------------------------------------------------------------------- */
/* Fixtures and helpers                                                      */
/* ------------------------------------------------------------------------- */

function limit(over: Record<string, unknown> = {}) {
  return {
    key: "cost_usd",
    label: "Cost per run",
    unit: "usd",
    value: 5,
    default: 5,
    min: 0.5,
    max: 500,
    required_in: ["ask_me", "yolo"],
    ...over,
  };
}

/**
 * A whole `{mode, modes, limits}` answer. `duration_s` is a value the form
 * round-trips exactly (it is edited in hours: 14400 s would drift), so a draft
 * built from it reads the same text back.
 */
function limits(over: Record<string, unknown> = {}) {
  return {
    mode: "ask_me",
    modes: [
      { id: "ask_me", label: "Ask me" },
      { id: "yolo", label: "YOLO" },
    ],
    limits: [
      limit(),
      limit({ key: "duration_s", label: "Duration", unit: "seconds", value: 7200, default: 7200, min: 600, max: 259200 }),
      limit({ key: "llm_calls", label: "Model calls", unit: "calls", value: 1000, default: 1000, min: 10, max: 50000 }),
      limit({ key: "requests_per_host", label: "Requests per host", unit: "requests", value: 1000, default: 1000, min: 1, max: 100000 }),
      limit({ key: "idle_turns", label: "Idle turns", unit: "turns", value: 5, default: 5, min: 1, max: 50 }),
    ],
    ...over,
  };
}

/** The same answer with one limit's effective value changed. */
function withValue(key: string, value: number) {
  const base = limits();
  return {
    ...base,
    limits: base.limits.map((row) => (row.key === key ? { ...row, value } : row)),
  };
}

function resetTransport(): void {
  transport.calls = [];
  transport.answers = [];
  transport.unexpected = [];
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

const mountedHosts = new Set<HTMLElement>();

function mount(): HTMLElement {
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  mountedHosts.add(host as unknown as HTMLElement);
  preact.render(preact.h(RunDefaultsSection as never, {}), host as never);
  return host as unknown as HTMLElement;
}

/** Safe to call twice: a test's own `unmount` and the `afterEach` sweep. */
function unmount(host: HTMLElement): void {
  mountedHosts.delete(host);
  if (!host.isConnected) return;
  preact.render(null, host as never);
  host.remove();
}

afterEach(() => {
  for (const host of [...mountedHosts]) unmount(host);
});

function button(host: HTMLElement, text: string): HTMLButtonElement | null {
  const found = Array.from(host.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === text,
  );
  return (found as unknown as HTMLButtonElement) ?? null;
}

function field(host: HTMLElement, key: string): HTMLInputElement | null {
  return (host.querySelector(`#run-defaults-${key}`) as unknown as HTMLInputElement) ?? null;
}

/** Type into a controlled Preact input (its handler listens to `input`). */
function type(input: HTMLInputElement, value: string): void {
  input.value = value;
  input.dispatchEvent(new win.Event("input", { bubbles: true }) as unknown as Event);
}

/** The text of the hint/error block that sits next to one limit field. */
function hintOf(host: HTMLElement, key: string): string {
  const input = field(host, key);
  const described = input?.getAttribute("aria-describedby") ?? "";
  const id = described.split(" ").find((part) => part.endsWith("-hint"));
  const box = id ? host.querySelector(`[id="${id}"]`) : null;
  return box?.textContent ?? "";
}

/** Read the section until the five limit fields are on screen. */
async function mountedWith(host: HTMLElement): Promise<void> {
  await waitFor("the limit fields", () => field(host, "cost_usd") !== null);
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

test("choosing YOLO and saving sends {mode} and NOTHING else", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  transport.answers.push({
    method: "PUT",
    path: "limits",
    status: 200,
    body: { ...limits(), mode: "yolo" },
  });
  const host = mount();
  await mountedWith(host);

  const yolo = host.querySelector("#run-defaults-mode-yolo") as unknown as HTMLInputElement;
  assert.ok(yolo, "the YOLO radio renders");
  yolo.click();
  await waitFor("the Save button to enable", () => button(host, "Save")?.disabled === false);
  button(host, "Save")!.click();
  await waitFor("the Saved notice", () => (host.textContent ?? "").includes("Saved."));

  const puts = transport.calls.filter((c) => c.method === "PUT");
  assert.equal(puts.length, 1, "one PUT");
  assert.deepEqual(puts[0].body, { mode: "yolo" }, "only the mode was sent");
  assert.deepEqual(Object.keys(puts[0].body as object), ["mode"], "no limits key at all");
  assert.equal(host.querySelector('[role="status"]')?.textContent?.includes("Saved."), true);
  unmount(host);
});

test("changing one limit sends only that limit", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  transport.answers.push({
    method: "PUT",
    path: "limits",
    status: 200,
    body: withValue("cost_usd", 12),
  });
  const host = mount();
  await mountedWith(host);

  const cost = field(host, "cost_usd")!;
  type(cost, "12");
  await waitFor("the Save button to enable", () => button(host, "Save")?.disabled === false);
  button(host, "Save")!.click();
  await waitFor("the Saved notice", () => (host.textContent ?? "").includes("Saved."));

  const puts = transport.calls.filter((c) => c.method === "PUT");
  assert.equal(puts.length, 1);
  assert.deepEqual(puts[0].body, { limits: { cost_usd: 12 } }, "only cost_usd was sent");
  assert.deepEqual(Object.keys(puts[0].body as object), ["limits"], "no mode key");
  unmount(host);
});

test("a value out of range is reported next to its field and the API is never called", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  const host = mount();
  await mountedWith(host);

  // cost_usd's range is 0.5-500. The click is refused before any request is
  // made and the sentence next to the field names the server's range.
  type(field(host, "cost_usd")!, "9999");
  await waitFor("the Save button to enable", () => button(host, "Save")?.disabled === false);
  button(host, "Save")!.click();
  const sentence = "Cost per run must be a number between 0.5 and 500 usd.";
  await waitFor("the out-of-range sentence", () => (host.textContent ?? "").includes(sentence));
  // The hint next to the field names the range the server published.
  assert.equal(hintOf(host, "cost_usd").includes("0.5"), true, "the hint next to the field names the range");
  assert.equal(field(host, "cost_usd")!.getAttribute("aria-invalid"), "true", "the field is marked invalid");
  // The sentence appears ONCE: next to the field, no second paragraph.
  assert.equal(
    (host.textContent ?? "").split(sentence).length - 1,
    1,
    "the out-of-range sentence is written once",
  );
  // The focus goes to the first invalid field.
  await waitFor("the focus to land on the invalid field", () =>
    win.document.activeElement === (field(host, "cost_usd") as unknown as Element),
  );
  assert.equal(
    transport.calls.filter((c) => c.method === "PUT").length,
    0,
    "nothing is sent for an invalid draft",
  );
  assert.equal(transport.unexpected.length, 0);
  // What was typed is still there, and Save did not wipe the draft.
  assert.equal(field(host, "cost_usd")!.value, "9999");
  unmount(host);
});

test("a 422 naming limits.cost_usd shows the server's sentence on that field and focuses it", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  transport.answers.push({
    method: "PUT",
    path: "limits",
    status: 422,
    body: { detail: { field: "limits.cost_usd", message: "cost_usd must be at most 500" } },
  });
  const host = mount();
  await mountedWith(host);

  type(field(host, "cost_usd")!, "400");
  await waitFor("the Save button to enable", () => button(host, "Save")?.disabled === false);
  button(host, "Save")!.click();
  await waitFor("the server's sentence", () =>
    (host.textContent ?? "").includes("cost_usd must be at most 500"),
  );

  const cost = field(host, "cost_usd")!;
  assert.equal(cost.getAttribute("aria-invalid"), "true", "the field is marked invalid");
  assert.equal(transport.calls.filter((c) => c.method === "PUT").length, 1, "one PUT");
  assert.equal(
    (host.textContent ?? "").includes("cost_usd must be at most 500"),
    true,
    "the server's sentence is shown",
  );
  assert.equal(cost.value, "400", "the typed value is kept after the failure");
  await waitFor("the focus to land on the field", () =>
    win.document.activeElement === (cost as unknown as Element),
  );
  unmount(host);
});

test("a 403 says that saving needs the full access token", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  transport.answers.push({
    method: "PUT",
    path: "limits",
    status: 403,
    body: { detail: "This token is not allowed" },
  });
  const host = mount();
  await mountedWith(host);

  type(field(host, "cost_usd")!, "12");
  await waitFor("the Save button to enable", () => button(host, "Save")?.disabled === false);
  button(host, "Save")!.click();
  await waitFor("the 403 text", () =>
    (host.textContent ?? "").includes("Saving needs the full access token."),
  );

  assert.equal(field(host, "cost_usd")!.value, "12", "what was typed is kept");
  unmount(host);
});

test("a failed load shows the error and a Retry that reads again", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "limits",
    status: 500,
    body: { detail: "the database is locked" },
  });
  const host = mount();
  await waitFor("the load error", () => (host.textContent ?? "").includes("Run defaults unavailable"));
  assert.equal((host.textContent ?? "").includes("the database is locked"), true);
  assert.equal(field(host, "cost_usd"), null, "no form without a good answer");

  // The Retry carries a good answer.
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  const retry = button(host, "Retry");
  assert.ok(retry, "the Retry button renders");
  retry!.click();
  await mountedWith(host);
  assert.equal((host.textContent ?? "").includes("Run defaults unavailable"), false, "the error is gone");
  unmount(host);
});

test("Restore factory limits sends five nulls and no mode", async () => {
  resetTransport();
  transport.answers.push({
    method: "GET",
    path: "limits",
    status: 200,
    sticky: true,
    body: withValue("cost_usd", 12),
  });
  transport.answers.push({
    method: "PUT",
    path: "limits",
    status: 200,
    body: limits(),
  });
  const host = mount();
  await mountedWith(host);

  const restore = button(host, "Restore factory limits");
  assert.ok(restore, "the button renders");
  assert.equal(restore!.disabled, false, "a value differs from its factory value");
  restore!.click();
  await waitFor("the confirmation", () => button(host, "Restore limits") !== null);
  // Nothing sent until the confirmation says yes.
  assert.equal(transport.calls.filter((c) => c.method === "PUT").length, 0);

  button(host, "Restore limits")!.click();
  await waitFor("the Saved notice", () => (host.textContent ?? "").includes("Saved."));

  const puts = transport.calls.filter((c) => c.method === "PUT");
  assert.equal(puts.length, 1);
  assert.deepEqual(
    puts[0].body,
    {
      limits: {
        cost_usd: null,
        duration_s: null,
        llm_calls: null,
        requests_per_host: null,
        idle_turns: null,
      },
    },
    "the five limits as null and nothing else",
  );
  assert.equal("mode" in (puts[0].body as object), false, "the mode is not part of a restore");
  unmount(host);
});

test("restoring keeps a mode chosen on screen and not saved yet", async () => {
  resetTransport();
  // The SAVED answer: cost_usd 12 (not its factory 5), mode still ask_me.
  transport.answers.push({
    method: "GET",
    path: "limits",
    status: 200,
    sticky: true,
    body: withValue("cost_usd", 12),
  });
  transport.answers.push({ method: "PUT", path: "limits", status: 200, body: limits() });
  const host = mount();
  await mountedWith(host);

  // YOLO chosen but NOT saved.
  (host.querySelector("#run-defaults-mode-yolo") as unknown as HTMLInputElement).click();
  await waitFor("the YOLO radio to be checked", () =>
    (host.querySelector("#run-defaults-mode-yolo") as unknown as HTMLInputElement).checked,
  );
  button(host, "Restore factory limits")!.click();
  await waitFor("the confirmation", () => button(host, "Restore limits") !== null);
  button(host, "Restore limits")!.click();
  await waitFor("the Saved notice", () => (host.textContent ?? "").includes("Saved."));

  assert.equal(
    (host.querySelector("#run-defaults-mode-yolo") as unknown as HTMLInputElement).checked,
    true,
    "the chosen mode is still YOLO after the restore",
  );
  assert.equal(
    button(host, "Save")!.disabled,
    false,
    "Save is on: the mode chosen is still not saved",
  );
  const puts = transport.calls.filter((c) => c.method === "PUT");
  assert.deepEqual(puts[0].body, {
    limits: { cost_usd: null, duration_s: null, llm_calls: null, requests_per_host: null, idle_turns: null },
  });
  unmount(host);
});

test("Restore stays enabled when the saved value differs from factory, even if the draft reads the factory text", async () => {
  resetTransport();
  // The server says: saved 10, factory 5. The SAVED value is not the factory one.
  transport.answers.push({
    method: "GET",
    path: "limits",
    status: 200,
    sticky: true,
    body: withValue("cost_usd", 10),
  });
  const host = mount();
  await mountedWith(host);

  // Type the factory value 5 into the draft.
  type(field(host, "cost_usd")!, "5");
  await waitFor("the typed value", () => field(host, "cost_usd")!.value === "5");
  assert.equal(
    button(host, "Restore factory limits")!.disabled,
    false,
    "the SAVED value (10) is not its factory value (5): Restore stays enabled",
  );
  unmount(host);
});

test("a 422 on a field that is not on screen shows a general error, not the first radio focus", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  transport.answers.push({
    method: "PUT",
    path: "limits",
    status: 422,
    body: { detail: { field: "limits.nope", message: "unknown key" } },
  });
  const host = mount();
  await mountedWith(host);

  type(field(host, "cost_usd")!, "400");
  await waitFor("the Save button to enable", () => button(host, "Save")?.disabled === false);
  button(host, "Save")!.click();
  await waitFor("the general error", () => (host.textContent ?? "").includes("unknown key"));

  const radios = Array.from(host.querySelectorAll('input[type="radio"]'));
  assert.equal(
    radios.some((r) => win.document.activeElement === (r as unknown as Element)),
    false,
    "a 422 on an unknown field does not focus the mode radios",
  );
  assert.equal(field(host, "cost_usd")!.value, "400", "the typed value is kept");
  unmount(host);
});

test("an unexpected body from the PUT shows the load error with a Retry that keeps what was typed", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  transport.answers.push({
    method: "PUT",
    path: "limits",
    status: 200,
    body: { nope: true },
  });
  const host = mount();
  await mountedWith(host);

  type(field(host, "cost_usd")!, "12");
  await waitFor("the Save button to enable", () => button(host, "Save")?.disabled === false);
  button(host, "Save")!.click();
  await waitFor("the load error with Retry", () =>
    (host.textContent ?? "").includes("Run defaults unavailable"),
  );
  assert.equal(button(host, "Retry") !== null, true, "a Retry button exists");
  assert.equal(field(host, "cost_usd")!.value, "12", "the typed value is kept");
  // Keep typing after the failure: the Retry must not throw it away.
  type(field(host, "cost_usd")!, "20");
  await waitFor("the new value", () => field(host, "cost_usd")!.value === "20");

  // The Retry reads a good answer — the server still has cost_usd at 12, the
  // draft has 20 typed but not saved. The Retry must NOT wipe the 20.
  transport.answers.push({
    method: "GET",
    path: "limits",
    status: 200,
    sticky: true,
    body: withValue("cost_usd", 12),
  });
  button(host, "Retry")!.click();
  await waitFor("the retried answer", () => (host.textContent ?? "").includes("Run defaults unavailable") === false);
  assert.equal(field(host, "cost_usd")!.value, "20", "the Retry does not overwrite what was typed");
  unmount(host);
});

test("editing again clears the Saved notice", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  transport.answers.push({ method: "PUT", path: "limits", status: 200, body: withValue("cost_usd", 12) });
  const host = mount();
  await mountedWith(host);

  type(field(host, "cost_usd")!, "12");
  await waitFor("the Save button to enable", () => button(host, "Save")?.disabled === false);
  button(host, "Save")!.click();
  await waitFor("the Saved notice", () => (host.textContent ?? "").includes("Saved."));

  type(field(host, "cost_usd")!, "13");
  await waitFor("the notice to disappear", () =>
    (host.textContent ?? "").includes("Saved.") === false,
  );
  unmount(host);
});

test("with nothing changed, Save is disabled", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  const host = mount();
  await mountedWith(host);

  assert.equal(button(host, "Save")!.disabled, true, "Save is disabled with no changes");
  assert.equal(transport.calls.filter((c) => c.method === "PUT").length, 0);
  // And the restore is disabled too: every value is already its factory one.
  assert.equal(button(host, "Restore factory limits")!.disabled, true);
  unmount(host);
});

test("the PUT answer is what gets painted, and text typed while saving is NOT overwritten", async () => {
  resetTransport();
  transport.answers.push({ method: "GET", path: "limits", status: 200, sticky: true, body: limits() });
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  transport.answers.push({
    method: "PUT",
    path: "limits",
    status: 200,
    body: withValue("cost_usd", 12),
    gate,
  });
  const host = mount();
  await mountedWith(host);

  type(field(host, "cost_usd")!, "12");
  await waitFor("the Save button to enable", () => button(host, "Save")?.disabled === false);
  button(host, "Save")!.click();
  await waitFor("the PUT in flight", () => transport.calls.some((c) => c.method === "PUT"));
  // The person keeps typing while the PUT is still in flight.
  type(field(host, "cost_usd")!, "20");
  release();
  await waitFor("the Saved notice", () => (host.textContent ?? "").includes("Saved."));

  assert.equal(field(host, "cost_usd")!.value, "20", "the typing after the click is kept");
  unmount(host);
});
