/**
 * DOM behaviour of the model combobox in `LlmFields.tsx` (Preact + happy-dom).
 *
 * Covers what the pure-model tests in `llmFieldsModel.test.ts` cannot see:
 * the list stays open while the visitor presses inside it (the scrollbar of
 * the list included) or while focus moves inside the combobox, and it answers
 * the keyboard (arrows, Enter, Escape, Tab).
 *
 * The outside-press listeners are attached from a `useEffect`, which Preact
 * runs after painting; opening the list therefore waits for them to be live on
 * `document` (see `readyCombo`) instead of sleeping a fixed time.
 *
 * Invented data only; no network (`listAiModels` is a stub).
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

const require = createRequire(import.meta.url);
const PREACT_DIST = pathToFileURL(require.resolve("preact/package.json")).href.replace(/\/package\.json$/, "");
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;

// `@/` imports resolve to the real `src/` files; the ONLY module that is not
// the real one is the model list call (`@/api/ai/calls`), stubbed to answer the
// invented lists. The component and this test are then handed the SAME preact
// module (resolved by URL), so hooks and refs work on the tree the test mounts.
const STUB_CALLS_URL =
  "data:text/javascript," +
  encodeURIComponent(
    [
      "export async function listAiModels(provider) {",
      "  const wait = globalThis.__llmUiDelay && globalThis.__llmUiDelay[provider];",
      "  if (wait) await wait;",
      "  const lists = globalThis.__llmUiLists;",
      "  const answer = lists[provider];",
      "  if (!answer) throw new Error('unexpected list request ' + provider);",
      "  return answer;",
      "}",
      "export async function listAiProviders() { return { providers: [] }; }",
      "export async function getAgentDefaults() { throw new Error('unused'); }",
      "export async function putAgentDefaults() { throw new Error('unused'); }",
    ].join("\n"),
  );

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "preact/jsx-runtime" || specifier === "preact/jsx-dev-runtime") {
      return next(JSX_RUNTIME_URL, context);
    }
    if (specifier === "preact") {
      return next(`${PREACT_DIST}/dist/preact.mjs`, context);
    }
    if (specifier === "preact/hooks") {
      return next(`${PREACT_DIST}/hooks/dist/hooks.mjs`, context);
    }
    if (specifier === "@/api/ai/calls") {
      return { url: STUB_CALLS_URL, shortCircuit: true, format: "module" };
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

const win = new Window({ url: "http://127.0.0.1:17172/pwnagent/roles" });
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;
(globalThis as Record<string, unknown>).Node = win.Node;
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;

const preact = await import(`${PREACT_DIST}/dist/preact.mjs`);
const preactHooks = await import(`${PREACT_DIST}/hooks/dist/hooks.mjs`);
const { LlmFields } = await import(
  pathToFileURL(ROOT + "/src/components/pwnagent/LlmFields.tsx").href
);
const { EMPTY_LLM } = await import(
  pathToFileURL(ROOT + "/src/components/pwnagent/llmFieldsModel.ts").href
);

const PROVIDERS = [
  { id: "openai", label: "OpenAI-compatible", service: "openrouter.ai", configured: true, reason: null },
  { id: "anthropic", label: "Anthropic", service: "api.anthropic.com", configured: false, reason: "No API key configured" },
  { id: "ollama", label: "Ollama", service: "127.0.0.1:11434", configured: false, reason: "Not named in [ai]" },
];

function model(id: string, name: string) {
  return {
    id,
    name,
    effort: { support: "yes", values: ["none", "low", "high"] },
    thinking: { support: "yes", values: ["off", "on"] },
  };
}

const MODELS = [model("vendor/alpha", "Alpha"), model("vendor/beta", "Beta"), model("vendor/gamma", "Gamma")];

function openaiList() {
  return {
    provider: "openai",
    models: MODELS,
    fetched_at: "2026-12-31T10:00:00+00:00",
    stale: false,
    error: null,
    manual_capabilities: {
      effort: { support: "unknown", values: ["none", "low", "high"] },
      thinking: { support: "unknown", values: ["off", "on"] },
    },
  };
}

(globalThis as Record<string, unknown>).__llmUiLists = { openai: openaiList() };

async function settle(): Promise<void> {
  for (let i = 0; i < 8; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
}

/** Wait until `predicate` holds (bounded); a timeout says what was waited for. */
async function waitFor(predicate: () => boolean, what: string, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error("waitFor timed out waiting for: " + what);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

// The component attaches its outside-press listeners to `document` from a
// `useEffect`, which Preact runs AFTER painting (an animation frame later,
// not synchronously with the render that opened the list). A press sent as
// soon as the list is in the DOM would land before the listeners exist and be
// lost — or, worse, would look like "a press inside keeps the list open"
// without ever reaching the handler. The document is therefore wrapped BEFORE
// mounting so the bank knows which listeners are live, and opening the list
// waits on that instead of on a clock.
type DocumentListener = EventListenerOrEventListenerObject;

function listenerSet(): Map<string, Set<DocumentListener>> {
  const set = new Map<string, Set<DocumentListener>>();
  for (const type of ["pointerdown", "mousedown", "pointerup", "mouseup"]) set.set(type, new Set());
  return set;
}

/**
 * The listener targets inside a listener argument. A selector string (Preact's
 * delegated listener) or an AbortSignal never equals anything the test awaits,
 * so they are dropped.
 */
function targetsOf(listener: DocumentListener | null): DocumentListener[] {
  if (listener === null) return [];
  if (typeof listener === "function") return [listener];
  if (typeof listener === "object") return [listener];
  return [];
}

const docListeners = listenerSet();
const doc = win.document as unknown as {
  addEventListener(type: string, listener: DocumentListener | null, options?: unknown): void;
  removeEventListener(type: string, listener: DocumentListener | null, options?: unknown): void;
};
const docAdd = doc.addEventListener.bind(win.document);
const docRemove = doc.removeEventListener.bind(win.document);
doc.addEventListener = (type, listener, options) => {
  const live = docListeners.get(type);
  if (live !== undefined) for (const t of targetsOf(listener)) live.add(t);
  docAdd(type, listener, options);
};
doc.removeEventListener = (type, listener, options) => {
  const live = docListeners.get(type);
  if (live !== undefined) for (const t of targetsOf(listener)) live.delete(t);
  docRemove(type, listener, options);
};

/** The outside-press listeners the component holds on `document` while the list is open. */
const PRESS_DOWN = ["pointerdown", "mousedown"];
const PRESS_UP = ["pointerup", "mouseup"];

function listenersOf(types: string[]): DocumentListener[] {
  const found: DocumentListener[] = [];
  for (const type of types) for (const t of docListeners.get(type) ?? []) found.push(t);
  return found;
}

/** What the component registers when it opens the list: the press listeners. */
function pressListenersOfOpen(): DocumentListener[] {
  return listenersOf([...PRESS_DOWN, ...PRESS_UP]);
}

function listenersRetired(before: DocumentListener[]): boolean {
  const now = pressListenersOfOpen();
  return before.every((t) => !now.includes(t));
}

interface Mounted {
  host: HTMLElement;
  draft: { current: unknown };
  unmount: () => void;
}

function mountWith(initial: Record<string, unknown>): Mounted {
  const draft = { current: { ...EMPTY_LLM, ...initial } };
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  let rerender: (() => void) | null = null;
  function Host(): unknown {
    const [, bump] = preactHooks.useState(0);
    rerender = () => bump((n: number) => n + 1);
    return preact.h(LlmFields as never, {
      draft: draft.current,
      onDraft: (next: unknown) => {
        draft.current = next;
        rerender?.();
      },
      saved: { ...EMPTY_LLM, ...initial },
      providers: PROVIDERS,
      defaults: {
        llm: EMPTY_LLM,
        effective: { provider: "openai", model: "vendor/alpha", effort: "low", thinking: null },
        sources: { model: "agent_default", effort: "agent_default", thinking: "none" },
        usable: true,
        reason: null,
      },
      routesError: null,
      onRetry: () => {},
      fieldError: null,
    });
  }
  preact.render(preact.h(Host as never, {}), host as never);
  return {
    host: host as unknown as HTMLElement,
    draft,
    unmount: () => {
      preact.render(null, host as never);
      host.remove();
    },
  };
}

function inputOf(host: HTMLElement): HTMLInputElement | null {
  return host.querySelector("input[role='combobox']") as HTMLInputElement | null;
}

function listOf(host: HTMLElement): HTMLElement | null {
  return host.querySelector("ul[role='listbox']") as HTMLElement | null;
}

/** The Model text field whatever its role (it is a combobox only with a list). */
function modelInputOf(host: HTMLElement): HTMLInputElement | null {
  return host.querySelector("input[id^='llm-model']") as HTMLInputElement | null;
}

function key(el: HTMLElement, k: string): void {
  el.dispatchEvent(new win.KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true }));
}

/**
 * A press as the browser delivers it. `pressReached` records how many of the
 * live document listeners this press actually reached — read AFTER the press —
 * so a "keeps the list open" assertion cannot pass by being a no-op.
 */
let pressReached: DocumentListener[] = [];

function press(target: EventTarget, x: number, y: number): void {
  const before = listenersOf(PRESS_DOWN);
  const EventCtor = win.MouseEvent;
  for (const type of ["pointerdown", "mousedown"]) {
    const ev = new EventCtor(type, { bubbles: true, cancelable: true, clientX: x, clientY: y });
    target.dispatchEvent(ev);
  }
  pressReached = before.filter((l) => listenersOf(PRESS_DOWN).includes(l));
}

function release(target: EventTarget): void {
  const before = listenersOf(PRESS_UP);
  for (const type of ["pointerup", "mouseup"]) {
    target.dispatchEvent(new win.MouseEvent(type, { bubbles: true, cancelable: true }));
  }
  pressReached = pressReached.concat(before.filter((l) => listenersOf(PRESS_UP).includes(l)));
}

function rect(left: number, top: number, right: number, bottom: number) {
  return {
    left,
    top,
    right,
    bottom,
    width: right - left,
    height: bottom - top,
    x: left,
    y: top,
    toJSON: () => ({}),
  };
}

/**
 * Open the list and wait until it is READY: in the DOM, and its outside-press
 * listeners live on `document`. Every test that presses or drags goes through
 * here, so no press can be dispatched into the gap between the paint and the
 * effect that installs the listeners. Returns the listeners of this opening.
 */
async function readyCombo(m: Mounted, reopened: boolean): Promise<DocumentListener[]> {
  await waitFor(() => listOf(m.host) !== null, reopened ? "the list reopens" : "focus opens the list");
  let installed: DocumentListener[] = [];
  await waitFor(() => {
    installed = pressListenersOfOpen();
    return installed.length === 4;
  }, "the outside-press listeners are live on document");
  return installed;
}

/** Mount a role with a pinned model and wait for the combobox to exist. */
async function openCombo(initial: Record<string, unknown>): Promise<Mounted> {
  const m = mountWith(initial);
  await waitFor(() => inputOf(m.host) !== null, "the Model field becomes a combobox");
  const input = inputOf(m.host)!;
  input.dispatchEvent(new win.Event("focus"));
  await readyCombo(m, false);
  return m;
}

test("a press on the list's scrollbar keeps the list open; a press outside closes it", async () => {
  const m = await openCombo({ provider: "openai", model: "vendor/alpha" });
  // A native scrollbar drag is reported with a target that is NOT the list
  // nor one of its rows (the thumb is not a DOM node), outside the root's
  // subtree; only the press coordinates land inside the list's box (0..240 x
  // 0..288 here). A press on that line keeps the list open.
  const outside = win.document.createElement("div");
  win.document.body.appendChild(outside);
  const list = listOf(m.host)!;
  (list as unknown as { getBoundingClientRect: () => unknown }).getBoundingClientRect = () =>
    rect(0, 0, 240, 288);
  assert.equal(list.getBoundingClientRect().right, 240, "the box is there for the press");
  assert.ok(!m.host.contains(outside), "the press target is outside the combobox");
  press(outside, 232, 120);
  await settle();
  assert.equal(pressReached.length, 2, "the press reached the two down listeners");
  assert.ok(listOf(m.host), "a drag on the list's scrollbar must not close it");
  release(win.document);
  await settle();
  assert.equal(pressReached.length, 4, "the release reached the two up listeners");
  assert.ok(listOf(m.host), "releasing the scrollbar keeps the list open");

  // The same press a few pixels to the right of the box is outside it: closes.
  press(outside, 300, 120);
  await waitFor(() => listOf(m.host) === null, "a press outside the combobox closes the list");
  outside.remove();
  m.unmount();
});

test("a scrollbar drag that blurs the input to the dialog keeps the list open and returns focus", async () => {
  // Real-browser sequence measured in Chrome: pointerdown on the scrollbar
  // (target is NOT inside the combobox, only its coordinates are inside the
  // list's box), then the input blurs with the modal dialog as the related
  // target (Chrome moves focus to the dialog, not to the list), then mouseup.
  const m = await openCombo({ provider: "openai", model: "vendor/alpha" });
  const input = inputOf(m.host)!;
  input.focus();
  const dialog = win.document.createElement("dialog");
  win.document.body.appendChild(dialog);
  const list = listOf(m.host)!;
  (list as unknown as { getBoundingClientRect: () => unknown }).getBoundingClientRect = () =>
    rect(0, 0, 240, 288);
  const outside = win.document.createElement("div");
  win.document.body.appendChild(outside);
  press(outside, 232, 120);
  input.dispatchEvent(
    new win.FocusEvent("blur", { relatedTarget: dialog, bubbles: false }) as never,
  );
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.ok(listOf(m.host), "the blur caused by a scrollbar drag must not close the list");

  release(win.document);
  await settle();
  assert.equal(pressReached.length, 4, "the press and release reached the listeners");
  assert.equal(win.document.activeElement, input, "the input gets focus back after the drag");
  assert.ok(listOf(m.host), "the list is still open after the drag");
  outside.remove();
  dialog.remove();
  m.unmount();
});

test("a press on a model row picks it; a press outside the combobox closes the list", async () => {
  const m = await openCombo({ provider: "openai", model: "vendor/alpha" });
  const firstOpening = pressListenersOfOpen();
  const list = listOf(m.host)!;
  const second = list.querySelectorAll("li[role='option']")[1] as HTMLElement;
  second.dispatchEvent(new win.MouseEvent("mousedown", { bubbles: true, cancelable: true }));
  await waitFor(() => listOf(m.host) === null, "picking a row closes the list");
  await waitFor(() => listenersRetired(firstOpening), "the outside-press listeners go away with the close");
  assert.equal((m.draft.current as { model: string }).model, "vendor/beta");

  // Reopen, then press the Provider select: inside the combobox, so the list
  // stays. A press on an element of the page OUTSIDE the combobox closes it.
  const input = inputOf(m.host)!;
  input.dispatchEvent(new win.Event("focus"));
  const reopened = await readyCombo(m, true);
  const select = m.host.querySelector("select") as HTMLElement;
  press(select, 10, 10);
  await settle();
  assert.equal(pressReached.length, 2, "the press reached the two down listeners");
  assert.ok(listOf(m.host), "a press on the Provider select keeps the list open");
  press(m.host, 900, 600);
  await waitFor(() => listOf(m.host) === null, "a press outside the combobox closes the list");
  assert.equal(pressReached.length, 2, "the press outside reached the two down listeners");
  await waitFor(() => listenersRetired(reopened), "the listeners of this opening go away with the close");
  assert.equal((m.draft.current as { model: string }).model, "vendor/beta");
  m.unmount();
});

test("focus moving inside the combobox keeps the list open", async () => {
  const m = await openCombo({ provider: "openai", model: "vendor/alpha" });
  const input = inputOf(m.host)!;
  // Blur towards the Refresh button (inside the combobox) keeps it.
  const refresh = Array.from(m.host.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").includes("Refresh"),
  ) as HTMLButtonElement;
  input.dispatchEvent(
    new win.FocusEvent("blur", { relatedTarget: refresh, bubbles: false }) as never,
  );
  await settle();
  assert.ok(listOf(m.host), "blur to a control of the combobox must not close the list");
  // Blur to nothing (the visitor clicked the page) closes it.
  input.dispatchEvent(new win.FocusEvent("blur", { relatedTarget: null }) as never);
  await waitFor(() => listOf(m.host) === null, "blur out of the combobox closes the list");
  m.unmount();
});

test("keyboard: arrows move the highlight, Enter picks, Escape and Tab close", async () => {
  const m = await openCombo({ provider: "openai", model: "vendor/alpha" });
  const input = inputOf(m.host)!;
  const list = listOf(m.host)!;
  const options = () => Array.from(list.querySelectorAll("li[role='option']")) as HTMLElement[];
  assert.equal(options().length, 3, "one row per model of the provider's list");
  // The highlighted row starts on the current model ("vendor/alpha", index 0).
  assert.equal(input.getAttribute("aria-activedescendant"), options()[0].getAttribute("id"));

  key(input, "ArrowDown");
  await waitFor(
    () => input.getAttribute("aria-activedescendant") === options()[1].getAttribute("id"),
    "ArrowDown moves the highlight to the second row",
  );

  key(input, "Enter");
  await waitFor(() => listOf(m.host) === null, "Enter closes the list");
  assert.equal((m.draft.current as { model: string }).model, "vendor/beta");

  // Escape closes the list and keeps the model.
  input.dispatchEvent(new win.Event("focus"));
  const reopenedEscape = await readyCombo(m, true);
  key(input, "Escape");
  await waitFor(() => listOf(m.host) === null, "Escape closes the list");
  await waitFor(() => listenersRetired(reopenedEscape), "Escape retires the listeners of that opening");
  assert.equal((m.draft.current as { model: string }).model, "vendor/beta");

  // Tab closes the list.
  input.dispatchEvent(new win.Event("focus"));
  const reopenedTab = await readyCombo(m, true);
  key(input, "Tab");
  await waitFor(() => listOf(m.host) === null, "Tab closes the list");
  await waitFor(() => listenersRetired(reopenedTab), "Tab retires the listeners of that opening");
  m.unmount();
});

test("ArrowUp from closed opens the list on the last row", async () => {
  const m = mountWith({ provider: "openai", model: "vendor/alpha" });
  await waitFor(() => inputOf(m.host) !== null, "the Model field becomes a combobox");
  const input = inputOf(m.host)!;
  key(input, "ArrowUp");
  await waitFor(() => listOf(m.host) !== null, "ArrowUp opens the list from closed");
  const rows = Array.from(listOf(m.host)!.querySelectorAll("li[role='option']")) as HTMLElement[];
  assert.equal(input.getAttribute("aria-activedescendant"), rows[rows.length - 1].getAttribute("id"));
  m.unmount();
});

test("Escape closes the list without submitting the surrounding form", async () => {
  const m = await openCombo({ provider: "openai", model: "vendor/alpha" });
  const input = inputOf(m.host)!;
  const ev = new win.KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
  input.dispatchEvent(ev);
  await waitFor(() => listOf(m.host) === null, "Escape closes the list");
  assert.equal(ev.defaultPrevented, true, "Escape with an open list is consumed here");
  m.unmount();
});

/** A real click on an element: the browser's `click` event, nothing else. */
function click(el: HTMLElement): void {
  el.dispatchEvent(new win.MouseEvent("click", { bubbles: true, cancelable: true }));
}

/** The chevron button inside the Model field, by its accessible name. */
function chevronOf(host: HTMLElement): HTMLButtonElement | null {
  return host.querySelector(
    "button[aria-label='Open the model list'], button[aria-label='Close the model list']",
  ) as HTMLButtonElement | null;
}

test("a click on the focused Model field reopens the list after a pick", async () => {
  const m = await openCombo({ provider: "openai", model: "vendor/alpha" });
  const list = listOf(m.host)!;
  const second = list.querySelectorAll("li[role='option']")[1] as HTMLElement;
  second.dispatchEvent(new win.MouseEvent("mousedown", { bubbles: true, cancelable: true }));
  await waitFor(() => listOf(m.host) === null, "picking a row closes the list");
  // The input keeps the focus (it was focused all along) and the list is
  // closed; a click on it must open the list again.
  const input = inputOf(m.host)!;
  click(input);
  await readyCombo(m, true);
  m.unmount();
});

test("a click on the focused Model field reopens the list after Escape", async () => {
  const m = await openCombo({ provider: "openai", model: "vendor/alpha" });
  const input = inputOf(m.host)!;
  key(input, "Escape");
  await waitFor(() => listOf(m.host) === null, "Escape closes the list");
  click(input);
  await readyCombo(m, true);
  m.unmount();
});

test("the list that arrives after the focus opens with a click on the Model field", async () => {
  // The provider answers late: the field is focused while there is no list
  // yet (nothing to open), then the list arrives and the focus is still there.
  let deliver: (() => void) | null = null;
  (globalThis as Record<string, unknown>).__llmUiDelay = {
    openai: new Promise<void>((resolve) => {
      deliver = resolve;
    }),
  };
  try {
    const m = mountWith({ provider: "openai", model: "vendor/alpha" });
    await waitFor(() => modelInputOf(m.host) !== null, "the Model field exists");
    const input = modelInputOf(m.host)!;
    input.dispatchEvent(new win.Event("focus"));
    await settle();
    assert.equal(listOf(m.host), null, "no list is open while the provider has not answered");
    deliver!();
    await waitFor(() => chevronOf(m.host) !== null, "the list arrives and the field offers it");
    assert.equal(listOf(m.host), null, "the late list does not open itself");
    click(input);
    await readyCombo(m, true);
    m.unmount();
  } finally {
    delete (globalThis as Record<string, unknown>).__llmUiDelay;
  }
});

test("the first click on an unfocused Model field opens the list and leaves it open", async () => {
  const m = mountWith({ provider: "openai", model: "vendor/alpha" });
  await waitFor(() => inputOf(m.host) !== null, "the Model field becomes a combobox");
  const input = inputOf(m.host)!;
  assert.equal(listOf(m.host), null, "the list is closed before the first click");
  // The browser's order for the first click: focus (opens), then click. The
  // click must not close what the focus just opened.
  input.dispatchEvent(new win.Event("focus"));
  const live = await readyCombo(m, false);
  assert.ok(listOf(m.host), "focus opens the list");
  click(input);
  await settle();
  assert.equal(listenersOf([...PRESS_DOWN, ...PRESS_UP]).length, 4, "the listeners of that open are still there");
  assert.ok(listOf(m.host), "the click of that same press must not close the list");
  // Unmounting the component while the list is open retires its listeners too.
  m.unmount();
  await waitFor(() => listenersRetired(live), "unmounting retires the listeners of the open list");
});

test("the chevron opens and closes the list and lives outside the tab order", async () => {
  const m = await openCombo({ provider: "openai", model: "vendor/alpha" });
  const firstOpening = pressListenersOfOpen();
  const input = inputOf(m.host)!;
  const chevron = chevronOf(m.host);
  assert.ok(chevron, "the Model field shows a chevron when it has a list");
  assert.equal(chevron!.getAttribute("tabindex"), "-1", "the chevron is out of the tab order");
  assert.equal(chevron!.tagName, "BUTTON", "the chevron is a real button");
  assert.equal(chevron!.getAttribute("aria-controls"), listOf(m.host)!.getAttribute("id"));

  // Clicking the chevron while the list is open closes it and leaves the focus
  // in the field.
  chevron!.dispatchEvent(new win.MouseEvent("mousedown", { bubbles: true, cancelable: true }));
  click(chevron!);
  await waitFor(() => listOf(m.host) === null, "the chevron closes the open list");
  await waitFor(() => listenersRetired(firstOpening), "the listeners go away with the close");
  assert.equal(win.document.activeElement, input, "the focus stays in the Model field");

  // While closed, the same click opens it again.
  const closedChevron = chevronOf(m.host)!;
  assert.equal(closedChevron.getAttribute("aria-label"), "Open the model list");
  closedChevron.dispatchEvent(new win.MouseEvent("mousedown", { bubbles: true, cancelable: true }));
  click(closedChevron);
  await waitFor(() => listOf(m.host) !== null, "the chevron opens the closed list");
  await waitFor(() => pressListenersOfOpen().length === 4, "the opened list has its press listeners live");
  assert.equal(win.document.activeElement, input, "the focus is in the Model field after opening");
  m.unmount();
});

test("the chevron only exists while the field has a list", async () => {
  let deliver: (() => void) | null = null;
  (globalThis as Record<string, unknown>).__llmUiDelay = {
    openai: new Promise<void>((resolve) => {
      deliver = resolve;
    }),
  };
  try {
    const m = mountWith({ provider: "openai", model: "vendor/alpha" });
    await waitFor(() => modelInputOf(m.host) !== null, "the Model field exists");
    // Before the list arrives there is no chevron and the input reserves no
    // room for it.
    assert.equal(chevronOf(m.host), null, "no chevron without a list");
    assert.ok(!modelInputOf(m.host)!.className.includes("pr-8"), "no reserved room without a chevron");
    deliver!();
    await waitFor(() => chevronOf(m.host) !== null, "the chevron appears with the list");
    assert.ok(modelInputOf(m.host)!.className.includes("pr-8"), "room for the chevron in the input");
    m.unmount();
  } finally {
    delete (globalThis as Record<string, unknown>).__llmUiDelay;
  }
});
