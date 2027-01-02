/**
 * DOM behaviour of `AutoScanSwitch.tsx` (Preact + happy-dom, real mount).
 *
 * Covers what the pure `autoScanView` tests cannot see: the switch paints the
 * view it is given, links only the sentences that exist, keeps focus while it
 * is disabled (`aria-disabled`, never the `disabled` attribute), and reports
 * the next value upward without flipping anything on its own.
 *
 * No state of its own: every mounted value is the `view` the test passed.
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

const require = createRequire(import.meta.url);
const PREACT_DIST = pathToFileURL(require.resolve("preact/package.json")).href.replace(/\/package\.json$/, "");
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;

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

const win = new Window({ url: "http://127.0.0.1:17172/proxy" });
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;
(globalThis as Record<string, unknown>).Node = win.Node;
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;

const preact = await import(`${PREACT_DIST}/dist/preact.mjs`);
const { AutoScanSwitch } = await import(
  pathToFileURL(ROOT + "/src/components/proxy/AutoScanSwitch.tsx").href
);

/* ------------------------------------------------------------------------- */
/* Fixtures                                                                  */
/* ------------------------------------------------------------------------- */

/** The words the pure view emits, copied as literals from the contract. */
const LABEL_OFF = "Off - captured flows are kept, not scanned";
const LABEL_ON = "On, but paused";
const LABEL_UNAVAILABLE = "Unavailable";

/**
 * A view with the shape `autoScanView` returns. Everything a test does not
 * mention is the plain "off" shape, so a test can name only what it cares
 * about.
 */
function view(over = {}) {
  return {
    checked: false,
    disabled: false,
    busy: false,
    tone: "neutral",
    label: LABEL_OFF,
    reason: null,
    error: null,
    ...over,
  };
}

let host: HTMLElement | null = null;

function mount(v: unknown, onToggle: (next: boolean) => void): HTMLElement {
  host = win.document.createElement("div") as unknown as HTMLElement;
  win.document.body.appendChild(host as never);
  preact.render(preact.h(AutoScanSwitch as never, { view: v, onToggle } as never), host as never);
  return host;
}

afterEach(() => {
  if (host !== null) {
    preact.render(null, host as never);
    host.remove();
    host = null;
  }
});

function el(root: HTMLElement, selector: string): HTMLElement {
  const found = root.querySelector(selector);
  assert.ok(found, `expected ${selector}`);
  return found as unknown as HTMLElement;
}

function switchButton(root: HTMLElement): HTMLButtonElement {
  return el(root, 'button[role="switch"]') as unknown as HTMLButtonElement;
}

function click(root: HTMLElement): void {
  switchButton(root).dispatchEvent(new win.MouseEvent("click", { bubbles: true, cancelable: true }) as never);
}

/** Every text node's trimmed content, in document order. */
function texts(root: HTMLElement): string[] {
  return (root.textContent ?? "")
    .split(/\s{2,}/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

test("off: the label is visible, the switch reads unchecked and no sentences are linked", () => {
  const root = mount(view(), () => {});
  const button = switchButton(root);
  assert.equal(button.getAttribute("aria-label"), "Auto-scan captured flows");
  assert.equal(button.getAttribute("aria-checked"), "false");
  assert.equal(button.getAttribute("aria-disabled"), null);
  assert.equal(button.getAttribute("aria-busy"), null);
  // Only the label id is linked: there is no reason and no error to link.
  const describedBy = button.getAttribute("aria-describedby") ?? "";
  const ids = describedBy.split(" ").filter((id) => id.length > 0);
  assert.equal(ids.length, 1);
  const label = el(root, `[id="${ids[0]}"]`);
  assert.equal(label.textContent?.trim(), LABEL_OFF);
  assert.equal(root.querySelector('[role="status"]'), null);
  assert.equal(root.querySelector('[role="alert"]'), null);
  assert.equal(root.textContent?.includes(LABEL_OFF), true);
});

test("on, paused: role=status carries the server's sentence verbatim and it is linked", () => {
  const reason = "Scope is closed: add the host to the scope to scan it.";
  const root = mount(view({ checked: true, tone: "warning", label: LABEL_ON, reason }), () => {});
  const button = switchButton(root);
  assert.equal(button.getAttribute("aria-checked"), "true");
  assert.equal(button.getAttribute("aria-disabled"), null);
  const status = el(root, '[role="status"]');
  assert.equal(status.textContent?.trim(), reason);
  const describedBy = button.getAttribute("aria-describedby") ?? "";
  assert.ok(describedBy.split(" ").includes(status.getAttribute("id") ?? ""), "the reason is linked");
  assert.equal(root.querySelector('[role="alert"]'), null);
  assert.equal(root.textContent?.includes(LABEL_ON), true);
});

test("a failed change shows its sentence as role=alert, linked like the reason", () => {
  const error = "Failed to change auto-scan";
  const root = mount(view({ error }), () => {});
  const button = switchButton(root);
  const alert = el(root, '[role="alert"]');
  assert.equal(alert.textContent?.trim(), error);
  const describedBy = button.getAttribute("aria-describedby") ?? "";
  assert.ok(describedBy.split(" ").includes(alert.getAttribute("id") ?? ""), "the error is linked");
  assert.equal(root.querySelector('[role="status"]'), null);
  // A failure never invents a new switch value.
  assert.equal(button.getAttribute("aria-checked"), "false");
});

test("Unavailable: pressing the switch does not call onToggle", () => {
  let calls: boolean[] = [];
  const root = mount(
    view({ checked: null, disabled: true, tone: "warning", label: LABEL_UNAVAILABLE }),
    (next: boolean) => calls.push(next),
  );
  const button = switchButton(root);
  assert.equal(button.getAttribute("aria-disabled"), "true");
  // `aria-disabled`, never the native attribute: the switch keeps its focus.
  assert.equal(button.hasAttribute("disabled"), false);
  assert.equal(button.getAttribute("aria-checked"), "false");
  click(root);
  assert.deepEqual(calls, []);
  assert.equal(root.textContent?.includes(LABEL_UNAVAILABLE), true);
});

test("busy: the switch is locked and a press calls onToggle at most once", () => {
  let calls: boolean[] = [];
  const root = mount(
    view({ busy: true, disabled: true, tone: "success", label: "On" }),
    (next: boolean) => calls.push(next),
  );
  const button = switchButton(root);
  assert.equal(button.getAttribute("aria-busy"), "true");
  assert.equal(button.getAttribute("aria-disabled"), "true");
  assert.equal(button.hasAttribute("disabled"), false);
  click(root);
  assert.deepEqual(calls, []);
});

test("off: a press reports true; on: it reports false", () => {
  let calls: boolean[] = [];
  let root = mount(view(), (next: boolean) => calls.push(next));
  click(root);
  assert.deepEqual(calls, [true]);
  preact.render(null, host as never);
  host?.remove();
  calls = [];
  root = mount(view({ checked: true, tone: "success", label: "On" }), (next: boolean) => calls.push(next));
  click(root);
  assert.deepEqual(calls, [false]);
});
