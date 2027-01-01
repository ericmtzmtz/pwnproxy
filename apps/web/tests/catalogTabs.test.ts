/**
 * The Agent settings switcher (`CatalogTabs`) in the browser (Preact +
 * happy-dom, real mount), and its use from the three pages that share it.
 *
 * Contract:
 * - it is a real navigation landmark `<nav aria-label="Agent settings">` with
 *   three anchors (Roles, Lessons, Schedules), never `role="tab"`;
 * - exactly the current page's link carries `aria-current="page"` (and its
 *   segment is styled as the active one); the other two carry neither;
 * - each page passes its own value: RolesPage -> "roles", LessonsPage ->
 *   "lessons", SchedulesPage -> "schedules";
 * - the tabs sit above the page's <h1> on all three pages.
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
      // Every request fails: this suite only looks at the switcher, never at data.
      return next(
        "data:text/javascript," +
          encodeURIComponent(
            [
              "export async function apiFetch() { throw new Error('not used in this test'); }",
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

const win = new Window({ url: "http://127.0.0.1:17172/agents/roles" });
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;
(globalThis as Record<string, unknown>).Node = win.Node;
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;

process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

const preact = await import(`${PREACT_DIST}/dist/preact.mjs`);
const { CatalogTabs } = await import(
  pathToFileURL(ROOT + "/src/components/pwnagent/CatalogTabs.tsx").href
);
const { SEG_ON } = await import(
  pathToFileURL(ROOT + "/src/components/agents/agentsUi.ts").href
);

const EXPECTED_LINKS = [
  ["/agents/roles", "Roles"],
  ["/agents/lessons", "Lessons"],
  ["/agents/schedules", "Schedules"],
];

function mount(current: "roles" | "lessons" | "schedules"): HTMLElement {
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  preact.render(preact.h(CatalogTabs as never, { current }), host as never);
  return host as unknown as HTMLElement;
}

function unmount(host: HTMLElement): void {
  preact.render(null, host as never);
  host.remove();
}

function links(host: HTMLElement): HTMLAnchorElement[] {
  return Array.from(host.querySelectorAll("a")) as unknown as HTMLAnchorElement[];
}

test("a real navigation landmark with three real anchors, never role=tab", () => {
  const host = mount("roles");
  const nav = host.querySelector("nav");
  assert.ok(nav, "a <nav> landmark");
  assert.equal(nav!.getAttribute("aria-label"), "Agent settings");
  assert.equal(host.querySelectorAll('[role="tab"]').length, 0, "no ARIA tab roles");
  assert.equal(host.querySelectorAll('[role="tablist"]').length, 0, "no ARIA tablist");
  assert.equal(host.querySelectorAll("button").length, 0, "no buttons: real navigation only");
  const got = links(host).map((a) => [(a.getAttribute("href") ?? "").trim(), (a.textContent ?? "").trim()]);
  assert.deepEqual(got, EXPECTED_LINKS);
  unmount(host);
});

for (const current of ["roles", "lessons", "schedules"] as const) {
  test(`current="${current}": exactly one link carries aria-current="page" and it is the page's own`, () => {
    const host = mount(current);
    const all = links(host);
    const marked = all.filter((a) => a.getAttribute("aria-current") === "page");
    assert.equal(marked.length, 1, "one and only one current link");
    assert.equal(marked[0]!.getAttribute("href"), `/agents/${current}`);
    // The other two carry neither aria-current nor any other value.
    for (const link of all) {
      if (link === marked[0]) continue;
      assert.equal(link.getAttribute("aria-current"), null, link.getAttribute("href") ?? "");
      assert.equal(link.className.includes("bg-solid"), false, "an idle link is not the active segment");
      assert.ok(!link.className.includes(SEG_ON), "an idle link does not wear SEG_ON");
    }
    // The current segment is styled as active (selected text + solid background).
    assert.ok(marked[0]!.className.includes(SEG_ON), "the current link wears SEG_ON");
    unmount(host);
  });
}

test("negative: an unknown value marks no link as current", () => {
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  preact.render(preact.h(CatalogTabs as never, { current: "nope" as never }), host as never);
  const all = links(host);
  assert.equal(all.length, 3, "the three links still render");
  assert.equal(all.filter((a) => a.getAttribute("aria-current") !== null).length, 0);
  unmount(host);
});

test("each page renders the switcher with its own value, above its <h1>", () => {
  const cases = [
    { file: "src/components/pwnagent/RolesPage.tsx", value: "roles" },
    { file: "src/components/pwnagent/LessonsPage.tsx", value: "lessons" },
    { file: "src/components/pwnagent/SchedulesPage.tsx", value: "schedules" },
  ];
  for (const { file, value } of cases) {
    const source = readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
    const use = `<CatalogTabs current="${value}" />`;
    assert.ok(source.includes(use), `${file} uses ${use}`);
    assert.match(source, /import \{ CatalogTabs \} from "\.\/CatalogTabs";/);
    assert.ok(source.indexOf(use) < source.indexOf("<h1"), `${file}: the tabs sit above the h1`);
    // Only its own value, never another page's.
    for (const other of ["roles", "lessons", "schedules"]) {
      if (other === value) continue;
      assert.equal(source.includes(`<CatalogTabs current="${other}" />`), false, `${file} must not claim ${other}`);
    }
  }
});
