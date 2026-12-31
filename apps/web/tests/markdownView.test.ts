/**
 * The Markdown report reader (`components/reports/MarkdownView.tsx`), mounted.
 *
 * The report body is untrusted, so the assertions are about SAFETY and shape:
 * no `<img>` and no request, an allowed link with the exact attributes, a
 * refused scheme as text, raw HTML as literal characters (never elements), a
 * wide table inside its own scroller, headings below the page's `h1` and the
 * image rendered as its alt text plus URL. Expected values come from the task
 * contract, never from the implementation. Invented data only.
 *
 * Runs with `npm test` (node --test + happy-dom, both already installed).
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

/**
 * Node strips types from `.ts` but not JSX: a `.tsx` file needs a transform.
 * TypeScript is already a devDependency, so the loader compiles the component
 * with the project's own compiler settings and hands the JS back as a module.
 */
function jsxToJs(url: string): { source: string; format: string; shortCircuit: boolean } | null {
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
  // `module` format is plain JS (already transpiled); Node's own type stripping
  // would try to parse the JSX again under `module-typescript`.
  return { source: out.outputText, format: "module", shortCircuit: true };
}

// `ts.transpileModule` emits `import { jsx } from "preact/jsx-runtime"`; point
// it at the package's real ESM runtime so the component and the test render
// with the same Preact instance.
const require = createRequire(import.meta.url);
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "preact/jsx-runtime" || specifier === "preact/jsx-dev-runtime") {
      return next(JSX_RUNTIME_URL, context);
    }
    if (specifier === "@/core") {
      return next(
        "data:text/javascript," + encodeURIComponent("export const API_BASE = 'http://127.0.0.1:17171/api/v1';"),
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

// The DOM the component renders into: happy-dom, assigned before the import so
// the module sees `document` (it only touches it through Preact).
const win = new Window();
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;

const preact = await import("preact");
const { MarkdownView } = await import(
  pathToFileURL(ROOT + "/src/components/reports/MarkdownView.tsx").href
);

/** Render a Markdown body and return the mounted element. */
function mount(markdown: string): HTMLElement {
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  preact.render(preact.h(MarkdownView as never, { markdown }), host as never);
  return host as unknown as HTMLElement;
}

function unmount(host: HTMLElement): void {
  preact.render(null, host as never);
  host.remove();
}

test("an allowed link becomes an anchor with target=_blank and the rel set", () => {
  const host = mount("[docs](https://example.test/x)");
  const anchor = host.querySelector("a");
  assert.ok(anchor, "expected an anchor");
  assert.equal(anchor?.getAttribute("href"), "https://example.test/x");
  assert.equal(anchor?.getAttribute("target"), "_blank");
  assert.equal(anchor?.getAttribute("rel"), "noopener noreferrer nofollow");
  // The label does not spell the destination, so the URL is shown as text too.
  assert.ok(host.textContent?.includes("(https://example.test/x)"));
  unmount(host);
});

test("a refused scheme never becomes an anchor and stays as its literal text", () => {
  const host = mount("[x](javascript:alert(1))");
  assert.equal(host.querySelector("a"), null);
  assert.ok(host.textContent?.includes("[x](javascript:alert(1))"));
  unmount(host);
});

test("an image never becomes an <img>; it renders as 'Image: alt' plus the URL", () => {
  const host = mount("![shot](https://evil.test/i.png)");
  assert.equal(host.querySelector("img"), null);
  assert.ok(host.textContent?.includes("Image: shot"));
  assert.ok(host.textContent?.includes("https://evil.test/i.png"));
  unmount(host);
});

test("raw HTML is literal characters, never elements", () => {
  const host = mount("<script>alert(1)</script>\n\n<img src=x onerror=alert(1)>");
  assert.equal(host.querySelector("script"), null);
  assert.equal(host.querySelector("img"), null);
  assert.ok(host.textContent?.includes("<script>alert(1)</script>"));
  assert.ok(host.textContent?.includes("<img src=x onerror=alert(1)>"));
  unmount(host);
});

test("document headings render below h1: a `#` becomes an h2", () => {
  const host = mount("# Title\n\n## Sub\n\n### Deeper");
  assert.equal(host.querySelector("h1"), null, "the reader must never emit an h1");
  assert.ok(host.querySelector("h2"));
  assert.ok(host.querySelector("h3"));
  assert.ok(host.querySelector("h4"));
  unmount(host);
});

test("a wide table sits inside its own horizontal scroller", () => {
  const host = mount("| A | B |\n|---|---|\n| 1 | 2 |\n");
  const table = host.querySelector("table");
  assert.ok(table);
  const scroller = table?.parentElement;
  assert.ok(scroller?.className.includes("overflow-x-auto"), `scroller class: ${scroller?.className}`);
  assert.equal(host.querySelectorAll("th").length, 2);
  assert.equal(host.querySelectorAll("td").length, 2);
  unmount(host);
});

test("a fenced code block scrolls inside itself and shows its language as text", () => {
  const host = mount("```python\nx = 1\n```");
  const pre = host.querySelector("pre");
  assert.ok(pre);
  assert.ok(pre?.parentElement?.className.includes("overflow-x-auto"));
  assert.ok(host.textContent?.includes("python"));
  assert.ok(host.textContent?.includes("x = 1"));
  unmount(host);
});

test("task items render a disabled checkbox; a plain bullet does not", () => {
  const host = mount("- [x] done\n- [ ] open\n- plain\n");
  const boxes = host.querySelectorAll("input[type=checkbox]");
  assert.equal(boxes.length, 2);
  assert.equal((boxes[0] as unknown as HTMLInputElement).checked, true);
  assert.equal((boxes[0] as unknown as HTMLInputElement).disabled, true);
  assert.equal((boxes[1] as unknown as HTMLInputElement).checked, false);
  unmount(host);
});

test("a bidi control is shown as its code point, not hidden", () => {
  const host = mount("exec\u202Eegap");
  assert.ok(host.textContent?.includes("[U+202E]"));
  unmount(host);
});

test("an oversized table renders as preformatted text, not as a table", () => {
  const cols = 10;
  const header = "|" + "h|".repeat(cols);
  const align = "|" + "-|".repeat(cols);
  const rows = "|" + "v|".repeat(cols) + "\n";
  const host = mount(`${header}\n${align}\n${rows.repeat(600)}`);
  assert.equal(host.querySelector("table"), null, "no table element for an oversized table");
  const pre = host.querySelector("pre");
  assert.ok(pre, "the table's source lines are shown as text");
  assert.ok(pre?.textContent?.includes("h|h|"));
  unmount(host);
});

test("a huge report paints at most MAX_RENDERED_BLOCKS and shows the rest as one plain-text block", () => {
  const line = "paragraph line\n\n";
  const host = mount(line.repeat(2500));
  // Every paragraph is one block; past the limit an extra notice explains.
  const notice = host.querySelector("[data-markdown-truncated] > p");
  assert.equal(
    notice?.textContent,
    "The rest of this report is shown below as plain text, without formatting. Download .md to read it in another app.",
  );
  const paragraphs = host.querySelectorAll("p");
  // 2000 blocks rendered (each a paragraph) plus the notice paragraph itself.
  assert.equal(paragraphs.length, 2001, `rendered ${paragraphs.length} paragraphs`);
  // The leftover is ONE preformatted block carrying the remaining source: no
  // line of the report is lost, and nothing of it is painted as blocks.
  const rest = host.querySelector("[data-markdown-rest]");
  assert.ok(rest, "the rest is shown as plain text");
  assert.equal(rest?.tagName, "PRE");
  const restText = rest?.textContent ?? "";
  assert.ok(restText.includes("paragraph line"), "the rest keeps its text");
  // 2500 blocks total - 2000 shown = 500 blocks left over (the source has 500
  // paragraphs after the cut).
  assert.equal(restText.split("paragraph line").length - 1, 500, "every leftover block is there");
  assert.equal(host.querySelectorAll("pre").length, 1, "the rest is a single pre block");
  unmount(host);
});

test("the truncation notice says the rest is plain text, not that it is hidden", () => {
  const host = mount("paragraph line\n\n".repeat(2500));
  const notice = host.querySelector("[data-markdown-truncated] > p");
  const text = notice?.textContent ?? "";
  assert.ok(text.includes("plain text"), `notice: ${text}`);
  assert.ok(!text.includes("not shown"), `notice must not claim the content is missing: ${text}`);
  unmount(host);
});

test("a document that fits paints every block and has no leftover block", () => {
  const host = mount("one\n\n## two\n\nthree");
  assert.equal(host.querySelector("[data-markdown-truncated]"), null);
  assert.equal(host.querySelector("[data-markdown-rest]"), null);
  unmount(host);
});

