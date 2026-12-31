/**
 * What a report is allowed to paint (`components/reports/MarkdownView.tsx`).
 *
 * The server refuses a report whose Markdown is over `MAX_MARKDOWN_BYTES`
 * (65536 UTF-8 bytes, `pwnproxy/services/pwnagent/reports.py`), so that is the
 * size every case here is built to: the budget is measured in elements the
 * document actually paints — nested block nodes and inline spans included —
 * so ONE list of thousands of items, ONE huge quote or ONE paragraph of
 * thousands of emphasis spans must not paint the tab.
 *
 * Expected values come from the contract: the budget counts painted nodes,
 * an over-budget block arrives as plain text, nothing is lost. Invented data.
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
  return { source: out.outputText, format: "module", shortCircuit: true };
}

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

const win = new Window();
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;

const preact = await import("preact");
const { MarkdownView, MAX_RENDERED_NODES, splitForDisplay } = await import(
  pathToFileURL(ROOT + "/src/components/reports/MarkdownView.tsx").href
);
const { parseMarkdown, parseMarkdownWithLines } = await import(
  pathToFileURL(ROOT + "/src/utils/markdown/markdownModel.ts").href
);

/** Hard refusal of the server (`MAX_MARKDOWN_BYTES` in `pwnagent/reports.py`). */
const SERVER_MARKDOWN_LIMIT_BYTES = 65536;

function mount(markdown: string): HTMLElement {
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  preact.render(preact.h(MarkdownView as never, { markdown }), host as never);
  return host as unknown as HTMLElement;
}

/**
 * The text of a `<pre>` as the browser shows it: the HTML parser drops the
 * one newline that right after `<pre>` (so the element's textContent is short
 * by that single `\n`). A document that does not end in a newline has it
 * back after the one the browser removed; one that does ends one newline
 * shorter. Compare on the trimmed text.
 */
function preText(host: HTMLElement): string {
  return (host.querySelector("[data-markdown-rest]")?.textContent ?? "").trimEnd();
}

function unmount(host: HTMLElement): void {
  preact.render(null, host as never);
  host.remove();
}

/** Every element the reader painted, the wrapper included. */
function paintedNodes(host: HTMLElement): number {
  return host.querySelectorAll("*").length;
}

/**
 * What the reader is allowed to paint: the node budget plus the fixed chrome
 * (the wrapper, the `<pre>` of the leftover, the notice), never a factor of
 * the source's size. A node is an element, so `<pre>` with its code and the
 * wrapper's few elements are all that an over-budget document adds.
 */
const PAINTED_CEILING = MAX_RENDERED_NODES + 40;

/** The biggest document that fits a byte cap, built one unit at a time. */
function buildToLimit(unit: (i: number) => string, capBytes = SERVER_MARKDOWN_LIMIT_BYTES): { doc: string; count: number } {
  let doc = "";
  let count = 0;
  for (let i = 0; ; i += 1) {
    const piece = unit(i);
    if (Buffer.byteLength(doc + piece, "utf8") > capBytes) break;
    doc += piece;
    count += 1;
  }
  return { doc, count };
}

/* ------------------------------------------------------------------------- */
/* One block that alone blows the budget                                     */
/* ------------------------------------------------------------------------- */

test("a huge list inside the server's 64 KiB limit paints as plain text, not its items", () => {
  const { doc, count } = buildToLimit((i) => `- item ${i}\n`);
  assert.ok(count > 5000, `the document holds thousands of items, got ${count}`);
  const blocks = parseMarkdown(doc);
  assert.equal(blocks.length, 1, "it is a single top-level list");
  const host = mount(doc);
  assert.equal(host.querySelectorAll("li").length, 0, "no list items painted");
  assert.equal(host.querySelectorAll("ul").length, 0, "no list element painted");
  assert.ok(paintedNodes(host) <= PAINTED_CEILING, `painted ${paintedNodes(host)} nodes`);
  assert.equal(host.querySelector("[data-markdown-rest]")?.tagName, "PRE");
  assert.equal(preText(host), doc.trimEnd(), "every item is still readable as text");
  assert.ok(host.querySelector("[data-markdown-truncated]"));
  unmount(host);
});

test("a huge quote inside the server's limit paints as plain text, not as a quote", () => {
  // One quote of many quoted paragraphs: a blank line inside a quote ends it,
  // so every paragraph carries its own `>` line and the quote lines stay
  // contiguous (a `> ` prefix is never blank).
  const { doc, count } = buildToLimit((i) => `> para ${i} with *em* and [l](https://x.test/${i})\n`);
  assert.ok(count > 1000, `the quote holds thousands of lines, got ${count}`);
  const blocks = parseMarkdown(doc);
  assert.equal(blocks.length, 1, "one top-level quote");
  const host = mount(doc);
  assert.equal(host.querySelectorAll("blockquote").length, 0, "no blockquote painted");
  assert.ok(paintedNodes(host) <= PAINTED_CEILING, `painted ${paintedNodes(host)} nodes`);
  assert.equal(preText(host), doc.trimEnd());
  unmount(host);
});

test("a quote of many quote paragraphs inside the limit paints as plain text", () => {
  // `> first` blank `> second` … the parser closes the quote on the blank
  // line, so build one quote of many paragraphs and then the same text as a
  // single top-level block by joining them with a non-blank line.
  const { doc, count } = buildToLimit((i) => `> para ${i} with two lines\n> and *em*/**strong**/[l](https://x.test/${i})\n`);
  assert.ok(count > 500, `the quote holds ${count} lines`);
  const blocks = parseMarkdown(doc);
  assert.equal(blocks.length, 1, "one top-level quote");
  const host = mount(doc);
  assert.equal(host.querySelectorAll("blockquote").length, 0, "no blockquote painted");
  assert.ok(paintedNodes(host) <= PAINTED_CEILING, `painted ${paintedNodes(host)} nodes`);
  assert.equal(preText(host), doc.trimEnd());
  unmount(host);
});

test("a paragraph with thousands of emphasis spans inside the limit paints as text", () => {
  const { doc, count } = buildToLimit((i) => `*w${i}* `);
  assert.ok(count > 5000, `the paragraph holds ${count} spans`);
  const source = doc.trimEnd();
  const blocks = parseMarkdown(source);
  assert.equal(blocks.length, 1, "one top-level paragraph");
  const inline = (blocks[0] as { children?: unknown[] }).children ?? [];
  assert.ok(inline.length > MAX_RENDERED_NODES, `the tree holds ${inline.length} inline nodes`);
  const host = mount(source);
  assert.equal(host.querySelectorAll("em").length, 0, "no emphasis painted");
  assert.ok(paintedNodes(host) <= PAINTED_CEILING, `painted ${paintedNodes(host)} nodes`);
  assert.equal(preText(host), source);
  unmount(host);
});

test("a paragraph of thousands of links inside the limit paints as text, not as anchors", () => {
  const { doc, count } = buildToLimit((i) => `[l${i}](https://x.test/${i}) `);
  assert.ok(count > 1000, `the paragraph holds ${count} links`);
  const source = doc.trimEnd();
  const host = mount(source);
  assert.equal(host.querySelectorAll("a").length, 0, "no anchors painted");
  assert.ok(paintedNodes(host) <= PAINTED_CEILING, `painted ${paintedNodes(host)} nodes`);
  assert.equal(preText(host), source);
  unmount(host);
});

test("nested blocks count too: a list of nested items stops at the node cap", () => {
  const lines: string[] = [];
  for (let i = 0; ; i += 1) {
    const piece = `- outer ${i}\n  - inner ${i} *em*\n`;
    if (Buffer.byteLength(lines.join("\n") + piece, "utf8") > SERVER_MARKDOWN_LIMIT_BYTES) break;
    lines.push(piece.trimEnd());
  }
  const doc = lines.join("\n");
  assert.ok(lines.length > 1000, `built ${lines.length} outer items`);
  const blocks = parseMarkdown(doc);
  assert.equal(blocks.length, 1, "one top-level list");
  const host = mount(doc);
  assert.ok(paintedNodes(host) <= PAINTED_CEILING, `painted ${paintedNodes(host)} nodes for ${lines.length * 2} items`);
  assert.ok(host.querySelector("[data-markdown-rest]"), "the leftover is plain text");
  unmount(host);
});

test("an over-budget table inside the limit is already text and paints no cells", () => {
  const row = "|" + "v|".repeat(40) + "\n";
  const header = "|" + "h|".repeat(40) + "\n";
  const align = "|" + "-|".repeat(40) + "\n";
  const { doc, count } = buildToLimit(() => row, SERVER_MARKDOWN_LIMIT_BYTES - Buffer.byteLength(header + align, "utf8"));
  assert.ok(count > 100, `${count} rows`);
  const host = mount(header + align + doc);
  assert.equal(host.querySelector("table"), null);
  assert.ok(paintedNodes(host) <= PAINTED_CEILING, `painted ${paintedNodes(host)} nodes`);
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* Many small blocks: the total, not the block count                         */
/* ------------------------------------------------------------------------- */

test("the budget counts inline nodes: 500 paragraphs with emphasis and links are split", () => {
  // 500 top-level blocks — far under 2000 — but each paints several elements.
  const doc = Array.from(
    { length: 500 },
    (_, i) => `para ${i} with *one* and **two** and [l](https://x.test/${i})`,
  ).join("\n\n");
  assert.ok(Buffer.byteLength(doc, "utf8") <= SERVER_MARKDOWN_LIMIT_BYTES);
  const blocks = parseMarkdown(doc);
  assert.equal(blocks.length, 500, "500 top-level blocks");
  const t0 = performance.now();
  const { shown, rest } = splitForDisplay(parseMarkdownWithLines(doc));
  const elapsed = performance.now() - t0;
  assert.ok(shown.length > 0 && shown.length < 500, `shown ${shown.length} of 500`);
  assert.ok(rest.startsWith(`para ${shown.length} with`), `rest starts at block ${shown.length}: ${rest.slice(0, 40)}`);
  assert.ok(rest.endsWith("para 499 with *one* and **two** and [l](https://x.test/499)"));
  assert.ok(elapsed < 250, `split took ${elapsed.toFixed(1)} ms`);
  const host = mount(doc);
  assert.ok(paintedNodes(host) <= PAINTED_CEILING, `painted ${paintedNodes(host)} nodes`);
  assert.ok(host.querySelector("[data-markdown-rest]"));
  unmount(host);
});

test("a document under the budget paints every block with no leftover", () => {
  const doc = Array.from({ length: 60 }, (_, i) => `para ${i}`).join("\n\n");
  const host = mount(doc);
  assert.equal(host.querySelector("[data-markdown-rest]"), null);
  assert.equal(host.querySelector("[data-markdown-truncated]"), null);
  assert.equal(host.querySelectorAll("p").length, 60);
  unmount(host);
});

test("plain paragraphs of 2000 still fit and the next one splits", () => {
  // One painted node per block: the budget in nodes still allows 2000 of them.
  const fits = Array.from({ length: 2000 }, (_, i) => `p${i}`).join("\n\n");
  const { shown: shownFit } = splitForDisplay(parseMarkdownWithLines(fits));
  assert.equal(shownFit.length, 2000);
  const over = `${fits}\n\np2000\n`;
  const { shown, rest } = splitForDisplay(parseMarkdownWithLines(over));
  assert.equal(shown.length, 2000);
  assert.equal(rest.trimEnd(), "p2000");
});


