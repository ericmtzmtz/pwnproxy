/**
 * The over-limit tail of a long report: the blocks past `MAX_RENDERED_BLOCKS`
 * are shown as the report's own remaining Markdown source, as plain text.
 *
 * Expected values come from the contract in the brief: past the cap the rest
 * is shown as text (one `<pre>` with the original Markdown left over) with a
 * note that it is unformatted, and no content is lost — including blocks that
 * span several lines (fences, tables, lists, quotes), where the tail must
 * start at the right source line and not in the middle of a block.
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
const { MarkdownView, MAX_RENDERED_NODES, splitForDisplay, restFrom } = await import(
  pathToFileURL(ROOT + "/src/components/reports/MarkdownView.tsx").href
);
const { parseMarkdown, parseMarkdownWithLines, neutralizeBidi } = await import(
  pathToFileURL(ROOT + "/src/utils/markdown/markdownModel.ts").href
);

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

/** A document of `count` plain paragraphs (one block each) with unique text. */
function paragraphs(count: number): string {
  return Array.from({ length: count }, (_, i) => `paragraph ${i}\n`).join("\n");
}

/** How many plain paragraphs fit in the node budget (one `<p>` each). */
const CAP = MAX_RENDERED_NODES;

test("the tail starts at the first block not shown and keeps its source intact", () => {
  const doc = paragraphs(CAP + 3);
  const { blocks } = parseMarkdownWithLines(doc);
  assert.equal(blocks.length, CAP + 3);
  const { shown, rest } = splitForDisplay(parseMarkdownWithLines(doc));
  assert.equal(shown.length, CAP);
  // The three leftover blocks are there, as their original source.
  for (const n of [CAP, CAP + 1, CAP + 2]) {
    assert.ok(rest.includes(`paragraph ${n}\n`), `tail holds paragraph ${n}`);
  }
  // Nothing from the shown part leaked into the tail.
  assert.ok(!rest.includes(`paragraph ${CAP - 1}\n`), "tail starts after the cap");
});

test("a fenced code block that starts past the cap arrives whole in the tail, fences included", () => {
  // The cap falls right before a fence: the fence opener must not be split
  // away from its body, and its markers survive as text.
  const head = paragraphs(CAP);
  const fence = "```python\nx = 1\ny = 2\n```\n";
  const doc = head + fence + "after text\n";
  const { blocks } = parseMarkdownWithLines(doc);
  assert.ok(blocks.length > CAP, "the fence is past the cap");
  const { rest } = splitForDisplay(parseMarkdownWithLines(doc));
  assert.ok(rest.startsWith("```python\n"), `tail starts at the fence, got: ${rest.slice(0, 30)}`);
  assert.ok(rest.includes("x = 1\ny = 2"));
  assert.ok(rest.includes("```"));
  assert.ok(rest.includes("after text"));
});

test("the tail of a multi-line table starts at the table's first line", () => {
  const head = paragraphs(CAP);
  // A blank line before the table: without it the last paragraph swallows it,
  // which is the parser's own rule (a line with no blank before it continues
  // the paragraph), not a truncation artefact.
  const table = "\n| A | B |\n|---|---|\n| 1 | 2 |\n| 3 | 4 |\n";
  const doc = head + table + "\nafter\n";
  const { blocks } = parseMarkdownWithLines(doc);
  assert.equal(blocks.length, CAP + 2, "one table block plus one paragraph");
  const { rest } = splitForDisplay(parseMarkdownWithLines(doc));
  assert.ok(rest.startsWith("| A | B |"), `tail starts at the table header, got: ${rest.slice(0, 30)}`);
  assert.ok(rest.includes("| 3 | 4 |"));
});

test("the tail of a list starts at the list's first marker and keeps every item", () => {
  const head = paragraphs(CAP);
  const list = "- one\n- two\n  - nested\n- three\n";
  const doc = head + list + "after\n";
  const { rest } = splitForDisplay(parseMarkdownWithLines(doc));
  assert.ok(rest.startsWith("- one\n"), `tail starts at the list, got: ${rest.slice(0, 20)}`);
  assert.ok(rest.includes("- three"));
  assert.ok(rest.includes("- nested"));
});

test("the tail of a blockquote starts at its first '>' line", () => {
  const head = paragraphs(CAP);
  const quote = "> quoted one\n> quoted two\n";
  const doc = head + quote + "after\n";
  const { rest } = splitForDisplay(parseMarkdownWithLines(doc));
  assert.ok(rest.startsWith("> quoted one"), `tail starts at the quote, got: ${rest.slice(0, 20)}`);
  assert.ok(rest.includes("> quoted two"));
});

test("a document that fits has an empty tail and no leftover block", () => {
  const doc = paragraphs(4);
  const { shown, rest } = splitForDisplay(parseMarkdownWithLines(doc));
  assert.equal(shown.length, 4);
  assert.equal(rest, "");
  const host = mount(doc);
  assert.equal(host.querySelector("[data-markdown-rest]"), null);
  assert.equal(host.querySelector("[data-markdown-truncated]"), null);
  unmount(host);
});

test("the tail keeps a bidi control visible instead of letting it reorder the text", () => {
  // The tail is untrusted source like any other part of the report: a bidi
  // control past the cap must not stay invisible and reorder what is read.
  const head = paragraphs(CAP);
  // A blank line puts the hostile line in its own block so it lands past the
  // cap (without it the line joins the paragraph the parser is building).
  const doc = head + "\ntail with \u202E occur\n";
  const { blocks } = parseMarkdownWithLines(doc);
  assert.equal(blocks.length, CAP + 1);
  const { rest } = splitForDisplay(parseMarkdownWithLines(doc));
  assert.ok(rest.includes("[U+202E]"), `bidi control shown as its code point, got: ${JSON.stringify(rest)}`);
  assert.ok(!rest.includes("\u202E"), "raw control never passes through");
});

test("the rest is rendered as ONE pre block whose text is the leftover source", () => {
  const doc = paragraphs(CAP + 2);
  const host = mount(doc);
  const pre = host.querySelector("[data-markdown-rest]");
  assert.ok(pre, "a leftover block exists");
  assert.equal(pre?.tagName, "PRE");
  const text = pre?.textContent ?? "";
  assert.ok(text.includes("paragraph " + CAP));
  assert.ok(text.includes("paragraph " + (CAP + 1)));
  unmount(host);
  const { rest } = splitForDisplay(parseMarkdownWithLines(doc));
  assert.ok(rest.length > 0);
});

/* ------------------------------------------------------------------------- */
/* Property: the split boundary is the parser's own line                     */
/* ------------------------------------------------------------------------- */

/**
 * One mixed document: nested lists with blank lines, an unterminated fence,
 * a second quote, a rule, an ordered list, CRLF — every shape where a second
 * copy of the block rules could disagree with the parser. (A table cannot
 * follow a paragraph without a blank line: the parser's own rule swallows it
 * into the paragraph; that case is pinned below.)
 */
const MIXED_LINES = [
  "Intro paragraph line one",
  "continues here",
  "",
  "- item one",
  "  - nested a",
  "  - nested b",
  "",
  "  second paragraph of item one",
  "- item two",
  "",
  "after list paragraph",
  "",
  "| Col A | Col B |",
  "|-------|-------|",
  "| 1     | 2     |",
  "| 3     | 4     |",
  "",
  "> quote one",
  "> quote two",
  "",
  "> second quote",
  "",
  "```js",
  "const a = 1;",
  "",
  "const b = 2;",
  "```",
  "",
  "---",
  "",
  "## Heading",
  "",
  "```",
  "unterminated fence body",
  "more body",
  "",
  "still inside the fence",
  "~~~",
  "tilde fence line",
  "outside the fence",
  "",
  "```",
  "",
  "1. one",
  "2. two",
  "",
  "last paragraph",
];

test("for every cut k the rest starts exactly at line of block k and ends like the original", () => {
  const base = MIXED_LINES.join("\n");
  const docs = [
    base,
    base.replace(/\n/g, "\r\n"),
    base.replace(/\n/g, "\r"),
    `${base}\n`,
    `${base}\n\n\n`,
    `\n\n${base}`,
  ];
  for (const doc of docs) {
    const normalized = doc.replace(/\r\n?/g, "\n");
    const lines = normalized.split("\n");
    const { blocks, starts } = parseMarkdownWithLines(doc);
    assert.equal(starts.length, blocks.length, "one start line per top-level block");
    assert.ok(blocks.length >= 10, `the mixed document has many blocks, got ${blocks.length}`);
    let previous = -1;
    for (const start of starts) {
      assert.ok(start > previous, `starts strictly increase: ${starts.join(",")}`);
      assert.notEqual((lines[start] ?? "").trim(), "", `block at line ${start} is not a blank line`);
      previous = start;
    }
    // Every cut k: the rest is the original source from line starts[k] on.
    const document = parseMarkdownWithLines(doc);
    for (let k = 0; k < blocks.length; k += 1) {
      const rest = restFrom(document, k);
      const expected = neutralizeBidi(lines.slice(starts[k]!).join("\n"));
      assert.equal(rest, expected, `cut ${k} must start at line ${starts[k]} of the original`);
    }
  }
});

test("the rest after a cut is a suffix of the original and covers every remaining block once", () => {
  for (const doc of [MIXED_LINES.join("\n"), MIXED_LINES.join("\r\n")]) {
    const normalized = doc.replace(/\r\n?/g, "\n");
    const { blocks, starts } = parseMarkdownWithLines(doc);
    const document = parseMarkdownWithLines(doc);
    for (let k = 0; k < blocks.length; k += 1) {
      const rest = restFrom(document, k);
      // It ends where the original ends (same final line, nothing trimmed off).
      const finalLine = normalized.split("\n").at(-1) ?? "";
      assert.ok(rest.endsWith(finalLine), `cut ${k} keeps the document's end`);
      // And the part of the document the parser dropped from the tree is kept:
      // re-combining what was shown (source lines before the cut) with the rest
      // gives the whole normalised document back.
      const headSource = normalized.split("\n").slice(0, starts[k]!).join("\n");
      assert.equal(`${headSource}\n${rest}`.trim(), normalized.trim(), `cut ${k} loses no line`);
    }
  }
});

test("a cut inside the mixed document puts the table, then the quote, then the fence in the rest", () => {
  const doc = MIXED_LINES.join("\n");
  const { blocks, starts } = parseMarkdownWithLines(doc);
  const cut = blocks.findIndex((block) => block.kind === "table");
  assert.ok(cut > 0, "the table is not the first block");
  const rest = restFrom(parseMarkdownWithLines(doc), cut);
  assert.ok(rest.startsWith("| Col A | Col B |"), `rest starts at the table row: ${JSON.stringify(rest.slice(0, 20))}`);
  assert.ok(rest.includes("> quote two"));
  assert.ok(rest.includes("```js"));
  assert.ok(rest.endsWith("last paragraph"));
  assert.equal(starts[cut], MIXED_LINES.indexOf("| Col A | Col B |"));
});

test("the truncation notice says to download the .md to read it in another app", () => {
  const host = mount("paragraph line\n\n".repeat(2500));
  const notice = host.querySelector("[data-markdown-truncated] > p");
  const text = notice?.textContent ?? "";
  assert.ok(text.includes("Download .md to read it in another app."), `notice: ${text}`);
  assert.ok(!text.includes("formatted"), "the .md is the same text, not a formatted copy");
  unmount(host);
});