/**
 * Hardening of the Markdown parser for hostile documents
 * (`utils/markdown/markdownModel.ts`).
 *
 * The brief's rules, as failing tests first:
 * - inline nesting is bounded (a link never contains another link) and input
 *   that nests thousands of brackets must parse in linear time, never
 *   overflow the stack;
 * - a table has a cell budget: past it the table is shown as text, no content
 *   lost;
 * - a link destination with a username/password is text (`https://good@evil/`);
 * - HTML entities in a destination are decoded once in the final href and the
 *   decoded value is what gets validated (`?a=1&amp;b=2` stays a link);
 * - a label with a look-alike domain is not "the same as" the href, so the
 *   destination is shown (`https://аpple.test/` -> the `xn--` form).
 *
 * Expected values come from the brief and from the URL standard, never from
 * the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  MAX_DEPTH,
  inlineToText,
  markdownToPlainText,
  parseInline,
  parseMarkdown,
  sanitizeLinkTarget,
} from "../src/utils/markdown/markdownModel.ts";

/* ------------------------------------------------------------------------- */
/* 1. Inline nesting and linear cost                                         */
/* ------------------------------------------------------------------------- */

test("a deep run of brackets with a link tail does not overflow and parses in linear time", () => {
  const input = "[".repeat(5000) + "a" + "](https://x.test)".repeat(5000);
  const started = Date.now();
  const tree = parseInline(input);
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 2_000, `took ${elapsed} ms`);
  // Nothing was lost: every character of the label and every URL survives.
  const text = inlineToText(tree);
  assert.ok(text.includes("a"), "label text survives");
  assert.ok(text.includes("https://x.test"), "destination text survives");
});

test("inline nesting is bounded: a link never contains another link", () => {
  const tree = parseInline("[outer [inner](https://in.test) here](https://out.test)");
  const flat = JSON.stringify(tree);
  // Either the inner link won and the outer is text, or the outer is a link
  // whose children hold no link node. What must never happen is nested links.
  const hasLink = flat.includes('"kind":"link"');
  assert.ok(hasLink, "a link node exists");
  const links: unknown[] = [];
  const walk = (nodes: unknown): void => {
    if (!Array.isArray(nodes)) return;
    for (const node of nodes as Array<{ kind?: string; children?: unknown }>) {
      if (node.kind === "link") links.push(node);
      if (node.children) walk(node.children);
    }
  };
  walk(tree);
  assert.ok(links.length >= 1);
  // No link node's children contain a link node (checked by walking the tree
  // looking for links inside links).
  const containsLink = (nodes: unknown): boolean => {
    if (!Array.isArray(nodes)) return false;
    for (const node of nodes as Array<{ kind?: string; children?: unknown }>) {
      if (node.kind === "link") return true;
      if (node.children && containsLink(node.children)) return true;
    }
    return false;
  };
  for (const link of links as Array<{ children?: unknown }>) {
    assert.equal(containsLink(link.children), false, "a link contains another link");
  }
});

test("a chain of emphasis never nests past MAX_DEPTH and keeps its text", () => {
  // Depth is bounded by MAX_DEPTH for inline spans too: build a deep chain of
  // alternating markers and count the deepest nested span.
  const input = "**".repeat(MAX_DEPTH * 3) + "x" + "**".repeat(MAX_DEPTH * 3);
  const tree = parseInline(input);
  let depth = 0;
  let nodes: unknown = tree;
  while (Array.isArray(nodes) && nodes.length === 1) {
    const only = nodes[0] as { kind?: string; children?: unknown };
    if (only.kind !== "strong" && only.kind !== "emphasis") break;
    depth += 1;
    nodes = only.children;
  }
  assert.ok(depth <= MAX_DEPTH, `inline depth ${depth} > ${MAX_DEPTH}`);
  assert.ok(inlineToText(tree).includes("x"));
});

test("nested brackets and parens through a whole document stay bounded and fast", () => {
  const input = "[".repeat(5000) + "a" + "](https://x.test)".repeat(5000);
  const started = Date.now();
  const blocks = parseMarkdown(input);
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 3_000, `took ${elapsed} ms`);
  assert.ok(markdownToPlainText(blocks).includes("x.test"));
});

/* ------------------------------------------------------------------------- */
/* 2. Table cell budget                                                      */
/* ------------------------------------------------------------------------- */

test("a table with a million cells becomes text, not a million nodes, and stops early", () => {
  // 3000 columns by 700 rows is 2.1 million cells: far past the budget. Kept
  // below its full 3000 rows so the test stays light on memory.
  const cols = 3000;
  const rows = 700;
  const header = "|" + "c|".repeat(cols);
  const align = "|" + "-|".repeat(cols);
  const body = `|${"1|".repeat(cols)}\n`;
  const doc = `${header}\n${align}\n${body.repeat(rows)}`;
  const started = Date.now();
  const blocks = parseMarkdown(doc);
  const elapsed = Date.now() - started;
  // An over-budget grid must not be separated cell by cell first: the budget
  // is judged by counting, and the parse costs a fraction of a second.
  assert.ok(elapsed < 300, `took ${elapsed} ms`);
  // Past the budget the table is NOT a table node: it is shown as text and
  // keeps the content.
  assert.equal(blocks.some((b) => b.kind === "table"), false, "an oversized table must not become a table node");
  const text = markdownToPlainText(blocks);
  assert.ok(text.includes("c"), "header cell survives");
  assert.ok(text.includes("1"), "body cell survives");
  assert.equal(text.split("\n").length, rows + 2, "every source line survives");
});

test("a 3000-column table whose first body row already exceeds the budget costs one line", () => {
  // 3000 columns: the header row alone is under the 5000-cell budget, the very
  // first body row already crosses it. The old path separated every cell of
  // the 3000 columns before noticing.
  const cols = 3000;
  const header = "|" + "c|".repeat(cols);
  const align = "|" + "-|".repeat(cols);
  const body = `|${"1|".repeat(cols)}\n`;
  const doc = `${header}\n${align}\n${body}`; // one body row = 6000 cells total
  const started = Date.now();
  const blocks = parseMarkdown(doc);
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 150, `took ${elapsed} ms`);
  assert.equal(blocks.some((b) => b.kind === "table"), false, "over budget must be text");
  const text = markdownToPlainText(blocks);
  assert.ok(text.includes("c"), "header survives");
  assert.ok(text.includes("1"), "the first body row survives as text");
});

test("a table just over the cell budget becomes text; one under it stays a table", () => {
  const cols = 10;
  const header = "| " + Array.from({ length: cols }, (_, i) => `h${i}`).join(" | ") + " |";
  const align = "|" + "---|".repeat(cols);
  const okRows = 499; // 500 rows * 10 cols = 5000 cells: under the limit
  const okDoc = `${header}\n${align}\n${(`| ${"v | ".repeat(cols - 1)}v |\n`).repeat(okRows)}`;
  const under = parseMarkdown(okDoc);
  assert.ok(under.some((b) => b.kind === "table"), "under the budget is still a table");
  const overRows = okRows + 200; // 699 rows * 10 cols = 6990 cells: over
  const overDoc = `${header}\n${align}\n${(`| ${"v | ".repeat(cols - 1)}v |\n`).repeat(overRows)}`;
  const over = parseMarkdown(overDoc);
  assert.equal(over.some((b) => b.kind === "table"), false, "over the budget is text");
  assert.ok(markdownToPlainText(over).includes("h9"), "header survives as text");
});

test("a table whose header overflows the budget is text, never a table", () => {
  // One header line of 6000 columns: over the 5000-cell budget on its own.
  const cols = 6000;
  const doc = `|${"c|".repeat(cols)}\n|${"-|".repeat(cols)}\n|${"1|".repeat(cols)}\n`;
  const started = Date.now();
  const blocks = parseMarkdown(doc);
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 150, `took ${elapsed} ms`);
  assert.equal(blocks.some((b) => b.kind === "table"), false, "over budget must be text");
  assert.deepEqual(blocks.map((b) => b.kind), ["text"]);
  assert.ok(markdownToPlainText(blocks).includes("c"));
});

/* ------------------------------------------------------------------------- */
/* 3. Credentials in a link                                                  */
/* ------------------------------------------------------------------------- */

test("a destination with a username or password is refused (stays text)", () => {
  assert.equal(sanitizeLinkTarget("https://good.test@evil.test/"), null);
  assert.equal(sanitizeLinkTarget("https://user:pass@example.test/x"), null);
  assert.equal(sanitizeLinkTarget("http://user@example.test/"), null);
  assert.equal(sanitizeLinkTarget("mailto:user@example.test"), "mailto:user@example.test");
  const tree = parseInline("[click](https://good.test@evil.test/)");
  assert.ok(tree.every((node) => node.kind === "text"));
  assert.equal(inlineToText(tree), "[click](https://good.test@evil.test/)");
});

/* ------------------------------------------------------------------------- */
/* 4. Entities in the href, and look-alike labels                            */
/* ------------------------------------------------------------------------- */

test("entities in a destination are decoded once in the final href", () => {
  assert.equal(
    sanitizeLinkTarget("https://x.test/?a=1&amp;b=2"),
    "https://x.test/?a=1&b=2",
  );
  assert.equal(
    sanitizeLinkTarget("https://x.test/?a=1&amp;amp;b=2"),
    "https://x.test/?a=1&amp;b=2",
    "decoded exactly once",
  );
  const tree = parseInline("[link](https://x.test/?a=1&amp;b=2)");
  assert.deepEqual(tree, [
    {
      kind: "link",
      href: "https://x.test/?a=1&b=2",
      children: [{ kind: "text", value: "link" }],
      showDestination: true,
    },
  ]);
});

test("the decoded destination is what gets validated (entity-hidden scheme stays refused)", () => {
  assert.equal(sanitizeLinkTarget("&#106;avascript:alert(1)"), null);
  // An entity inside the path is just a path character after decoding once.
  assert.equal(
    sanitizeLinkTarget("https://x.test/&#106;avascript:alert(1)"),
    "https://x.test/javascript:alert(1)",
  );
});

test("a look-alike label does not match its punycode href, so the destination is shown", () => {
  // U+0430 CYRILLIC SMALL LETTER A looks like ASCII `a`.
  const label = "https://\u0430pple.test/";
  const href = sanitizeLinkTarget(label);
  assert.ok(href !== null, "the URL parses");
  assert.equal(href, "https://xn--pple-43d.test/");
  const tree = parseInline(`[${label}](${label})`);
  const link = tree.find((node) => node.kind === "link");
  assert.ok(link !== undefined && link.kind === "link");
  assert.equal(link.href, "https://xn--pple-43d.test/");
  // The label and the destination differ as strings, so the destination shows.
  assert.equal(link.showDestination, true);
});
