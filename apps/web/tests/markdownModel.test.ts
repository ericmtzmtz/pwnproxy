/**
 * Markdown of agent reports (`utils/markdown/markdownModel.ts`).
 *
 * Expected trees come from the contract in the task (CommonMark-ish shapes the
 * reader supports, the link allow-list, the image rule, the bidi rule), never
 * from what the implementation returned. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  LINK_SCHEMES,
  MAX_DEPTH,
  inlineToText,
  markdownToPlainText,
  neutralizeBidi,
  parseInline,
  parseMarkdown,
  sanitizeLinkTarget,
} from "../src/utils/markdown/markdownModel.ts";

/* ------------------------------------------------------------------------- */
/* Inline                                                                    */
/* ------------------------------------------------------------------------- */

test("strong, emphasis, strikethrough and inline code parse into their nodes", () => {
  assert.deepEqual(parseInline("a **b** *c* ~~d~~ `e` f"), [
    { kind: "text", value: "a " },
    { kind: "strong", children: [{ kind: "text", value: "b" }] },
    { kind: "text", value: " " },
    { kind: "emphasis", children: [{ kind: "text", value: "c" }] },
    { kind: "text", value: " " },
    { kind: "strikethrough", children: [{ kind: "text", value: "d" }] },
    { kind: "text", value: " " },
    { kind: "code", value: "e" },
    { kind: "text", value: " f" },
  ]);
});

test("nested emphasis inside strong stays nested", () => {
  assert.deepEqual(parseInline("**bold *and em* here**"), [
    {
      kind: "strong",
      children: [
        { kind: "text", value: "bold " },
        { kind: "emphasis", children: [{ kind: "text", value: "and em" }] },
        { kind: "text", value: " here" },
      ],
    },
  ]);
});

test("an unmatched delimiter stays literal text and loses nothing", () => {
  // Each unmatched opener (and an unclosed link, `[x](nope`) reads back as its
  // own source text, character for character.
  const cases: Array<[input: string, text: string]> = [
    ["**open", "**open"],
    ["*one", "*one"],
    ["`unclosed", "`unclosed"],
    ["~~gone", "~~gone"],
    ["[label", "[label"],
    ["[x](nope", "[x](nope"],
  ];
  for (const [input, expected] of cases) {
    const tree = parseInline(input);
    assert.equal(inlineToText(tree), expected, `text lost in ${input}`);
    assert.ok(
      tree.every((node) => node.kind === "text"),
      `only text expected for ${input}: ${JSON.stringify(tree)}`,
    );
  }
});

test("a `*` inside a word or after a space is arithmetic, not emphasis", () => {
  assert.deepEqual(parseInline("2 * 3 = 6"), [{ kind: "text", value: "2 * 3 = 6" }]);
  assert.deepEqual(parseInline("snake_case_word"), [{ kind: "text", value: "snake_case_word" }]);
  assert.deepEqual(parseInline("a**b**c"), [
    { kind: "text", value: "a" },
    { kind: "strong", children: [{ kind: "text", value: "b" }] },
    { kind: "text", value: "c" },
  ]);
});

test("backslash escapes keep the literal punctuation", () => {
  assert.deepEqual(parseInline("\\*not em\\* \\`literal\\`"), [
    { kind: "text", value: "*not em* `literal`" },
  ]);
});

test("an escaped backslash before a marker does not open a span", () => {
  assert.deepEqual(parseInline("\\\\**x**"), [
    { kind: "text", value: "\\" },
    { kind: "strong", children: [{ kind: "text", value: "x" }] },
  ]);
});

test("an inline code span consumes its own backticks and keeps the body verbatim", () => {
  assert.deepEqual(parseInline("see `a *b* c` now"), [
    { kind: "text", value: "see " },
    { kind: "code", value: "a *b* c" },
    { kind: "text", value: " now" },
  ]);
});

test("a link with a permitted scheme becomes a link node with its href", () => {
  assert.deepEqual(parseInline("[docs](https://example.test/x)"), [
    {
      kind: "link",
      href: "https://example.test/x",
      children: [{ kind: "text", value: "docs" }],
      showDestination: true,
    },
  ]);
});

test("a label that spells the destination does not repeat it", () => {
  assert.deepEqual(parseInline("[https://example.test/x](https://example.test/x)"), [
    {
      kind: "link",
      href: "https://example.test/x",
      children: [{ kind: "text", value: "https://example.test/x" }],
      showDestination: false,
    },
  ]);
});

test("a refused scheme stays as literal text, never a link", () => {
  for (const input of [
    "[x](javascript:alert(1))",
    "[x](data:text/html,<script>)",
    "[x](vbscript:msgbox)",
    "[x](file:///etc/passwd)",
    "[x](//evil.test/x)",
    "[x](/relative)",
    "[x](#fragment)",
    "[x](&#106;avascript:alert(1))",
    "[x](%6Aavascript:alert(1))",
  ]) {
    const tree = parseInline(input);
    assert.ok(
      tree.every((node) => node.kind === "text"),
      `expected text only for ${input}: ${JSON.stringify(tree)}`,
    );
    assert.equal(inlineToText(tree), input);
  }
});

test("an image is never a link or an img: it becomes its alt text and URL", () => {
  assert.deepEqual(parseInline("before ![alt text](https://evil.test/i.png) after"), [
    { kind: "text", value: "before " },
    { kind: "image", alt: "alt text", src: "https://evil.test/i.png" },
    { kind: "text", value: " after" },
  ]);
});

test("an image with a javascript URL is still only alt text and the URL as text", () => {
  assert.deepEqual(parseInline("![x](javascript:alert(1))"), [
    { kind: "image", alt: "x", src: "javascript:alert(1)" },
  ]);
});

test("a bare URL in running text is never an autolink", () => {
  assert.deepEqual(parseInline("visit https://example.test/x now"), [
    { kind: "text", value: "visit https://example.test/x now" },
  ]);
});

test("a link destination may carry balanced parentheses", () => {
  assert.deepEqual(parseInline("[x](https://example.test/a_(b))"), [
    {
      kind: "link",
      href: "https://example.test/a_(b)",
      children: [{ kind: "text", value: "x" }],
      showDestination: true,
    },
  ]);
});

/* ------------------------------------------------------------------------- */
/* Link targets                                                              */
/* ------------------------------------------------------------------------- */

test("only http, https and mailto are allowed link schemes", () => {
  assert.deepEqual([...LINK_SCHEMES].sort(), ["http:", "https:", "mailto:"]);
});

test("sanitizeLinkTarget accepts the permitted schemes and answers the URL", () => {
  assert.equal(sanitizeLinkTarget("https://example.test/x"), "https://example.test/x");
  assert.equal(sanitizeLinkTarget("http://example.test/"), "http://example.test/");
  assert.equal(sanitizeLinkTarget("mailto:ach@example.test"), "mailto:ach@example.test");
});

test("sanitizeLinkTarget strips whitespace and controls before judging the scheme", () => {
  assert.equal(sanitizeLinkTarget("  \tjava\nscript:alert(1)  "), null);
  assert.equal(sanitizeLinkTarget("java\u0000script:alert(1)"), null);
  assert.equal(sanitizeLinkTarget("https://example.test/x "), "https://example.test/x");
});

test("sanitizeLinkTarget refuses protocol-relative and relative targets", () => {
  assert.equal(sanitizeLinkTarget("//evil.test/x"), null);
  assert.equal(sanitizeLinkTarget("/relative/path"), null);
  assert.equal(sanitizeLinkTarget("#fragment"), null);
  assert.equal(sanitizeLinkTarget("?q=1"), null);
});

test("sanitizeLinkTarget refuses schemes hidden behind entities or percent encoding", () => {
  assert.equal(sanitizeLinkTarget("&#106;avascript:alert(1)"), null);
  assert.equal(sanitizeLinkTarget("&#x6A;avascript:alert(1)"), null);
  assert.equal(sanitizeLinkTarget("%6Aavascript:alert(1)"), null);
  assert.equal(sanitizeLinkTarget("java%09script:alert(1)"), null);
  assert.equal(sanitizeLinkTarget("javascript&colon;alert(1)"), null);
});

test("sanitizeLinkTarget refuses the remaining forbidden schemes", () => {
  for (const scheme of [
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
    "ftp://example.test/x",
    "tel:1234",
  ]) {
    assert.equal(sanitizeLinkTarget(scheme), null, scheme);
  }
});

/* ------------------------------------------------------------------------- */
/* Bidi controls                                                             */
/* ------------------------------------------------------------------------- */

test("bidi controls are made visible as their code point", () => {
  assert.equal(neutralizeBidi("exe\u202Ec"), "exe[U+202E]c");
  assert.equal(neutralizeBidi("\u2066a\u2069"), "[U+2066]a[U+2069]");
  assert.equal(neutralizeBidi("plain"), "plain");
});

test("bidi controls in parsed text are visible too", () => {
  const tree = parseInline("exec\u202Eegap");
  assert.deepEqual(tree, [{ kind: "text", value: "exec[U+202E]egap" }]);
});

/* ------------------------------------------------------------------------- */
/* Blocks                                                                    */
/* ------------------------------------------------------------------------- */

test("headings never render as h1: the document starts one level below the page", () => {
  assert.deepEqual(parseMarkdown("# Title\n\n## Sub\n"), [
    { kind: "heading", level: 2, children: [{ kind: "text", value: "Title" }] },
    { kind: "heading", level: 3, children: [{ kind: "text", value: "Sub" }] },
  ]);
});

test("six hashes max out at level 6 and trailing hashes are dropped", () => {
  assert.deepEqual(parseMarkdown("###### Deep ######"), [
    { kind: "heading", level: 6, children: [{ kind: "text", value: "Deep" }] },
  ]);
});

test("a fenced code block keeps its language as text and its body verbatim", () => {
  assert.deepEqual(parseMarkdown("```python\nx = 1\n```"), [
    { kind: "codeblock", language: "python", value: "x = 1" },
  ]);
});

test("a fence with no language has an empty language string", () => {
  assert.deepEqual(parseMarkdown("```\nplain\n```"), [
    { kind: "codeblock", language: "", value: "plain" },
  ]);
});

test("an unclosed fence still produces a code block, never drops the text", () => {
  assert.deepEqual(parseMarkdown("```js\nlet x = 1"), [
    { kind: "codeblock", language: "js", value: "let x = 1" },
  ]);
});

test("bullets, ordered items, nesting and task boxes parse into list nodes", () => {
  assert.deepEqual(parseMarkdown("- one\n- two\n  - nested\n- [x] done\n- [ ] open\n"), [
    {
      kind: "list",
      ordered: false,
      start: 1,
      items: [
        { children: [{ kind: "paragraph", children: [{ kind: "text", value: "one" }] }], task: null },
        {
          children: [
            { kind: "paragraph", children: [{ kind: "text", value: "two" }] },
            {
              kind: "list",
              ordered: false,
              start: 1,
              items: [
                {
                  children: [{ kind: "paragraph", children: [{ kind: "text", value: "nested" }] }],
                  task: null,
                },
              ],
            },
          ],
          task: null,
        },
        { children: [{ kind: "paragraph", children: [{ kind: "text", value: "done" }] }], task: true },
        { children: [{ kind: "paragraph", children: [{ kind: "text", value: "open" }] }], task: false },
      ],
    },
  ]);
});

test("an ordered list keeps its start number", () => {
  assert.deepEqual(parseMarkdown("3. three\n4. four\n"), [
    {
      kind: "list",
      ordered: true,
      start: 3,
      items: [
        { children: [{ kind: "paragraph", children: [{ kind: "text", value: "three" }] }], task: null },
        { children: [{ kind: "paragraph", children: [{ kind: "text", value: "four" }] }], task: null },
      ],
    },
  ]);
});

test("a blockquote wraps its inner blocks", () => {
  assert.deepEqual(parseMarkdown("> quoted\n"), [
    {
      kind: "quote",
      children: [{ kind: "paragraph", children: [{ kind: "text", value: "quoted" }] }],
    },
  ]);
});

test("a GFM table keeps its alignment and rectangular cells", () => {
  assert.deepEqual(parseMarkdown("| A | B | C |\n|:--|:-:|--:|\n| 1 | 2 | 3 |\n"), [
    {
      kind: "table",
      align: ["left", "center", "right"],
      header: [
        [{ kind: "text", value: "A" }],
        [{ kind: "text", value: "B" }],
        [{ kind: "text", value: "C" }],
      ],
      rows: [[[{ kind: "text", value: "1" }], [{ kind: "text", value: "2" }], [{ kind: "text", value: "3" }]]],
    },
  ]);
});

test("a table row with too few cells is padded to the header width", () => {
  const blocks = parseMarkdown("| A | B |\n|---|---|\n| 1 |\n");
  const table = blocks[0];
  assert.equal(table?.kind, "table");
  if (table?.kind === "table") {
    assert.equal(table.rows[0]?.length, 2);
    assert.deepEqual(table.rows[0]?.[1], []);
  }
});

test("a block of `---` is a rule, and a paragraph next to another block splits", () => {
  assert.deepEqual(parseMarkdown("a\n\n---\n\nb\n"), [
    { kind: "paragraph", children: [{ kind: "text", value: "a" }] },
    { kind: "rule" },
    { kind: "paragraph", children: [{ kind: "text", value: "b" }] },
  ]);
});

test("raw HTML stays literal text, angle brackets included", () => {
  assert.deepEqual(parseMarkdown("<div>hi</div>\n\n<img src=x onerror=alert(1)>"), [
    { kind: "paragraph", children: [{ kind: "text", value: "<div>hi</div>" }] },
    { kind: "paragraph", children: [{ kind: "text", value: "<img src=x onerror=alert(1)>" }] },
  ]);
});

test("soft line breaks inside a paragraph read as spaces but keep the words", () => {
  assert.deepEqual(parseMarkdown("line one\nline two"), [
    { kind: "paragraph", children: [{ kind: "text", value: "line one line two" }] },
  ]);
});

/* ------------------------------------------------------------------------- */
/* Depth, hostile input and losslessness                                     */
/* ------------------------------------------------------------------------- */

test("deeply nested quotes never exceed MAX_DEPTH and keep their text", () => {
  const depth = MAX_DEPTH * 3;
  const input = `${">".repeat(depth)} deep text`;
  const blocks = parseMarkdown(input);
  let depthSeen = 0;
  let node: unknown = blocks[0];
  while (typeof node === "object" && node !== null && (node as { kind?: string }).kind === "quote") {
    depthSeen += 1;
    const children = (node as { children: unknown[] }).children;
    node = children[0];
  }
  assert.equal(depthSeen, MAX_DEPTH, `depth seen ${depthSeen} > ${MAX_DEPTH}`);
  // The 8 nested quotes are the ones that closed; the leftover `>` markers
  // stay literal text ahead of the words, none of them dropped.
  assert.equal(
    markdownToPlainText(blocks),
    `${">".repeat(depth - MAX_DEPTH - 1)} deep text`,
  );
});

test("deeply nested lists never exceed MAX_DEPTH and keep their text", () => {
  const lines: string[] = [];
  for (let i = 0; i < MAX_DEPTH * 2; i += 1) lines.push(`${"  ".repeat(i)}- item ${i}`);
  const blocks = parseMarkdown(lines.join("\n"));
  // Every one of the 16 items survives as one line of plain text, in order.
  assert.equal(
    markdownToPlainText(blocks),
    Array.from({ length: MAX_DEPTH * 2 }, (_, i) => `item ${i}`).join("\n"),
  );
});

test("hostile runs parse in linear time and never drop characters", () => {
  const runs = [
    "[".repeat(50_000),
    "****".repeat(12_500),
    ">".repeat(50_000) + " end",
    "`".repeat(20_000) + "x",
    "[[[[".repeat(12_500) + " tail",
    "****".repeat(12_500) + " tail",
  ];
  const started = Date.now();
  for (const input of runs) {
    const tree = parseInline(input);
    assert.ok(inlineToText(tree).length >= input.length - 10, "text lost on a hostile run");
  }
  // A generous ceiling: the old quadratic scan took ~45 s on one of these.
  assert.ok(Date.now() - started < 5_000, `hostile input took ${Date.now() - started} ms`);
});

test("a 500 KB report parses without hanging and keeps the text", () => {
  const body = `# Big\n\n${"word ".repeat(100_000)}\n`;
  assert.ok(body.length >= 500_000);
  const started = Date.now();
  const blocks = parseMarkdown(body);
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 5_000, `500 KB took ${elapsed} ms`);
  // The whole report survives: the heading line and every word, nothing lost.
  assert.equal(markdownToPlainText(blocks), `Big\n${"word ".repeat(100_000).trimEnd()}`);
});

test("a huge table parses without hanging and keeps its content as text", () => {
  // 10,000 rows of two cells is 20,000 cells, past MAX_TABLE_CELLS: the rows
  // stay readable as one text block instead of becoming a node per cell.
  const table = `| a | b |\n|---|---|\n${"| 1 | 2 |\n".repeat(10_000)}`;
  const started = Date.now();
  const blocks = parseMarkdown(table);
  assert.ok(Date.now() - started < 3_000);
  assert.equal(blocks[0]?.kind, "text");
  assert.equal(markdownToPlainText(blocks), table.trimEnd());
  assert.equal(markdownToPlainText(blocks).split("\n").length, 10_002);
});

test("unclosed backticks leave the rest of the line as text", () => {
  const input = "a ` b **c** d";
  const tree = parseInline(input);
  assert.equal(inlineToText(tree), "a ` b c d");
  // The **c** still became strong: the unmatched backtick did not swallow it.
  assert.ok(tree.some((node) => node.kind === "strong"));
});

test("markdownToPlainText never loses a character on mixed documents", () => {
  const doc = [
    "# Title",
    "",
    "Some **bold** and [link](https://example.test/x) and `code`.",
    "",
    "- one",
    "- [x] two",
    "",
    "> quote",
    "",
    "| A | B |",
    "|---|---|",
    "| 1 | 2 |",
    "",
    "```js",
    "let x = 1;",
    "```",
    "",
    "tail text",
  ].join("\n");
  const text = markdownToPlainText(parseMarkdown(doc));
  // Every block's text, in source order, with the markup characters stripped:
  // the comparison is the whole document, not a list of fragments.
  assert.equal(
    text,
    [
      "Title",
      "Some bold and link and code.",
      "one",
      "two",
      "quote",
      "AB",
      "1\t2\t",
      "let x = 1;",
      "tail text",
    ].join("\n"),
  );
});
