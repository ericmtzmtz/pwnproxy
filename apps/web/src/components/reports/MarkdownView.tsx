/** @jsxImportSource preact */
/**
 * Paints a parsed report document as Preact nodes — never as HTML.
 *
 * Every node of {@link MarkdownBlock} becomes an element with children; the
 * text of the report arrives as children values, which Preact escapes. No raw
 * HTML is ever injected and no markup string is built anywhere
 * (`tests/architecture/test_web_xss.py` fails if one appears). An image is a
 * text line (`Image: alt` plus the URL), never an `<img>`, so a hostile body
 * cannot make the browser request anything.
 *
 * Wide content (tables, code blocks) scrolls inside its own box so the page
 * keeps its width; long words wrap instead of pushing the layout.
 */
import { useMemo } from "preact/hooks";
import {
  neutralizeBidi,
  parseMarkdownWithLines,
  type MarkdownBlock,
  type MarkdownInline,
} from "@/utils/markdown/markdownModel";

/**
 * Headings of the document sit one level below the page's own `h1`.
 *
 * `compact` is the narrow-panel case (the conversation): the same elements
 * and the same order, with tighter margins and no heading above 15px, so a
 * document read inside a slim aside never outweighs the page around it. The
 * report reader never passes it, so the report's own scale is unchanged.
 */
function Heading({
  level,
  compact,
  children,
}: {
  level: 2 | 3 | 4 | 5 | 6;
  compact?: boolean;
  children: preact.ComponentChildren;
}) {
  const cls = compact
    ? level === 2
      ? "mt-3 mb-1 text-[15px] font-semibold leading-snug text-neutral-50 first:mt-0"
      : level === 3
        ? "mt-2.5 mb-1 text-sm font-semibold text-neutral-50"
        : "mt-2 mb-1 text-[13px] font-semibold text-neutral-200"
    : level === 2
      ? "mt-6 mb-2 text-base font-semibold text-neutral-50 first:mt-0"
      : level === 3
        ? "mt-5 mb-1.5 text-sm font-semibold text-neutral-50"
        : "mt-4 mb-1 text-[13px] font-semibold text-neutral-200";
  const Tag = `h${level}` as "h2" | "h3" | "h4" | "h5" | "h6";
  return <Tag class={cls}>{children}</Tag>;
}

/** One inline node list: text, spans, inline code, links and image text. */
function Inline({ nodes }: { nodes: MarkdownInline[] }) {
  return (
    <>
      {nodes.map((node, index) => {
        switch (node.kind) {
          case "text":
            return <>{node.value}</>;
          case "code":
            return (
              <code
                key={index}
                class="rounded bg-neutral-800 px-1 py-0.5 font-mono text-[12px] text-neutral-100 break-words"
              >
                {node.value}
              </code>
            );
          case "strong":
            return <strong key={index} class="font-semibold text-neutral-50"><Inline nodes={node.children} /></strong>;
          case "emphasis":
            return <em key={index}><Inline nodes={node.children} /></em>;
          case "strikethrough":
            return <del key={index} class="text-muted-500"><Inline nodes={node.children} /></del>;
          case "link":
            return (
              <span key={index}>
                <a
                  href={node.href}
                  target="_blank"
                  rel="noopener noreferrer nofollow"
                  class="text-primary-300 underline underline-offset-2 break-words hover:text-primary-200"
                >
                  <Inline nodes={node.children} />
                </a>
                {node.showDestination ? (
                  <span class="text-muted-500 break-words"> ({node.href})</span>
                ) : null}
              </span>
            );
          case "image":
            return (
              <span key={index} class="text-muted-500 break-words">
                Image: {node.alt}
                {node.src ? ` (${node.src})` : ""}
              </span>
            );
          case "break":
            return <br key={index} />;
        }
      })}
    </>
  );
}

function ListBlock({
  block,
  compact = false,
}: {
  block: Extract<MarkdownBlock, { kind: "list" }>;
  compact?: boolean;
}) {
  const items = block.items.map((item, index) => {
    const marker =
      item.task === null ? null : (
        <input
          type="checkbox"
          checked={item.task}
          disabled
          class="mt-0.5 h-3 w-3 flex-none accent-primary-600"
          aria-label={item.task ? "Done" : "Not done"}
        />
      );
    return (
      <li key={index} class={block.ordered ? "pl-0.5" : "pl-0.5"}>
        <div class="flex items-start gap-1.5">
          {marker}
          <div class="min-w-0 flex-1">
            {item.children.map((child, childIndex) => (
              <Block key={childIndex} block={child} nested compact={compact} />
            ))}
          </div>
        </div>
      </li>
    );
  });
  if (block.ordered) {
    return (
      <ol start={block.start} class="my-2 list-decimal space-y-1 pl-6 text-neutral-200">
        {items}
      </ol>
    );
  }
  return <ul class="my-2 list-disc space-y-1 pl-5 text-neutral-200">{items}</ul>;
}

function Block({
  block,
  nested = false,
  compact = false,
}: {
  block: MarkdownBlock;
  nested?: boolean;
  compact?: boolean;
}) {
  switch (block.kind) {
    case "heading":
      return (
        <Heading level={block.level} compact={compact}>
          <Inline nodes={block.children} />
        </Heading>
      );
    case "paragraph":
      // Inside a list item the paragraph is the item's own text: no extra margin.
      return nested
        ? <p class="break-words text-[13px] leading-relaxed text-neutral-200"><Inline nodes={block.children} /></p>
        : <p class="my-2 break-words text-[13px] leading-relaxed text-neutral-200 first:mt-0"><Inline nodes={block.children} /></p>;
    case "codeblock":
      return (
        <div class="my-3 overflow-x-auto rounded-md border border-neutral-800 bg-neutral-950 p-3">
          {block.language ? (
            <div class="mb-1.5 font-mono text-[11px] text-muted-500">{block.language}</div>
          ) : null}
          <pre class="whitespace-pre text-[12px] leading-relaxed text-neutral-100">
            <code class="font-mono">{block.value}</code>
          </pre>
        </div>
      );
    case "quote":
      return (
        <blockquote class="my-3 border-l-2 border-neutral-700 pl-3 text-neutral-300">
          {block.children.map((child, index) => (
            <Block key={index} block={child} nested compact={compact} />
          ))}
        </blockquote>
      );
    case "list":
      return <ListBlock block={block} compact={compact} />;
    case "table":
      return (
        <div class="my-3 overflow-x-auto rounded-md border border-neutral-800">
          <table class="min-w-full border-collapse text-[12px]">
            <thead>
              <tr class="border-b border-neutral-800 bg-neutral-900">
                {block.header.map((cell, index) => (
                  <th
                    key={index}
                    scope="col"
                    class={`px-2 py-1.5 font-semibold text-neutral-300 ${
                      block.align[index] === "center"
                        ? "text-center"
                        : block.align[index] === "right"
                          ? "text-right"
                          : "text-left"
                    }`}
                  >
                    <Inline nodes={cell} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {block.rows.map((row, rowIndex) => (
                <tr key={rowIndex} class="border-b border-neutral-800/60 last:border-0">
                  {row.map((cell, cellIndex) => (
                    <td
                      key={cellIndex}
                      class={`px-2 py-1.5 align-top text-neutral-200 break-words ${
                        block.align[cellIndex] === "center"
                          ? "text-center"
                          : block.align[cellIndex] === "right"
                            ? "text-right"
                            : "text-left"
                      }`}
                    >
                      <Inline nodes={cell} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    case "rule":
      return <hr class="my-4 border-neutral-800" />;
    case "text":
      // An over-budget table arrives as raw text: show it preformatted and
      // scrollable so its content is never lost and never painted as cells.
      return (
        <pre class="my-3 overflow-x-auto rounded-md border border-neutral-800 bg-neutral-950 p-3 font-mono text-[12px] whitespace-pre text-neutral-100">
          {block.value}
        </pre>
      );
  }
}

/**
 * Most nodes a report may paint: one node per element the reader builds — a
 * paragraph or a list item, but also every inline span (emphasis, strong,
 * code, link, image text), every table cell and every nested block inside a
 * quote or a list item.
 *
 * Counting top-level blocks alone would let ONE list of thousands of items,
 * ONE huge quote or ONE paragraph of thousands of emphasis spans paint the
 * whole document and lock the tab. The server refuses a report over 65536
 * UTF-8 bytes (`MAX_MARKDOWN_BYTES`), and a document that size holds tens of
 * thousands of such nodes, so the budget is measured in painted nodes and
 * stops the walk as soon as it is reached.
 */
export const MAX_RENDERED_NODES = 2000;

/** Inline nodes that become their own element (`text` and `break` do not). */
function inlineNodes(count: number, nodes: MarkdownInline[]): number {
  for (const node of nodes) {
    switch (node.kind) {
      case "text":
      case "break":
        break;
      case "code":
      case "image":
        count += 1;
        break;
      case "strong":
      case "emphasis":
      case "strikethrough":
        count += 1;
        count = inlineNodes(count, node.children);
        break;
      case "link":
        // The wrapper span, the anchor, and the destination text it may print.
        count += 3;
        count = inlineNodes(count, node.children);
        break;
    }
    if (count > MAX_RENDERED_NODES * 4) return count;
  }
  return count;
}

/** Inline element count of a table's cells. */
function inlineCountAll(cells: MarkdownInline[][]): number {
  let count = 0;
  for (const cell of cells) {
    count += inlineNodes(0, cell);
    if (count > MAX_RENDERED_NODES * 4) return count;
  }
  return count;
}

/**
 * How many nodes a block paints, nested blocks and inline spans included.
 *
 * This is the count of elements the block becomes: a paragraph is one `<p>`
 * plus its inline elements; a list is a `<ul>` plus three elements per item
 * (the `<li>`, the flex wrapper and the text wrapper) plus whatever the item
 * holds; a table is its wrapper, the `<table>`, every row and every cell plus
 * their inline nodes. The estimate errs on the high side: going over the
 * budget is safe (the block falls back to plain text as a whole), going under
 * it is what must never happen.
 */
function blockNodes(block: MarkdownBlock): number {
  let count = 0;
  switch (block.kind) {
    case "heading":
    case "paragraph":
      return 1 + inlineNodes(0, block.children);
    case "codeblock":
      return 3; // wrapper div, optional language div, the pre with its code
    case "rule":
      return 1;
    case "text":
      return 1; // one <pre>
    case "quote":
      count = 1;
      for (const child of block.children) {
        count += blockNodes(child);
        if (count > MAX_RENDERED_NODES * 4) return count;
      }
      return count;
    case "list":
      count = 1;
      for (const item of block.items) {
        count += 3; // li, flex wrapper, text wrapper
        if (item.task !== null) count += 1; // the checkbox
        for (const child of item.children) count += blockNodes(child);
        if (count > MAX_RENDERED_NODES * 4) return count;
      }
      return count;
    case "table":
      // wrapper div, table, thead, header row, tbody, then one row per body row
      count = 5 + block.header.length + inlineCountAll(block.header);
      for (const row of block.rows) {
        count += 1 + row.length + inlineNodes(0, row.flat());
        if (count > MAX_RENDERED_NODES * 4) return count;
      }
      return count;
  }
  return count;
}

/** A parsed document with the line each top-level block starts on. */
export interface DisplayDocument {
  blocks: MarkdownBlock[];
  /** 0-based source line of every top-level block (CRLF-normalised source). */
  starts: number[];
  /** The CRLF-normalised source, split into lines. */
  lines: string[];
}

/**
 * Split a parsed document into the blocks that will be painted and the raw
 * Markdown left over.
 *
 * The walk stops at the first block whose paint would cross the cap; that
 * block and every one after it go to `rest`, which is the document's own
 * source from the line the parser says that block starts on — never rebuilt
 * from the tree, so nothing the parser did not turn into a node (a fence, a
 * marker, an unparsed line) can go missing. An over-budget block falls back to
 * plain text as a whole: it is never cut mid-block.
 *
 * `rest` is the empty string when everything fits.
 */
export function splitForDisplay(
  document: DisplayDocument,
  cap = MAX_RENDERED_NODES,
): { shown: MarkdownBlock[]; rest: string } {
  const { blocks } = document;
  let count = 0;
  let cut = blocks.length;
  for (let index = 0; index < blocks.length; index += 1) {
    const cost = blockNodes(blocks[index]!);
    if (index === 0 ? cost > cap : count + cost > cap) {
      cut = index;
      break;
    }
    count += cost;
  }
  if (cut === blocks.length) return { shown: blocks, rest: "" };
  return { shown: blocks.slice(0, cut), rest: restFrom(document, cut) };
}

/**
 * The document's own source from the line block `index` starts on.
 *
 * `index === blocks.length` (everything was shown) or a block index past the
 * end gives the empty string. The line comes from {@link parseMarkdownWithLines},
 * the parser's own record of where each top-level block began, so the cut can
 * only land on a block boundary — the block `index` is never split and nothing
 * before it is repeated.
 */
export function restFrom(document: DisplayDocument, index: number): string {
  const startLine = document.starts[index];
  if (startLine === undefined || startLine >= document.lines.length) return "";
  return neutralizeBidi(document.lines.slice(startLine).join("\n"));
}

/**
 * Build the tree, or fall back to plain text when the parser throws.
 *
 * The parser is pure and its limits are in `markdownModel.ts`; this is the net
 * under it. A bug in the parser must never take the page down: the reader
 * shows the text as it came, preformatted, and keeps working.
 */
function buildTree(markdown: string): { document: DisplayDocument | null; failed: boolean } {
  try {
    return { document: parseMarkdownWithLines(markdown), failed: false };
  } catch {
    return { document: null, failed: true };
  }
}

/**
 * The report body: the Markdown text goes in, safe nodes come out.
 *
 * The parse runs once per `markdown` value (memoized), so re-rendering the
 * reader for a version change does not re-parse an unchanged document.
 *
 * `compact` is the narrow-panel variant (the conversation): headings never
 * above 15px and no 75-character measure, because a slim aside already holds
 * the width. Absent, the report's own scale is untouched.
 */
export function MarkdownView({ markdown, compact = false }: { markdown: string; compact?: boolean }) {
  const { document, failed } = useMemo(() => buildTree(markdown), [markdown]);
  if (failed || document === null) {
    // Safety net: plain text, never a broken page.
    return (
      <div
        class={compact ? "text-neutral-200" : "max-w-[75ch] text-neutral-200"}
        data-markdown-report="plain"
        data-markdown-compact={compact ? "true" : undefined}
      >
        <pre class="overflow-x-auto rounded-md border border-neutral-800 bg-neutral-950 p-3 font-mono text-[12px] whitespace-pre-wrap break-words text-neutral-100">
          {markdown}
        </pre>
      </div>
    );
  }
  const { shown, rest } = splitForDisplay(document);
  return (
    <div
      class={compact ? "text-neutral-200" : "max-w-[75ch] text-neutral-200"}
      data-markdown-report="true"
      data-markdown-compact={compact ? "true" : undefined}
    >
      {shown.map((block, index) => (
        <Block key={index} block={block} compact={compact} />
      ))}
      {rest.length > 0 ? (
        <div data-markdown-truncated="true" class="mt-4">
          <p class="mb-2 text-xs text-muted-500">
            The rest of this report is shown below as plain text, without formatting. Download
            .md to read it in another app.
          </p>
          <pre
            data-markdown-rest="true"
            class="overflow-x-auto rounded-md border border-neutral-800 bg-neutral-950 p-3 font-mono text-[12px] whitespace-pre text-neutral-100"
          >
            {rest}
          </pre>
        </div>
      ) : null}
    </div>
  );
}
