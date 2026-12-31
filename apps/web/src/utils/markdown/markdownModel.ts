/**
 * Markdown of an agent report, turned into a plain tree (no HTML, no DOM).
 *
 * The body is NOT trusted: it is written by agents out of text from the target
 * (a page's title, a header, an echo). Everything here is pure data in, pure
 * data out; the Preact component that paints the tree builds nodes, and this
 * module never produces markup strings. Raw HTML in the body stays literal text.
 *
 * Design constraints that matter more than fidelity:
 *
 * - **Time proportional to the input.** No regex with nested quantifiers, and
 *   no rescanning the rest of a line for every opening delimiter: a fence of
 *   `[[[[…`, `****…`, `>>>>…` or a million backticks must not hang the tab. A
 *   run of delimiters that finds no closer in one pass is emitted as text and
 *   marked, so the same gap is never scanned twice.
 * - **Bounded nesting.** Blocks nest at most {@link MAX_DEPTH} deep and inline
 *   spans do not recurse at all (an explicit pending-open list), so a hostile
 *   document cannot overflow the stack.
 * - **Never lose text.** Anything the parser does not recognise is emitted as
 *   literal text, never dropped.
 * - **Links are an allow-list.** Only `http:`, `https:` and `mailto:` become a
 *   link; the rest stays as text (see {@link sanitizeLinkTarget}). Images are
 *   never rendered: `![alt](url)` becomes the text `Image: alt` plus the URL.
 * - **No autolinks.** A bare URL in running text stays text.
 * - **Bidi controls** (CVE-2021-42574 class) are rendered visibly as `[U+2066]`
 *   so a hostile title cannot reorder what the reader sees.
 */

/** Deepest nesting a block may reach; deeper input stays text inside a paragraph. */
export const MAX_DEPTH = 8;

/**
 * Most cells a table may have (header included) and still become a table node.
 *
 * Past it the source lines are shown as text: 3000 columns by 3000 rows would be
 * nine million nodes the browser could never paint. 5000 cells is far more than
 * a report table needs and builds in a few milliseconds on the slowest machine.
 */
export const MAX_TABLE_CELLS = 5000;

/** Schemes that may become a clickable link. Everything else stays text. */
export const LINK_SCHEMES: readonly string[] = ["http:", "https:", "mailto:"];

/* ------------------------------------------------------------------------- */
/* Nodes                                                                     */
/* ------------------------------------------------------------------------- */

export interface MarkdownText {
  kind: "text";
  value: string;
}

export interface MarkdownInlineCode {
  kind: "code";
  value: string;
}

export interface MarkdownStrong {
  kind: "strong";
  children: MarkdownInline[];
}

export interface MarkdownEmphasis {
  kind: "emphasis";
  children: MarkdownInline[];
}

export interface MarkdownStrikethrough {
  kind: "strikethrough";
  children: MarkdownInline[];
}

export interface MarkdownLink {
  kind: "link";
  /** Validated `http:`, `https:` or `mailto:` URL, ready for `href`. */
  href: string;
  children: MarkdownInline[];
  /**
   * True when the label does not spell the destination, so the reader also sees
   * where the link goes (`[here](https://evil.test/x)` -> "here (https://evil.test/x)").
   */
  showDestination: boolean;
}

export interface MarkdownLineBreak {
  kind: "break";
}

/** An inline image: never an `<img>`, only its alt text and its URL as text. */
export interface MarkdownImageText {
  kind: "image";
  alt: string;
  /** The destination as written, shown verbatim (it is never fetched). */
  src: string;
}

export type MarkdownInline =
  | MarkdownText
  | MarkdownInlineCode
  | MarkdownStrong
  | MarkdownEmphasis
  | MarkdownStrikethrough
  | MarkdownLink
  | MarkdownLineBreak
  | MarkdownImageText;

export interface MarkdownParagraph {
  kind: "paragraph";
  children: MarkdownInline[];
}

export interface MarkdownHeading {
  kind: "heading";
  /** 2..6: `h1` belongs to the page itself, a document never repeats it. */
  level: 2 | 3 | 4 | 5 | 6;
  children: MarkdownInline[];
}

export interface MarkdownCodeBlock {
  kind: "codeblock";
  /** The language token as written ("" when none); shown as text, never a class. */
  language: string;
  value: string;
}

export interface MarkdownQuote {
  kind: "quote";
  children: MarkdownBlock[];
}

export interface MarkdownList {
  kind: "list";
  ordered: boolean;
  /** First number of an ordered list; ignored when unordered. */
  start: number;
  items: MarkdownListItem[];
}

export interface MarkdownListItem {
  children: MarkdownBlock[];
  /** `null` for a plain bullet; otherwise whether the box is ticked. */
  task: boolean | null;
}

export interface MarkdownTable {
  kind: "table";
  align: Array<"left" | "center" | "right" | null>;
  header: MarkdownInline[][];
  rows: MarkdownInline[][][];
}

export interface MarkdownRule {
  kind: "rule";
}

/**
 * Raw text kept as its own block: an over-budget table arrives this way so its
 * content still reads (preformatted, scrollable) without a node per cell.
 */
export interface MarkdownRawText {
  kind: "text";
  value: string;
}

export type MarkdownBlock =
  | MarkdownParagraph
  | MarkdownHeading
  | MarkdownCodeBlock
  | MarkdownQuote
  | MarkdownList
  | MarkdownTable
  | MarkdownRule
  | MarkdownRawText;

/* ------------------------------------------------------------------------- */
/* Bidi controls                                                             */
/* ------------------------------------------------------------------------- */

/** Control characters that reorder text (bidi isolates/overrides/embeddings, LRM/RLM). */
const BIDI_CONTROLS = new Set([
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e, // LRE RLE PDF LRO RLO
  0x2066, 0x2067, 0x2068, 0x2069, // LRI RLI FSI PDI
  0x200e, 0x200f, 0x061c, // LRM RLM ALM
]);

/**
 * Replace bidi control characters with a visible `[U+XXXX]` marker.
 *
 * Invisible reordering makes `exe\u202Ec` read like `exec` backwards; showing
 * the code point is the only safe rendering of a control the reader cannot see.
 */
export function neutralizeBidi(value: string): string {
  // Fast path: a `for..of` over a multi-megabyte string (an over-budget table
  // arrives as one `text` block) walks one code point at a time and allocates
  // an iterator step per character — around half a second for a 4 MB table.
  // Scanning by index and returning the input untouched when no control is
  // present makes the common case one pass with no allocation.
  let firstHit = -1;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    // All bidi controls are BMP code points, so charCodeAt is enough to find one.
    if (code >= 0x200e && code <= 0x2069) {
      if (BIDI_CONTROLS.has(code)) {
        firstHit = i;
        break;
      }
    } else if (code === 0x061c) {
      firstHit = i;
      break;
    }
  }
  if (firstHit === -1) return value;
  let out = value.slice(0, firstHit);
  for (let i = firstHit; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0x061c) {
      out += "[U+061C]";
      continue;
    }
    if (code >= 0x200e && code <= 0x2069 && BIDI_CONTROLS.has(code)) {
      out += `[U+${code.toString(16).toUpperCase().padStart(4, "0")}]`;
      continue;
    }
    out += value[i];
  }
  return out;
}

/* ------------------------------------------------------------------------- */
/* Link targets                                                              */
/* ------------------------------------------------------------------------- */

/** Characters removed before scheme validation: whitespace, controls, zero-width. */
function stripLinkNoise(raw: string): string {
  let out = "";
  for (const char of raw) {
    const code = char.codePointAt(0) ?? 0;
    // C0/C1 controls and space, DEL, BOM/zero-width joiners.
    if (code <= 0x20 || (code >= 0x7f && code <= 0x9f)) continue;
    if (code === 0xfeff || code === 0x200b || code === 0x200c || code === 0x200d) continue;
    out += char;
  }
  return out;
}

/** Percent-decode once, tolerating malformed input (the raw text stays as is then). */
function tryDecodeOnce(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** Named entities that could hide a scheme separator (`&#106;`, `&colon;`) or
 * appear in a query string (`&amp;`). Decoded once; the href carries the decoded
 * form so `?a=1&b=2` stays a working link. */
const ENTITY_DECODE: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: "\u00a0",
  colon: ":",
  tab: "\t",
  newline: "\n",
  sol: "/",
  period: ".",
};

function decodeEntitiesOnce(value: string): string {
  return value.replace(
    /&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);?/g,
    (whole, body: string) => {
      if (body.startsWith("#x") || body.startsWith("#X")) {
        const code = Number.parseInt(body.slice(2), 16);
        return Number.isFinite(code) && code > 0 && code <= 0x10ffff
          ? String.fromCodePoint(code)
          : whole;
      }
      if (body.startsWith("#")) {
        const code = Number.parseInt(body.slice(1), 10);
        return Number.isFinite(code) && code > 0 && code <= 0x10ffff
          ? String.fromCodePoint(code)
          : whole;
      }
      return ENTITY_DECODE[body.toLowerCase()] ?? whole;
    },
  );
}

/** The scheme text up to and including its `:`, or "" when the value has none. */
function schemeOf(value: string): string {
  let i = 0;
  while (i < value.length) {
    const char = value[i] ?? "";
    if (char === ":") return value.slice(0, i + 1).toLowerCase();
    if (char === "/" || char === "?" || char === "#") return "";
    i += 1;
  }
  return "";
}

/**
 * The `href` a link may carry, or `null` when the destination is refused.
 *
 * Rules, in order:
 * 1. Strip whitespace, controls and zero-width characters (a `java\nscript:` is
 *    `javascript:` to a browser, so it must be judged as such).
 * 2. Refuse protocol-relative (`//host`), relative and fragment-only targets:
 *    a report's links leave the app, they never point into its origin.
 * 3. Decode HTML entities and percent-encoding ONCE and re-check the scheme:
 *    `&#106;avascript:` and `%6Aavascript:` are refused like `javascript:`.
 * 4. Decode the entities of the destination ONCE and validate THAT result: the
 *    href carries what the browser would act on, so `?a=1&amp;b=2` becomes
 *    `?a=1&b=2` (a link with a literal `&amp;` in its query is broken).
 * 5. Parse with `URL` and accept only {@link LINK_SCHEMES}.
 * 6. Refuse a destination that carries a username or a password:
 *    `https://good.test@evil.test/` reads as `good.test` but goes to
 *    `evil.test`, and a report has no reason to need credentials.
 *
 * The URL object is what finally says whether it is a real URL of an allowed
 * scheme, so odd bracket/space cases fail closed as `null`.
 */
export function sanitizeLinkTarget(raw: string): string | null {
  const cleaned = stripLinkNoise(raw);
  if (cleaned === "") return null;
  if (cleaned.startsWith("//")) return null;
  if (cleaned.startsWith("/") || cleaned.startsWith("#") || cleaned.startsWith("?")) return null;
  // A value with no `:` before its first slash is relative, not absolute.
  if (schemeOf(cleaned) === "") return null;

  const entityDecoded = stripLinkNoise(decodeEntitiesOnce(raw));
  const percentDecoded = stripLinkNoise(tryDecodeOnce(cleaned));
  for (const variant of [entityDecoded, percentDecoded]) {
    if (variant === cleaned) continue;
    // Refuse any decoding that changes the scheme prefix or opens a new origin.
    if (schemeOf(variant) !== schemeOf(cleaned)) return null;
    if (variant.startsWith("//") || variant.startsWith("/")) return null;
  }

  // The href carries the entity-decoded destination (decoded exactly once), and
  // the decoded value is the one that gets validated.
  const finalTarget = entityDecoded === "" ? cleaned : entityDecoded;
  let url: URL;
  try {
    url = new URL(finalTarget);
  } catch {
    return null;
  }
  if (!LINK_SCHEMES.includes(url.protocol.toLowerCase())) return null;
  // Credentials in the authority: the visible host is not the host that answers.
  if (url.username !== "" || url.password !== "") return null;
  return url.href;
}

/** Whether a link label already reads as its destination (so it need not be repeated). */
function labelSpellsDestination(label: string, href: string): boolean {
  const flat = label.trim().toLowerCase();
  if (flat === "") return false;
  if (flat === href.toLowerCase()) return true;
  const withoutScheme = href.toLowerCase().replace(/^mailto:/, "");
  if (flat === withoutScheme) return true;
  if (flat === withoutScheme.replace(/\/$/, "")) return true;
  return false;
}

/* ------------------------------------------------------------------------- */
/* Inline parsing                                                            */
/* ------------------------------------------------------------------------- */

function isEscapable(char: string): boolean {
  // Only ASCII punctuation can be escaped; anything else keeps its backslash.
  const code = char.codePointAt(0) ?? 0;
  if (code < 0x21 || code > 0x7e) return false;
  return !/[A-Za-z0-9]/.test(char);
}

/**
 * How one span of a line will be built once its closer is known.
 *
 * The opener is written into the node list as a `text` node holding its own
 * marker. When the matching closer shows up, the marker node, the nodes after
 * it and the closer are replaced by the span's node. If the span never closes,
 * nothing was changed: its marker is still there as literal text.
 */
interface OpenSpan {
  marker: string;
  /** Index in the node list of the node holding the opener's literal marker. */
  markerIndex: number;
}

/** Longest marker kept on the open stack; a longer run is never a delimiter we build. */
const MARKER_BUFFER_CAP = 64;

/**
 * Parse the inline markdown of one line (or one table cell) into nodes.
 *
 * Single forward pass over `input`. Only the delimiter marks the parser builds
 * (`**`, `*`, `__`, `_`, `~~`) go on the stack, and the stack only ever holds
 * one entry per marker kind that is still open (a second opener of the same
 * kind replaces the first: the rough `**a **b**` reads as one span from the
 * earliest opener), so a line of a million `*` stays O(n). Backticks scan
 * forward once per unmatched run: the failed scan marks the range it crossed
 * so the same gap is never scanned twice.
 *
 * Recursion (a link's label is parsed on its own) is bounded twice: a label is
 * never parsed deeper than {@link MAX_DEPTH} inline levels, and a link label
 * is parsed with links switched off (`allowLinks = false`), so a link never
 * contains another link and `[[[[…](x)` chains cannot walk the whole line per
 * `[`. The text of an over-deep or link-inside-link label stays as literal
 * text — nothing is dropped.
 *
 * Markers that never close stay in place as their literal text.
 */
export function parseInline(input: string, depth = 0, allowLinks = true): MarkdownInline[] {
  const nodes: MarkdownInline[] = [];
  const open = new Map<string, OpenSpan>();
  let buffer = "";
  let index = 0;
  const length = input.length;

  // End of the last backtick scan that found no closer: nothing before it can
  // close a run that starts after it, so that stretch is never searched again.
  let deadBacktickEnd = 0;

  // End of the stretch already known to hold no `]` / `)` pair: a `[` inside
  // it cannot start a link, so a line of `[[[[…` is not rescanned per `[`.
  let deadBracketEnd = 0;

  const flush = (): void => {
    if (buffer !== "") {
      nodes.push({ kind: "text", value: neutralizeBidi(buffer) });
      buffer = "";
    }
  };

  while (index < length) {
    const char = input[index] ?? "";

    // Backslash escape of an ASCII punctuation character.
    if (char === "\\" && index + 1 < length && isEscapable(input[index + 1] ?? "")) {
      buffer += input[index + 1];
      index += 2;
      continue;
    }

    // Inline code: a run of backticks closed by a run of the same length.
    if (char === "`") {
      const run = backtickRun(input, index);
      const close = index + run >= deadBacktickEnd ? findBacktickClose(input, index + run, run) : -1;
      if (close !== -1) {
        flush();
        const body = input.slice(index + run, close).replace(/^ /, "").replace(/ $/, "");
        nodes.push({ kind: "code", value: neutralizeBidi(body) });
        index = close + run;
        continue;
      }
      deadBacktickEnd = length;
      buffer += input.slice(index, index + run);
      index += run;
      continue;
    }

    // Image: `![alt](url)` — never rendered, only its alt text and URL as text.
    if (char === "!" && input[index + 1] === "[" && index + 1 >= deadBracketEnd) {
      const scan = scanBracketed(input, index + 1);
      if (scan.parsed !== null) {
        flush();
        nodes.push({
          kind: "image",
          alt: neutralizeBidi(scan.parsed.label),
          src: neutralizeBidi(scan.parsed.target),
        });
        index = scan.parsed.end;
        continue;
      }
      deadBracketEnd = Math.max(deadBracketEnd, scan.deadEnd);
      buffer += "!";
      index += 1;
      continue;
    }

    // Link: `[label](url)`. A label is parsed without links and one level
    // deeper; a link inside a link stays literal text.
    if (char === "[" && allowLinks && depth < MAX_DEPTH) {
      if (index >= deadBracketEnd) {
        const scan = scanBracketed(input, index);
        if (scan.parsed !== null) {
          flush();
          const parsed = scan.parsed;
          const href = sanitizeLinkTarget(parsed.target);
          if (href !== null) {
            const children = parseInline(parsed.label, depth + 1, false);
            const labelText = inlineToText(children);
            nodes.push({
              kind: "link",
              href,
              children,
              showDestination: !labelSpellsDestination(labelText, href),
            });
          } else {
            // Refused destination: the whole thing stays literal text.
            nodes.push({ kind: "text", value: neutralizeBidi(input.slice(index, parsed.end)) });
          }
          index = parsed.end;
          continue;
        }
        // A `[` that found no link pair in this stretch: the whole stretch is
        // dead for later `[`s too, so the next one skips the rescan.
        deadBracketEnd = Math.max(deadBracketEnd, scan.deadEnd);
      }
      buffer += "[";
      index += 1;
      continue;
    }
    if (char === "[" && (allowLinks ? depth >= MAX_DEPTH : true)) {
      // Links off (inside a label) or too deep: the bracket is plain text.
      buffer += "[";
      index += 1;
      continue;
    }

    // Strong / emphasis / strikethrough delimiters.
    if (char === "*" || char === "_" || char === "~") {
      const runLength = delimiterRun(input, index, char);
      const marker = char.repeat(runLength);
      const kind = kindForDelimiter(char, runLength);
      if (marker.length <= MARKER_BUFFER_CAP && kind !== null) {
        const opener = open.get(marker);
        if (opener !== undefined && closerAllowed(input, index, char)) {
          flush();
          open.delete(marker);
          const children = nodes.splice(opener.markerIndex);
          children.shift(); // the opener's own literal marker
          if (kind === "strong") nodes.push({ kind: "strong", children });
          else if (kind === "emphasis") nodes.push({ kind: "emphasis", children });
          else nodes.push({ kind: "strikethrough", children });
          index += runLength;
          continue;
        }
        if (opener === undefined && openerAllowed(input, index, char)) {
          flush();
          nodes.push({ kind: "text", value: marker });
          open.set(marker, { marker, markerIndex: nodes.length - 1 });
          index += runLength;
          continue;
        }
      }
      buffer += marker;
      index += runLength;
      continue;
    }

    // A lone `\n` (a soft wrap inside a paragraph) reads as a space.
    if (char === "\n") {
      buffer += " ";
      index += 1;
      continue;
    }

    // Everything else, including `<` of raw HTML: plain text, angle brackets shown.
    buffer += char;
    index += 1;
  }

  // Spans still open never closed: their marker nodes are already literal text in
  // place, which is exactly what an unmatched delimiter should read as.
  flush();
  return nodes;
}

function backtickRun(input: string, start: number): number {
  let i = start;
  while (i < input.length && input[i] === "`") i += 1;
  return i - start;
}

/** Index of the first run of EXACTLY `count` backticks after `from`, or -1. */
function findBacktickClose(input: string, from: number, count: number): number {
  let i = from;
  // Memo: a failed close for a given (from, count) never needs to rescan; the
  // caller stops at the first one anyway, so the single scan is linear.
  while (i < input.length) {
    if (input[i] === "`") {
      const run = backtickRun(input, i);
      if (run === count) return i;
      i += run;
      continue;
    }
    i += 1;
  }
  return -1;
}

function delimiterRun(input: string, start: number, char: string): number {
  let i = start;
  while (i < input.length && input[i] === char) i += 1;
  return i - start;
}

function kindForDelimiter(
  char: string,
  run: number,
): "strong" | "emphasis" | "strikethrough" | null {
  if (char === "~") return run === 2 ? "strikethrough" : null;
  if (run >= 2) return "strong";
  if (run === 1) return "emphasis";
  return null;
}

/**
 * Whether an opener may start a span: `_` cannot open inside a word
 * (`snake_case_name` stays literal), and no delimiter opens on whitespace
 * (`2 * 3` is arithmetic).
 */
function openerAllowed(input: string, index: number, char: string): boolean {
  const after = input[index + delimiterRun(input, index, char)] ?? " ";
  if (after === " " || after === "\t" || after === "\n" || after === "") return false;
  if (char === "_") {
    const before = input[index - 1] ?? " ";
    if (/[A-Za-z0-9]/.test(before)) return false;
  }
  return true;
}

/** Whether a delimiter at `index` may close a span: not after a space, and `_` not inside a word. */
function closerAllowed(input: string, index: number, char: string): boolean {
  const before = input[index - 1] ?? " ";
  if (before === " " || before === "\t" || before === "\n" || before === "") return false;
  if (char === "_") {
    const after = input[index + delimiterRun(input, index, char)] ?? " ";
    if (/[A-Za-z0-9]/.test(after)) return false;
  }
  return true;
}

/** A `(label)(target)` pair found at a `[`: the slices and where it ends. */
interface Bracketed {
  label: string;
  target: string;
  /** Index just past the closing `)` of the destination. */
  end: number;
}

/**
 * Result of looking for `[label](target)` at one `[`.
 *
 * `deadEnd` is the end of the stretch that can no longer close a link: when no
 * `]` exists to the right, or the `]` found is not followed by `(`, or the `(`
 * never closes, everything up to that point is known to be unusable for a `[`
 * that comes later, so the caller stops rescanning it. Without this, a line of
 * `[[[[…` would be scanned once per `[`.
 */
interface BracketScan {
  parsed: Bracketed | null;
  deadEnd: number;
}

function scanBracketed(input: string, openBracket: number): BracketScan {
  let i = openBracket + 1;
  let depth = 0;
  let closeBracket = -1;
  while (i < input.length) {
    const char = input[i];
    if (char === "\\" && i + 1 < input.length) {
      i += 2;
      continue;
    }
    if (char === "[") depth += 1;
    else if (char === "]") {
      if (depth === 0) {
        closeBracket = i;
        break;
      }
      depth -= 1;
    }
    i += 1;
  }
  // No `]` anywhere to the right: no later `[` can find one either.
  if (closeBracket === -1) return { parsed: null, deadEnd: input.length };
  if (input[closeBracket + 1] !== "(") {
    // A `]` not followed by `(` cannot open a destination; a later `[` inside
    // the label may still pair with a later `]`, so only up to here is dead.
    return { parsed: null, deadEnd: closeBracket };
  }
  const label = input.slice(openBracket + 1, closeBracket);

  // The destination may carry balanced parentheses: `(https://x.test/a_(b))`.
  let j = closeBracket + 2;
  let parens = 0;
  let closeParen = -1;
  while (j < input.length) {
    const char = input[j];
    if (char === "\\" && j + 1 < input.length) {
      j += 2;
      continue;
    }
    if (char === "(") parens += 1;
    else if (char === ")") {
      if (parens === 0) {
        closeParen = j;
        break;
      }
      parens -= 1;
    }
    j += 1;
  }
  if (closeParen === -1) {
    // An unterminated destination: nothing to the right closes one either.
    return { parsed: null, deadEnd: input.length };
  }
  const rawTarget = input.slice(closeBracket + 2, closeParen).trim();
  // A destination may be `<wrapped>`.
  const target =
    rawTarget.length >= 2 && rawTarget.startsWith("<") && rawTarget.endsWith(">")
      ? rawTarget.slice(1, -1)
      : rawTarget;
  return { parsed: { label, target, end: closeParen + 1 }, deadEnd: closeParen + 1 };
}

/** Plain text of a list of inline nodes (for label comparison). */
export function inlineToText(nodes: MarkdownInline[]): string {
  let out = "";
  for (const node of nodes) {
    switch (node.kind) {
      case "text":
      case "code":
        out += node.value;
        break;
      case "strong":
      case "emphasis":
      case "strikethrough":
      case "link":
        out += inlineToText(node.children);
        break;
      case "image":
        out += `Image: ${node.alt}`;
        break;
      case "break":
        out += " ";
        break;
    }
  }
  return out;
}

/* ------------------------------------------------------------------------- */
/* Block parsing                                                             */
/* ------------------------------------------------------------------------- */

type TableAlign = "left" | "center" | "right" | null;

/** One alignment cell (`---`, `:--`, `--:`, `:-:`), or "invalid" when not one. */
function alignOf(cell: string): TableAlign | "invalid" {
  const t = cell.trim();
  if (t.length === 0) return "invalid";
  let i = 0;
  let starts = false;
  let ends = false;
  if (t[i] === ":") {
    starts = true;
    i += 1;
  }
  let dashes = 0;
  while (i < t.length && t[i] === "-") {
    dashes += 1;
    i += 1;
  }
  if (dashes === 0) return "invalid";
  if (t[i] === ":") {
    ends = true;
    i += 1;
  }
  if (i !== t.length) return "invalid";
  if (starts && ends) return "center";
  if (starts) return "left";
  if (ends) return "right";
  return null;
}

/**
 * The alignment row of a table, or null when the line is not one.
 *
 * Stops at `maxCells` (and returns null past it): a 3000-column alignment row
 * of `-|-|-|…` must cost a prefix of the line, not the whole grid, once the
 * table budget is already spent. A table with more columns than the budget
 * could afford is over budget anyway and ends up as text.
 */
function parseAlignRow(line: string, maxCells = Number.POSITIVE_INFINITY): TableAlign[] | null {
  const trimmed = line.trim();
  if (!trimmed.includes("-")) return null;
  const cells = splitTableRow(trimmed, maxCells + 1);
  if (cells.length === 0) return null;
  if (cells.length > maxCells) return null;
  const align: TableAlign[] = [];
  for (const cell of cells) {
    const a = alignOf(cell);
    if (a === "invalid") return null;
    align.push(a);
  }
  return align;
}

/**
 * Split one table row into its cells, stopping once `maxCells` are found.
 *
 * A row of 3000 `|` is 3000 cells to separate, and after the table's cell
 * budget is spent nobody needs the rest: the caller asks for only as many as
 * the budget can still afford and stops there, so an over-budget table costs a
 * prefix of the line instead of the whole grid. `maxCells` is the hard cap
 * (default: no cap, for callers that want the row as written).
 */
function splitTableRow(line: string, maxCells = Number.POSITIVE_INFINITY): string[] {
  let body = line.trim();
  if (body.startsWith("|")) body = body.slice(1);
  if (body.endsWith("|")) body = body.slice(0, -1);
  const cells: string[] = [];
  let current = "";
  for (let i = 0; i < body.length; i += 1) {
    const char = body[i] ?? "";
    if (char === "\\" && i + 1 < body.length && body[i + 1] === "|") {
      current += "|";
      i += 1;
      continue;
    }
    if (char === "|") {
      cells.push(current.trim());
      current = "";
      if (cells.length >= maxCells) return cells;
      continue;
    }
    current += char;
  }
  cells.push(current.trim());
  return cells;
}

/**
 * How many cells this row has, without building the cell strings.
 *
 * Counts unescaped `|` plus the pieces around them, the same number
 * `splitTableRow(...).length` would give; it exists so a table's size can be
 * judged in one linear pass that allocates nothing.
 */
function countTableCells(line: string): number {
  const trimmed = line.trim();
  let body = trimmed;
  if (body.startsWith("|")) body = body.slice(1);
  if (body.endsWith("|")) body = body.slice(0, -1);
  let count = 1; // the piece before the first `|`, even when empty
  for (let i = 0; i < body.length; i += 1) {
    if (body[i] === "\\" && i + 1 < body.length && body[i + 1] === "|") {
      i += 1;
      continue;
    }
    if (body[i] === "|") count += 1;
  }
  return count;
}

/** ATX heading: `## Title`, up to six `#`, trailing `#`s optional. */
function parseHeading(line: string): { level: 2 | 3 | 4 | 5 | 6; text: string } | null {
  const match = /^\s{0,3}(#{1,6})(?:[ \t]+(.*))?$/.exec(line);
  if (!match) return null;
  const hashes = match[1] ?? "";
  // `#Title` with no space is not a heading (CommonMark).
  if (match[2] === undefined && hashes.length > 1) return null;
  const raw = (match[2] ?? "").replace(/[ \t]+#+[ \t]*$/, "").trim();
  // `h1` belongs to the page: the document's own first level renders one below it.
  const level = Math.min(6, Math.max(2, hashes.length + 1)) as 2 | 3 | 4 | 5 | 6;
  return { level, text: raw };
}

/** A thematic break made of one character (`---`, `***`, `___`). */
function isRule(line: string): boolean {
  const t = line.trim();
  if (t.length < 3) return false;
  const char = t[0];
  if (char !== "-" && char !== "*" && char !== "_") return false;
  let count = 0;
  for (const c of t) {
    if (c === char) count += 1;
    else if (c !== " " && c !== "\t") return false;
  }
  return count >= 3;
}

interface Fence {
  char: string;
  length: number;
  language: string;
}

function openFence(line: string): Fence | null {
  const match = /^\s{0,3}(`{3,}|~{3,})(.*)$/.exec(line);
  if (!match) return null;
  const fence = match[1] ?? "";
  const rawInfo = (match[2] ?? "").trim();
  // The language is shown as text: its first word, without backticks.
  const language = (rawInfo.split(/\s+/)[0] ?? "").replace(/`/g, "");
  return { char: fence[0] ?? "`", length: fence.length, language };
}

function isClosingFence(line: string, fence: Fence): boolean {
  const t = line.trim();
  if (t.length < fence.length) return false;
  for (const c of t) {
    if (c !== fence.char) return false;
  }
  return true;
}

interface ListMarker {
  ordered: boolean;
  /** Number of an ordered item, 1 for unordered. */
  start: number;
  /** Raw indentation in spaces (tabs count as two). */
  indent: number;
  /** Text after the marker. */
  text: string;
}

function parseListMarker(line: string): ListMarker | null {
  const match = /^([ \t]*)(?:([-+*])|(\d{1,9})[.)])([ \t]+)(.*)$/.exec(line);
  if (!match) return null;
  let indent = 0;
  for (const c of match[1] ?? "") indent += c === "\t" ? 2 : 1;
  const ordered = match[3] !== undefined;
  const start = ordered ? Number.parseInt(match[3] ?? "1", 10) : 1;
  return { ordered, start, indent, text: match[5] ?? "" };
}

function parseTaskMarker(text: string): { task: boolean; rest: string } | null {
  const match = /^\[([ xX])\]([ \t]+(.*))?$/.exec(text);
  if (!match) return null;
  return { task: (match[1] ?? "").toLowerCase() === "x", rest: match[3] ?? "" };
}

/** Whether a line starts a block that ends the paragraph or list item before it. */
function startsBlock(line: string): boolean {
  return (
    openFence(line) !== null ||
    parseHeading(line) !== null ||
    isRule(line) ||
    /^\s{0,3}>/.test(line) ||
    parseListMarker(line) !== null
  );
}

/**
 * Block-level scan of the whole document.
 *
 * Every recursive call goes through a container (a quote's inner lines, a list
 * item's lines) and is capped at {@link MAX_DEPTH}; past the cap the text joins
 * a paragraph instead of recursing, so `>>>>>>>>>…` cannot go deep.
 */
export function parseMarkdown(source: string): MarkdownBlock[] {
  const text = source.replace(/\r\n?/g, "\n");
  return parseBlocks(text.split("\n"), 0);
}

/**
 * The top-level blocks plus the line each one starts on.
 *
 * The start lines (0-based, in the CRLF-normalised source) are what a caller
 * needs to cut a document at a block boundary: the rest of a long report is
 * the source from the first line a block starts on, never a reconstruction of
 * the tree, so the split can only agree with the parser. `parseMarkdown` is
 * this function without the lines.
 */
export function parseMarkdownWithLines(source: string): {
  blocks: MarkdownBlock[];
  starts: number[];
  lines: string[];
} {
  const text = source.replace(/\r\n?/g, "\n");
  const lines = text.split("\n");
  const starts: number[] = [];
  const blocks = parseBlocks(lines, 0, starts);
  return { blocks, starts, lines };
}

/** One parsed block and the line it started on (only collected at level 0). */
interface ParsedBlock {
  block: MarkdownBlock;
  start: number;
}

function parseBlocks(lines: string[], depth: number, starts?: number[]): MarkdownBlock[] {
  const blocks: ParsedBlock[] = [];
  let i = 0;
  const length = lines.length;

  while (i < length) {
    const line = lines[i] ?? "";

    if (line.trim() === "") {
      i += 1;
      continue;
    }

    const start = i;

    // Fenced code block.
    const fence = openFence(line);
    if (fence !== null) {
      const body: string[] = [];
      i += 1;
      while (i < length && !isClosingFence(lines[i] ?? "", fence)) {
        body.push(lines[i] ?? "");
        i += 1;
      }
      if (i < length) i += 1; // closing fence
      blocks.push({
        block: {
          kind: "codeblock",
          language: neutralizeBidi(fence.language),
          value: neutralizeBidi(body.join("\n")),
        },
        start,
      });
      continue;
    }

    // Heading.
    const heading = parseHeading(line);
    if (heading !== null) {
      blocks.push({
        block: { kind: "heading", level: heading.level, children: parseInline(heading.text) },
        start,
      });
      i += 1;
      continue;
    }

    // Rule (before lists: `***` is a rule, not a bullet and emphasis).
    if (isRule(line)) {
      blocks.push({ block: { kind: "rule" }, start });
      i += 1;
      continue;
    }

    // Blockquote: consecutive `>` lines with the marker trimmed.
    if (/^\s{0,3}>/.test(line)) {
      const inner: string[] = [];
      while (i < length && /^\s{0,3}>/.test(lines[i] ?? "")) {
        inner.push((lines[i] ?? "").replace(/^\s{0,3}>\s?/, ""));
        i += 1;
      }
      if (depth >= MAX_DEPTH) {
        blocks.push({ block: { kind: "paragraph", children: parseInline(inner.join(" ")) }, start });
      } else {
        blocks.push({ block: { kind: "quote", children: parseBlocks(inner, depth + 1) }, start });
      }
      continue;
    }

    // Table: a header row, an alignment row, then body rows until a blank line.
    // A table with more cells than MAX_TABLE_CELLS is shown as its raw text
    // instead: building a node per cell of a 3000x3000 table is a million
    // nodes the browser would never paint.
    if (i + 1 < length && line.includes("|")) {
      // The table's size is judged BEFORE any row is split into cells: a
      // 3000-column line must not be separated just to learn it is over budget.
      // Columns past the cell budget can never become a table, so the
      // alignment row is read only up to that budget: a 3000-column `-|-|…`
      // row must not be separated cell by cell just to be refused.
      const align = parseAlignRow(lines[i + 1] ?? "", MAX_TABLE_CELLS);
      // A table wider than the budget is over budget even before its rows are
      // checked: `parseAlignRow` returned null for it, so the rule ("past the
      // budget the source stays as text") is re-checked here by counting the
      // alignment row, without separating its cells.
      const oversizedAlignment =
        align === null &&
        lines[i + 1] !== undefined &&
        (lines[i + 1] ?? "").includes("-") &&
        countTableCells(lines[i + 1] ?? "") > MAX_TABLE_CELLS;
      if (align !== null || oversizedAlignment) {
        const columns = align !== null ? align.length : 0;
        const tableStart = i;
        const bodyStart = i + 2;
        // The header must be exactly as wide as the alignment row, counted in
        // one pass that allocates nothing.
        if (align !== null && countTableCells(line) === columns) {
          // `MAX_TABLE_CELLS - columns` is what the body may still spend; a
          // row whose own cell count would cross it stops the table at once.
          const budgetCells = Math.max(0, MAX_TABLE_CELLS - columns);
          let cellsLeft = budgetCells;
          let overBudget = false;
          let bodyEnd = bodyStart;
          while (bodyEnd < length) {
            const current = lines[bodyEnd] ?? "";
            if (current.trim() === "" || !current.includes("|")) break;
            const rowCells = countTableCells(current);
            if (rowCells > cellsLeft) {
              overBudget = true;
              break;
            }
            cellsLeft -= rowCells;
            bodyEnd += 1;
          }
          const headerCells = splitTableRow(line, columns);
          if (overBudget || headerCells.length !== columns) {
            // Over budget: keep the table's source lines as text, nothing lost.
            // The rest of the body is consumed here so its rows do not turn
            // into stray paragraphs.
            while (bodyEnd < length) {
              const current = lines[bodyEnd] ?? "";
              if (current.trim() === "" || !current.includes("|")) break;
              bodyEnd += 1;
            }
            blocks.push({
              block: {
                kind: "text",
                value: neutralizeBidi(lines.slice(tableStart, bodyEnd).join("\n")),
              },
              start,
            });
            i = bodyEnd;
            continue;
          }
          const header = headerCells.map((cell) => parseInline(cell));
          const rows: MarkdownInline[][][] = [];
          i = bodyStart;
          while (i < bodyEnd) {
            const cells = splitTableRow(lines[i] ?? "", columns);
            // Pad or cut to the header width so the table stays rectangular.
            const normalized: string[] = [];
            for (let c = 0; c < columns; c += 1) normalized.push(cells[c] ?? "");
            rows.push(normalized.map((cell) => parseInline(cell)));
            i += 1;
          }
          blocks.push({ block: { kind: "table", align, header, rows }, start });
          continue;
        }
        if (oversizedAlignment) {
          // An alignment row wider than the whole budget: the whole table is
          // text, its rows consumed so they do not become stray paragraphs.
          let bodyEnd = bodyStart;
          while (bodyEnd < length) {
            const current = lines[bodyEnd] ?? "";
            if (current.trim() === "" || !current.includes("|")) break;
            bodyEnd += 1;
          }
          blocks.push({
            block: {
              kind: "text",
              value: neutralizeBidi(lines.slice(tableStart, bodyEnd).join("\n")),
            },
            start,
          });
          i = bodyEnd;
          continue;
        }
      }
    }

    // List.
    if (parseListMarker(line) !== null) {
      const { block, next } = parseList(lines, i, depth);
      blocks.push({ block, start });
      i = next;
      continue;
    }

    // Paragraph: lines until a blank line or the start of another block.
    const paragraph: string[] = [];
    while (i < length) {
      const current = lines[i] ?? "";
      if (current.trim() === "") break;
      if (paragraph.length > 0 && startsBlock(current)) break;
      paragraph.push(current.trim());
      i += 1;
    }
    blocks.push({
      block: { kind: "paragraph", children: parseInline(paragraph.join("\n")) },
      start,
    });
  }

  // Only the top-level call keeps the lines; a nested call (a quote's inner
  // blocks, a list item's body) is not a cut point of the document.
  if (starts !== undefined) {
    for (const parsed of blocks) starts.push(parsed.start);
  }
  return blocks.map((parsed) => parsed.block);
}

/**
 * One list starting at `start`: items at the same indentation and kind, with
 * indented continuation lines and nested markers kept inside their item. Item
 * bodies are parsed as blocks (so a nested list, a quote or a code fence works);
 * depth is bounded by {@link MAX_DEPTH}.
 */
function parseList(
  lines: string[],
  start: number,
  depth: number,
): { block: MarkdownList; next: number } {
  const first = parseListMarker(lines[start] ?? "");
  const ordered = first?.ordered ?? false;
  const startNumber = first?.start ?? 1;
  const baseIndent = first?.indent ?? 0;
  const items: MarkdownListItem[] = [];
  let i = start;
  const length = lines.length;

  while (i < length) {
    const marker = parseListMarker(lines[i] ?? "");
    if (marker === null) break;
    if (marker.indent < baseIndent) break;
    if (marker.indent > baseIndent + 1) break;
    if (marker.ordered !== ordered) break;

    const task = parseTaskMarker(marker.text);
    const itemText = task !== null ? task.rest : marker.text;
    const itemLines: string[] = [itemText];
    i += 1;

    while (i < length) {
      const nextLine = lines[i] ?? "";
      if (nextLine.trim() === "") {
        // A blank line ends the list unless the line after it is indented.
        const probe = lines[i + 1];
        if (probe !== undefined && /^[ \t]{2,}/.test(probe)) {
          itemLines.push("");
          i += 1;
          continue;
        }
        break;
      }
      const nextMarker = parseListMarker(nextLine);
      if (nextMarker !== null && nextMarker.indent <= baseIndent + 1) break;
      if (/^[ \t]{2,}/.test(nextLine)) {
        itemLines.push(nextLine.replace(/^[ \t]{2,}/, ""));
        i += 1;
        continue;
      }
      if (startsBlock(nextLine)) break;
      // A non-indented line right after the item is a lazy paragraph continuation.
      itemLines.push(nextLine);
      i += 1;
    }

    const children: MarkdownBlock[] =
      depth >= MAX_DEPTH
        ? [{ kind: "paragraph", children: parseInline(itemLines.join(" ")) }]
        : parseBlocks(itemLines, depth + 1);
    items.push({ children, task: task === null ? null : task.task });
  }

  return { block: { kind: "list", ordered, start: startNumber, items }, next: i };
}

/**
 * Flatten a parsed document back to plain text (for tests that assert content
 * is never lost). Unrecognised input survives as text through `text` and `code`
 * nodes.
 */
export function markdownToPlainText(blocks: MarkdownBlock[]): string {
  const out: string[] = [];
  const walkInline = (nodes: MarkdownInline[], sink: string[]): void => {
    for (const node of nodes) {
      switch (node.kind) {
        case "text":
        case "code":
          sink.push(node.value);
          break;
        case "strong":
        case "emphasis":
        case "strikethrough":
        case "link":
          walkInline(node.children, sink);
          break;
        case "image":
          sink.push(`Image: ${node.alt}`);
          break;
        case "break":
          sink.push("\n");
          break;
      }
    }
  };
  const walkBlock = (block: MarkdownBlock): void => {
    switch (block.kind) {
      case "paragraph":
      case "heading":
        walkInline(block.children, out);
        out.push("\n");
        break;
      case "codeblock":
        out.push(block.value + "\n");
        break;
      case "quote":
        for (const child of block.children) walkBlock(child);
        break;
      case "list":
        for (const item of block.items) {
          for (const child of item.children) walkBlock(child);
        }
        break;
      case "table":
        for (const cell of block.header) walkInline(cell, out);
        out.push("\n");
        for (const row of block.rows) {
          for (const cell of row) {
            walkInline(cell, out);
            out.push("\t");
          }
          out.push("\n");
        }
        break;
      case "rule":
        out.push("---\n");
        break;
      case "text":
        out.push(block.value + "\n");
        break;
    }
  };
  for (const block of blocks) walkBlock(block);
  return out.join("").replace(/\n{3,}/g, "\n\n").trim();
}
