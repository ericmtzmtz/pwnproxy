/**
 * In-body search for the flow detail: find a literal substring, count the
 * matches and move between them.
 *
 * The body is hostile captured content, so matches are never built as HTML.
 * The renderer gets a window of plain text plus the character ranges inside
 * that window to wrap in <mark> nodes (text children) — never a list of one
 * segment per match: searching the letter "a" in a 2 MB body would create
 * hundreds of thousands of nodes. The count is always over the whole body;
 * the visible window is moved to wherever the active match sits.
 *
 * Nothing here touches the DOM.
 */

/** Number of occurrences of `term` in `body`, case-insensitive, non-overlapping.
 *  A plain indexOf walk over the lower-cased body: for a 2 MB body and a
 *  one-letter term this is a tight loop with no regex overhead. */
export function countMatches(body: string, term: string): number {
  if (term === "") return 0;
  const haystack = body.toLowerCase();
  const needle = term.toLowerCase();
  // toLowerCase can change length for some non-ASCII characters; fall back
  // to the regex path in that case so offsets stay aligned with the body.
  if (haystack.length !== body.length) {
    const pattern = new RegExp(escapeRegExp(term), "gi");
    let count = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(body)) !== null) {
      if (match[0].length === 0) {
        pattern.lastIndex += 1;
        continue;
      }
      count += 1;
    }
    return count;
  }
  let count = 0;
  let from = 0;
  for (;;) {
    const at = haystack.indexOf(needle, from);
    if (at < 0) return count;
    count += 1;
    from = at + needle.length;
  }
}

/** Start offset of the occurrence with this 0-based index over the whole
 *  body, or -1 when the term is empty or the index is past the last match.
 *
 *  `fromIndex`/`fromOffset` let a caller stepping through matches resume the
 *  scan where the previous occurrence ended instead of re-reading the body
 *  from the top (a step in a 2 MB body would otherwise rescan it whole). */
export function matchOffset(
  body: string,
  term: string,
  index: number,
  fromIndex = 0,
  fromOffset = 0,
): number {
  if (term === "" || index < 0 || index < fromIndex) return -1;
  const pattern = new RegExp(escapeRegExp(term), "gi");
  pattern.lastIndex = fromOffset;
  let seen = fromIndex;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(body)) !== null) {
    if (match[0].length === 0) {
      pattern.lastIndex += 1;
      continue;
    }
    if (seen === index) return match.index;
    seen += 1;
    if (seen > index) break;
  }
  return -1;
}

/**
 * Characters shown around the active match when a search is active. The
 * window is far larger than a screen so the reader can look around; it is
 * what keeps the number of <mark> nodes bounded no matter the body size.
 */
export const SEARCH_WINDOW_CHARS = 20_000;
/** Hard cap on the <mark> nodes the window may contain. */
export const MAX_MARKS = 500;

/** One occurrence inside the visible window, as character offsets into `text`. */
export interface MarkRange {
  start: number;
  end: number;
}

/** The body text to render and the marks inside it. */
export interface BodyWindow {
  text: string;
  /** Character offset (into `text`) where the window starts in the body. */
  start: number;
  /** Marks inside `text`, ordered, never overlapping, at most MAX_MARKS. */
  marks: MarkRange[];
  /** The mark of the active occurrence, as an index into `marks`, or -1 when
   *  the active occurrence is not inside the window (never for a real
   *  active match — the window is centred on it). */
  activeMark: number;
  /** True when text was dropped before or after the window. */
  clipped: boolean;
}

/** A mark range inside the visible text. */
function collectMarks(text: string, term: string): MarkRange[] {
  const out: MarkRange[] = [];
  if (term === "") return out;
  const pattern = new RegExp(escapeRegExp(term), "gi");
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text)) !== null) {
    if (match[0].length === 0) {
      pattern.lastIndex += 1;
      continue;
    }
    out.push({ start: match.index, end: match.index + match[0].length });
    if (out.length >= MAX_MARKS) break;
  }
  return out;
}

/** Index of the mark covering `position` in the visible text, or -1. */
function findMark(marks: MarkRange[], position: number): number {
  return marks.findIndex((m) => m.start <= position && position < m.end);
}

/** Align a window start to the nearest newline when there is one close by,
 *  and make sure it never lands inside a match of the term. A newline
 *  alignment that would land in a match is dropped for the raw position
 *  stepped out of the match instead. */
function alignStart(body: string, term: string, start: number): number {
  if (start <= 0) return 0;
  const newline = body.indexOf("\n", start);
  const aligned = newline > 0 && newline - start < 400 ? newline + 1 : start;
  const stepped = stepOutOfMatch(body, term, aligned);
  if (stepped === aligned) return aligned;
  return stepOutOfMatch(body, term, start);
}

/** Move `pos` back to a boundary before `pos`'s own match when `pos` lands in
 *  the middle of an occurrence of `term`. The check scans only the few
 *  characters that could hold the start of such an occurrence. */
function stepOutOfMatch(body: string, term: string, pos: number): number {
  if (term === "") return pos;
  const from = Math.max(0, pos - term.length + 1);
  const slice = body.slice(from, pos + term.length);
  const re = new RegExp(escapeRegExp(term), "gi");
  let m: RegExpExecArray | null;
  while ((m = re.exec(slice)) !== null) {
    const absoluteStart = from + m.index;
    const absoluteEnd = absoluteStart + m[0].length;
    if (absoluteStart >= pos) break;
    if (absoluteEnd > pos) return absoluteStart;
  }
  return pos;
}

/**
 * The text the detail shows for a body:
 *
 * - No search: the first `previewChars` characters (or everything when
 *   expanded). `clipped` and `hidden` say what was left out.
 * - Search: a window of at most `windowChars` characters centred around the
 *   active occurrence — `active` is clamped into the count — so moving to
 *   the next match always moves the view to it, wherever it sits in the
 *   body. At most MAX_MARKS marks are returned; `marks` always contains the
 *   active occurrence first among those it can hold.
 *
 * `knownCount` lets a caller that already counted the body (a memo on
 * body+term) avoid a full rescan on every step through the matches: stepping
 * only needs the window around the active occurrence. `anchor` does the same
 * for the match position: `{ index, offset }` of the occurrence before the
 * one wanted lets the scan resume there instead of from the top of the body.
 */
export function bodyView(
  body: string,
  term: string,
  active: number,
  previewChars = 200_000,
  windowChars = SEARCH_WINDOW_CHARS,
  knownCount?: number,
  anchor?: { index: number; offset: number },
): BodyWindow & { count: number; hidden: number } {
  if (term === "") {
    const text = body.length <= previewChars ? body : body.slice(0, previewChars);
    return {
      text,
      start: 0,
      marks: [],
      activeMark: -1,
      clipped: text.length < body.length,
      count: 0,
      hidden: body.length - text.length,
    };
  }
  const count = knownCount ?? countMatches(body, term);
  if (count === 0) {
    const text = body.length <= previewChars ? body : body.slice(0, previewChars);
    return {
      text,
      start: 0,
      marks: [],
      activeMark: -1,
      clipped: text.length < body.length,
      count,
      hidden: body.length - text.length,
    };
  }
  const clamped = Math.min(Math.max(0, Math.floor(active)), count - 1);
  const offset =
    anchor && clamped === anchor.index + 1
      ? matchOffset(body, term, clamped, anchor.index, anchor.offset)
      : matchOffset(body, term, clamped);
  const half = Math.floor(windowChars / 2);
  // Centre on the active occurrence, then step the left edge out of any
  // match it lands in. Then check the mark budget: if the marks collected
  // from the left edge hit MAX_MARKS before reaching the active occurrence
  // (a term so common that the budget fills on the way to it), the active
  // match would not be highlighted at all — the old bug highlighted the
  // first one instead. Start the window at the occurrence so it is the
  // first mark. The budget is spent by scanning the text once: the marks
  // before the occurrence only exist to fill it.
  let start = alignStart(body, term, Math.max(0, offset - half));
  if (start > offset) start = offset;
  let end = Math.min(body.length, start + windowChars);
  let text = body.slice(start, end);
  let marks = collectMarks(text, term);
  let activeMark = findMark(marks, offset - start);
  if (activeMark < 0) {
    start = offset;
    end = Math.min(body.length, start + windowChars);
    text = body.slice(start, end);
    marks = collectMarks(text, term);
    activeMark = findMark(marks, offset - start);
  }
  return {
    text,
    start,
    marks,
    activeMark,
    clipped: start > 0 || end < body.length,
    count,
    hidden: body.length - text.length,
  };
}

/** Move the active occurrence: wraps around at both ends. */
export function stepMatch(active: number, count: number, direction: 1 | -1): number {
  if (count <= 0) return 0;
  const next = active + direction;
  if (next < 0) return count - 1;
  if (next >= count) return 0;
  return next;
}

/** "3 / 12 matches", "No matches" or "" (nothing searched) for the UI. */
export function matchLabel(count: number, active: number): string {
  if (count === 0) return "No matches";
  return `${active + 1} / ${count} ${count === 1 ? "match" : "matches"}`;
}

/** How many characters of a body are shown before the page keeps the rest
 *  behind a "Show all" button. */
export const BODY_PREVIEW_CHARS = 200_000;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
