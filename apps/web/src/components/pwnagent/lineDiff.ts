/**
 * A small, pure line diff for the role dialog's "Review changes" view.
 *
 * It compares the saved text with the text in the editor and returns the rows
 * to paint: unchanged lines (with 3 lines of context around every change), the
 * removed lines, and the added lines. The rows carry their own numbers so the
 * view can print them; the view never parses anything back.
 *
 * Cost is capped on purpose. A prompt can be thousands of lines and an edit
 * can touch a single one: the common prefix and suffix are peeled off first,
 * so the quadratic part only ever sees the lines that really differ. When even
 * that middle is large (or replacing it line by line would cost more than
 * `MAX_EDIT_DISTANCE`), the middle is shown as one removed block followed by
 * one added block — no per-line pairing is attempted, nothing is guessed, and
 * the view is told with `collapsed`.
 *
 * Nothing here touches a DOM or builds HTML: the text of a prompt is data and
 * is painted as text.
 */

/** Lines of unchanged text kept around each changed block. */
export const CONTEXT_LINES = 3;

/**
 * How many inserted/removed lines the per-line pairing may spend. Above it the
 * changed middle is reported as one removed + one added block.
 */
export const MAX_EDIT_DISTANCE = 2000;

export type DiffRowKind = "context" | "del" | "add" | "skip";

export interface DiffRow {
  kind: DiffRowKind;
  /** The line's text. Empty on a `skip` row. */
  text: string;
  /** 1-based line number in the saved text (absent on `add` and `skip`). */
  oldLine?: number;
  /** 1-based line number in the edited text (absent on `del` and `skip`). */
  newLine?: number;
}

export interface LineDiff {
  rows: DiffRow[];
  /** Lines only in the saved text. */
  removed: number;
  /** Lines only in the edited text. */
  added: number;
  /** Unchanged lines between the two (all of them, not only the shown ones). */
  unchanged: number;
  /** The changed middle was too big to pair line by line. */
  collapsed: boolean;
  /** Lines left out of `rows` (oldest + newest context and any skip). */
  trimmed: boolean;
}

/** Split on `\n`, `\r\n` or `\r`; a trailing break does not make an extra line. */
function splitLines(text: string): string[] {
  const normalized = text.replace(/\r\n?/g, "\n");
  if (normalized === "") return [];
  const lines = normalized.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

type MiddleOp =
  | { kind: "context"; oldIndex: number; newIndex: number }
  | { kind: "del"; oldIndex: number }
  | { kind: "add"; newIndex: number };

/**
 * One removed block then one added block for the whole changed middle. Both
 * blocks are complete: nothing inside them is claimed to pair with anything.
 */
function blockOps(oldCount: number, newCount: number): MiddleOp[] {
  const ops: MiddleOp[] = [];
  for (let i = 0; i < oldCount; i += 1) ops.push({ kind: "del", oldIndex: i });
  for (let j = 0; j < newCount; j += 1) ops.push({ kind: "add", newIndex: j });
  return ops;
}

/**
 * The classic LCS walk over the changed middle, only when it can be afforded.
 * Returns `null` when the cost is above the cap, so the caller can fall back to
 * a block diff.
 */
function pairMiddle(
  a: string[],
  b: string[],
  maxCost: number,
): MiddleOp[] | null {
  const n = a.length;
  const m = b.length;
  if (n === 0 || m === 0) return blockOps(n, m);
  if (n * m > maxCost) return null;
  // dp[i][j] = length of the LCS of a[i..] and b[j..]
  const dp: Uint32Array[] = [];
  for (let i = 0; i <= n; i += 1) dp.push(new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      dp[i]![j] =
        a[i] === b[j]
          ? dp[i + 1]![j + 1]! + 1
          : Math.max(dp[i + 1]![j]!, dp[i]![j + 1]!);
    }
  }
  const ops: MiddleOp[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      ops.push({ kind: "context", oldIndex: i, newIndex: j });
      i += 1;
      j += 1;
      continue;
    }
    // Prefer the removal when both sides move the LCS by the same amount:
    // the block then reads as "these lines went, these came" in that order.
    if (dp[i + 1]![j]! >= dp[i]![j + 1]!) {
      ops.push({ kind: "del", oldIndex: i });
      i += 1;
    } else {
      ops.push({ kind: "add", newIndex: j });
      j += 1;
    }
  }
  while (i < n) {
    ops.push({ kind: "del", oldIndex: i });
    i += 1;
  }
  while (j < m) {
    ops.push({ kind: "add", newIndex: j });
    j += 1;
  }
  return ops;
}

/** The gap marker that stands for the lines left out of the view. */
function skipRow(count: number): DiffRow {
  return { kind: "skip", text: `... ${count} unchanged line${count === 1 ? "" : "s"}` };
}

/**
 * Compare two texts line by line.
 *
 * `before` is the saved text (`-`), `after` the edited one (`+`). Identical
 * texts give `rows: []`, `removed: 0`, `added: 0`, `unchanged: <line count>`.
 */
export function lineDiff(
  before: string,
  after: string,
  options: { context?: number; maxCost?: number } = {},
): LineDiff {
  const context = Math.max(0, options.context ?? CONTEXT_LINES);
  const maxCost = options.maxCost ?? MAX_EDIT_DISTANCE;
  const oldLines = splitLines(before);
  const newLines = splitLines(after);

  // Peel the common head and tail: an edit in the middle of a long prompt
  // leaves a tiny middle behind, whatever the size of the prompt.
  let head = 0;
  const minLength = Math.min(oldLines.length, newLines.length);
  while (head < minLength && oldLines[head] === newLines[head]) head += 1;
  let tail = 0;
  while (
    tail < minLength - head &&
    oldLines[oldLines.length - 1 - tail] === newLines[newLines.length - 1 - tail]
  ) {
    tail += 1;
  }

  const oldMiddle = oldLines.slice(head, oldLines.length - tail);
  const newMiddle = newLines.slice(head, newLines.length - tail);

  const paired = pairMiddle(oldMiddle, newMiddle, maxCost);
  const collapsed = paired === null;
  const middleOps = paired ?? blockOps(oldMiddle.length, newMiddle.length);

  // Every line, in order, with its two numbers.
  const all: DiffRow[] = [];
  for (let i = 0; i < head; i += 1) {
    all.push({ kind: "context", text: oldLines[i]!, oldLine: i + 1, newLine: i + 1 });
  }
  for (const op of middleOps) {
    if (op.kind === "context") {
      const oldIndex = head + op.oldIndex;
      const newIndex = head + op.newIndex;
      all.push({
        kind: "context",
        text: oldLines[oldIndex]!,
        oldLine: oldIndex + 1,
        newLine: newIndex + 1,
      });
    } else if (op.kind === "del") {
      const oldIndex = head + op.oldIndex;
      all.push({ kind: "del", text: oldLines[oldIndex]!, oldLine: oldIndex + 1 });
    } else {
      const newIndex = head + op.newIndex;
      all.push({ kind: "add", text: newLines[newIndex]!, newLine: newIndex + 1 });
    }
  }
  for (let t = 0; t < tail; t += 1) {
    const oldIndex = oldLines.length - tail + t;
    const newIndex = newLines.length - tail + t;
    all.push({
      kind: "context",
      text: oldLines[oldIndex]!,
      oldLine: oldIndex + 1,
      newLine: newIndex + 1,
    });
  }

  let removed = 0; // count
  let added = 0;
  let unchanged = 0;
  for (const row of all) {
    if (row.kind === "del") removed += 1;
    else if (row.kind === "add") added += 1;
    else unchanged += 1;
  }

  // No change at all: there is nothing to review, so there are no rows.
  if (removed === 0 && added === 0) {
    return { rows: [], removed, added, unchanged, collapsed, trimmed: false };
  }

  // Keep the context window around every change and stand in for the rest.
  const keep = new Array<boolean>(all.length).fill(false);
  for (let i = 0; i < all.length; i += 1) {
    if (all[i]!.kind === "context") continue;
    const from = Math.max(0, i - context);
    const to = Math.min(all.length - 1, i + context);
    for (let k = from; k <= to; k += 1) keep[k] = true;
  }

  const rows: DiffRow[] = [];
  let trimmed = false;
  let skipped = 0;
  const flushSkip = (): void => {
    if (skipped === 0) return;
    rows.push(skipRow(skipped));
    skipped = 0;
  };
  for (let i = 0; i < all.length; i += 1) {
    if (keep[i]) {
      flushSkip();
      rows.push(all[i]!);
    } else {
      trimmed = true;
      skipped += 1;
    }
  }
  flushSkip();

  return { rows, removed, added, unchanged, collapsed, trimmed };
}
