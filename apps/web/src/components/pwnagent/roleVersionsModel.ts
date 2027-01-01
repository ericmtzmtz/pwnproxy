/**
 * Pure logic of the role "Version history" section: list ordering and paging,
 * reading a `GET /agents/{key}/versions/diff` answer, the wording of every
 * change, the DIRECTION of a restore (the diff goes from `from` to `current`;
 * a restore goes from the role as stored now back to `from`), the «more
 * permission» warning, the restore confirmation, the outcome notice, and the
 * reading of `409`/`403`/`404`/`422` answers.
 *
 * Contract: `openspec/changes/pwnagent-framework-gaps/contracts/role-versions-api.md`
 * (v2). Nothing here talks to the network; the answers arrive as arguments.
 */

import type {
  AgentRestoreResponse,
  AgentVersionDiff,
  AgentVersionFieldDiff,
  AgentVersionItem,
  AgentVersionSkillDiff,
  AgentVersionToolDiff,
} from "../../api/agents/types.ts";
import type { LlmSettings } from "../../api/ai/types.ts";
import { LlmRequestError } from "../../api/ai/errorDetail.ts";
import { formatTimestamp } from "../../utils/formatTimestamp.ts";

/** How many versions the list shows before «Show all». */
export const VERSION_PAGE_SIZE = 10;

/**
 * The mode rank used for the «gives MORE permission» warning. Mirrors the
 * server's `MODE_RANK` (`pwnproxy/services/agents/role_validation.py`):
 * `deny` (or no row) < `ask` < `allow`. Never compare the words themselves:
 * `allow` sorts before `deny` alphabetically.
 */
const MODE_RANK: Record<string, number> = { deny: 0, ask: 1, allow: 2 };

// ── The version list ─────────────────────────────────────────────────────────

export interface VersionListRow {
  version: number;
  /** Formatted for display (`formatTimestamp`). */
  when: string;
  /** Author as the API gives it, with `reconcile` in words. */
  who: string;
}

/**
 * Author text: the server's `created_by` verbatim, except the reconcile pass,
 * which is what the API calls "reconcile" — shown in words so a person knows
 * why there is a version nobody edited.
 */
export function authorText(createdBy: string): string {
  const clean = createdBy.trim();
  if (clean === "reconcile") return "reconcile (automatic)";
  if (clean === "") return "unknown";
  return clean;
}

/**
 * Newest first, paged. Never mutates the response (the server answers
 * oldest-first). `hidden` is how many rows are left behind «Show all».
 */
export function versionRows(
  versions: AgentVersionItem[],
  showAll: boolean,
): { rows: VersionListRow[]; total: number; hidden: number } {
  const sorted = [...versions].sort((a, b) => b.version - a.version);
  const total = sorted.length;
  const slice = showAll ? sorted : sorted.slice(0, VERSION_PAGE_SIZE);
  const rows = slice.map((v) => ({
    version: v.version,
    when: formatTimestamp(v.created_at),
    who: authorText(v.created_by),
  }));
  return { rows, total, hidden: Math.max(0, total - rows.length) };
}

/** Whether this version is the role as stored right now. */
export function isCurrentVersion(version: number, currentVersion: number | null): boolean {
  return currentVersion !== null && version === currentVersion;
}

// ── Reading the diff answer ──────────────────────────────────────────────────

/** One line of a text diff, with its meaning (`+`/`-`/context/header). */
export interface DiffLine {
  kind: "add" | "del" | "context" | "meta";
  text: string;
}

/** One hunk of a unified diff: the changed lines and its two ranges. */
export interface DiffHunk {
  oldStart: number;
  /** `null` when the hunk header did not carry a count (`@@ -1 +1 @@` means 1). */
  oldCount: number | null;
  newStart: number;
  newCount: number | null;
  lines: DiffLine[];
}

/** A whole unified diff: the two file headers (when the answer sent them) and its hunks. */
export interface DiffBlock {
  /** The `---` line, verbatim, or `null` when the answer has no file header. */
  oldHeader: string | null;
  /** The `+++` line, verbatim, or `null`. */
  newHeader: string | null;
  hunks: DiffHunk[];
  /**
   * True when the answer has no `@@` header at all (a hand-written or
   * truncated diff): its lines are kept in one implicit hunk, and no hunk
   * header is painted for it.
   */
  implicitHunk: boolean;
  /**
   * True when every change in the diff is the missing (or extra) final line
   * break: `difflib` pairs the last line of a prompt, which has no trailing
   * newline, with the same line that now has one, as `-line` then `+line`. The
   * lines are identical (they differ only in the break itself), so nothing
   * visible changed.
   */
  lineBreakOnly: boolean;
}

/**
 * Whether a changed block is the line-break signature: one `-X` and one `+X`
 * with the same text character by character, nothing else in the block. That
 * is the pair `difflib` makes when the last line gains or loses its newline —
 * `-X` then `+X` forward, `-X` then `+X` in the restore reading too (the
 * restore inverts both lines of the same pair). Spaces are compared like any
 * other character, so a line that really changed one is never taken for
 * identical.
 */
function isLineBreakSignature(dels: string[], adds: string[]): boolean {
  const lastDel = dels[dels.length - 1];
  const firstAdd = adds[0];
  if (lastDel === undefined || firstAdd === undefined) return false;
  return lastDel === firstAdd && dels.length + adds.length === 2;
}

/**
 * One hunk's lines grouped by changed block: the run of `-`/`+` lines between
 * two context lines (or the hunk's own ends), in the order they were written.
 */
function changedBlocks(lines: DiffLine[]): Array<{ dels: string[]; adds: string[] }> {
  const blocks: Array<{ dels: string[]; adds: string[] }> = [];
  let dels: string[] = [];
  let adds: string[] = [];
  const close = (): void => {
    if (dels.length === 0 && adds.length === 0) return;
    blocks.push({ dels, adds });
    dels = [];
    adds = [];
  };
  for (const line of lines) {
    if (line.kind === "context" || line.kind === "meta") {
      close();
    } else if (line.kind === "del") {
      dels.push(line.text);
    } else {
      adds.push(line.text);
    }
  }
  close();
  return blocks;
}

/**
 * Whether the diff has changes and every one of them is the line-break
 * signature (`-X` + `+X`, the same text). The restore reading of that same
 * block is the same signature (both lines inverted), so one check for the
 * forward lines covers both directions.
 */
function diffIsLineBreakOnly(block: DiffBlock): boolean {
  let sawChange = false;
  for (const hunk of block.hunks) {
    for (const { dels, adds } of changedBlocks(hunk.lines)) {
      sawChange = true;
      if (!isLineBreakSignature(dels, adds)) return false;
    }
  }
  return sawChange;
}

const HUNK_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

/**
 * A unified diff as headers plus hunks. `difflib` writes the two file headers
 * as the first two lines of the text, before the first `@@`; from the first
 * hunk on, the first character alone decides the kind of a line, so a deleted
 * line that starts with `--` (a Markdown `---` separator) is a deletion and
 * never another header.
 */
export function diffBlock(unifiedDiff: string | null | undefined): DiffBlock {
  const empty: DiffBlock = {
    oldHeader: null,
    newHeader: null,
    hunks: [],
    implicitHunk: false,
    lineBreakOnly: false,
  };
  if (!unifiedDiff) return empty;
  const lines = unifiedDiff.replace(/\r\n/g, "\n").split("\n");
  // `difflib` output ends with "" after a trailing newline: not a diff line.
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  const block: DiffBlock = {
    oldHeader: null,
    newHeader: null,
    hunks: [],
    implicitHunk: false,
    lineBreakOnly: false,
  };
  // Only the two file headers (`---` then `+++`) are recognized, and only as
  // the first two lines (before the first `@@`). From the first hunk on, the
  // first character alone decides: a deleted line that starts with `--` (a
  // Markdown `---` separator) is a deletion, never another header.
  let headerCount = 0;
  if (lines.length > 0 && lines[0].startsWith("---")) {
    block.oldHeader = lines[0];
    headerCount = 1;
  }
  if (headerCount === 1 && lines.length > 1 && lines[1].startsWith("+++")) {
    block.newHeader = lines[1];
    headerCount = 2;
  }
  let hunk: DiffHunk | null = null;
  let start = headerCount;
  for (; start < lines.length; start += 1) {
    const raw = lines[start];
    if (raw.startsWith("@@")) {
      const match = HUNK_RE.exec(raw);
      hunk = {
        oldStart: match ? Number(match[1]) : 0,
        oldCount: match && match[2] !== undefined ? Number(match[2]) : match ? 1 : null,
        newStart: match ? Number(match[3]) : 0,
        newCount: match && match[4] !== undefined ? Number(match[4]) : match ? 1 : null,
        lines: [],
      };
      block.hunks.push(hunk);
      continue;
    }
    const first = raw.charAt(0);
    const line: DiffLine =
      first === "+"
        ? { kind: "add", text: raw.slice(1) }
        : first === "-"
          ? { kind: "del", text: raw.slice(1) }
          : // Context lines arrive with one leading space; a hand-written diff
            // may omit it. Either way the text is what follows the space.
            { kind: "context", text: first === " " ? raw.slice(1) : raw };
    if (hunk === null) {
      // A headerless diff with no `@@` at all: the lines are the change.
      block.implicitHunk = true;
      hunk = { oldStart: 0, oldCount: null, newStart: 0, newCount: null, lines: [] };
      block.hunks.push(hunk);
    }
    hunk.lines.push(line);
  }
  // A diff whose changes are all the line-break signature (`-X` + `+X`, the
  // same text) has nothing visible to show: the break is the only change, and
  // both directions say so instead of painting an empty diff.
  block.lineBreakOnly = diffIsLineBreakOnly(block);
  return block;
}

/**
 * The lines a diff paints (`-` before `+` inside every block, as a unified diff
 * writes them). A block adding lines after the last one, when the prompt had no
 * trailing newline, makes `difflib` report the old last line as deleted and the
 * same line, now newline-terminated, as added — the two would read as a changed
 * line that was not changed; the same happens in reverse when a version removed
 * lines after the last one. `linesWithoutLineBreakSignature` collapses both
 * shapes; spaces count, so a line that really changed one keeps both paints. A
 * diff whose only change is that final line break paints `ONLY_LINE_BREAK_TEXT`
 * instead of an empty diff.
 */
export function diffLines(unifiedDiff: string | null | undefined): DiffLine[] {
  const block = diffBlock(unifiedDiff);
  if (block.lineBreakOnly) return [{ kind: "context", text: ONLY_LINE_BREAK_TEXT }];
  const out: DiffLine[] = [];
  if (block.oldHeader !== null) out.push({ kind: "meta", text: block.oldHeader });
  if (block.newHeader !== null) out.push({ kind: "meta", text: block.newHeader });
  for (const hunk of block.hunks) {
    if (!block.implicitHunk) out.push({ kind: "meta", text: hunkHeader(hunk) });
    for (const line of linesWithoutLineBreakSignature(hunk.lines)) out.push(line);
  }
  return out;
}

/**
 * A hunk's lines with the line-break signature of a block collapsed. A block is
 * the run of `-`/`+` lines between two context lines. Two shapes occur for the
 * final line break, and both paint the unchanged line once as context:
 *
 * (a) the FIRST `-` and the FIRST `+` have the same text (`-X -Y +X …`, the
 *     restore reading of a forward `-X +X +Y`, and the forward reading when a
 *     version removed lines after the last one): context X first, then the rest
 *     of the `-` lines, then the rest of the `+` lines;
 * (b) otherwise the LAST `-` and the FIRST `+` are the same line (`-X +X …`,
 *     the forward reading when lines were appended after the last one): the
 *     `-` lines before it, then the line once as context, then the rest of the
 *     `+` lines.
 *
 * Every comparison is character by character (spaces count), and every other
 * line is kept exactly as it came.
 */
function linesWithoutLineBreakSignature(lines: DiffLine[]): DiffLine[] {
  const out: DiffLine[] = [];
  let dels: DiffLine[] = [];
  let adds: DiffLine[] = [];
  const flush = (): void => {
    const firstDel = dels[0];
    const lastDel = dels[dels.length - 1];
    const firstAdd = adds[0];
    if (
      firstDel !== undefined &&
      firstAdd !== undefined &&
      dels.length + adds.length >= 2 &&
      firstDel.text === firstAdd.text
    ) {
      out.push({ kind: "context", text: firstDel.text });
      for (let i = 1; i < dels.length; i += 1) out.push(dels[i]);
      for (let i = 1; i < adds.length; i += 1) out.push(adds[i]);
    } else if (
      lastDel !== undefined &&
      firstAdd !== undefined &&
      dels.length + adds.length >= 2 &&
      lastDel.text === firstAdd.text
    ) {
      for (let i = 0; i < dels.length - 1; i += 1) out.push(dels[i]);
      out.push({ kind: "context", text: lastDel.text });
      for (let i = 1; i < adds.length; i += 1) out.push(adds[i]);
    } else {
      for (const line of dels) out.push(line);
      for (const line of adds) out.push(line);
    }
    dels = [];
    adds = [];
  };
  for (const line of lines) {
    if (line.kind === "del") {
      dels.push(line);
    } else if (line.kind === "add") {
      adds.push(line);
    } else {
      // A context or meta line closes the block it sits in.
      flush();
      out.push(line);
    }
  }
  flush();
  return out;
}

/** The `@@ -a,b +c,d @@` line of a hunk; a one-line range keeps its count. */
export function hunkHeader(hunk: Pick<DiffHunk, "oldStart" | "oldCount" | "newStart" | "newCount">): string {
  const range = (start: number, count: number | null): string =>
    `${start},${count ?? 1}`;
  return `@@ -${range(hunk.oldStart, hunk.oldCount)} +${range(hunk.newStart, hunk.newCount)} @@`;
}

const HEADER_RE = /^(---|\+\+\+)\s*(.*)$/;

/**
 * The same unified diff read in the RESTORE direction (current → the chosen
 * version): the diff answer is `from` → `current`, so a restore swaps every
 * `+` and `-` line, the two file headers and the two ranges of every hunk
 * header (`@@ -a,b +c,d @@` becomes `@@ -c,d +a,b @@`). Inside a hunk the
 * removed lines come first and the added ones after, like the diff they are
 * the inverse of. Context lines stay. `fromLabel`/`toLabel` name the two sides
 * of the answer.
 */
export function restoreDiffLines(
  unifiedDiff: string | null | undefined,
  fromLabel: string,
  toLabel: string,
): DiffLine[] {
  const block = diffBlock(unifiedDiff);
  if (block.lineBreakOnly) return [{ kind: "context", text: ONLY_LINE_BREAK_TEXT }];
  const out: DiffLine[] = [];
  if (block.oldHeader !== null) {
    // `--- v3\t(timestamp)` → `--- current\t(timestamp)`: only the label moves.
    const parsed = HEADER_RE.exec(block.oldHeader);
    const rest = parsed ? parsed[2] : "";
    const tail = rest.startsWith(fromLabel) ? rest.slice(fromLabel.length) : "";
    out.push({ kind: "meta", text: `--- ${toLabel}${tail}` });
  }
  if (block.newHeader !== null) {
    const parsed = HEADER_RE.exec(block.newHeader);
    const rest = parsed ? parsed[2] : "";
    const tail = rest.startsWith(toLabel) ? rest.slice(toLabel.length) : "";
    out.push({ kind: "meta", text: `+++ ${fromLabel}${tail}` });
  }
  for (const hunk of block.hunks) {
    if (!block.implicitHunk) {
      out.push({
        kind: "meta",
        text: hunkHeader({
          oldStart: hunk.newStart,
          oldCount: hunk.newCount,
          newStart: hunk.oldStart,
          newCount: hunk.oldCount,
        }),
      });
    }
    // A changed block is painted `-` then `+` in the restore direction: what
    // leaves the role first, then what arrives. A forward `-` line becomes a
    // restore `+` and a forward `+` becomes a restore `-`, so the old `+`
    // lines (now `-`) are painted before the old `-` lines (now `+`).
    let toAdd: DiffLine[] = [];
    let toDel: DiffLine[] = [];
    const flush = (): void => {
      for (const line of toDel) out.push(line);
      for (const line of toAdd) out.push(line);
      toAdd = [];
      toDel = [];
    };
    for (const line of hunk.lines) {
      if (line.kind === "context") {
        flush();
        out.push(line);
      } else if (line.kind === "add") {
        // Forward `+` -> restore `-`.
        toDel.push({ kind: "del", text: line.text });
      } else {
        // Forward `-` -> restore `+`.
        toAdd.push({ kind: "add", text: line.text });
      }
    }
    flush();
  }
  // The final line break is not a change in either direction. The forward pair
  // `-X` then `+X` reads here as the forward `+` lines first (`-`), then the
  // forward `-` line last (`+`): `-X -Y +X` for a forward `-X +X +Y`. The first
  // `-` and the first `+` are the same line, so the block paints it once, as
  // context, then the rest of the `-` and the rest of the `+` lines.
  return linesWithoutLineBreakSignature(out);
}

/** «Default» for an all-null `llm`; otherwise `provider/model` plus the parts set. */
export function modelWords(llm: LlmSettings | null | undefined): string {
  if (!llm) return "Default";
  const { provider, model, effort, thinking } = llm;
  if (provider === null && model === null && effort === null && thinking === null) {
    return "Default";
  }
  const parts: string[] = [];
  if (provider !== null || model !== null) {
    parts.push(`${provider ?? "Default"}/${model ?? "Default"}`);
  } else {
    parts.push("Default");
  }
  if (effort !== null) parts.push(`effort ${effort}`);
  if (thinking !== null) parts.push(`thinking ${thinking}`);
  return parts.join(" · ");
}

/** A field's value as one readable line (`name`, `description`, `model`, …). */
export function fieldValueText(field: string, value: unknown): string {
  if (field === "llm") return modelWords(value as LlmSettings | null);
  if (field === "enabled") return value === true ? "Enabled" : "Disabled";
  if (field === "model") {
    if (value === null || value === undefined || value === "") return "Default";
    return String(value);
  }
  if (value === null || value === undefined) return "—";
  return String(value);
}

/** Human label of a role field. */
export function fieldLabel(field: string): string {
  switch (field) {
    case "name":
      return "Name";
    case "description":
      return "Description";
    case "system_prompt":
      return "System prompt";
    case "model":
    case "llm":
      return "Model";
    case "enabled":
      return "Enabled";
    default:
      return field;
  }
}

/**
 * Whether a field change is a line diff to paint (the contract sends
 * `unified_diff` only for `system_prompt` and skills). `model`/`llm`/`enabled`
 * and `name`/`description` show before/after values instead.
 */
export function fieldHasLineDiff(entry: AgentVersionFieldDiff): boolean {
  return entry.field === "system_prompt" && typeof entry.unified_diff === "string";
}

// ── The direction of a restore ───────────────────────────────────────────────

/**
 * One change as it would land if the person restores *from*: the before side
 * is the role as stored now, the after side is the chosen version. The diff
 * answer describes `from → current`, so inverting is what turns it into
 * "what will happen if I restore".
 */
export interface RestoreSide {
  /** The value in the role as stored now (= the diff's `to`). */
  before: string;
  /** The value the chosen version would write (= the diff's `from`). */
  after: string;
}

/** Invert a field change for the «what will happen» view. */
export function restoreFieldSides(entry: AgentVersionFieldDiff): RestoreSide {
  // The diff answers `from` (chosen) → `to` (current): a restore writes `from`
  // over the current role, so before is `to` and after is `from`.
  return {
    before: fieldValueText(entry.field, entry.to),
    after: fieldValueText(entry.field, entry.from),
  };
}

/**
 * Whether restoring *from* `before` to `after` gives MORE permission. Ranks,
 * never words: `deny → ask` and `ask → allow` widen, `allow → ask` does not.
 */
export function grantsMorePermission(before: string, after: string): boolean {
  const beforeRank = MODE_RANK[before] ?? 0;
  const afterRank = MODE_RANK[after] ?? 0;
  return afterRank > beforeRank;
}

/** The permission changes a restore would make, in the restore direction. */
export interface RestoreToolChange {
  tool: string;
  /** Mode the role has now (= the diff's `to`, since the diff's `to` is current). */
  before: string;
  /** Mode the chosen version asks for (= the diff's `from`). */
  after: string;
  /** The tool is no longer in the registry: the restore will skip it. */
  available: boolean;
  /** Restoring this tool will not be applied (unavailable or not restorable). */
  willApply: boolean;
  /** Restoring it lands a wider mode than the role has now. */
  morePermission: boolean;
  /** `skipped`, `widens` or `applies`: what to say about it. */
  note: "skipped" | "widens" | "applies";
}

/**
 * Per-tool restore changes in the RESTORE direction. The diff answers
 * `from` (chosen) → `to` (current, since we compare against `current`): a
 * restore writes `from` over the current role, so before = `to`, after =
 * `from`. A tool that is not `restorable` (unavailable, or above the ceiling)
 * is not applied and reads as skipped.
 */
export function restoreToolChanges(tools: AgentVersionToolDiff[]): RestoreToolChange[] {
  return tools.map((entry) => {
    const willApply = entry.available && entry.restorable;
    const morePermission = willApply && grantsMorePermission(entry.to, entry.from);
    return {
      tool: entry.tool,
      before: entry.to,
      after: entry.from,
      available: entry.available,
      willApply,
      morePermission,
      note: !willApply ? "skipped" : morePermission ? "widens" : "applies",
    };
  });
}

/** The restore changes that widen a permission (the warning list). */
export function widenedTools(changes: RestoreToolChange[]): RestoreToolChange[] {
  return changes.filter((c) => c.morePermission);
}

/** The restore changes the server will skip (unavailable / not restorable). */
export function skippedToolChanges(changes: RestoreToolChange[]): RestoreToolChange[] {
  return changes.filter((c) => !c.willApply);
}

/**
 * One skill change in the restore direction. The diff's `change` is seen
 * `from → to` and its message is `from` → `current`, so `added` means the
 * skill exists only in the role as it is now: restoring the chosen version
 * takes it away. `removed` means it existed only in the chosen version:
 * restoring it puts it back. The words follow the restore, never the diff's
 * own arrow.
 */
export function restoreSkillWord(change: AgentVersionSkillDiff["change"]): string {
  switch (change) {
    case "added":
      return "would be removed";
    case "removed":
      return "would be added back";
    case "changed":
      return "would be changed back";
    default:
      return "would change";
  }
}

/**
 * Whether a skill entry is something the restore can act on at all: a
 * `restorable: false` entry (the live role already holds that content) is
 * shown but not listed among what the restore changes.
 */
export function restoreSkillApplies(entry: AgentVersionSkillDiff): boolean {
  return entry.restorable !== false;
}

/** Whether the chosen version can be restored at all (root `restorable`). */
export function canRestore(diff: AgentVersionDiff | null): boolean {
  return diff !== null && diff.restorable === true;
}

// ── What the dialog says ─────────────────────────────────────────────────────

export interface RestorePlanField {
  field: string;
  label: string;
  /** One-line values shown when there is no line diff (`name`, `llm`, ...). */
  before: string;
  after: string;
  /**
   * The line diff read in the RESTORE direction (current → chosen) for
   * `system_prompt`; null when the field has no unified diff.
   */
  lineDiff: DiffLine[] | null;
}

export interface RestorePlanSkill {
  name: string;
  change: string;
  word: string;
  applies: boolean;
  /** The skill's line diff in the RESTORE direction, when the answer sent one. */
  lineDiff: DiffLine[] | null;
}

export interface RestorePlanView {
  /** Every field change the restore would make (restore direction). */
  fields: RestorePlanField[];
  /** Every skill change the restore would make. */
  skills: RestorePlanSkill[];
  /** Every permission change as it would land. */
  tools: RestoreToolChange[];
  /** Tools widening a permission (the visible warning). */
  widened: RestoreToolChange[];
  /** Tools the server will skip. */
  skipped: RestoreToolChange[];
  /** There is anything for a restore to change. */
  anything: boolean;
}

/**
 * Field entries as the restore confirmation lists them: a `restorable: false`
 * entry (`enabled`, which a restore never touches) is shown in the diff but
 * is not a change the restore would make.
 */
export function restorePlanFields(diff: AgentVersionDiff): RestorePlanField[] {
  const fromLabel = `v${diff.from}`;
  const toLabel = "current";
  return diff.fields
    .filter((entry) => entry.restorable !== false)
    .map((entry) => {
      const sides = restoreFieldSides(entry);
      return {
        field: entry.field,
        label: restoreFieldLabel(entry.field, diff.fields),
        ...sides,
        lineDiff: fieldHasLineDiff(entry)
          ? restoreDiffLines(entry.unified_diff, fromLabel, toLabel)
          : null,
      };
    });
}

/**
 * A field's label in one diff answer. `model` and `llm` are both shown as
 * «Model»; when both come in at once they are different changes, so each
 * says which one it is: `llm` is the model provider/effort bundle, `model`
 * the plain model text.
 */
export function restoreFieldLabel(field: string, all: AgentVersionFieldDiff[]): string {
  const label = fieldLabel(field);
  if (label !== "Model") return label;
  const other = field === "model" ? "llm" : "model";
  if (!all.some((entry) => entry.field === other)) return label;
  return field === "llm" ? "Model (provider, effort, thinking)" : "Model (text)";
}

/** Everything the «Restore this version» confirmation says, from the diff. */
export function restorePlanView(diff: AgentVersionDiff): RestorePlanView {
  const fromLabel = `v${diff.from}`;
  const toLabel = "current";
  const fields = restorePlanFields(diff);
  const skills: RestorePlanSkill[] = diff.skills
    .filter((entry) => restoreSkillApplies(entry))
    .map((entry) => ({
      name: entry.name,
      change: entry.change,
      word: restoreSkillWord(entry.change),
      applies: true,
      lineDiff:
        typeof entry.unified_diff === "string" && entry.unified_diff !== ""
          ? restoreDiffLines(entry.unified_diff, fromLabel, toLabel)
          : null,
    }));
  const tools = restoreToolChanges(diff.tools);
  const widened = widenedTools(tools);
  const skipped = skippedToolChanges(tools);
  const anything =
    fields.length > 0 || skills.length > 0 || tools.some((t) => t.willApply);
  return { fields, skills, tools, widened, skipped, anything };
}

/**
 * What the restore confirmation leaves clear, as three short lines. Mirrors
 * `restore_plan` (`pwnproxy/services/agents/versions.py`): tools the chosen
 * version does not grant go back to `deny`, a permission of a tool the
 * registry no longer knows is not restored and is reported in
 * `skipped_tools`; `enabled` is never restored.
 */
export const RESTORE_NOTES: ReadonlyArray<string> = [
  "This creates a new version with the chosen content. It never deletes or rewrites the history.",
  "Enabled / Disabled is not changed: restoring never turns a role on.",
  "Tools the chosen version did not grant go back to deny; permissions of tools that no longer exist are skipped.",
];

/** The confirm button's text: which version it restores. */
export function restoreButtonText(version: number): string {
  return `Restore version ${version}`;
}

/**
 * The size threshold above which a diff is painted inside its own scroll box
 * (a huge prompt of hundreds of lines is the normal case here). Kept small:
 * the box scrolls, the page never does.
 */
export const DIFF_SCROLL_LINES = 60;

/** Whether a diff has more lines than the inline box comfortably shows. */
export function diffIsHuge(unifiedDiff: string | null | undefined): boolean {
  return diffLines(unifiedDiff).length > DIFF_SCROLL_LINES;
}

/** The «identical» body text. */
export const IDENTICAL_TEXT = "No differences";

/**
 * Shown in place of a diff whose only change is the final line break (the
 * server's `difflib` pairs the last line with its newline-terminated twin).
 */
export const ONLY_LINE_BREAK_TEXT = "Only the final line break changed.";

// ── Unsaved changes of the panel ─────────────────────────────────────────────

/** One reason the panel has unsaved edits (so a restore would lose them). */
export interface UnsavedSummary {
  /** Whether anything at all is unsaved. */
  dirty: boolean;
  /** Short readable list of what is unsaved. */
  parts: string[];
  /** The sentence shown when the confirmation is required. */
  message: string | null;
}

/**
 * What the restore confirmation must ask twice, because the role form, a
 * skill draft or a tools draft has unsaved edits a restore would throw away.
 * All three flags are the panel's own (nothing is read from the server).
 */
export function unsavedSummary(
  roleForm: boolean,
  skills: boolean,
  tools: boolean,
): UnsavedSummary {
  const parts: string[] = [];
  if (roleForm) parts.push("the role form");
  if (skills) parts.push("a skill draft");
  if (tools) parts.push("a tool permission draft");
  if (parts.length === 0) return { dirty: false, parts, message: null };
  return {
    dirty: true,
    parts,
    message:
      `Restoring would discard unsaved changes in ${parts.join(", ")}. ` +
      "Save or discard them first, or confirm to continue without them.",
  };
}

// ── Answering the restore call ───────────────────────────────────────────────

/** What a refused restore means, ready to show or act on. */
export interface RestoreFailure {
  /** `role_changed`, `nothing_to_restore`, `forbidden`, `not_found`, `invalid`, `other`. */
  kind:
    | "role_changed"
    | "nothing_to_restore"
    | "forbidden"
    | "not_found"
    | "invalid"
    | "other";
  /** Message to show (the server's own when it sent one). */
  message: string;
  /** The dialog offers «Compare again» again (the role moved on). */
  offersRecompare: boolean;
  /** A `full` scope is needed (the token only reads). */
  needsFullScope: boolean;
}

/**
 * Read the failed restore answer (contract §2): `409 role_changed` (the role
 * moved on — offer to compare again, never retry on its own),
 * `409 nothing_to_restore`, `404`, `422`, `403` with the server's message.
 */
export function restoreFailure(err: unknown): RestoreFailure {
  if (!(err instanceof LlmRequestError)) {
    const message =
      err instanceof Error && err.message ? err.message : "Failed to restore the version.";
    return { kind: "other", message, offersRecompare: false, needsFullScope: false };
  }
  const reason = err.reason;
  const message = err.message || `Request failed (${err.status})`;
  if (err.status === 409 && reason === "role_changed") {
    return { kind: "role_changed", message, offersRecompare: true, needsFullScope: false };
  }
  if (err.status === 409 && reason === "nothing_to_restore") {
    return { kind: "nothing_to_restore", message, offersRecompare: true, needsFullScope: false };
  }
  if (err.status === 409) {
    // A 409 of another reason (a skill cap, ...): show its message verbatim.
    return { kind: "other", message, offersRecompare: false, needsFullScope: false };
  }
  if (err.status === 403) {
    return { kind: "forbidden", message, offersRecompare: false, needsFullScope: true };
  }
  if (err.status === 404) {
    return { kind: "not_found", message, offersRecompare: false, needsFullScope: false };
  }
  if (err.status === 422) {
    return { kind: "invalid", message, offersRecompare: false, needsFullScope: false };
  }
  return { kind: "other", message, offersRecompare: false, needsFullScope: false };
}

/**
 * The notice after a successful restore: the new version, `saved_current_as`
 * (when the previous state had to be saved as its own version) and
 * `skipped_tools` (when the server skipped one).
 */
export function restoreNotice(answer: AgentRestoreResponse): string {
  const parts: string[] = [
    `Restored version ${answer.restored_from} as version ${answer.version}.`,
  ];
  if (typeof answer.saved_current_as === "number") {
    parts.push(`The previous state was saved as version ${answer.saved_current_as}.`);
  }
  const skipped = answer.skipped_tools ?? [];
  if (skipped.length > 0) {
    parts.push(
      `Not restored (not in the tool registry): ${skipped.join(", ")}.`,
    );
  }
  return parts.join(" ");
}

/** Only a `full` token may restore (the route's `403` otherwise). */
export function canWriteRestore(scope: "full" | "agent" | null): boolean {
  return scope !== "agent";
}

/** The sentence shown in place of the Restore button when the token only reads. */
export const RESTORE_NEEDS_FULL_TEXT =
  "Restoring a version needs a token of scope “full”; the stored token can only read the history.";

// ── Discarding late answers ──────────────────────────────────────────────────

/**
 * A monotonic ticket for async answers: `take()` bumps it and returns the new
 * value; `isCurrent(ticket)` says whether the answer that carries that ticket
 * is still the newest one. It discards a late answer of another role or
 * another version, and it also makes a double click restore only once (the
 * busy flag reads the same ticket).
 */
export class Ticket {
  private serial = 0;

  /** Bump and return the new serial; the answer carrying it is the newest. */
  take(): number {
    this.serial += 1;
    return this.serial;
  }

  /** The newest serial handed out. */
  latest(): number {
    return this.serial;
  }

  /** Whether an answer carrying `ticket` is still the newest one. */
  isCurrent(ticket: number): boolean {
    return ticket === this.serial;
  }

  /** Invalidate every ticket in flight (the dialog closed, the role changed). */
  invalidate(): void {
    this.serial += 1;
  }
}

/**
 * Whether a diff answer can be painted on the dialog that is open right now:
 * it must be for the same role and the same `from` version the dialog asks
 * for, and its ticket must still be the newest. A late answer of another role
 * or another version is dropped.
 */
export function acceptDiffAnswer(
  answer: AgentVersionDiff,
  asked: { roleKey: string; fromVersion: number },
  ticket: number,
  newestTicket: number,
): boolean {
  return (
    ticket === newestTicket &&
    answer.key === asked.roleKey &&
    answer.from === asked.fromVersion
  );
}

/** Whether a late restore answer still belongs to the open role. */
export function acceptRestoreAnswer(
  answer: AgentRestoreResponse,
  roleKey: string,
  ticket: number,
  newestTicket: number,
): boolean {
  return ticket === newestTicket && answer.key === roleKey;
}
