import { test } from "node:test";
import assert from "node:assert/strict";
import { LlmRequestError } from "../src/api/ai/errorDetail.ts";
import {
  DIFF_SCROLL_LINES,
  IDENTICAL_TEXT,
  ONLY_LINE_BREAK_TEXT,
  RESTORE_NOTES,
  Ticket,
  VERSION_PAGE_SIZE,
  acceptDiffAnswer,
  acceptRestoreAnswer,
  authorText,
  canRestore,
  canWriteRestore,
  diffBlock,
  diffIsHuge,
  diffLines,
  fieldHasLineDiff,
  fieldLabel,
  fieldValueText,
  grantsMorePermission,
  isCurrentVersion,
  modelWords,
  restoreButtonText,
  restoreDiffLines,
  restoreFailure,
  restoreFieldSides,
  restoreNotice,
  restorePlanView,
  restoreSkillWord,
  restoreToolChanges,
  unsavedSummary,
  versionRows,
} from "../src/components/pwnagent/roleVersionsModel.ts";
import type {
  AgentRestoreResponse,
  AgentVersionDiff,
  AgentVersionFieldDiff,
  AgentVersionItem,
  AgentVersionSkillDiff,
} from "../src/api/agents/types.ts";

/**
 * Pure rules of the "Version history" section (contract side: the answers
 * are built here by hand from the v2 contract; the real server is exercised
 * in the browser run, not here).
 *
 * Invented data only; no network.
 */

function version(version: number, created_by = "full"): AgentVersionItem {
  return { version, created_at: `2026-12-31T10:${String(version).padStart(2, "0")}:00+00:00`, created_by };
}

/** A diff answer typed to the contract; every field is replaced by `patch`. */
function diff(patch: Partial<AgentVersionDiff> = {}): AgentVersionDiff {
  return {
    key: "api-audit",
    from: 3,
    to: "current",
    current_version: 7,
    identical: false,
    state: "9f2c-state",
    restorable: true,
    fields: [],
    skills: [],
    tools: [],
    ...patch,
  };
}

// ── The version list ─────────────────────────────────────────────────────────

test("versionRows: newest first, never mutating the answer (server sends oldest-first)", () => {
  const input = [version(1), version(2), version(3)];
  const before = input.map((v) => v.version);
  const { rows, total, hidden } = versionRows(input, false);
  assert.deepEqual(
    rows.map((r) => r.version),
    [3, 2, 1],
  );
  assert.deepEqual(
    input.map((v) => v.version),
    before,
    "the response array must not be reordered in place",
  );
  assert.equal(total, 3);
  assert.equal(hidden, 0);
});

test("versionRows: more than ten shows the newest ten and counts the hidden ones", () => {
  const input = Array.from({ length: 14 }, (_, i) => version(i + 1));
  const paged = versionRows(input, false);
  assert.equal(paged.rows.length, VERSION_PAGE_SIZE);
  assert.equal(paged.rows[0].version, 14);
  assert.equal(paged.rows[paged.rows.length - 1].version, 5);
  assert.equal(paged.total, 14);
  assert.equal(paged.hidden, 4);
});

test("versionRows: show all lists every version and hides nothing", () => {
  const input = Array.from({ length: 14 }, (_, i) => version(i + 1));
  const all = versionRows(input, true);
  assert.equal(all.rows.length, 14);
  assert.equal(all.hidden, 0);
  assert.equal(all.rows[0].version, 14);
});

test("versionRows: exactly ten does not page", () => {
  const input = Array.from({ length: 10 }, (_, i) => version(i + 1));
  const paged = versionRows(input, false);
  assert.equal(paged.rows.length, 10);
  assert.equal(paged.hidden, 0);
});

test("authorText: reconcile reads in words; others verbatim; empty is unknown", () => {
  assert.equal(authorText("reconcile"), "reconcile (automatic)");
  assert.equal(authorText("full"), "full");
  assert.equal(authorText("restore"), "restore");
  assert.equal(authorText("  "), "unknown");
});

test("isCurrentVersion: only the stored version is current; null matches nothing", () => {
  assert.equal(isCurrentVersion(7, 7), true);
  assert.equal(isCurrentVersion(6, 7), false);
  assert.equal(isCurrentVersion(7, null), false, "no current version known -> none marked");
});

// ── Reading the diff ─────────────────────────────────────────────────────────

test("diffLines: classifies headers, hunks, additions, deletions and context", () => {
  const text = [
    "--- v3",
    "+++ current",
    "@@ -1,3 +1,3 @@",
    " keep this line",
    "-old line",
    "+new line",
  ].join("\n");
  assert.deepEqual(diffLines(text), [
    { kind: "meta", text: "--- v3" },
    { kind: "meta", text: "+++ current" },
    { kind: "meta", text: "@@ -1,3 +1,3 @@" },
    { kind: "context", text: "keep this line" },
    { kind: "del", text: "old line" },
    { kind: "add", text: "new line" },
  ]);
});

test("diffLines: a diff ending in a newline does not add a phantom last line", () => {
  assert.deepEqual(diffLines("--- v1\n+++ current\n+a\n"), [
    { kind: "meta", text: "--- v1" },
    { kind: "meta", text: "+++ current" },
    { kind: "add", text: "a" },
  ]);
});

test("diffLines: HTML inside a prompt stays literal text (never parsed)", () => {
  const lines = diffLines("--- v1\n+++ current\n+<script>alert(1)</script>\n+<img src=x onerror=y>");
  assert.deepEqual(
    lines.filter((l) => l.kind === "add").map((l) => l.text),
    ["<script>alert(1)</script>", "<img src=x onerror=y>"],
  );
});

test("diffLines: empty or null diff has no lines", () => {
  assert.deepEqual(diffLines(null), []);
  assert.deepEqual(diffLines(undefined), []);
  assert.deepEqual(diffLines(""), []);
});

test("diffLines: inside a hunk a deleted line starting with `--` is a deletion, not a header", () => {
  const text = [
    "--- v3",
    "+++ current",
    "@@ -1,2 +1,2 @@",
    "-- not removed",
    "+after",
  ].join("\n");
  assert.deepEqual(diffLines(text), [
    { kind: "meta", text: "--- v3" },
    { kind: "meta", text: "+++ current" },
    { kind: "meta", text: "@@ -1,2 +1,2 @@" },
    // `-- note` is a Markdown separator removed: first char `-` decides.
    { kind: "del", text: "- not removed" },
    { kind: "add", text: "after" },
  ]);
});

test("diffLines: inside a hunk a `+++` line is an addition, not a header", () => {
  const text = "--- v3\n+++ current\n@@ -1 +1 @@\n+++plus\n";
  assert.deepEqual(diffLines(text), [
    { kind: "meta", text: "--- v3" },
    { kind: "meta", text: "+++ current" },
    // The `@@ -1 +1 @@` short form is normalized with its count on both sides.
    { kind: "meta", text: "@@ -1,1 +1,1 @@" },
    { kind: "add", text: "++plus" },
  ]);
});

// ── The final line break is not a change ──────────────────────────────────────

test("diffLines: adding lines after a prompt with no trailing newline does NOT paint the old last line as changed", () => {
  // Exactly what `difflib` answers for a prompt that ended without a newline
  // and grew lines after it (checked against `pwnproxy/services/agents/versions.py`).
  const text = [
    "--- v1",
    "+++ current",
    "@@ -1,2 +1,4 @@",
    " Rule 1: a",
    "-Rule 2: b",
    "+Rule 2: b",
    "+Rule 3: c",
    "+Rule 4: d",
  ].join("\n");
  assert.deepEqual(diffLines(text), [
    { kind: "meta", text: "--- v1" },
    { kind: "meta", text: "+++ current" },
    { kind: "meta", text: "@@ -1,2 +1,4 @@" },
    { kind: "context", text: "Rule 1: a" },
    // The old last line and its newline-terminated twin are one unchanged line.
    { kind: "context", text: "Rule 2: b" },
    { kind: "add", text: "Rule 3: c" },
    { kind: "add", text: "Rule 4: d" },
  ]);
  assert.equal(diffBlock(text).lineBreakOnly, false);
});

test("diffLines: a line that differs only by a trailing space is NOT collapsed (real change)", () => {
  const text = [
    "--- v1",
    "+++ current",
    "@@ -1,2 +1,4 @@",
    " Rule 1: a",
    "-Rule 2: b",
    "+Rule 2: b ",
    "+Rule 3: c",
  ].join("\n");
  assert.deepEqual(diffLines(text), [
    { kind: "meta", text: "--- v1" },
    { kind: "meta", text: "+++ current" },
    { kind: "meta", text: "@@ -1,2 +1,4 @@" },
    { kind: "context", text: "Rule 1: a" },
    { kind: "del", text: "Rule 2: b" },
    { kind: "add", text: "Rule 2: b " },
    { kind: "add", text: "Rule 3: c" },
  ]);
});

test("diffLines: a trailing space on the ADDED side is not the same line either", () => {
  const text = "--- v1\n+++ current\n@@ -1,1 +1,1 @@\n-Rule 2: b\n+Rule 2: b ";
  assert.deepEqual(diffLines(text), [
    { kind: "meta", text: "--- v1" },
    { kind: "meta", text: "+++ current" },
    { kind: "meta", text: "@@ -1,1 +1,1 @@" },
    { kind: "del", text: "Rule 2: b" },
    { kind: "add", text: "Rule 2: b " },
  ]);
});

test("diffLines: a diff whose ONLY change is the final line break says so, not an empty diff", () => {
  const text = "--- v1\n+++ current\n@@ -1,2 +1,2 @@\n Rule 1: a\n-Rule 2: b\n+Rule 2: b";
  assert.equal(ONLY_LINE_BREAK_TEXT, "Only the final line break changed.");
  assert.equal(diffBlock(text).lineBreakOnly, true);
  assert.deepEqual(diffLines(text), [{ kind: "context", text: "Only the final line break changed." }]);
});

test("diffBlock: a real change next to the line-break pair is NOT a line-break-only diff", () => {
  const text = "--- v1\n+++ current\n@@ -1,2 +1,2 @@\n Rule 1: a\n-old\n+new";
  assert.equal(diffBlock(text).lineBreakOnly, false);
  assert.equal(diffBlock("--- v1\n+++ current\n@@ -1,2 +1,2 @@\n Rule 1: a\n Rule 2: b\n").lineBreakOnly, false);
  assert.equal(diffBlock(null).lineBreakOnly, false);
});

test("restoreDiffLines: the inverse direction collapses the same pair (first `-` and first `+` identical)", () => {
  // Forward: context, `-X`, `+X`, `+Y`. Restoring paints what goes away first:
  // the forward `+` lines become `-` (`X`, `Y`), then the forward `-` line
  // becomes `+` (`X`). The FIRST `-` and the FIRST `+` are the same line: it is
  // painted once as context, then the rest of the `-` (`Y`).
  const forward = [
    "--- v1",
    "+++ current",
    "@@ -1,2 +1,3 @@",
    " Rule 1: a",
    "-Rule 2: b",
    "+Rule 2: b",
    "+Rule 3: c",
  ].join("\n");
  assert.deepEqual(restoreDiffLines(forward, "v1", "current"), [
    { kind: "meta", text: "--- current" },
    { kind: "meta", text: "+++ v1" },
    { kind: "meta", text: "@@ -1,3 +1,2 @@" },
    { kind: "context", text: "Rule 1: a" },
    { kind: "context", text: "Rule 2: b" },
    { kind: "del", text: "Rule 3: c" },
  ]);
});

test("diffLines: a version that REMOVED lines after the last one collapses `-X -Y +X` to context X then `-Y`", () => {
  // A forward diff that removed lines from the end of a prompt with no trailing
  // newline: `-X` (`X` was the old last line), `-Y`, then `+X` (now terminated).
  // The first `-` and the first `+` are the same line; only `Y` was removed.
  const text = [
    "--- v1",
    "+++ current",
    "@@ -1,4 +1,2 @@",
    " Rule 1: a",
    "-Rule 2: b",
    "-Rule 3: c",
    "+Rule 2: b",
  ].join("\n");
  assert.deepEqual(diffLines(text), [
    { kind: "meta", text: "--- v1" },
    { kind: "meta", text: "+++ current" },
    { kind: "meta", text: "@@ -1,4 +1,2 @@" },
    { kind: "context", text: "Rule 1: a" },
    { kind: "context", text: "Rule 2: b" },
    { kind: "del", text: "Rule 3: c" },
  ]);
  assert.equal(diffBlock(text).lineBreakOnly, false);
});

test("restoreDiffLines: removing lines in the restore direction (`-X +X +Y` forward) collapses too", () => {
  // Forward `-X` then `+X` then `+Y` is the restore reading of an append: a
  // restore that removes the appended lines. The last `-` is `Y`, not `X`; the
  // first `-` and the first `+` are the same line.
  const text = "--- v1\n+++ current\n@@ -1,2 +1,3 @@\n Rule 1: a\n-Rule 2: b\n+Rule 2: b\n+Rule 3: c";
  assert.deepEqual(restoreDiffLines(text, "v1", "current"), [
    { kind: "meta", text: "--- current" },
    { kind: "meta", text: "+++ v1" },
    { kind: "meta", text: "@@ -1,3 +1,2 @@" },
    { kind: "context", text: "Rule 1: a" },
    { kind: "context", text: "Rule 2: b" },
    { kind: "del", text: "Rule 3: c" },
  ]);
});

test("restoreDiffLines: a line that differs only by a space is NOT collapsed in the restore direction", () => {
  const forward = [
    "--- v1",
    "+++ current",
    "@@ -1,2 +1,3 @@",
    " Rule 1: a",
    "-Rule 2: b",
    "+Rule 2: b ",
    "+Rule 3: c",
  ].join("\n");
  assert.deepEqual(restoreDiffLines(forward, "v1", "current"), [
    { kind: "meta", text: "--- current" },
    { kind: "meta", text: "+++ v1" },
    { kind: "meta", text: "@@ -1,3 +1,2 @@" },
    { kind: "context", text: "Rule 1: a" },
    { kind: "del", text: "Rule 2: b " },
    { kind: "del", text: "Rule 3: c" },
    { kind: "add", text: "Rule 2: b" },
  ]);
});

test("restoreDiffLines: a diff whose ONLY change is the final line break says so in the restore direction too", () => {
  const forward = "--- v1\n+++ current\n@@ -1,2 +1,2 @@\n Rule 1: a\n-Rule 2: b\n+Rule 2: b";
  assert.deepEqual(restoreDiffLines(forward, "v1", "current"), [
    { kind: "context", text: "Only the final line break changed." },
  ]);
});

test("diffIsHuge: false at the threshold, true past it", () => {
  const atThreshold = Array.from({ length: DIFF_SCROLL_LINES }, () => " same").join("\n");
  assert.equal(diffIsHuge(atThreshold), false);
  const over = Array.from({ length: DIFF_SCROLL_LINES + 1 }, () => " same").join("\n");
  assert.equal(diffIsHuge(over), true);
  assert.equal(diffIsHuge(null), false);
});

test("modelWords: all-null llm is Default; provider/model plus the parts set", () => {
  assert.equal(modelWords(null), "Default");
  assert.equal(
    modelWords({ provider: null, model: null, effort: null, thinking: null }),
    "Default",
  );
  assert.equal(
    modelWords({ provider: "openai", model: "m", effort: null, thinking: null }),
    "openai/m",
  );
  assert.equal(
    modelWords({ provider: "openai", model: "m", effort: "low", thinking: "on" }),
    "openai/m · effort low · thinking on",
  );
  assert.equal(
    modelWords({ provider: null, model: null, effort: "high", thinking: null }),
    "Default · effort high",
  );
});

test("fieldValueText: enabled in words, empty model is Default, null is a dash", () => {
  assert.equal(fieldValueText("enabled", true), "Enabled");
  assert.equal(fieldValueText("enabled", false), "Disabled");
  assert.equal(fieldValueText("model", null), "Default");
  assert.equal(fieldValueText("model", ""), "Default");
  assert.equal(fieldValueText("model", "openai/m"), "openai/m");
  assert.equal(fieldValueText("name", "Auditor"), "Auditor");
  assert.equal(fieldValueText("description", null), "—");
  assert.equal(
    fieldValueText("llm", { provider: "openai", model: "m", effort: null, thinking: null }),
    "openai/m",
  );
});

test("fieldLabel: field names in words", () => {
  assert.equal(fieldLabel("name"), "Name");
  assert.equal(fieldLabel("description"), "Description");
  assert.equal(fieldLabel("system_prompt"), "System prompt");
  assert.equal(fieldLabel("llm"), "Model");
  assert.equal(fieldLabel("model"), "Model");
  assert.equal(fieldLabel("enabled"), "Enabled");
  assert.equal(fieldLabel("other"), "other");
});

test("fieldHasLineDiff: only system_prompt with unified_diff; llm and description do not", () => {
  const prompt: AgentVersionFieldDiff = {
    field: "system_prompt",
    restorable: true,
    from: "a",
    to: "b",
    unified_diff: "--- v3\n+++ current\n-a\n+b",
  };
  assert.equal(fieldHasLineDiff(prompt), true);
  assert.equal(
    fieldHasLineDiff({ field: "system_prompt", restorable: true, from: "a", to: "b" }),
    false,
    "no unified_diff -> no line diff",
  );
  assert.equal(
    fieldHasLineDiff({ field: "description", restorable: true, from: "a", to: "b" }),
    false,
  );
  assert.equal(fieldHasLineDiff({ field: "llm", restorable: true, from: null, to: null }), false);
});

// ── The direction of a restore ───────────────────────────────────────────────

test("restoreFieldSides: the diff is from->current, a restore goes current->from", () => {
  // The role has "New name" now and version 3 said "Old name".
  const sides = restoreFieldSides({
    field: "name",
    restorable: true,
    from: "Old name",
    to: "New name",
  });
  assert.deepEqual(sides, { before: "New name", after: "Old name" });
});

test("restoreFieldSides: model in words on both sides (null llm is Default)", () => {
  const sides = restoreFieldSides({
    field: "llm",
    restorable: true,
    from: { provider: null, model: null, effort: null, thinking: null },
    to: { provider: "openai", model: "m", effort: "low", thinking: null },
  });
  assert.deepEqual(sides, { before: "openai/m · effort low", after: "Default" });
});

test("grantsMorePermission: ranks, not words — allow sorts before deny alphabetically", () => {
  assert.equal(grantsMorePermission("deny", "ask"), true);
  assert.equal(grantsMorePermission("ask", "allow"), true);
  assert.equal(grantsMorePermission("deny", "allow"), true);
  assert.equal(grantsMorePermission("allow", "ask"), false, "narrowing is not more permission");
  assert.equal(grantsMorePermission("ask", "deny"), false);
  assert.equal(grantsMorePermission("ask", "ask"), false);
});

test("restoreToolChanges: direction is current (to) -> chosen (from), widen warning follows it", () => {
  // Diff says replay_flow: from=ask (v3) -> to=deny (current). Restoring gives ask:
  // the role now has deny and would get ask => MORE permission.
  const out = restoreToolChanges([
    { tool: "replay_flow", from: "ask", to: "deny", available: true, restorable: true },
  ]);
  assert.deepEqual(out, [
    {
      tool: "replay_flow",
      before: "deny",
      after: "ask",
      available: true,
      willApply: true,
      morePermission: true,
      note: "widens",
    },
  ]);
});

test("restoreToolChanges: narrowing is NOT flagged as more permission (allow -> deny)", () => {
  const out = restoreToolChanges([
    { tool: "get_flow", from: "deny", to: "allow", available: true, restorable: true },
  ]);
  assert.equal(out[0].morePermission, false);
  assert.equal(out[0].note, "applies");
  assert.deepEqual(
    [out[0].before, out[0].after],
    ["allow", "deny"],
  );
});

test("restoreToolChanges: an unavailable tool is skipped and never a permission warning", () => {
  const out = restoreToolChanges([
    { tool: "old_tool", from: "allow", to: "deny", available: false, restorable: false },
  ]);
  assert.equal(out[0].willApply, false);
  assert.equal(out[0].note, "skipped");
  assert.equal(out[0].morePermission, false);
  assert.equal(out[0].available, false);
});

test("restoreToolChanges: a restorable:false entry (above the ceiling) is skipped, not applied", () => {
  const out = restoreToolChanges([
    { tool: "web_search", from: "allow", to: "deny", available: true, restorable: false },
  ]);
  assert.equal(out[0].willApply, false);
  assert.equal(out[0].note, "skipped");
});

test("restoreSkillWord: the word follows the restore, the inverse of the diff change", () => {
  // Diff `added`: the skill exists only in the current role -> restoring removes it.
  assert.equal(restoreSkillWord("added"), "would be removed");
  // Diff `removed`: the skill existed only in the chosen version -> restoring adds it back.
  assert.equal(restoreSkillWord("removed"), "would be added back");
  assert.equal(restoreSkillWord("changed"), "would be changed back");
});

test("restorePlanView: widens, applies and skipped are split as the dialog shows them", () => {
  const view = restorePlanView(
    diff({
      fields: [{ field: "name", restorable: true, from: "Old", to: "New" }],
      skills: [
        {
          name: "s1",
          change: "added",
          restorable: true,
          from: null,
          to: { content: "c", enabled: true, position: 0 },
          unified_diff: "--- v3\n+++ current\n@@ -0,0 +1 @@\n+c",
        },
      ],
      tools: [
        { tool: "replay_flow", from: "ask", to: "deny", available: true, restorable: true },
        { tool: "get_flow", from: "deny", to: "allow", available: true, restorable: true },
        { tool: "old_tool", from: "allow", to: "deny", available: false, restorable: false },
      ],
    }),
  );
  assert.deepEqual(view.fields, [
    { field: "name", label: "Name", before: "New", after: "Old", lineDiff: null },
  ]);
  assert.deepEqual(view.skills, [
    {
      name: "s1",
      change: "added",
      // `added` = the skill exists only in the current role: restoring removes it.
      word: "would be removed",
      applies: true,
      // `from → current` says `+c`; a restore goes current → v3, so it is `-c`.
      lineDiff: [
        { kind: "meta", text: "--- current" },
        { kind: "meta", text: "+++ v3" },
        { kind: "meta", text: "@@ -1,1 +0,0 @@" },
        { kind: "del", text: "c" },
      ],
    },
  ]);
  assert.deepEqual(
    view.widened.map((c) => c.tool),
    ["replay_flow"],
  );
  assert.deepEqual(
    view.skipped.map((c) => c.tool),
    ["old_tool"],
  );
  assert.equal(view.anything, true);
});

test("restoreDiffLines: swaps + and - and the two labels (restore is the other arrow)", () => {
  const forward = "--- v3\n+++ current\n@@ -1,2 +1,2 @@\n same\n-old\n+new\n";
  const back = restoreDiffLines(forward, "v3", "current");
  assert.deepEqual(back, [
    { kind: "meta", text: "--- current" },
    { kind: "meta", text: "+++ v3" },
    { kind: "meta", text: "@@ -1,2 +1,2 @@" },
    { kind: "context", text: "same" },
    // Restore direction: what goes away (`-new`) first, then what arrives (`+old`).
    { kind: "del", text: "new" },
    { kind: "add", text: "old" },
  ]);
});

test("restoreDiffLines: inside a change block the `-` lines come before the `+` ones, and the ranges swap", () => {
  // Forward: context, `+b` then `-a`; restoring swaps to `-b` then `+a`.
  const forward = "--- v3\n+++ current\n@@ -10,3 +20,3 @@\n keep\n-a\n+b\n keep2\n";
  assert.deepEqual(restoreDiffLines(forward, "v3", "current"), [
    { kind: "meta", text: "--- current" },
    { kind: "meta", text: "+++ v3" },
    { kind: "meta", text: "@@ -20,3 +10,3 @@" },
    { kind: "context", text: "keep" },
    { kind: "del", text: "b" },
    { kind: "add", text: "a" },
    { kind: "context", text: "keep2" },
  ]);
});

test("restoreDiffLines: a hunk without counts keeps the short form on both sides", () => {
  const forward = "--- v3\n+++ current\n@@ -4 +7 @@\n-x\n+y\n";
  assert.deepEqual(restoreDiffLines(forward, "v3", "current"), [
    { kind: "meta", text: "--- current" },
    { kind: "meta", text: "+++ v3" },
    { kind: "meta", text: "@@ -7,1 +4,1 @@" },
    { kind: "del", text: "y" },
    { kind: "add", text: "x" },
  ]);
});

test("restoreDiffLines: nothing to invert is empty", () => {
  assert.deepEqual(restoreDiffLines(null, "v3", "current"), []);
  assert.deepEqual(restoreDiffLines("", "v3", "current"), []);
});

test("restorePlanView: the system prompt carries a restore-direction line diff, not full text", () => {
  const view = restorePlanView(
    diff({
      fields: [
        {
          field: "system_prompt",
          restorable: true,
          from: "old prompt",
          to: "current prompt",
          unified_diff: "--- v3\n+++ current\n@@ -1 +1 @@\n-old prompt\n+current prompt",
        },
      ],
    }),
  );
  assert.deepEqual(view.fields[0].lineDiff, [
    { kind: "meta", text: "--- current" },
    { kind: "meta", text: "+++ v3" },
    { kind: "meta", text: "@@ -1,1 +1,1 @@" },
    // The prompt is one changed block: restoring removes the current text
    // first (`-current prompt`) and then adds the old one (`+old prompt`).
    { kind: "del", text: "current prompt" },
    { kind: "add", text: "old prompt" },
  ]);
  // The one-line sides are still the restore direction (current → chosen).
  assert.deepEqual([view.fields[0].before, view.fields[0].after], [
    "current prompt",
    "old prompt",
  ]);
});

test("restorePlanView: identical diff has nothing for a restore to do", () => {
  const view = restorePlanView(diff({ identical: true }));
  assert.equal(view.anything, false);
  assert.deepEqual(view.widened, []);
  assert.deepEqual(view.skipped, []);
});

test("restorePlanView: a skill change with restorable:false does not count as anything", () => {
  const view = restorePlanView(
    diff({
      skills: [
        {
          name: "s1",
          change: "changed",
          restorable: false,
          from: { content: "a", enabled: true, position: 0 },
          to: { content: "b", enabled: true, position: 0 },
        },
      ],
    }),
  );
  assert.equal(view.anything, false, "the live role already holds that content");
  assert.deepEqual(view.skills, [], "a restorable:false skill is not listed as a change");
});

test("restorePlanView: a restorable:false field (`enabled`) is not listed nor counted", () => {
  const view = restorePlanView(
    diff({
      fields: [
        { field: "enabled", restorable: false, from: true, to: false },
        { field: "name", restorable: true, from: "Old", to: "New" },
      ],
    }),
  );
  assert.deepEqual(
    view.fields.map((f) => f.field),
    ["name"],
    "restoring never changes `enabled`, so it is not among what the restore will change",
  );
  assert.equal(view.anything, true);
});

test("restorePlanView: only `enabled` changing means nothing to restore", () => {
  const view = restorePlanView(
    diff({ fields: [{ field: "enabled", restorable: false, from: true, to: false }] }),
  );
  assert.equal(view.anything, false);
  assert.deepEqual(view.fields, []);
});

test("restorePlanView: `model` and `llm` at once are two rows with their own names", () => {
  const view = restorePlanView(
    diff({
      fields: [
        { field: "model", restorable: true, from: "openai/a", to: "openai/b" },
        {
          field: "llm",
          restorable: true,
          from: { provider: "anthropic", model: "m", effort: null, thinking: null },
          to: { provider: "openai", model: "b", effort: null, thinking: null },
        },
      ],
    }),
  );
  assert.deepEqual(
    view.fields.map((f) => f.label),
    ["Model (text)", "Model (provider, effort, thinking)"],
  );
});

test("restorePlanView: a single `model` row is just «Model» (no other model field to tell apart)", () => {
  const view = restorePlanView(
    diff({ fields: [{ field: "model", restorable: true, from: "openai/a", to: "openai/b" }] }),
  );
  assert.deepEqual(
    view.fields.map((f) => f.label),
    ["Model"],
  );
});

test("restorePlanView: a full diff (all fields, skills and tools at once) is read in the restore direction", () => {
  const view = restorePlanView(
    diff({
      fields: [
        { field: "name", restorable: true, from: "Old", to: "New" },
        { field: "description", restorable: true, from: "d1", to: "d2" },
        {
          field: "system_prompt",
          restorable: true,
          from: "old\nprompt",
          to: "new\nprompt",
          unified_diff: "--- v3\n+++ current\n@@ -1,2 +1,2 @@\n old\n-prompt\n+prompt",
        },
        { field: "model", restorable: true, from: "openai/a", to: "openai/b" },
        {
          field: "llm",
          restorable: true,
          from: { provider: "openai", model: "a", effort: null, thinking: null },
          to: { provider: "openai", model: "b", effort: null, thinking: null },
        },
        { field: "enabled", restorable: false, from: true, to: false },
      ],
      skills: [
        {
          name: "s-added",
          change: "added",
          restorable: true,
          from: null,
          to: { content: "c", enabled: true, position: 0 },
          unified_diff: "--- v3\n+++ current\n@@ -0,0 +1 @@\n+c",
        },
        {
          name: "s-removed",
          change: "removed",
          restorable: true,
          from: { content: "old", enabled: true, position: 0 },
          to: null,
          unified_diff: "--- v3\n+++ current\n@@ -1 +0,0 @@\n-old",
        },
      ],
      tools: [
        { tool: "replay_flow", from: "ask", to: "deny", available: true, restorable: true },
        { tool: "get_flow", from: "deny", to: "allow", available: true, restorable: true },
        { tool: "gone_tool", from: "allow", to: "deny", available: false, restorable: false },
      ],
    }),
  );
  assert.deepEqual(
    view.fields.map((f) => f.field),
    ["name", "description", "system_prompt", "model", "llm"],
    "`enabled` is never restored",
  );
  assert.deepEqual(
    view.skills.map((s) => [s.name, s.word]),
    [
      ["s-added", "would be removed"],
      ["s-removed", "would be added back"],
    ],
  );
  assert.deepEqual(view.widened.map((c) => c.tool), ["replay_flow"]);
  assert.deepEqual(view.skipped.map((c) => c.tool), ["gone_tool"]);
  assert.equal(view.anything, true);
});

test("RESTORE_NOTES: what a restore does with grants, and what it leaves off, in words", () => {
  assert.deepEqual(RESTORE_NOTES, [
    "This creates a new version with the chosen content. It never deletes or rewrites the history.",
    "Enabled / Disabled is not changed: restoring never turns a role on.",
    "Tools the chosen version did not grant go back to deny; permissions of tools that no longer exist are skipped.",
  ]);
});

test("canRestore: only the root restorable:true allows a restore", () => {
  assert.equal(canRestore(diff({ restorable: true })), true);
  assert.equal(canRestore(diff({ restorable: false })), false);
  assert.equal(canRestore(null), false);
});

test("restoreButtonText names the version", () => {
  assert.equal(restoreButtonText(3), "Restore version 3");
  assert.equal(restoreButtonText(12), "Restore version 12");
});

test("IDENTICAL_TEXT is the contract's «No differences»", () => {
  assert.equal(IDENTICAL_TEXT, "No differences");
});

// ── Unsaved changes ──────────────────────────────────────────────────────────

test("unsavedSummary: nothing unsaved -> no message", () => {
  const out = unsavedSummary(false, false, false);
  assert.deepEqual(out, { dirty: false, parts: [], message: null });
});

test("unsavedSummary: any draft names what a restore would discard", () => {
  const out = unsavedSummary(true, false, false);
  assert.equal(out.dirty, true);
  assert.deepEqual(out.parts, ["the role form"]);
  assert.match(out.message ?? "", /role form/);
  const all = unsavedSummary(true, true, true);
  assert.deepEqual(all.parts, ["the role form", "a skill draft", "a tool permission draft"]);
});

// ── Failure / success answers ────────────────────────────────────────────────

test("restoreFailure: 409 role_changed offers compare again, never a silent retry", () => {
  const out = restoreFailure(
    new LlmRequestError(409, "The role changed since you compared it", null, "role_changed"),
  );
  assert.deepEqual(out, {
    kind: "role_changed",
    message: "The role changed since you compared it",
    offersRecompare: true,
    needsFullScope: false,
  });
});

test("restoreFailure: 409 nothing_to_restore is its own case, not role_changed", () => {
  const out = restoreFailure(
    new LlmRequestError(409, "Nothing to restore", null, "nothing_to_restore"),
  );
  assert.equal(out.kind, "nothing_to_restore");
  assert.equal(out.offersRecompare, true);
  assert.equal(out.message, "Nothing to restore");
});

test("restoreFailure: a 409 of another reason keeps its message, no recompare", () => {
  const out = restoreFailure(new LlmRequestError(409, "A role carries at most 10 skills", null, null));
  assert.equal(out.kind, "other");
  assert.equal(out.offersRecompare, false);
  assert.equal(out.message, "A role carries at most 10 skills");
});

test("restoreFailure: 403 needs a full token, with the server's message", () => {
  const out = restoreFailure(new LlmRequestError(403, "This token does not grant access", null, null));
  assert.deepEqual(out, {
    kind: "forbidden",
    message: "This token does not grant access",
    offersRecompare: false,
    needsFullScope: true,
  });
});

test("restoreFailure: 404, 422 and 500 keep the server's message and offer no recompare", () => {
  const notFound = restoreFailure(
    new LlmRequestError(404, "No version 99", null, "version_not_found"),
  );
  assert.equal(notFound.kind, "not_found");
  assert.equal(notFound.message, "No version 99");
  assert.equal(notFound.offersRecompare, false);

  const invalid = restoreFailure(
    new LlmRequestError(422, "name is required", "name", "invalid_value"),
  );
  assert.equal(invalid.kind, "invalid");
  assert.equal(invalid.message, "name is required");

  const other = restoreFailure(new LlmRequestError(500, "Request failed (500)", null, null));
  assert.equal(other.kind, "other");
  assert.equal(other.message, "Request failed (500)");
});

test("restoreFailure: a plain network error is other, never stale-role", () => {
  const out = restoreFailure(new TypeError("Failed to fetch"));
  assert.equal(out.kind, "other");
  assert.equal(out.offersRecompare, false);
  assert.equal(out.message, "Failed to fetch");
});

test("restoreNotice: new version, saved_current_as and skipped_tools when present", () => {
  const base = {
    key: "api-audit",
    name: "Auditor",
    description: "",
    system_prompt: "",
    model: null,
    enabled: true,
    version: 8,
    updated_at: "2026-12-31T12:00:00+00:00",
    skills: [],
    tools: {},
    restored_from: 3,
    saved_current_as: null,
    tools_changed: [],
    skipped_tools: [],
  } as unknown as AgentRestoreResponse;
  assert.equal(restoreNotice(base), "Restored version 3 as version 8.");
  assert.equal(
    restoreNotice({ ...base, saved_current_as: 7 }),
    "Restored version 3 as version 8. The previous state was saved as version 7.",
  );
  assert.equal(
    restoreNotice({ ...base, saved_current_as: 7, skipped_tools: ["old_tool"] }),
    "Restored version 3 as version 8. The previous state was saved as version 7. Not restored (not in the tool registry): old_tool.",
  );
});

test("canWriteRestore: an agent token only reads, a full one writes", () => {
  assert.equal(canWriteRestore("agent"), false);
  assert.equal(canWriteRestore("full"), true);
  assert.equal(canWriteRestore(null), true, "unknown scope is not treated as read-only");
});

// ── Late answers ─────────────────────────────────────────────────────────────

test("Ticket: take/invalidate move the latest serial; an old ticket goes stale", () => {
  const t = new Ticket();
  const first = t.take();
  const second = t.take();
  assert.equal(t.isCurrent(first), false, "a newer take supersedes the first");
  assert.equal(t.isCurrent(second), true);
  t.invalidate();
  assert.equal(t.isCurrent(second), false, "invalidate (dialog closed) drops every in-flight ticket");
});

test("acceptDiffAnswer: a late answer of another role is dropped", () => {
  const answer = diff({ key: "web-vulns", from: 3 });
  assert.equal(
    acceptDiffAnswer(answer, { roleKey: "api-audit", fromVersion: 3 }, 2, 2),
    false,
    "role api-audit is open, the answer is for web-vulns",
  );
  assert.equal(
    acceptDiffAnswer(answer, { roleKey: "web-vulns", fromVersion: 3 }, 2, 2),
    true,
  );
});

test("acceptDiffAnswer: a late answer of another version is dropped", () => {
  const answer = diff({ key: "api-audit", from: 2 });
  assert.equal(
    acceptDiffAnswer(answer, { roleKey: "api-audit", fromVersion: 5 }, 2, 2),
    false,
    "dialog asks for v5, the answer is for v2",
  );
});

test("acceptDiffAnswer: a stale ticket is dropped even for the same role and version", () => {
  const answer = diff({ key: "api-audit", from: 5 });
  assert.equal(acceptDiffAnswer(answer, { roleKey: "api-audit", fromVersion: 5 }, 1, 2), false);
});

test("acceptRestoreAnswer: an answer for another role or a stale ticket is dropped", () => {
  const answer = { key: "api-audit" } as unknown as AgentRestoreResponse;
  assert.equal(acceptRestoreAnswer(answer, "api-audit", 4, 4), true);
  assert.equal(acceptRestoreAnswer(answer, "web-vulns", 4, 4), false, "another role was opened");
  assert.equal(acceptRestoreAnswer(answer, "api-audit", 3, 4), false, "a newer call superseded it");
});
