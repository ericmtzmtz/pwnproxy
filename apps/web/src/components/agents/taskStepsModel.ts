/**
 * Pure rules for the "Steps" section of the task detail
 * (`GET /pwnagent/board/{task_id}/steps`, contract not yet in master).
 *
 * The server is the only source of steps; this file merges pages by `seq`,
 * works out the cursor of the next read and puts the server vocabulary in
 * words. Every text coming from the target (`text`, `arguments`, `result`) is
 * data: it is returned as a plain string, never parsed as HTML or Markdown
 * and never turned into a link.
 *
 * No DOM, no network: `taskSteps.test.ts` drives every rule.
 */

import type { PwnAgentStep, PwnAgentStepCall } from "@/api/pwnagent/types";

/**
 * Merge one page of steps into the list already on screen, by `seq`:
 * - a `seq` already present is REPLACED (a `pending` call gets its result
 *   later under the same `seq`);
 * - the result is ordered by `seq`, whatever order the page came in;
 * - when nothing changed (no new `seq`, and every replaced step is deep-equal)
 *   the SAME array reference is returned, so a caller can skip a repaint.
 */
export function mergeSteps(current: readonly PwnAgentStep[], incoming: readonly PwnAgentStep[]): PwnAgentStep[] {
  if (incoming.length === 0) return current as PwnAgentStep[];
  const bySeq = new Map<number, PwnAgentStep>();
  for (const step of current) bySeq.set(step.seq, step);
  let changed = false;
  for (const step of incoming) {
    const before = bySeq.get(step.seq);
    if (before === undefined) {
      bySeq.set(step.seq, step);
      changed = true;
      continue;
    }
    if (!stepsEqual(before, step)) {
      bySeq.set(step.seq, step);
      changed = true;
    }
  }
  if (!changed) return current as PwnAgentStep[];
  return [...bySeq.values()].sort((a, b) => a.seq - b.seq);
}

/** Deep equality of two steps as the server publishes them (same fields, same order). */
export function stepsEqual(a: PwnAgentStep, b: PwnAgentStep): boolean {
  if (a === b) return true;
  if (
    a.seq !== b.seq ||
    a.attempt !== b.attempt ||
    a.step !== b.step ||
    a.at !== b.at ||
    a.text !== b.text
  ) {
    return false;
  }
  if (a.calls.length !== b.calls.length) return false;
  for (let i = 0; i < a.calls.length; i += 1) {
    if (!callsEqual(a.calls[i], b.calls[i])) return false;
  }
  return true;
}

function callsEqual(a: PwnAgentStepCall, b: PwnAgentStepCall): boolean {
  return (
    a.tool === b.tool &&
    a.arguments === b.arguments &&
    a.status === b.status &&
    a.result === b.result &&
    a.result_truncated === b.result_truncated
  );
}

/** True when any call of the step is still `pending`. */
export function hasPendingCall(step: PwnAgentStep): boolean {
  return step.calls.some((call) => call.status === "pending");
}

/**
 * The `after` cursor of the next read: the `seq` just BEFORE the oldest step
 * that still carries a `pending` call, so that step (and everything after it)
 * is read again and the call, answered later under the same `seq`, replaces
 * the pending one. With no pending step it is the highest `seq` read (`0`
 * when nothing was read yet).
 */
export function resumeCursor(steps: readonly PwnAgentStep[]): number {
  let oldestPending: number | null = null;
  let highest = 0;
  for (const step of steps) {
    if (step.seq > highest) highest = step.seq;
    if (hasPendingCall(step) && (oldestPending === null || step.seq < oldestPending)) {
      oldestPending = step.seq;
    }
  }
  if (oldestPending !== null) return Math.max(0, oldestPending - 1);
  return highest;
}

/** One group of the list: an attempt and its steps, ascending by `seq`. */
export interface StepGroup {
  /** The attempt as the server sent it. */
  id: number;
  /** `Attempt 2`, or null when the task has a single attempt (no heading). */
  label: string | null;
  steps: PwnAgentStep[];
}

/**
 * Steps grouped by `attempt`, ascending by `seq` inside each group. Groups
 * appear only when the task has more than one attempt: a single attempt has
 * no heading at all (`label: null`) and never reads "Attempt 1". If an
 * attempt number is missing from the steps, the highest one still decides
 * (something was relaunched), so the headings are shown.
 */
export function groupByAttempt(steps: readonly PwnAgentStep[]): StepGroup[] {
  const ordered = [...steps].sort((a, b) => a.seq - b.seq);
  const ids: number[] = [];
  for (const step of ordered) if (!ids.includes(step.attempt)) ids.push(step.attempt);
  ids.sort((a, b) => a - b);
  const multiple = ids.length > 1;
  return ids.map((id) => ({
    id,
    label: multiple ? `Attempt ${id}` : null,
    steps: ordered.filter((step) => step.attempt === id),
  }));
}

/**
 * `arguments` of a call, ready to print: the same JSON with indentation when
 * it parses (compact server text reads better in a block), the text exactly
 * as it came when it is not valid JSON (never throws, never drops it).
 */
export function formatArguments(raw: string): string {
  try {
    const parsed: unknown = JSON.parse(raw);
    return JSON.stringify(parsed, null, 2) ?? raw;
  } catch {
    return raw;
  }
}

/** Tone of a call status: failed is danger, running is active, the rest neutral. */
export type CallTone = "ok" | "error" | "pending" | "unknown";

export interface CallStatusView {
  /** `ok`, `error`, `pending`, or `unknown` for a value this UI does not know. */
  tone: CallTone;
  /** The word printed: Done, Failed, Running, or the server's own text. */
  label: string;
}

/**
 * Status of a call in words: `ok` -> "Done", `error` -> "Failed", `pending` ->
 * "Running"; any other value keeps the server's own text (neutral tone, never
 * guessed). Blank is "No status".
 */
export function callStatusView(status: unknown): CallStatusView {
  const raw = typeof status === "string" ? status.trim() : "";
  if (raw === "ok") return { tone: "ok", label: "Done" };
  if (raw === "error") return { tone: "error", label: "Failed" };
  if (raw === "pending") return { tone: "pending", label: "Running" };
  return { tone: "unknown", label: raw || "No status" };
}

/**
 * Text of a call's result block:
 * - a finished call (any non-pending status) with `null`, an empty string or
 *   blank-only text reads "No result" - never a blank block (the server sends
 *   `""` for a call that ended with nothing to say, and `null` only while the
 *   call is pending);
 * - a `pending` call with no result yet reads "Waiting for the result…";
 * - any real text is the result exactly as it came (never trimmed).
 * `waiting` / `none` tell the caller which case it got.
 */
export interface CallResultView {
  text: string;
  waiting: boolean;
  none: boolean;
}

export function callResultView(call: PwnAgentStepCall): CallResultView {
  const pending = callStatusView(call.status).tone === "pending";
  if (!pending && (call.result === null || call.result.trim() === "")) {
    return { text: "No result", waiting: false, none: true };
  }
  if (typeof call.result === "string") return { text: call.result, waiting: false, none: false };
  return pending
    ? { text: "Waiting for the result…", waiting: true, none: false }
    : { text: "No result", waiting: false, none: true };
}

/** Note printed under a cut result, or null when the result is whole. */
export const TRUNCATED_NOTE = "Result shortened.";

export function truncatedNote(call: PwnAgentStepCall): string | null {
  return call.result_truncated === true ? TRUNCATED_NOTE : null;
}

/** Summary line of the section: "Steps", or "Steps · 12" once steps were read. */
export function stepsSummary(loaded: boolean, count: number): string {
  return loaded ? `Steps · ${count}` : "Steps";
}

/**
 * What the section paints:
 * - `loading`: first read on the wire, nothing to paint yet;
 * - `empty`: read finished with nothing, task running (`in_progress`);
 * - `empty-done`: read finished with nothing, any other task;
 * - `failed`: the read failed and there is nothing on screen (Retry only);
 * - `unavailable`: `404` (the task is gone or the server has no such route);
 * - `list`: steps on screen (a failed re-read keeps them and adds a note).
 */
export type StepsState = "loading" | "empty" | "empty-done" | "failed" | "unavailable" | "list";

export function stepsStateFor(args: {
  loaded: boolean;
  count: number;
  failed: boolean;
  unavailable: boolean;
  inProgress: boolean;
}): StepsState {
  if (args.unavailable) return "unavailable";
  if (args.count > 0) return "list";
  if (args.failed) return "failed";
  if (!args.loaded) return "loading";
  return args.inProgress ? "empty" : "empty-done";
}

/** The exact words the section prints for each empty/error state. */
export const STEPS_TEXT = {
  loading: "Loading steps…",
  empty: "No steps yet.",
  emptyDone: "No steps were recorded for this task.",
  failed: "Could not load the steps.",
  unavailable: "Steps are not available for this task.",
  retry: "Retry",
  loadMore: "Load more steps",
} as const;
