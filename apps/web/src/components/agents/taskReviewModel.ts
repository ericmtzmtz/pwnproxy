/**
 * Pure rules for the task-detail sections added by the board contract
 * (`openspec/changes/pwnagent-framework-gaps/contracts/board-api.md`,
 * sections 1, 2 and 3).
 *
 * The server decides every value; this file only joins what the server
 * publishes (`acceptance` with `criteria_result` by `id`) and puts its
 * vocabulary in words. Anything absent, malformed or unknown reads as "no
 * data" — never as 0, never as a guessed label — and an unknown value from a
 * newer server keeps the server's own text, painted neutral.
 *
 * No DOM, no network: `taskReviewModel.test.ts` drives every rule.
 */

/** Longest discard reason the server accepts (`PATCH /board reason`, 1..500). */
export const DISCARD_REASON_MAX = 500;

/** One criterion of a task's `acceptance` (contract section 1). */
export interface AcceptanceCriterion {
  id: string;
  text: string;
}

/** One answered criterion of `criteria_result` (contract section 1). */
export interface CriteriaResultEntry {
  id: string;
  /** `yes`, `no` or `unknown`; any other value is kept as text, neutral. */
  met: string;
  /** Free-text evidence, or null. */
  evidence: string | null;
}

/**
 * One acceptance criterion joined with its answer:
 * - `met`: "Met"
 * - `not_met`: "Not met"
 * - `unknown`: "Unknown"
 * - `unanswered`: no `criteria_result` entry carries this criterion's id
 *   (or `criteria_result` is still null: the task has not closed)
 * - `unrecognized`: the server sent a `met` value this UI does not know
 */
export type CriterionOutcome = "met" | "not_met" | "unknown" | "unanswered" | "unrecognized";

export interface CriterionRow {
  id: string;
  text: string;
  outcome: CriterionOutcome;
  /** Text the chip prints (the server's own text for `unrecognized`). */
  label: string;
  /** The `evidence` string, or null when there is none. */
  evidence: string | null;
}

const MET_LABELS: Record<string, { outcome: CriterionOutcome; label: string }> = {
  yes: { outcome: "met", label: "Met" },
  no: { outcome: "not_met", label: "Not met" },
  unknown: { outcome: "unknown", label: "Unknown" },
};

const UNANSWERED: { outcome: CriterionOutcome; label: string } = {
  outcome: "unanswered",
  label: "No result",
};

function textOf(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

function textList(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

/** Valid `acceptance` criteria (unique ids, non-blank text), in server order. */
export function acceptanceRows(value: unknown): AcceptanceCriterion[] {
  const rows: AcceptanceCriterion[] = [];
  const seen = new Set<string>();
  for (const item of textList(value)) {
    if (!item || typeof item !== "object") continue;
    const raw = item as { id?: unknown; text?: unknown };
    const id = textOf(raw.id);
    const text = textOf(raw.text);
    if (id === null || text === null || seen.has(id)) continue;
    seen.add(id);
    rows.push({ id, text });
  }
  return rows;
}

/**
 * `acceptance` and `criteria_result` joined by `id`, in the order the
 * criteria were published. A criterion with no answer reads "No result"; a
 * result entry whose id matches no criterion is not shown (the criteria are
 * the list; the answer list is a lookup, contract section 1).
 */
export function criterionRows(acceptance: unknown, criteriaResult: unknown): CriterionRow[] {
  const answers = new Map<string, { met: unknown; evidence: unknown }>();
  for (const item of textList(criteriaResult)) {
    if (!item || typeof item !== "object") continue;
    const raw = item as { id?: unknown; met?: unknown; evidence?: unknown };
    const id = textOf(raw.id);
    if (id === null || answers.has(id)) continue;
    answers.set(id, { met: raw.met, evidence: raw.evidence });
  }
  return acceptanceRows(acceptance).map((criterion) => {
    const answer = answers.get(criterion.id);
    if (answer === undefined) {
      return { ...criterion, outcome: UNANSWERED.outcome, label: UNANSWERED.label, evidence: null };
    }
    const met = typeof answer.met === "string" ? answer.met.trim() : "";
    const known = MET_LABELS[met];
    return {
      ...criterion,
      outcome: known !== undefined ? known.outcome : "unrecognized",
      label: known !== undefined ? known.label : met || "No result",
      evidence: textOf(answer.evidence),
    };
  });
}

/**
 * How a specialist closed the task (`result`, contract section 1), in words,
 * or null when there is no result to show. An unknown value keeps the
 * server's own text (never guessed) and carries a neutral tone.
 */
export interface ResultView {
  /** `candidate`, `clean`, `partial`, `blocked` or `unknown`. */
  id: string;
  label: string;
  /** Neutral tone for an unknown value; the caller never paints it red. */
  unknown: boolean;
}

const RESULTS: Record<string, string> = {
  candidate: "Candidate",
  clean: "Clean",
  partial: "Partial",
  blocked: "Blocked",
};

export function taskResultView(value: unknown): ResultView | null {
  const raw = typeof value === "string" ? value.trim() : "";
  if (!raw) return null;
  const label = RESULTS[raw];
  if (label !== undefined) return { id: raw, label, unknown: false };
  return { id: "unknown", label: raw, unknown: true };
}

/**
 * A verifier's verdict (`verdict` of a review, or `review.verdict` of a
 * reviewed task; contract section 1). `refuted` is a finding about the task,
 * not a failure: it is never painted red. An unknown verdict is neutral.
 */
export interface VerdictView {
  /** `upheld`, `refuted`, `inconclusive` or `unknown`. */
  id: string;
  label: string;
  /** True for any value this UI does not know: painted neutral. */
  unknown: boolean;
}

const VERDICTS: Record<string, string> = {
  upheld: "Upheld",
  refuted: "Refuted",
  inconclusive: "Inconclusive",
};

export function verdictView(value: unknown): VerdictView | null {
  const raw = typeof value === "string" ? value.trim() : "";
  if (!raw) return null;
  const label = VERDICTS[raw];
  if (label !== undefined) return { id: raw, label, unknown: false };
  return { id: "unknown", label: raw, unknown: true };
}

/** The `review` object of a reviewed task (contract section 1), or null. */
export interface ReviewView {
  taskId: string | null;
  /** Server status of the review task (`done`, `in_progress`...), or null. */
  status: string | null;
  verdict: VerdictView | null;
  reasons: string | null;
}

export function reviewView(value: unknown): ReviewView | null {
  if (!value || typeof value !== "object") return null;
  const raw = value as { task_id?: unknown; status?: unknown; verdict?: unknown; reasons?: unknown };
  const taskId = textOf(raw.task_id);
  const status = textOf(raw.status);
  const verdict = verdictView(raw.verdict);
  const reasons = textOf(raw.reasons);
  if (taskId === null && status === null && verdict === null && reasons === null) return null;
  return { taskId, status, verdict, reasons };
}

/** `waiting.kind` of a task waiting for a person (contract section 2). */
export type WaitingKind = "account" | "question" | "approval" | "unknown";

export interface WaitingView {
  kind: WaitingKind;
  /** The server's own kind text when it is one this UI does not know. */
  kindLabel: string;
  /** The waiting text (`waiting.text`), or null when the server sent none. */
  text: string | null;
}

const WAITING_LABELS: Record<string, string> = {
  account: "Needs your account",
  question: "Needs an answer",
  approval: "Needs your approval",
};

/** The exact instruction the contract (§2) requires for an `account` wait. */
export const ACCOUNT_WAIT_INSTRUCTION =
  "Sign in from your own browser through the proxy, then reply that you are done. " +
  "Do not write passwords or codes in the chat.";

export function waitingView(value: unknown): WaitingView | null {
  if (!value || typeof value !== "object") return null;
  const raw = value as { kind?: unknown; text?: unknown };
  const kind = typeof raw.kind === "string" ? raw.kind.trim() : "";
  if (!kind) return null;
  const label = WAITING_LABELS[kind];
  return {
    kind: label !== undefined ? (kind as WaitingKind) : "unknown",
    kindLabel: label !== undefined ? label : kind,
    text: textOf(raw.text),
  };
}

/** The `proposal` object of a task a specialist proposed (contract §1), or null. */
export interface ProposalView {
  byRole: string | null;
  reason: string | null;
  evidenceCount: number;
}

export function proposalView(value: unknown): ProposalView | null {
  if (!value || typeof value !== "object") return null;
  const raw = value as { by_role?: unknown; reason?: unknown; evidence?: unknown };
  const byRole = textOf(raw.by_role);
  const reason = textOf(raw.reason);
  const evidence = textList(raw.evidence).filter(
    (item) => item !== null && typeof item === "object",
  );
  if (byRole === null && reason === null && evidence.length === 0) return null;
  return { byRole, reason, evidenceCount: evidence.length };
}

/** `discard_reason` of a discarded task, or null (contract section 1). */
export function discardReasonText(value: unknown): string | null {
  return textOf(value);
}

/**
 * The body of `PATCH /pwnagent/board/{id}` for a discard, from the trimmed
 * reason box: `{status: "discarded"}` with no reason when the box is blank,
 * else `{status: "discarded", reason}`. The server validates the length (1..500)
 * and answers `422` above it, so the caller checks {@link reasonTooLong} first.
 */
export function discardPatchBody(reason: string): { status: "discarded"; reason?: string } {
  const trimmed = reason.trim();
  if (trimmed === "") return { status: "discarded" };
  return { status: "discarded", reason: trimmed };
}

/** True when the trimmed reason exceeds the server's 500-character limit. */
export function reasonTooLong(reason: string): boolean {
  return reason.trim().length > DISCARD_REASON_MAX;
}
