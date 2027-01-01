/**
 * Pure text/logic of the Coverage tab of the Agents bottom drawer.
 *
 * The server decides the numbers: `covered`, `total`, `percent`, `gaps`,
 * `gaps_total`, `tasks.*`, `cost`, `reviewed`/`refuted`/`refuted_percent` and
 * `proposals.*` are shown as they arrive. Nothing here recomputes a count, a
 * limit or a percentage, and a `null`/absent value is "No data" — never `0`.
 *
 * The wording of the coverage line is the contract's own ("hosts with finished
 * work"), never "safe" or "complete": a covered host only means it has a
 * finished task, not that it was tested in full.
 */
import type {
  RunCoverage,
  RunMetrics,
  RoleCounters,
  RoleProposalCounters,
} from "@/api/pwnagent/insights/types";

/** Placeholder for a value the server did not compute (`null`/absent), never `0`. */
export const NO_DATA = "No data";

/** Placeholder for a ratio the server left undefined (`reviewed: 0`). */
export const NO_RATIO = "—";

/**
 * The headline line of the coverage panel, from the server's own numbers:
 * "Hosts with finished work: 3 of 5 (60%)". A `null` host count or percent
 * reads "No data" instead of inventing a zero.
 */
export function coverageHeadline(coverage: RunCoverage): string {
  const hosts = coverage.hosts;
  if (hosts === null || hosts === undefined) {
    return `Hosts with finished work: ${NO_DATA}`;
  }
  const covered = hostCount(hosts.covered);
  const total = hostCount(hosts.total);
  const percent = hosts.percent === null || hosts.percent === undefined ? NO_DATA : `${hosts.percent}%`;
  return `Hosts with finished work: ${covered} of ${total} (${percent})`;
}

function hostCount(value: number | null | undefined): string {
  return value === null || value === undefined ? NO_DATA : String(value);
}

/**
 * The "showing" note under the gap list, or `null` when every gap is already
 * listed. `gaps_total` is the server's total; the length of `gaps` is what it
 * sent (up to its own limit).
 */
export function gapsShowingNote(coverage: RunCoverage): string | null {
  const shown = coverage.gaps?.length ?? 0;
  const total = coverage.gaps_total;
  if (total === null || total === undefined) return null;
  if (total <= shown) return null;
  return `Showing ${shown} of ${total}`;
}

/** One gap row as the panel paints it (host + the server's reason verbatim). */
export interface GapRow {
  host: string;
  reason: string;
}

/** The gaps the server sent (never more than `gaps_total`); empty when none. */
export function gapRows(coverage: RunCoverage): GapRow[] {
  const gaps = coverage.gaps ?? [];
  return gaps.map((gap) => ({
    host: typeof gap.host === "string" ? gap.host : "",
    reason: typeof gap.reason === "string" ? gap.reason : "",
  }));
}

/** One task counter column: the contract's key, its header label and its hint. */
export interface TaskColumn {
  key: keyof RoleCounters;
  label: string;
  hint: string;
}

/** The eight task counters of the contract, in the order the table paints them. */
export const TASK_COLUMNS: ReadonlyArray<TaskColumn> = [
  { key: "total", label: "Total", hint: "Tasks this role worked" },
  { key: "open", label: "Open", hint: "Not closed yet" },
  { key: "candidate", label: "Candidate", hint: "Closed as a candidate" },
  { key: "clean", label: "Clean", hint: "Closed clean" },
  { key: "partial", label: "Partial", hint: "Closed partial" },
  { key: "blocked", label: "Blocked", hint: "Closed blocked" },
  { key: "discarded", label: "Discarded", hint: "Discarded, not counted as a result" },
  { key: "unknown", label: "Unknown", hint: "Closed with no result recorded" },
];

/** The five proposal counters, in the order the table paints them. */
export const PROPOSAL_COLUMNS: ReadonlyArray<{
  key: keyof RoleProposalCounters;
  label: string;
  hint: string;
}> = [
  { key: "proposed", label: "Proposed", hint: "Leads this role proposed" },
  { key: "approved", label: "Approved", hint: "Leads ever dispatched" },
  { key: "discarded", label: "Discarded", hint: "Proposed leads discarded" },
  { key: "pending", label: "Pending", hint: "Proposed leads waiting for a decision" },
  { key: "useful", label: "Useful", hint: "Approved leads closed candidate and not refuted" },
];

/** A counter cell: its text and whether it is a zero (painted grey, not hidden). */
export interface CounterCell {
  text: string;
  /** True when the server sent a real `0`, so the cell is painted muted. */
  zero: boolean;
  /** True when the server did not send a number at all (never painted as `0`). */
  missing: boolean;
}

function counterCell(value: number | null | undefined): CounterCell {
  if (value === null || value === undefined) {
    return { text: NO_DATA, zero: false, missing: true };
  }
  return { text: String(value), zero: value === 0, missing: false };
}

/** The eight task cells of one role row, in {@link TASK_COLUMNS} order. */
export function taskCells(row: RoleCounters | null | undefined): CounterCell[] {
  return TASK_COLUMNS.map((column) => counterCell(row?.[column.key]));
}

/** The cells of the {@link visibleTaskColumns} of a run, in the same order. */
export function visibleTaskCells(
  row: RoleCounters | null | undefined,
  columns: ReadonlyArray<TaskColumn>,
): CounterCell[] {
  return columns.map((column) => counterCell(row?.[column.key]));
}

/**
 * The task columns the table shows for a whole run, in {@link TASK_COLUMNS}
 * order.
 *
 * "Unknown" ("Closed with no result recorded") is kept only when some role in
 * the run has an `unknown` count other than `0` — a role the server did not
 * send it for counts as 0 for this purpose (`unknown` is not a computed state
 * here, just whether the column carries any data at all). Every other task
 * column is always shown: they are the contract's main breakdown.
 */
export function visibleTaskColumns(metrics: Pick<RunMetrics, "roles">): TaskColumn[] {
  const roles = metrics.roles ?? [];
  const hasUnknown = roles.some((row) => {
    const value = row.tasks?.unknown;
    return value !== null && value !== undefined && value !== 0;
  });
  return TASK_COLUMNS.filter((column) => column.key !== "unknown" || hasUnknown);
}

/** The five proposal cells of one role row, in {@link PROPOSAL_COLUMNS} order. */
export function proposalCells(row: RoleProposalCounters | null | undefined): CounterCell[] {
  return PROPOSAL_COLUMNS.map((column) => counterCell(row?.[column.key]));
}

/**
 * The cost cell text: the USD figure, or "No data" when the server sent `null`.
 *
 * A positive cost under half a cent is shown as "<$0.01": rounding it to two
 * decimals would read "$0.00", the one thing a real (non-zero) spend must not
 * look like. A true `0` stays "$0.00"; the threshold is half a cent, the
 * point where two-decimal rounding would show "$0.01" or more.
 */
export function costText(cost: number | null | undefined): string {
  if (cost === null || cost === undefined) return NO_DATA;
  if (cost > 0 && cost < 0.005) return "<$0.01";
  return `$${cost.toFixed(2)}`;
}

/**
 * The "calls without a price" note under the cost, or `null` when there are
 * none (or the server did not count them). `cost_unknown_calls: null` means the
 * server has no ledger row for this role: it is not "0 calls without a price".
 * One call reads "call", never "1 calls".
 */
export function costUnknownNote(unknownCalls: number | null | undefined): string | null {
  if (unknownCalls === null || unknownCalls === undefined) return null;
  if (unknownCalls <= 0) return null;
  const noun = unknownCalls === 1 ? "call" : "calls";
  return `+ ${unknownCalls} ${noun} without a price`;
}

/** The refuted ratio cell: the percent, or "—" when `refuted_percent` is `null`. */
export function refutedPercentText(percent: number | null | undefined): string {
  if (percent === null || percent === undefined) return NO_RATIO;
  return `${percent}%`;
}

/** A reviewed/refuted cell pair of one role row. */
export interface ReviewCells {
  reviewed: CounterCell;
  refuted: CounterCell;
  /** `refuted_percent` as text, "—" when the server left it `null`. */
  percent: string;
}

/** The review cells of one role row. */
export function reviewCells(
  row: Pick<RunMetrics["roles"][number], "reviewed" | "refuted" | "refuted_percent"> | null | undefined,
): ReviewCells {
  return {
    reviewed: counterCell(row?.reviewed),
    refuted: counterCell(row?.refuted),
    percent: refutedPercentText(row?.refuted_percent),
  };
}

/**
 * The role rows of the metrics answer, sorted by the display name the table
 * shows (the catalog name when known, else the key-derived label). The role
 * key stays on the row so callers can resolve the display name themselves.
 * An empty `roles` list stays empty: no synthetic row is invented.
 */
export function sortedRoles(metrics: RunMetrics, displayName: (role: string) => string): RunMetrics["roles"] {
  const rows = metrics.roles ?? [];
  return [...rows].sort((a, b) => {
    const left = displayName(a.role);
    const right = displayName(b.role);
    const byName = left.localeCompare(right, undefined, { sensitivity: "base" });
    if (byName !== 0) return byName;
    return a.role.localeCompare(b.role);
  });
}
