/**
 * Pure text behind the run's usage panel, its unknown-cost note, the next
 * attempt line and the mode label — everything read from `run.autonomy` of
 * `GET /pwnagent/state` (`docs/api.md` "Pause and resume").
 *
 * No DOM, no network and no clock read: every function that needs "now"
 * receives it as `nowMs`. Nothing here decides a state, a limit or a
 * percentage the server did not publish: a missing value (`null`, absent on
 * an older server, or not a finite number) is "Not measured" / `null`, never
 * zero and never a guess.
 */
import type {
  RunAutonomy,
  RunAutonomyLimits,
  RunAutonomyNextAttempt,
  RunAutonomyUsage,
  RunAutonomyUsageHost,
} from "../../api/pwnagent/types.ts";
import { formatDuration } from "./boardModel.ts";

/** The object these functions read: `run.autonomy`, or `null` when the run has none. */
export type RunAutonomyLike = RunAutonomy;

/** The five limit keys of the contract, in the order the panel shows them. */
export type RunUsageKey = "cost_usd" | "duration_s" | "llm_calls" | "requests_per_host" | "idle_turns";

/** One row of the usage panel. */
export interface RunUsageRow {
  key: RunUsageKey;
  /** "Cost", "Active time", "Model calls", "Requests per host", "Turns without progress". */
  label: string;
  /** The measured figure, or "Not measured" when the server sent none. */
  usedText: string;
  /** The run's limit for this key, or `null` when the run has none. */
  limitText: string | null;
  /** `used / limit` clamped to 0..1, or `null` when either side is unknown. */
  ratio: number | null;
  /** Only on `requests_per_host`: the hosts the server sent, by requests. */
  hosts?: RunAutonomyUsageHost[];
}

/** What the server said is still to come for this run, ready to print. */
export interface RunNextAttemptView {
  /** "Retrying", "Continuing" or "Next attempt" for an unknown kind. */
  title: string;
  /** The instant with its zone, or `null` when the server sent none usable. */
  at: string | null;
  /** "Attempt 2 of 5", "Attempt 2", or `null` when the attempt number is unusable. */
  attemptText: string | null;
  /** The server's own reason, trimmed, or `null` when it sent none. */
  reason: string | null;
}

const ROW_LABELS: ReadonlyArray<{ key: RunUsageKey; label: string }> = [
  { key: "cost_usd", label: "Cost" },
  { key: "duration_s", label: "Active time" },
  { key: "llm_calls", label: "Model calls" },
  { key: "requests_per_host", label: "Requests per host" },
  { key: "idle_turns", label: "Turns without progress" },
];

const NOT_MEASURED = "Not measured";

/** A measured figure: a real number (0 included). Anything else is "not measured". */
function finite(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function trimmed(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const text = value.trim();
  return text === "" ? null : text;
}

function asUsage(autonomy: RunAutonomyLike | null | undefined): RunAutonomyUsage | null {
  const usage = autonomy?.usage;
  return usage !== null && typeof usage === "object" ? usage : null;
}

function asLimits(autonomy: RunAutonomyLike | null | undefined): RunAutonomyLimits | null {
  const limits = autonomy?.limits;
  return limits !== null && typeof limits === "object" ? limits : null;
}

/** "$1.25", "$0.00"; a positive amount under one cent is "<$0.01". Never a guess. */
function formatCost(value: number | null): string | null {
  if (value === null) return null;
  if (value > 0 && value < 0.01) return "<$0.01";
  return `$${value.toFixed(2)}`;
}

/**
 * The measured figure of one key as text, or `null` when the server sent none.
 * `duration_s` reuses the board's duration formatter ("2h 15m").
 */
function usedTextOf(key: RunUsageKey, value: number | null): string | null {
  if (value === null) return null;
  if (key === "cost_usd") return formatCost(value);
  if (key === "duration_s") return formatDuration(value);
  return String(value);
}

/**
 * The hosts the server counted requests for, in the order it sent them, with
 * `sent` kept only when it is a real number. An unknown `exhausted` reads
 * `false` (the flag is the server's and only `true` says it is exhausted).
 */
function hostsOf(usage: RunAutonomyUsage | null): RunAutonomyUsageHost[] {
  const raw = usage?.requests;
  if (!Array.isArray(raw)) return [];
  const hosts: RunAutonomyUsageHost[] = [];
  for (const entry of raw) {
    if (entry === null || typeof entry !== "object") continue;
    const host = typeof entry.host === "string" ? entry.host : "";
    if (host === "") continue;
    hosts.push({ host, sent: finite(entry.sent), exhausted: entry.exhausted === true });
  }
  return hosts;
}

/** The host with the most requests sent, or `null` when none has a measured count. */
function busiestHost(hosts: ReadonlyArray<RunAutonomyUsageHost>): RunAutonomyUsageHost | null {
  let best: RunAutonomyUsageHost | null = null;
  for (const host of hosts) {
    if (host.sent === null) continue;
    if (best === null || (best.sent !== null && host.sent > best.sent)) best = host;
  }
  return best;
}

/**
 * The five usage rows, in the contract's order.
 *
 * `usedText` is "Not measured" (ratio `null`, never 0) when the figure is
 * missing, `null` or not finite. The limit is the run's own (`autonomy.limits`
 * may be `null` on an older run): a `null` limit prints `limitText: null` and
 * ratio `null`, never a division. `ratio` is `used / limit` clamped to 0..1,
 * so a run past its limit reads exactly 1. For `requests_per_host` the figure
 * is the busiest host's `sent`, and `hosts` carries every host the server sent.
 *
 * `autonomy` or `autonomy.usage` `null` means nothing was measured: every row
 * reads "Not measured" (the limits, when present, still print).
 */
export function usageRows(autonomy: RunAutonomyLike | null | undefined): RunUsageRow[] {
  const usage = asUsage(autonomy);
  const limits = asLimits(autonomy);
  const hosts = hostsOf(usage);
  const busiest = busiestHost(hosts);
  return ROW_LABELS.map(({ key, label }) => {
    const value = key === "requests_per_host" ? (busiest?.sent ?? null) : finite(usage?.[key]);
    const limit = finite(limits?.[key]);
    const usedText = usedTextOf(key, value) ?? NOT_MEASURED;
    const limitText = limit === null ? null : usedTextOf(key, limit);
    const ratio =
      value === null || limit === null || limit <= 0 ? null : Math.min(1, Math.max(0, value / limit));
    const row: RunUsageRow = { key, label, usedText, limitText, ratio };
    if (key === "requests_per_host") row.hosts = hosts;
    return row;
  });
}

/**
 * The note under the cost when the server counted calls that reported no
 * price: "3 calls had no price and are not included." (singular for one).
 * `null` when there is none to say (a missing count reads as zero).
 */
export function unknownCostNote(autonomy: RunAutonomyLike | null | undefined): string | null {
  const count = finite(asUsage(autonomy)?.cost_unknown_calls);
  if (count === null || count <= 0) return null;
  const n = Math.trunc(count);
  if (n <= 0) return null;
  const calls = n === 1 ? "1 call had" : `${n} calls had`;
  return `${calls} no price and ${n === 1 ? "is" : "are"} not included.`;
}

/**
 * The next attempt line: `null` when the run has none, or when its state is
 * `paused`, `pausing` or `closed` (a held or ended run is not counting down).
 *
 * `at` is the server's stamp only when it carries a zone and parses as a
 * date; without a zone it would be read as the browser's local time, so it
 * reads `null` and never throws. `attemptText` is "Attempt 2 of 5", or
 * "Attempt 2" when `max_attempts` is `null`; an attempt that is not a whole
 * number ≥ 1 reads `null`. An unknown `kind` still shows the line, with the
 * title "Next attempt".
 */
export function nextAttemptView(autonomy: RunAutonomyLike | null | undefined): RunNextAttemptView | null {
  if (!autonomy) return null;
  const state = trimmed(autonomy.state);
  if (state === "paused" || state === "pausing" || state === "closed") return null;
  const next = autonomy.next_attempt;
  if (!next || typeof next !== "object") return null;
  const kind = trimmed(next.kind);
  const title = kind === "retry" ? "Retrying" : kind === "continue" ? "Continuing" : "Next attempt";
  const attempt = finite(next.attempt);
  const maxAttempts = finite(next.max_attempts);
  let attemptText: string | null = null;
  if (attempt !== null && Number.isInteger(attempt) && attempt >= 1) {
    attemptText =
      maxAttempts !== null && Number.isInteger(maxAttempts) && maxAttempts >= 1
        ? `Attempt ${attempt} of ${maxAttempts}`
        : `Attempt ${attempt}`;
  }
  return {
    title,
    at: zonedInstant(next.at),
    attemptText,
    reason: trimmed(next.reason),
  };
}

/** An ISO 8601 instant WITH a zone that parses; otherwise `null`, never a throw. */
function zonedInstant(value: unknown): string | null {
  const text = trimmed(value);
  if (text === null) return null;
  const hasZone = /Z$/i.test(text) || /[+-]\d{2}:?\d{2}$/.test(text);
  if (!hasZone) return null;
  return Number.isNaN(Date.parse(text)) ? null : text;
}

/**
 * Countdown to an instant, from the `nowMs` the caller read:
 * "in 45s", "in 3m 20s", "in 1h 5m"; "any moment now" once the instant has
 * passed (or is right now). `null` when there is no usable instant.
 */
export function countdownText(at: string | null | undefined, nowMs: number): string | null {
  if (typeof at !== "string") return null;
  const text = at.trim();
  if (text === "") return null;
  const target = Date.parse(text);
  if (Number.isNaN(target) || !Number.isFinite(nowMs)) return null;
  const seconds = Math.ceil((target - nowMs) / 1000);
  if (seconds <= 0) return "any moment now";
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  if (hours > 0) return `in ${hours}h ${minutes}m`;
  if (minutes > 0) return `in ${minutes}m ${secs}s`;
  return `in ${secs}s`;
}

/**
 * The run's own mode in words: "Ask me", "YOLO", "Supervised"; `null` for an
 * older run (`mode: null`) or a value this page does not know (never a guess).
 */
export function runModeLabel(mode: string | null | undefined): string | null {
  switch (trimmed(mode)) {
    case "ask_me":
      return "Ask me";
    case "yolo":
      return "YOLO";
    case "supervised":
      return "Supervised";
    default:
      return null;
  }
}
