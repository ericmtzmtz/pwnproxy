/**
 * Live feedback of a Cartographer run: the words, the clock and the poll
 * state machine.
 *
 * Everything here is a PURE function so the page only wires it: the server
 * reports `progress_detail` (a phase name plus whatever that phase can really
 * count), and these helpers turn it into ONE human line, an elapsed time taken
 * from the task's own `created_at`, and the next state of the 1-second poll
 * (including the retry after a dropped connection and the "task is gone" 404).
 *
 * Rules that matter:
 *  - a phase the server did not name (or an unknown/new one) reads as
 *    "Running": the internal key is never shown to a person;
 *  - counters are shown ONLY when they were reported: no invented totals and
 *    absolutely no "time remaining";
 *  - elapsed time is clamped at 0, so a skewed browser clock can never show a
 *    negative duration, and it keeps counting from `created_at` after a reload
 *    or a round trip to another page;
 *  - a network hiccup (or a 5xx) is NOT the end of the run: the poll keeps
 *    going with a growing wait (up to ~5 s) and the page says "Connection
 *    lost — retrying"; only a 404 (the task is gone) stops the follow, and a
 *    401/403 stops it too (retrying every second against an invalid token
 *    would be useless): the page then shows the app's token text or the
 *    server's own error.
 */

import { publishedEndpointTotal } from "./pageTabs.ts";
import type { CartographerMapResponse } from "../../api/cartographer/types.ts";

/** Shape the server sends as `progress_detail` (live, in-memory, never stored). */
export interface ProgressDetail {
  phase: string;
  current: number | null;
  total: number | null;
  cached: number | null;
}

/** One line per phase the server can report, in plain words. */
const PHASE_LABELS: Record<string, string> = {
  catalog: "Reading captured traffic",
  manifest: "Reading captured traffic",
  static_assets: "Fetching script files",
  slicing: "Reading JavaScript",
  extension: "Scanning the extension",
  routes: "Matching routes",
  semantic: "Reviewing risky routes",
  saving: "Saving the map",
  node_labels: "Naming hosts and routes",
};

/**
 * The human phrase for a phase. `null`/unknown reads as "Running" — never the
 * internal key, which is a server detail a person has no use for.
 */
export function phaseLabel(phase: string | null | undefined): string {
  if (typeof phase !== "string" || phase === "") return "Running";
  return PHASE_LABELS[phase] ?? "Running";
}

function formatNumber(value: number): string {
  return Number.isFinite(value) ? Math.round(value).toLocaleString("en-US") : "";
}

/**
 * ONE human line for a running task: the phase in words, then the counters
 * that phase really reported (never a made-up total).
 *
 *   slicing  {current: 312, total: 715, cached: 203}
 *     → "Reading JavaScript · 312 of 715 files · 203 from cache"
 *   manifest {current: null, total: null, cached: null}
 *     → "Reading captured traffic"
 */
export function progressLine(detail: ProgressDetail | null | undefined): string {
  const label = phaseLabel(detail?.phase ?? null);
  if (!detail) return label;
  const parts: string[] = [label];
  const current = typeof detail.current === "number" ? detail.current : null;
  const total = typeof detail.total === "number" ? detail.total : null;
  if (current !== null && total !== null && total > 0) {
    parts.push(`${formatNumber(current)} of ${formatNumber(total)} files`);
  } else if (current !== null && total === null) {
    parts.push(formatNumber(current));
  }
  const cached = typeof detail.cached === "number" ? detail.cached : null;
  if (cached !== null && cached > 0) {
    parts.push(`${formatNumber(cached)} from cache`);
  }
  return parts.join(" · ");
}

/**
 * Elapsed time as `m:ss` (or `h:mm:ss` past an hour), counted from the task's
 * own `created_at` so it survives a reload or a round trip to another page.
 *
 * A browser clock that is behind the server would give a negative difference:
 * the result is clamped at 0 — it never counts down from a negative value.
 * An unparseable timestamp yields "0:00".
 */
export function formatElapsed(createdAt: string | null | undefined, nowMs: number): string {
  if (!createdAt) return "0:00";
  const hasOffset = createdAt.endsWith("Z") || /[+-]\d{2}:?\d{2}$/.test(createdAt);
  const created = Date.parse(hasOffset ? createdAt : `${createdAt}+00:00`);
  if (!Number.isFinite(created)) return "0:00";
  const seconds = Math.max(0, Math.floor((nowMs - created) / 1000));
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  const two = (n: number) => String(n).padStart(2, "0");
  return hours > 0 ? `${hours}:${two(minutes)}:${two(secs)}` : `${minutes}:${two(secs)}`;
}

/** Seconds between two timestamps of the same task; `null` when unusable. */
export function durationSeconds(startedAt: string | null | undefined, finishedAt: string | null | undefined): number | null {
  if (!startedAt || !finishedAt) return null;
  const parse = (ts: string) => {
    const hasOffset = ts.endsWith("Z") || /[+-]\d{2}:?\d{2}$/.test(ts);
    return Date.parse(hasOffset ? ts : `${ts}+00:00`);
  };
  const a = parse(startedAt);
  const b = parse(finishedAt);
  if (!Number.isFinite(a) || !Number.isFinite(b)) return null;
  return Math.max(0, Math.round((b - a) / 1000));
}

/** `m:ss` for a duration in seconds (same shape as the running clock). */
export function formatDuration(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds));
  const hours = Math.floor(safe / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const secs = safe % 60;
  const two = (n: number) => String(n).padStart(2, "0");
  return hours > 0 ? `${hours}:${two(minutes)}:${two(secs)}` : `${minutes}:${two(secs)}`;
}

/** The terminal notice of a run: what happened, in words, and whether it may auto-dismiss. */
export interface RunNotice {
  kind: "finished" | "failed" | "cancelled";
  text: string;
  /** Only a finished run may fade away on its own; a failure or a cancel stays. */
  autoDismiss: boolean;
}

export interface FinishedFacts {
  /** Task `created_at` / `completed_at` — the run's true duration. */
  createdAt: string | null;
  completedAt: string | null;
  /**
   * VISIBLE routes of the map after the run: the sum of `kind_counts` of the
   * UNFILTERED `GET /cartographer/map`. `null` until that read lands (the
   * notice is first shown without it, and the count is added when it
   * arrives) or when it never lands (the count is omitted).
   */
  routeTotal?: number | null;
  /** Visible routes of the map on screen BEFORE the run (unfiltered), for the delta. */
  previousRouteTotal?: number | null;
}

/**
 * Visible routes of a map response: the sum of its `kind_counts` (the same
 * helper the page footer uses). The raw `summary` counters are NOT this
 * number — they count rows before dedup/publish (a real session: 16,404 raw
 * vs 1,253 visible), so they are never used here.
 */
export function visibleRouteTotal(map: Pick<CartographerMapResponse, "kind_counts"> | null | undefined): number | null {
  return publishedEndpointTotal(map ?? null, "");
}


/**
 * The dismissible notice shown when a followed run ends.
 *
 *  finished → "Run finished in 1:52" and, once the unfiltered map read gives
 *             the VISIBLE route count, " · 1,253 routes" (+ " · 12 more than
 *             the previous run" when the previous count is known and the
 *             delta is not zero)
 *  failed   → "Run failed" + the server's own error, verbatim
 *  cancelled→ "Run cancelled — previous map kept"
 */
export function terminalNotice(
  task: {
    status: string;
    error?: string | null;
    created_at: string | null;
    completed_at: string | null;
  },
  facts?: FinishedFacts,
): RunNotice | null {
  if (task.status === "failed") {
    const error = (task.error ?? "").trim();
    return {
      kind: "failed",
      text: error ? `Run failed — ${error}` : "Run failed",
      autoDismiss: false,
    };
  }
  if (task.status === "cancelled") {
    return { kind: "cancelled", text: "Run cancelled — previous map kept", autoDismiss: false };
  }
  if (task.status !== "completed") return null;

  // The task row itself carries the true duration (created_at → completed_at);
  // the summary's timestamps are only a fallback, never a substitute.
  const seconds =
    durationSeconds(task.created_at, task.completed_at) ??
    (facts ? durationSeconds(facts.createdAt, facts.completedAt) : null);
  const parts: string[] = [];
  if (seconds !== null) parts.push(`Run finished in ${formatDuration(seconds)}`);
  else parts.push("Run finished");

  const routes = facts && typeof facts.routeTotal === "number" && Number.isFinite(facts.routeTotal)
    ? facts.routeTotal
    : null;
  if (routes !== null) {
    parts.push(`${formatNumber(routes)} route${routes === 1 ? "" : "s"}`);
    const previous = facts?.previousRouteTotal;
    if (typeof previous === "number" && Number.isFinite(previous) && previous > 0) {
      const delta = routes - previous;
      if (delta !== 0) parts.push(`${formatNumber(Math.abs(delta))} ${delta > 0 ? "more" : "fewer"} than the previous run`);
    }
  }
  return { kind: "finished", text: parts.join(" · "), autoDismiss: true };
}

/**
 * What one poll tick does next.
 *
 *  "continue"  — still queued/running: keep following (the page repaints).
 *  "ended"     — the task reached a terminal status: stop following, show the notice.
 *  "gone"      — the server answered 404: the task no longer exists (deleted,
 *                or the server restarted with a fresh database). Stop and say so.
 *  "auth"      — 401/403: the token is not accepted (or the scope is not).
 *                Retrying every second would never succeed: stop and show the
 *                app's token text (401) or the server's own error (403).
 *  "error"     — another 4xx: stop and show the server's error.
 *  "retry"     — a network error or a 5xx: KEEP the follow alive and say so,
 *                waiting `delayMs` before the next try (growing up to ~5 s).
 */
export type PollOutcome =
  | { action: "continue" }
  | { action: "ended"; status: string }
  | { action: "gone" }
  | { action: "auth"; message: string }
  | { action: "error"; message: string }
  | { action: "retry"; message: string; delayMs: number };

export const CONNECTION_LOST_TEXT = "Connection lost — retrying";
export const SERVER_ERROR_TEXT = "Server error — retrying";
/** Same words the token gate shows when the API stops accepting the token. */
export const INVALID_TOKEN_TEXT =
  "The token this tab was using is no longer accepted. Paste the current one.";

/** Retry wait: 1 s, 2 s, 4 s, then 5 s for every further failure. */
export function retryDelayMs(attempt: number): number {
  const safe = Math.max(0, Math.floor(attempt));
  return Math.min(5 * 1000, 1000 * 2 ** safe);
}

function errorStatus(error: unknown): number {
  return typeof error === "object" && error !== null && "status" in error
    ? Number((error as { status?: unknown }).status)
    : NaN;
}

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message.trim() !== "") return error.message.trim();
  return "";
}

/** Classify one poll answer (or the error thrown while asking). */
export function classifyPoll(
  result: { status: string } | null,
  error: unknown,
  attempt = 0,
): PollOutcome {
  if (error !== null && error !== undefined) {
    const status = errorStatus(error);
    if (status === 404) return { action: "gone" };
    if (status === 401) return { action: "auth", message: INVALID_TOKEN_TEXT };
    if (status === 403) return { action: "auth", message: errorMessage(error) || "Forbidden" };
    if (Number.isFinite(status) && status >= 500) {
      return { action: "retry", message: SERVER_ERROR_TEXT, delayMs: retryDelayMs(attempt) };
    }
    if (Number.isFinite(status) && status >= 400) {
      return { action: "error", message: errorMessage(error) || `Request failed (${status})` };
    }
    return { action: "retry", message: CONNECTION_LOST_TEXT, delayMs: retryDelayMs(attempt) };
  }
  if (!result) return { action: "retry", message: CONNECTION_LOST_TEXT, delayMs: retryDelayMs(attempt) };
  if (result.status === "queued" || result.status === "running") return { action: "continue" };
  return { action: "ended", status: result.status };
}

/**
 * Whether the «Stopping…» state may still accept the Stop button.
 * One click starts the cancel; the button is not repeatable while it is in
 * flight, nor once the run has already stopped.
 */
export function canPressStop(stopping: boolean, running: boolean): boolean {
  return running && !stopping;
}

/**
 * Whether a terminal notice may auto-dismiss RIGHT NOW: it must ask for it (a
 * finished run; a failure or a cancel never fades), the page must be visible
 * (a person in another tab finds the notice when they come back) and the
 * reader must not have the pointer or the focus on it.
 */
export function noticeCountsDown(
  notice: Pick<RunNotice, "autoDismiss"> | null,
  pageVisible: boolean,
  paused: boolean,
): boolean {
  return notice !== null && notice.autoDismiss && pageVisible && !paused;
}

/**
 * The height, in px, of the page's overlay stack over the map body (run
 * strip / connection lost / terminal notice). A negative or absurd reading
 * (a layout still settling, a browser reporting NaN) becomes 0 so the
 * controls never shift off-screen.
 */
export function overlayHeightPx(height: number): number {
  if (!Number.isFinite(height) || height <= 0) return 0;
  return Math.round(height);
}

/**
 * Whether the detail panel of the map must keep its top edge BELOW the
 * overlay stack. On the Map tab the panel is anchored to the whole body, so
 * the strip and the notice would cover its close button and first lines; on
 * a table tab the panel is not mounted at all (`CartographerMap` stays
 * mounted but hidden, and with nothing covering it the panel spans from the
 * top). `overlayPx` is the measured height (0 = nothing covering).
 */
export function panelTopOffsetPx(tab: "map" | "other", overlayPx: number): number {
  if (tab !== "map") return 0;
  return overlayHeightPx(overlayPx);
}

// Lookup tables (never an unused enum, never a Tailwind class name built from
// a variable — the JIT scanner only sees literals in the source).
const NOTICE_TONE: Record<RunNotice["kind"], string> = {
  finished: "border-neutral-800 bg-neutral-900 text-neutral-200",
  failed: "border-danger-800 bg-danger-950 text-danger-300",
  cancelled: "border-neutral-700 bg-neutral-900 text-neutral-300",
};

const NOTICE_TEXT_LAYOUT: Record<RunNotice["kind"], string> = {
  // A failure carries the server's own error, which can be long: it WRAPS
  // (capped, with its own scroll) instead of hiding behind a hover tooltip,
  // and breaks inside a long token so an unbroken path never pushes the close
  // button off-screen.
  failed: "min-w-0 flex-1 whitespace-pre-wrap break-words max-h-24 overflow-y-auto py-0.5",
  finished: "min-w-0 flex-1 truncate py-0.5",
  cancelled: "min-w-0 flex-1 truncate py-0.5",
};

/** Border and colours of the terminal notice for its outcome. */
export function noticeToneClass(kind: RunNotice["kind"]): string {
  return NOTICE_TONE[kind];
}

/** Layout of the notice's text: wrapped and capped for a failure, one line otherwise. */
export function noticeTextClass(kind: RunNotice["kind"]): string {
  return NOTICE_TEXT_LAYOUT[kind];
}
