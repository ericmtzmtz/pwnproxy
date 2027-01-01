/**
 * Compact run state: the word and tone the header shows next to the run
 * selector, the data of its dialog, and the text of the failure notice.
 *
 * It is a pure projection of `boardBanner` (same inputs, same derived
 * headline) into a short word. Nothing new is decided here: the states are
 * the ones the banner already knows (`BannerKind`), so the label, its detail
 * and the long-standing headline can never disagree.
 *
 * The one exception is the pause: when the server's `autonomy` object says
 * the run is `pausing` or `paused`, that is what the run IS, and its own text
 * (what the pause says and why) beats anything derived from the tasks and the
 * turns. The pause is read from the server, never guessed from a turn.
 */
import type { HuntApprovalItem, HuntRunItem } from "../../api/hunt/types.ts";
import type { PwnAgentTask, PwnAgentTurn, RunAutonomy } from "../../api/pwnagent/types.ts";
import type { BannerKind, BoardBanner } from "./boardModel";
import {
  boardBanner,
  costLabel,
  elapsedSeconds,
  formatDuration,
  requestsBandLabel,
  sortActiveTasks,
  taskStateOf,
} from "./boardModel.ts";
import { runStatusLabel } from "./agentsState.ts";
import { runControlView } from "./runControl.ts";
import {
  nextAttemptView,
  runModeLabel,
  unknownCostNote,
  usageRows,
  type RunNextAttemptView,
  type RunUsageRow,
} from "./runUsageModel.ts";

export type RunStateTone = "active" | "waiting" | "success" | "danger" | "neutral";

export interface RunStateLabel {
  /** One word: Working, Waiting for you, Running, Finished, Failed… */
  word: string;
  tone: RunStateTone;
}

/**
 * Word and tone of the compact run state for a banner kind.
 *
 * `external` is a live run this page does not drive itself (external or
 * unknown origin, not terminal): the page cannot know what it is doing, so it
 * says the SERVER's word for its status (`runStatusLabel`: «Running»,
 * «Waiting for approval»…) in the neutral tone — never a «Paused» the server
 * did not say. For every other run the word follows the banner derived from
 * its own tasks and turns.
 *
 * The pause is the one state the banner cannot derive: `autonomyState` is the
 * server's `autonomy.state` (`pausing` | `paused`), passed by the view when
 * the run carries an autonomy object. Such a run reads «Pausing» / «Paused»
 * in the neutral tone and NEVER «Working».
 */
export function runStateLabel(
  kind: BannerKind,
  external: boolean,
  runStatus: string,
  autonomyState?: string | null,
): RunStateLabel {
  if (external) return { word: runStatusLabel(runStatus), tone: "neutral" };
  switch ((autonomyState ?? "").trim()) {
    case "pausing":
      return { word: "Pausing", tone: "neutral" };
    case "paused":
      return { word: "Paused", tone: "neutral" };
    default:
      break;
  }
  switch (kind) {
    case "running":
      return { word: "Working", tone: "active" };
    case "approval":
    case "needs_you":
      return { word: "Waiting for you", tone: "waiting" };
    case "done":
      return { word: "Finished", tone: "success" };
    case "failed":
      return { word: "Failed", tone: "danger" };
    case "stopped":
      return { word: "Stopped", tone: "neutral" };
    case "idle":
      return { word: "Idle", tone: "neutral" };
    case "empty":
      return { word: "No run", tone: "neutral" };
  }
}

/** Chip classes per tone (`style.css` tokens only, both themes). */
export function runStateChipClass(tone: RunStateTone): string {
  switch (tone) {
    case "active":
      return "border-primary-600 bg-primary-900/20 text-primary-300";
    case "waiting":
      return "border-warning-600 bg-warning-900/20 text-warning-300";
    case "success":
      return "border-success-600 bg-success-900/20 text-success-300";
    case "danger":
      return "border-danger-700 bg-danger-900/20 text-danger-300";
    default:
      return "border-neutral-700 bg-neutral-900 text-neutral-300";
  }
}

/**
 * Text of the floating notice for a failed run: the literal failure (the
 * banner's own headline + detail), never a generic sentence. Null when the
 * run did not fail (the notice is only for `failed`).
 */
export function failedRunText(banner: BoardBanner): string | null {
  if (banner.kind !== "failed") return null;
  const detail = banner.detail.trim();
  const title = banner.title.trim();
  return detail !== "" ? `${title}: ${detail}` : title;
}

/** The four small header metrics: the word is the value itself (or "No data"). */
export interface RunMetrics {
  elapsed: string;
  cost: string;
  requests: string;
  /** The same three values in one line: the `title` of the header metrics. */
  title: string;
}

/**
 * The header metrics (time, cost, requests), each ONLY when the run has a
 * real value: a datum the page does not have ("No data") is not printed as a
 * number in the header — it stays visible in the state dialog, where the
 * label says what is missing. `title` is the full line with every field,
 * missing ones included.
 */
export function runMetrics(view: { elapsedText: string; costText: string; requestsText: string }): RunMetrics {
  const known = (text: string): boolean => text.trim() !== "" && text.trim() !== "No data";
  return {
    elapsed: known(view.elapsedText) ? view.elapsedText : "",
    cost: known(view.costText) ? view.costText : "",
    requests: known(view.requestsText) ? `${view.requestsText} req` : "",
    title: `${view.elapsedText} · ${view.costText} · ${view.requestsText} req`,
  };
}

export interface RunStateInput {
  run: HuntRunItem;
  /** Effective run status (server state when known, the list's otherwise). */
  runStatus: string;
  tasks: PwnAgentTask[];
  turns: PwnAgentTurn[];
  loading: boolean;
  terminal: boolean;
  /** True for a PwnAgent run (its own board, chat and turns); false for external/unknown runs. */
  pwnagent: boolean;
  /** Requests sent so far in the run (null -> "No data"). */
  totalRequests: number | null;
  pendingApprovals: HuntApprovalItem[];
  /** Asks (approvals + questions) waiting for the person, for the badge. */
  waitingForPerson: number;
  /** Origin sentence for external/unknown runs (null for our own). */
  originNote: string | null;
  /** Date stamp formatter (the caller passes `formatDateTimeShort`). */
  formatDate: (ts: string) => string;
  /**
   * The server's autonomy object of this run (`run.autonomy`), when the run
   * carries one. `null` (external run) or absent (older server) means no
   * pause state and no pause buttons: never guessed from the tasks or turns.
   */
  autonomy?: RunAutonomy | null;
}

export interface RunStateView {
  /** The banner's headline and detail, or the external run's own wording. */
  banner: BoardBanner;
  label: RunStateLabel;
  /** True for an external/unknown run that is still alive (not terminal). */
  external: boolean;
  /** Asks waiting for the person (the badge next to the word). */
  waitingForPerson: number;
  statusText: string;
  range: string;
  costText: string;
  requestsText: string;
  /** Task waiting for the person (needs_you), for the dialog's shortcut; null when none. */
  waitingTaskId: string | null;
  /**
   * The server's sentence for why a closed run ended (`end_reason.text`,
   * verbatim), else null. Only when `autonomy.state === "closed"`, so on a
   * pause the pause's own reason is the one that shows; null for a run that
   * is open, ended before the field existed, an external one or a blank text.
   */
  endReasonText: string | null;
  /**
   * Literal failure for the notice, and the key that tells one failure from
   * another: null when the run has not failed (or is not a failed state).
   */
  failure: { key: string; text: string } | null;
  /**
   * The run's own time data (no clock reading): the leaf that PRINTS a time
   * (`RunStateChip` and its dialog, `RunStateMetrics`) calls `runTimeView`
   * with the current second of its own `useNow`, so a tick re-renders that
   * leaf alone and never the workspace, the board or the chat.
   */
  time: RunTimeData;
  /** The run's own mode in words ("Ask me", "YOLO", "Supervised"), or null when unknown. */
  modeLabel: string | null;
  /**
   * What the usage panel prints (`runUsageModel`, straight from
   * `run.autonomy`), or `null` when there is nothing to show: an external run,
   * no autonomy at all, or an older run that sent neither limits nor usage
   * (both `null`). Data only — no clock.
   */
  usage: RunUsageData | null;
  /**
   * The next attempt as text (`runUsageModel.nextAttemptView`), or `null`
   * when the run has none (or is paused/pausing/closed). `at` is the data
   * half: the leaf that prints the countdown reads the clock itself.
   */
  nextAttempt: RunNextAttemptView | null;
}

/** What the usage panel shows: the five rows and the unknown-cost note, if any. */
export interface RunUsageData {
  rows: RunUsageRow[];
  unknownCostNote: string | null;
}

/**
 * The run's own time data: what the elapsing readout depends on, without the
 * clock. `paused` freezes the readout: a paused run is not working, so its
 * elapsed text does not grow with the clock (`runTimeView` answers
 * `ticks: false`). `frozenElapsedSeconds` is the figure to print while
 * paused — the server's `autonomy.usage.duration_s` when it sends one, else
 * the figure computed once at the pause (`autonomy.pause.since`) — and
 * `null` when there is none ("No data", never a counting clock).
 */
export interface RunTimeData {
  run: Pick<HuntRunItem, "started_at" | "ended_at">;
  terminal: boolean;
  pwnagent: boolean;
  loading: boolean;
  paused: boolean;
  frozenElapsedSeconds: number | null;
}

/**
 * Everything the header's state chip and its dialog show, from the run on
 * screen — EXCEPT anything that depends on the clock. Nothing here reads
 * `Date.now()`: the caller's data alone decides the word, the tone, the cost,
 * the requests and the failure, so this projection can be recomputed when the
 * data changes and never once per second.
 *
 * The TIME (elapsed, the «– now» range) is computed in the leaf that prints it
 * (`RunStateChip` and its dialog, `RunStateMetrics`), from the clock that
 * lives there (`useNow`): a tick re-renders that leaf alone, never the
 * workspace, the board or the chat. `range` carries the end half as "– now"
 * for a live run; the leaf replaces it with the real end stamp when the run
 * is terminal (the range's start is data, not time).
 */
export function runStateView(input: RunStateInput): RunStateView {
  const control = runControlView(input.autonomy ?? null);
  const derived = boardBanner({
    runStatus: input.runStatus,
    runSummary: input.run.summary,
    tasks: input.tasks,
    approvesPending: input.pendingApprovals.length,
    lastTurn: input.turns.length > 0 ? input.turns[input.turns.length - 1] : null,
    loading: input.loading,
    // The server's autonomy state decides whether `in_progress` tasks are
    // held for the resume: a PAUSED run never claims agents are working. While
    // `pausing` the turn is still being cut, so the tasks are still working.
    paused: control.paused,
  });
  // The server's autonomy object decides whether this run is held: a `null`
  // (external run) or absent object means no pause at all. A `pausing` run
  // gets the banner word too («Pausing the run»), while the tasks stay
  // working until the cut lands (`control.paused` is false while pausing).
  const pausedBanner: BoardBanner | null = control.paused || control.pausing
    ? {
        kind: "idle",
        title: control.pausing ? "Pausing the run" : "Run paused",
        // The server's own text beats anything derived from tasks and turns.
        detail:
          control.pauseText ??
          (control.pausing
            ? "The run pauses when the current turn ends."
            : "The run is paused and resumes from its checkpoint."),
        approvalNote: null,
      }
    : null;
  // The server's reason for the end of a closed run beats any reason derived
  // from the tasks/turns/summary, and is the detail of the closed banner
  // (instead of adding a second notice). Null when the server sent none.
  const endReasonStatement: BoardBanner | null =
    control.endReasonText === null || derived.kind === "failed"
      ? null
      : { ...derived, detail: control.endReasonText };
  // A run that is not ours has no board or turns here: only its status and
  // its approvals can be stated (never a task headline we cannot know).
  const banner: BoardBanner = input.pwnagent
    ? pausedBanner ?? endReasonStatement ?? derived
    : derived.kind === "approval"
      ? derived
      : input.terminal
        ? {
            kind: derived.kind === "failed" ? "failed" : "done",
            title: `${runStatusLabel(input.runStatus)} — external run`,
            detail: input.run.summary ?? "Closed by the client that owned it.",
            approvalNote: null,
          }
        : {
            kind: "idle",
            title: `${runStatusLabel(input.runStatus)} — external run`,
            detail: "Another agent client drives this run; its board and chat are not shown here.",
            approvalNote: null,
          };
  const external = !input.pwnagent && !input.terminal;
  const label = runStateLabel(
    banner.kind,
    external,
    input.runStatus,
    control.paused || control.pausing ? input.autonomy?.state : null,
  );
  const range = `${input.formatDate(input.run.started_at)}${
    input.run.ended_at ? ` – ${input.formatDate(input.run.ended_at)}` : " – now"
  }`;
  // A task waiting for the person that produces no ask (a question with no
  // text, an external run): the dialog is the way to reach it.
  const waiting = input.pwnagent
    ? sortActiveTasks(input.tasks, control.paused).find(
        (task) => taskStateOf(task.status, control.paused).id === "needs_you",
      ) ?? null
    : null;
  const failureText = failedRunText(banner);
  const costText = input.pwnagent ? costLabel(input.turns) : "No data";
  const requestsText = requestsBandLabel(input.totalRequests);
  // Usage and next attempt come from the server's `autonomy` alone (never from
  // the tasks or turns), and only for our own run: an external run or an older
  // server without the object shows no panel at all. A run with neither limits
  // nor usage (both null) also has nothing to tell: no panel, never zeros.
  const autonomy = input.pwnagent ? input.autonomy ?? null : null;
  const hasUsageFigure =
    autonomy !== null &&
    ((autonomy.usage !== null && typeof autonomy.usage === "object") ||
      (autonomy.limits !== null && typeof autonomy.limits === "object"));
  const usage: RunUsageData | null = hasUsageFigure
    ? { rows: usageRows(autonomy), unknownCostNote: unknownCostNote(autonomy) }
    : null;
  const nextAttempt = nextAttemptView(autonomy);
  const modeLabel = runModeLabel(autonomy?.mode ?? null);
  return {
    banner,
    label,
    external,
    waitingForPerson: input.waitingForPerson,
    statusText: runStatusLabel(input.runStatus),
    range,
    costText,
    requestsText,
    waitingTaskId: waiting ? waiting.id : null,
    endReasonText: control.endReasonText,
    failure:
      failureText === null
        ? null
        : { key: `${input.run.id}|${failureText}`, text: failureText },
    time: {
      run: { started_at: input.run.started_at, ended_at: input.run.ended_at },
      terminal: input.terminal,
      pwnagent: input.pwnagent,
      loading: input.loading,
      paused: control.paused,
      frozenElapsedSeconds: frozenElapsed(input.run, control.paused ? input.autonomy ?? null : null),
    },
    modeLabel,
    usage,
    nextAttempt,
  };
}

/**
 * The elapsed figure a paused run prints, without a clock: the server's
 * `autonomy.usage.duration_s` (working time, `docs/api.md` "Pause and
 * resume") when it is a real number, else the figure from the pause's own
 * `since` stamp (which needs no clock either), else `null` ("No data").
 * Never a count-up: a paused run is not working.
 */
function frozenElapsed(run: HuntRunItem, autonomy: RunAutonomy | null): number | null {
  if (!autonomy) return null;
  const usage = autonomy.usage;
  const value = usage && typeof usage === "object" ? usage.duration_s : null;
  if (typeof value === "number" && Number.isFinite(value) && value >= 0) return Math.trunc(value);
  const since = autonomy.pause?.since ?? null;
  if (!since) return null;
  return elapsedSeconds(run.started_at, since, 0);
}

/**
 * The TIME half of the run state, for the leaf that PRINTS a time: the
 * elapsed readout and the metrics line. It is the only part that reads the
 * clock (`nowMs`), so it is called from `RunStateChip` / both its dialog and
 * the separate `RunStateMetrics` leaf, each with its own `useNow` — never
 * from the workspace. Returning a plain value (not a hook) keeps this
 * testable without a DOM.
 *
 * `range` keeps its start (the data) and prints the end as "now" for a live
 * run; a terminal run prints both real stamps. `ticks` says whether the
 * readout can change with the clock (a live PwnAgent run with a start, not
 * paused).
 *
 * A paused run is NOT working: its readout is frozen (`ticks: false`) and the
 * elapsed is a fixed figure, never growing as if the agents kept working.
 */
export interface RunTimeView {
  elapsedText: string;
  range: string;
  /** The header's metrics line; empty fields are left out (nothing known to show). */
  metrics: RunMetrics;
  /** True when the elapsed text can change with the clock. */
  ticks: boolean;
}

export interface RunTimeInput {
  time: RunTimeData;
  nowMs: number;
  costText: string;
  requestsText: string;
  formatDate: (ts: string) => string;
}

export function runTimeView(input: RunTimeInput): RunTimeView {
  const { run, terminal, paused, frozenElapsedSeconds } = input.time;
  // While paused the readout is frozen: the server's elapsed figure wins (the
  // run is not working, so the clock must not keep adding time). `null` means
  // the page has no such figure: it says "No data" rather than counting up.
  const seconds = elapsedSeconds(
    run.started_at,
    terminal ? run.ended_at : null,
    input.nowMs,
  );
  const elapsedText =
    paused && !terminal
      ? frozenElapsedSeconds === null
        ? "No data"
        : formatDuration(frozenElapsedSeconds)
      : formatDuration(seconds);
  const endText = run.ended_at ? input.formatDate(run.ended_at) : "now";
  const range = run.started_at ? `${input.formatDate(run.started_at)} – ${endText}` : "";
  return {
    elapsedText,
    range,
    metrics: runMetrics({ elapsedText, costText: input.costText, requestsText: input.requestsText }),
    // The readout changes with the clock only while a live run has a start to
    // count from and is not paused; a terminal or paused run's elapsed is a
    // fixed figure.
    ticks: !terminal && !paused && Boolean(run.started_at),
  };
}
