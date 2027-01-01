/**
 * Pause / resume controls of one run, as a pure projection of the server's
 * `autonomy` object (`docs/api.md` "Pause and resume") and of the error a
 * pause/resume call throws.
 *
 * The server decides: `can_pause`, `can_resume`, `resume_blocked_reason`, the
 * pause's own `text` and the `end_reason` of a closed run come straight from
 * it. Nothing here derives a state, a limit or a percentage from the tasks or
 * the turns, and a missing value (`null` or absent on an older server) means
 * "no button" / "no end reason", never a guess. The page never translates the
 * `end_reason.code` nor invents a reason: an empty `text` or `null` shows
 * nothing new, and an unknown code with a `text` is shown as it comes.
 */
import type { RunAutonomy } from "../../api/pwnagent/types";

export interface RunControlView {
  /** Offer «Pause»: the server says the run can be paused. */
  showPause: boolean;
  /** Offer «Continue»: the server says a paused/pausing run can resume. */
  showResume: boolean;
  /** The run is cutting its in-flight turn (`state: "pausing"`). */
  pausing: boolean;
  /** Why «Continue» is not offered right now (the server's sentence), else null. */
  resumeNote: string | null;
  /** The server's own label for the autonomy state (never derived here). */
  label: string;
  /** The server's text of the pause (`pause.text`), else null. */
  pauseText: string | null;
  /**
   * The server says the run IS paused (`state === "paused"`), never while it
   * is still cutting its turn (`pausing`): the tasks of a pausing run are
   * still being worked on, so the board, the graph, the drawer, the task
   * detail and the board banner read them as working. `pausing` keeps its own
   * banner word («Pausing the run»).
   */
  paused: boolean;
  /**
   * The server's sentence for why a CLOSED run ended (`end_reason.text`, the
   * `text` verbatim), else null. Only when `autonomy.state === "closed"`: on a
   * paused/pausing run the pause's own reason is the one that shows. `null`
   * for a run that is still open, one that ended before the field existed, an
   * external one, or an `end_reason` with no `text`.
   */
  endReasonText: string | null;
}

const EMPTY: RunControlView = {
  showPause: false,
  showResume: false,
  pausing: false,
  resumeNote: null,
  label: "",
  pauseText: null,
  paused: false,
  endReasonText: null,
};

function trimmed(value: string | null | undefined): string | null {
  const text = (value ?? "").trim();
  return text === "" ? null : text;
}

export function runControlView(autonomy: RunAutonomy | null | undefined): RunControlView {
  if (!autonomy) return EMPTY;
  const state = (autonomy.state ?? "").trim();
  const pausing = state === "pausing";
  const paused = state === "paused";
  const closed = state === "closed";
  // A run that is neither paused nor pausing offers no resume (and no pause
  // text) at all: a ``can_resume`` on a live run would be a server bug, never a
  // button here.
  const holdable = paused || pausing;
  const showPause = autonomy.can_pause === true;
  const showResume = holdable && autonomy.can_resume === true;
  const resumeNote = holdable && autonomy.can_resume !== true ? trimmed(autonomy.resume_blocked_reason) : null;
  return {
    showPause,
    showResume,
    pausing,
    resumeNote,
    label: trimmed(autonomy.state_label) ?? "",
    pauseText: holdable ? trimmed(autonomy.pause?.text) : null,
    paused,
    // Only a closed run shows why it ended; on a pause the pause's own text
    // is the reason. The server's sentence goes as it comes (never the code).
    endReasonText: closed ? trimmed(endReasonOf(autonomy.end_reason)?.text) : null,
  };
}

/**
 * The `end_reason` object as the server sent it, or null. The contract is
 * `{code, text}`, or `null`/absent; anything else (an older server's raw
 * string, a payload with no object) reads as "no reason" — never invented.
 */
function endReasonOf(value: unknown): { code: string; text: string } | null {
  if (value === null || typeof value !== "object") return null;
  const obj = value as { code?: unknown; text?: unknown };
  return {
    code: typeof obj.code === "string" ? obj.code : "",
    text: typeof obj.text === "string" ? obj.text : "",
  };
}

export interface RunControlErrorView {
  /** Sentence for the person: the server's `text`, or the thrown message. */
  text: string;
  /** The active run that holds the slot (`other_run_active`), else null. */
  otherRunId: string | null;
}

function readableError(err: unknown): { text: string | null; otherRunId: string | null } {
  if (!err) return { text: null, otherRunId: null };
  if (typeof err === "string") return { text: trimmed(err), otherRunId: null };
  if (typeof err !== "object") return { text: null, otherRunId: null };
  const obj = err as { text?: unknown; message?: unknown; runId?: unknown; run_id?: unknown };
  const text =
    typeof obj.text === "string" && obj.text.trim() !== ""
      ? obj.text
      : typeof obj.message === "string" && obj.message.trim() !== ""
        ? obj.message
        : null;
  const runId = typeof obj.runId === "string" && obj.runId.trim() !== ""
    ? obj.runId
    : typeof obj.run_id === "string" && obj.run_id.trim() !== ""
      ? obj.run_id
      : null;
  return { text, otherRunId: runId };
}

/**
 * A failed pause/resume call in words, and the run that holds the active
 * slot when the refusal is `other_run_active` (`run_id` from `detail`).
 */
export function runControlError(err: unknown): RunControlErrorView {
  const { text, otherRunId } = readableError(err);
  return { text: text ?? "The request failed.", otherRunId };
}
