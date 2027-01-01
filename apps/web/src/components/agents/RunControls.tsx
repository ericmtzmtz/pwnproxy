/** @jsxImportSource preact */
import { useEffect, useRef, useState } from "preact/hooks";
import type { RunControlView } from "./runControl";
import { BTN, BTN_PRIMARY } from "./agentsUi";

/**
 * Pause / Continue of one run, from the server's `autonomy` object
 * (`runControlView`) — never derived here.
 *
 * - «Pause» is a neutral, one-click button when the server says `can_pause`:
 *   a pause is reversible and keeps every task, so it asks for no dialog.
 * - «Continue» is the primary button when the server says `can_resume` of a
 *   paused run. `resumeNote` (the server's `resume_blocked_reason`) is read
 *   next to the buttons when it refuses the resume, wrapped in lines (never
 *   cut: the sentence is the only place it is said). When the run holding the
 *   active slot is known (`blockedRunId`), «Open that run» sits beside the
 *   note and opens it (the page's one open-a-run action).
 * - ONE `<button>` for both: the same node never unmounts, so the browser
 *   keeps the focus of the press across the «Pause» -> «Continue» swap — only
 *   its text, class and action change.
 * - The button that was pressed reads «Pausing…» while its request is in
 *   flight. A second click never sends a second request: a synchronous ref
 *   guards the gap before the button is `aria-disabled`, and the button is
 *   `aria-disabled` (NOT `disabled`) so the browser never drops the focus of
 *   the press.
 * - `runId` is the run on screen: a request started for another run (the
 *   person switched runs while it was in flight) is dropped here — its answer
 *   and its failure reach nobody, and a failure is not reported for a run
 *   that is no longer the one on screen.
 *
 * The server decides what is offered: without an autonomy object (older
 * server, external run) neither button is rendered, and when a paused run is
 * blocked by another active run its sentence is what shows.
 */
export interface RunControlsProps {
  view: RunControlView;
  /** Run on screen: a request of another run is stale. */
  runId: string;
  /**
   * The run known to hold the active slot (from the page's runs list, never
   * asked for here), or null when unknown: with it, a blocked resume offers
   * «Open that run»; without it, only the server's sentence shows.
   */
  blockedRunId: string | null;
  /** Open another run of the session. */
  onOpenRun: (runId: string) => void;
  /**
   * Pause `runId`. The answer is applied by the parent only when the run on
   * screen still matches; the parent reports a failure itself. Never rejects.
   */
  onPause: (runId: string) => Promise<void>;
  /** Resume `runId`. Same rules as `onPause`. */
  onResume: (runId: string) => Promise<void>;
}

export function RunControls({
  view,
  runId,
  blockedRunId,
  onOpenRun,
  onPause,
  onResume,
}: RunControlsProps) {
  const [pending, setPending] = useState<"pause" | "resume" | null>(null);
  // Synchronous guard: a double click fires twice before the busy state is
  // painted, so the refusal lives here, not in the button.
  const flightRef = useRef<"pause" | "resume" | null>(null);
  /** The run still on screen (a ref: read after an await). */
  const runIdRef = useRef(runId);
  runIdRef.current = runId;
  // A different run never inherits the flight of the previous one.
  const lastRunRef = useRef(runId);
  const action = view.showPause ? "pause" : view.showResume ? "resume" : null;
  useEffect(() => {
    if (lastRunRef.current === runId) return;
    lastRunRef.current = runId;
    flightRef.current = null;
    setPending(null);
  }, [runId]);

  const go = async (next: "pause" | "resume"): Promise<void> => {
    if (flightRef.current !== null) return;
    if (next === "pause" && !view.showPause) return;
    if (next === "resume" && !view.showResume) return;
    const startedFor = runId;
    flightRef.current = next;
    setPending(next);
    try {
      await (next === "pause" ? onPause(startedFor) : onResume(startedFor));
    } catch {
      // The parent's handlers report their own failure; nothing to do here.
    } finally {
      if (runIdRef.current === startedFor) {
        flightRef.current = null;
        setPending(null);
      }
    }
  };

  if (action === null && view.resumeNote === null) return null;

  const busy = pending !== null && pending === action;
  const label =
    action === "pause"
      ? pending === "pause"
        ? "Pausing…"
        : "Pause"
      : action === "resume"
        ? pending === "resume"
          ? "Continuing…"
          : "Continue"
        : "";
  return (
    <div class="flex flex-none items-center gap-2" data-run-controls="true">
      {action !== null && (
        <button
          type="button"
          class={action === "resume" ? BTN_PRIMARY : BTN}
          aria-disabled={busy ? "true" : undefined}
          aria-busy={busy ? "true" : undefined}
          onClick={() => {
            if (action !== null) void go(action);
          }}
        >
          {label}
        </button>
      )}
      {view.resumeNote !== null && (
        <span
          class="min-w-0 break-words text-[11px] text-neutral-400 [overflow-wrap:anywhere]"
          data-resume-note="true"
        >
          {view.resumeNote}
        </span>
      )}
      {blockedRunId !== null && (
        // A resume the server refuses (`resumeNote`): the blocking run is named
        // by the runs list, not guessed here. With no known run, only the
        // sentence shows.
        <button
          type="button"
          data-open-blocking-run="true"
          class="flex-none rounded border border-neutral-700 px-1.5 py-0.5 text-[11px] font-medium text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
          onClick={() => onOpenRun(blockedRunId)}
        >
          Open that run
        </button>
      )}
    </div>
  );
}
