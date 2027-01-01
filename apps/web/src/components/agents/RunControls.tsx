/** @jsxImportSource preact */
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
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
 *   cut: the sentence is the only place it is said).
 * - The button that was pressed reads «Pausing…» while its request is in
 *   flight. A second click never sends a second request: a synchronous ref
 *   guards the gap before the button is `aria-disabled`, and the button is
 *   `aria-disabled` (NOT `disabled`) so the browser never drops the focus of
 *   the press — a `disabled` button loses focus and the blur would erase the
 *   focus mark that lets the replaced button take it over.
 * - `runId` is the run on screen: a request started for another run (the
 *   person switched runs while it was in flight) is dropped here — its answer
 *   and its failure reach nobody, and a failure is not reported for a run
 *   that is no longer the one on screen.
 * - Focus: «Pause» and «Continue» are the same slot of the row; when one
 *   replaces the other the component puts the focus on the button that took
 *   the place of the one the person pressed (in a layout effect, before the
 *   paint), and never steals it otherwise: if the person moved the focus
 *   somewhere else in the meantime, it stays where they put it.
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
   * Pause `runId`. The answer is applied by the parent only when the run on
   * screen still matches; the parent reports a failure itself. Never rejects.
   */
  onPause: (runId: string) => Promise<void>;
  /** Resume `runId`. Same rules as `onPause`. */
  onResume: (runId: string) => Promise<void>;
}

export function RunControls({ view, runId, onPause, onResume }: RunControlsProps) {
  const [pending, setPending] = useState<"pause" | "resume" | null>(null);
  // Synchronous guard: a double click fires twice before the busy state is
  // painted, so the refusal lives here, not in the button.
  const flightRef = useRef<"pause" | "resume" | null>(null);
  /** The run still on screen (a ref: read after an await). */
  const runIdRef = useRef(runId);
  runIdRef.current = runId;
  // A different run never inherits the flight nor the "was focused" mark of
  // the previous one.
  const lastRunRef = useRef(runId);
  const buttonKey = view.showPause ? "pause" : view.showResume ? "resume" : null;
  const buttonRef = useRef<HTMLButtonElement | null>(null);
  const hadFocusRef = useRef(false);
  const lastKeyRef = useRef<string | null>(buttonKey);
  useEffect(() => {
    if (lastRunRef.current === runId) return;
    lastRunRef.current = runId;
    flightRef.current = null;
    hadFocusRef.current = false;
    setPending(null);
  }, [runId]);
  // «Pause» -> «Continue» (or back): the replaced slot keeps the focus only
  // when the person's focus was on the button that changed. A layout effect:
  // the replaced button is mounted and focused before the paint, so the focus
  // never sits on a removed node for a frame. If the person moved the focus
  // elsewhere while the request was in flight, it is left where they put it.
  useLayoutEffect(() => {
    const previous = lastKeyRef.current;
    lastKeyRef.current = buttonKey;
    if (previous === null || buttonKey === null || previous === buttonKey) return;
    if (!hadFocusRef.current) return;
    hadFocusRef.current = false;
    const node = buttonRef.current;
    if (node === null || typeof node.focus !== "function") return;
    const doc = node.ownerDocument;
    const active = doc.activeElement;
    // Nothing focused (the replaced button was unmounted and focus fell to
    // the body), or the press's own node: ours to move. Anywhere else: the
    // person moved on and focus stays there.
    const free = active === null || active === undefined || active === doc.body;
    const onButton = active === buttonRef.current;
    if (!free && !onButton) return;
    node.focus();
  }, [buttonKey]);

  const go = async (action: "pause" | "resume"): Promise<void> => {
    if (flightRef.current !== null) return;
    if (action === "pause" && !view.showPause) return;
    if (action === "resume" && !view.showResume) return;
    const startedFor = runId;
    flightRef.current = action;
    setPending(action);
    try {
      await (action === "pause" ? onPause(startedFor) : onResume(startedFor));
    } catch {
      // The parent's handlers report their own failure; nothing to do here.
    } finally {
      if (runIdRef.current === startedFor) {
        flightRef.current = null;
        setPending(null);
      }
    }
  };

  if (buttonKey === null && view.resumeNote === null) return null;

  const pausing = pending === "pause";
  const resuming = pending === "resume";
  return (
    <div class="flex flex-none items-center gap-2" data-run-controls="true">
      {buttonKey === "pause" && (
        <button
          key="pause"
          ref={buttonRef}
          type="button"
          class={BTN}
          aria-disabled={pausing ? "true" : undefined}
          aria-busy={pausing ? "true" : undefined}
          onClick={() => {
            hadFocusRef.current = true;
            void go("pause");
          }}
          onBlur={() => {
            hadFocusRef.current = false;
          }}
        >
          {pausing ? "Pausing…" : "Pause"}
        </button>
      )}
      {buttonKey === "resume" && (
        <button
          key="resume"
          ref={buttonRef}
          type="button"
          class={BTN_PRIMARY}
          aria-disabled={resuming ? "true" : undefined}
          aria-busy={resuming ? "true" : undefined}
          onClick={() => {
            hadFocusRef.current = true;
            void go("resume");
          }}
          onBlur={() => {
            hadFocusRef.current = false;
          }}
        >
          {resuming ? "Continuing…" : "Continue"}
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
    </div>
  );
}
