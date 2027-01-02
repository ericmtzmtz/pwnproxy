/**
 * Pure logic behind the "Earlier runs" fields of "New run": how a new run
 * treats what earlier runs of the session already decided.
 *
 * No DOM and no network: the component reads this state and interpolates the
 * strings as JSX text.
 *
 * Rules:
 *
 * - Both flags start `false` on every open: a run honours earlier runs on
 *   the exact host unless the person says otherwise.
 * - `ignore_history` starts from scratch: when it is on, `same_app` has no
 *   effect and does not travel in the kick body (both set is refused by the
 *   server as contradictory, so the body never names both).
 * - Only `true` fields travel: the server defaults a missing flag to `false`.
 */

/** What the "Earlier runs" fieldset holds for this open. */
export interface RunHistoryState {
  sameApp: boolean;
  ignoreHistory: boolean;
}

/** The state a freshly opened dialog starts from. */
export const INITIAL_RUN_HISTORY: RunHistoryState = { sameApp: false, ignoreHistory: false };

/**
 * The kick-body fields for *state*: only the flags in `true`.
 *
 * With `ignoreHistory` on, `same_app` is dropped: starting from scratch
 * already ignores every earlier run, and sending both is a contradiction the
 * server refuses.
 */
export function historyBody(state: RunHistoryState): { same_app?: boolean; ignore_history?: boolean } {
  if (state.ignoreHistory) return { ignore_history: true };
  if (state.sameApp) return { same_app: true };
  return {};
}
