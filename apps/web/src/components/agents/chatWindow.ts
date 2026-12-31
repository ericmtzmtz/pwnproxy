/**
 * Pure rules for the conversation's painted window (`ChatPanel.tsx`).
 *
 * A long run can hold thousands of messages, and painting all of them (a few
 * thousand rows, each with links and buttons) is what made the page slow.
 * The panel paints the last `CHAT_WINDOW_SIZE` messages and offers a "Show
 * earlier messages" button that adds `CHAT_WINDOW_STEP` more without moving
 * the reading position: the newly painted rows sit above what the person is
 * reading, so the scroll offset must grow by exactly the height the list
 * grew.
 *
 * Everything else (the question search: `resolveQuestionLink`, `openQuestions`,
 * `buildAsks`) reads the FULL message list; only painting is windowed. A
 * link that points at an old message (a reply target, a question's message
 * being answered) asks for that message to be included through `revealStart`,
 * so the window can always be opened up to it.
 *
 * No DOM and no React in here: `chatWindow.test.ts` checks the rules.
 */

/** How many of the newest messages the conversation paints at first. */
export const CHAT_WINDOW_SIZE = 100;

/** How many older messages "Show earlier messages" adds per click. */
export const CHAT_WINDOW_STEP = 100;

/**
 * Index in the full, ascending list where the painted slice begins: the last
 * `size` messages. 0 when the list is shorter (paints everything).
 */
export function initialWindowStart(total: number, size = CHAT_WINDOW_SIZE): number {
  if (total <= 0) return 0;
  return Math.max(0, total - Math.max(1, size));
}

/**
 * One click on "Show earlier messages": move the start `step` messages back,
 * never past the first message.
 */
export function earlierWindowStart(start: number, step = CHAT_WINDOW_STEP): number {
  return Math.max(0, start - Math.max(1, step));
}

/**
 * Where the window starts after the list grew by new messages.
 *
 * - `"bottom"`: the person was at the bottom (or sent the message): the
 *   window follows the tail, so exactly the newest `size` messages are painted
 *   and the older ones stop costing DOM once they scroll out of the window.
 * - `"offer"` / `"stay"`: the person is reading older messages; the window
 *   start does NOT move (the slice simply grows at the bottom, below the
 *   reading position) so nothing jumps.
 */
export function windowAfterGrowth(
  start: number,
  previousTotal: number,
  nextTotal: number,
  action: "stay" | "bottom" | "offer",
  size = CHAT_WINDOW_SIZE,
): number {
  if (nextTotal <= previousTotal) return start;
  if (action === "bottom") return initialWindowStart(nextTotal, size);
  return start;
}

/**
 * Scroll offset that keeps the reading position after `heightDelta` pixels of
 * content were inserted above: the same message stays under the same pixel.
 */
export function anchoredScrollTop(previousTop: number, heightDelta: number): number {
  if (!Number.isFinite(previousTop) || !Number.isFinite(heightDelta)) return previousTop;
  return Math.max(0, previousTop + heightDelta);
}

/**
 * Widen the window so the message at `index` is painted. Returns the same
 * `start` when the message is already inside the window (or negative, i.e. not
 * in the list at all).
 */
export function revealStart(start: number, index: number): number {
  if (index < 0 || index >= start) return start;
  return index;
}
