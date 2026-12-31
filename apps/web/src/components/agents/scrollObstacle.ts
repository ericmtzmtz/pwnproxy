/**
 * Pure rule for the bottom padding of a scroll container that has a floating
 * obstacle over its bottom part (the ask notice over the task board).
 *
 * The columns keep their full height; the extra space is a padding at the END
 * of the content INSIDE the scroll, so the last card can be scrolled above the
 * notice. The padding NEVER creates a scroll where there was none: a short or
 * empty column shows no scrollbar, and a column whose last card is covered by
 * the notice can still be scrolled to reach it.
 *
 * Rules (Eric, 31-dic-2026):
 * - `covered` is the real vertical overlap of the obstacle with the scroller,
 *   and only when they also overlap horizontally.
 * - padding = `covered` when `contentHeight > clientHeight - covered`;
 *   otherwise 0.
 */

export interface Rect {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

export interface ObstacleInput {
  /** The scroller's own box (client rect). */
  scroller: Rect;
  /** Height of the scroller's content WITHOUT the extra padding. */
  contentHeight: number;
  /** The floating obstacle (the ask notice), or null when there is none. */
  obstacle: Rect | null;
}

export function endPaddingForObstacle(input: ObstacleInput): number {
  const { scroller, contentHeight, obstacle } = input;
  if (obstacle === null) return 0;
  // Horizontal overlap: a column that is not under the notice keeps its height.
  if (!(obstacle.right > scroller.left && obstacle.left < scroller.right)) return 0;
  const covered = Math.min(obstacle.bottom, scroller.bottom) - Math.max(obstacle.top, scroller.top);
  if (covered <= 0) return 0;
  const clientHeight = scroller.bottom - scroller.top;
  if (contentHeight <= clientHeight - covered) return 0;
  return Math.ceil(covered);
}
