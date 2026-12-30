/**
 * Pure helpers for the floating cartographer map chrome: the fit/initial
 * framing (with the chrome and detail panel reserved), the visible width
 * left by the overlay panel, and the search over the nodes already loaded.
 * No DOM, no network.
 */

export const MIN_INITIAL_ZOOM = 0.8;
export const MAX_INITIAL_ZOOM = 1;
/** Width of the detail panel overlaying the map on the right, in px. */
export const PANEL_WIDTH = 340;
/** Room kept free for the floating chrome (crumbs/search on top, legend and
 *  zoom on the bottom), in px. Fit leaves the tree out of their way. */
export const CHROME_INSETS = { top: 48, bottom: 48, left: 16, right: 16 } as const;

export interface FitTransform {
  zoom: number;
  x: number;
  y: number;
}

export interface FitOptions {
  /** The detail panel overlays the right side: fit inside what is left. */
  panelOpen?: boolean;
  minZoom: number;
  maxZoom: number;
}

/**
 * Fit a layout of `layoutWidth` x `layoutHeight` inside the viewport,
 * keeping the floating chrome (and the detail panel, when open) clear of
 * the cards. The zoom is clamped to `[minZoom, maxZoom]`; the tree is
 * centered in the remaining area (never pushed negative).
 */
export function fitTransform(
  viewportWidth: number,
  viewportHeight: number,
  layoutWidth: number,
  layoutHeight: number,
  options: FitOptions,
): FitTransform {
  if (viewportWidth <= 0 || viewportHeight <= 0 || layoutWidth <= 0 || layoutHeight <= 0) {
    return { zoom: 1, x: CHROME_INSETS.left, y: CHROME_INSETS.top };
  }
  const panel = options.panelOpen ? PANEL_WIDTH : 0;
  const availWidth = Math.max(1, viewportWidth - CHROME_INSETS.left - CHROME_INSETS.right - panel);
  const availHeight = Math.max(1, viewportHeight - CHROME_INSETS.top - CHROME_INSETS.bottom);
  const fit = Math.min(availWidth / layoutWidth, availHeight / layoutHeight);
  const zoom = Math.min(options.maxZoom, Math.max(options.minZoom, fit));
  return {
    zoom,
    x: CHROME_INSETS.left + Math.max(0, (availWidth - layoutWidth * zoom) / 2),
    y: CHROME_INSETS.top + Math.max(0, (availHeight - layoutHeight * zoom) / 2),
  };
}

/**
 * The width of the canvas the tree may use while the detail panel is open:
 * the selected card is kept out from under the overlay panel.
 */
export function visibleMapWidth(viewportWidth: number, panelOpen: boolean): number {
  if (viewportWidth <= 0) return 0;
  if (!panelOpen) return viewportWidth;
  return Math.max(120, viewportWidth - PANEL_WIDTH);
}

export interface LoadedNode {
  id: string;
  /** Display label (branch/host/category words or a route path). */
  label: string;
  /** What kind of card this is, for the result row. */
  kind: string;
  /** True for route cards (opened through a route selection). */
  isRoute: boolean;
}

/**
 * Search the nodes already loaded in the tree. Case-insensitive substring
 * over the display label; empty query matches nothing. Returns at most
 * `limit` results, in the order the nodes were loaded.
 */
export function searchLoadedNodes(nodes: readonly LoadedNode[], query: string, limit = 8): LoadedNode[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return [];
  const matches: LoadedNode[] = [];
  for (const node of nodes) {
    if (node.label.toLowerCase().includes(needle)) {
      matches.push(node);
      if (matches.length >= limit) break;
    }
  }
  return matches;
}

/**
 * Move the highlighted option of the search listbox. Wraps around both
 * ends; while nothing is highlighted (`-1`) ArrowDown starts at the first
 * option and ArrowUp at the last one. No options means no active option.
 */
export function nextSearchActive(current: number, count: number, step: 1 | -1): number {
  if (count <= 0) return -1;
  if (current < 0 || current >= count) return step > 0 ? 0 : count - 1;
  return (current + step + count) % count;
}
