/** Stroke-icon definitions for the sidebar: element data, not inline conditionals. */

export interface IconElement {
  tag: string;
  attrs: Record<string, string>;
}

const svgAttrs = {
  xmlns: "http://www.w3.org/2000/svg",
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  "stroke-width": "2",
  "stroke-linecap": "round",
  "stroke-linejoin": "round",
  class: "h-4 w-4",
  "aria-hidden": "true",
} as const;

export const NAV_ICONS: Record<string, IconElement[]> = {
  grid: [
    { tag: "rect", attrs: { x: "3", y: "3", width: "7", height: "7" } },
    { tag: "rect", attrs: { x: "14", y: "3", width: "7", height: "7" } },
    { tag: "rect", attrs: { x: "14", y: "14", width: "7", height: "7" } },
    { tag: "rect", attrs: { x: "3", y: "14", width: "7", height: "7" } },
  ],
  target: [
    { tag: "circle", attrs: { cx: "12", cy: "12", r: "10" } },
    { tag: "circle", attrs: { cx: "12", cy: "12", r: "6" } },
    { tag: "circle", attrs: { cx: "12", cy: "12", r: "2" } },
  ],
  globe: [
    { tag: "circle", attrs: { cx: "12", cy: "12", r: "10" } },
    { tag: "line", attrs: { x1: "2", y1: "12", x2: "22", y2: "12" } },
    { tag: "path", attrs: { d: "M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" } },
  ],
  map: [
    { tag: "polygon", attrs: { points: "3 6 9 3 15 6 21 3 21 18 15 21 9 18 3 21" } },
    { tag: "line", attrs: { x1: "9", y1: "3", x2: "9", y2: "18" } },
    { tag: "line", attrs: { x1: "15", y1: "6", x2: "15", y2: "21" } },
  ],
  zap: [{ tag: "polygon", attrs: { points: "13 2 3 14 12 14 11 22 21 10 12 10 13 2" } }],
  shield: [
    { tag: "path", attrs: { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" } },
  ],
  repeat: [
    { tag: "polyline", attrs: { points: "17 1 21 5 17 9" } },
    { tag: "path", attrs: { d: "M3 11V9a4 4 0 0 1 4-4h14" } },
    { tag: "polyline", attrs: { points: "7 23 3 19 7 15" } },
    { tag: "path", attrs: { d: "M21 13v2a4 4 0 0 1-4 4H3" } },
  ],
  crosshair: [
    { tag: "circle", attrs: { cx: "12", cy: "12", r: "10" } },
    { tag: "line", attrs: { x1: "22", x2: "18", y1: "12", y2: "12" } },
    { tag: "line", attrs: { x1: "6", x2: "2", y1: "12", y2: "12" } },
    { tag: "line", attrs: { x1: "12", x2: "12", y1: "6", y2: "2" } },
    { tag: "line", attrs: { x1: "12", x2: "12", y1: "22", y2: "18" } },
  ],
  search: [
    { tag: "circle", attrs: { cx: "11", cy: "11", r: "8" } },
    { tag: "path", attrs: { d: "m21 21-4.3-4.3" } },
  ],
  hash: [
    { tag: "line", attrs: { x1: "4", x2: "20", y1: "9", y2: "9" } },
    { tag: "line", attrs: { x1: "4", x2: "20", y1: "15", y2: "15" } },
    { tag: "line", attrs: { x1: "10", x2: "8", y1: "3", y2: "21" } },
    { tag: "line", attrs: { x1: "16", x2: "14", y1: "3", y2: "21" } },
  ],
  bot: [
    { tag: "rect", attrs: { x: "4", y: "8", width: "16", height: "12", rx: "2" } },
    { tag: "circle", attrs: { cx: "12", cy: "14", r: "2" } },
    { tag: "path", attrs: { d: "M12 8V4" } },
    { tag: "circle", attrs: { cx: "12", cy: "3", r: "1" } },
  ],
  radar: [
    { tag: "path", attrs: { d: "M19.07 4.93A10 10 0 0 1 6.99 13.34" } },
    { tag: "path", attrs: { d: "M4 6h.01" } },
    { tag: "path", attrs: { d: "M2.29 9.62A10 10 0 1 0 21.31 8.35" } },
    { tag: "path", attrs: { d: "M16.24 7.76A6 6 0 1 0 8.23 16.67" } },
    { tag: "path", attrs: { d: "M12 18h.01" } },
    { tag: "path", attrs: { d: "M17.99 11.66A6 6 0 0 1 15.77 16.67" } },
    { tag: "circle", attrs: { cx: "12", cy: "12", r: "2" } },
    { tag: "path", attrs: { d: "m13.41 10.59 5.66-5.66" } },
  ],
  "file-text": [
    { tag: "path", attrs: { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" } },
    { tag: "polyline", attrs: { points: "14 2 14 8 20 8" } },
    { tag: "line", attrs: { x1: "16", y1: "13", x2: "8", y2: "13" } },
    { tag: "line", attrs: { x1: "16", y1: "17", x2: "8", y2: "17" } },
  ],
  settings: [
    { tag: "circle", attrs: { cx: "12", cy: "12", r: "3" } },
    { tag: "path", attrs: { d: "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 0-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 0 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" } },
  ],
};

export { svgAttrs };

export function iconElements(icon: string): IconElement[] {
  const elements = NAV_ICONS[icon];
  if (!elements) throw new Error(`Unknown nav icon: ${icon}`);
  return elements;
}
