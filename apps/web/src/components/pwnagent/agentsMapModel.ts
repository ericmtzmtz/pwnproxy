/**
 * Pure model of the Roles map (the "Map" view of the Roles tab): grouping,
 * deterministic world coordinates, the lines between nodes, view transforms
 * and the small text helpers. No DOM, no timers, no globals — the component
 * (`AgentsMap.tsx`) only measures and paints what this file computes.
 *
 * The geometry is the approved mockup's (`mockups/agents-map/index.html`):
 *   - one system row on top: You, Orchestrator, Shared board, Reviewer, all
 *     the same height and aligned;
 *   - one column per category underneath, each ending where its own content
 *     ends; more than MAX_PER_COL agents in a category split it in two
 *     sub-columns inside the same group container;
 *   - Board -> each group through one horizontal bus in the gap between the
 *     row and the columns. Specialists never get a line to another specialist.
 *
 * Card heights are MEASURED by the component (ResizeObserver): this module
 * takes them as input. A height missing for an agent falls back to
 * DEFAULT_CARD_H so a layout can always be computed, and the component keeps
 * the measured heights up to date.
 */

import { categoryOf, type RoleCategoryId } from "./rolesCategory.ts";

/* ------------------------------------------------------------------------- */
/* Public types                                                              */
/* ------------------------------------------------------------------------- */

/**
 * Whether an agent's detail has arrived: `loading` (not asked yet or in
 * flight), `ready` (its `GET /agents/{key}` answered) or `failed` (the read
 * failed). The card never shows "No description yet" for a role whose
 * details are merely missing: that sentence claims the role has no
 * description, and only a `ready` detail can say so.
 */
export type DetailState = "loading" | "ready" | "failed";

/**
 * One agent as the map needs it. `skills === null` means the skills list has
 * not been loaded (the list route carries no skills) or its load failed:
 * `cardFooter` then shows the tools alone — never a fake "0 skills".
 * `detailState` tells the card why: loading, ready or failed.
 */
export interface MapAgent {
  key: string;
  name: string;
  description: string | null;
  enabled: boolean;
  skills: string[] | null;
  toolNames: string[];
  toolsCount: number;
  detailState: DetailState;
}

export interface MapRect {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface MapGroup {
  id: RoleCategoryId;
  label: string;
  accentClass: string;
  agents: MapAgent[];
}

/** A placed box: world coordinates, in px, at zoom 1. */
export interface MapBox extends MapRect {
  key: string;
}

export interface MapGroupLayout extends MapRect {
  id: RoleCategoryId;
  label: string;
  accentClass: string;
  count: number;
}

export interface MapLayout {
  /** The system row: the two fixed nodes plus Orchestrator / Reviewer when present. */
  nodes: MapBox[];
  /** Agents of the category columns, in world coordinates. */
  cards: MapBox[];
  /** Column containers, left to right, only the non-empty categories. */
  groups: MapGroupLayout[];
  /** Everything the map draws: used by `fitView` and by the scroll dots. */
  bounds: MapRect;
  /** Y of the horizontal bus that feeds each column from the board. */
  busY: number;
  /** Height of the whole system row: SYS_H or the tallest measured root card. */
  rowH: number;
}

export interface MapView {
  zoom: number;
  panX: number;
  panY: number;
}

export interface MapEdgeLabel {
  text: string;
  x: number;
  y: number;
}

export interface MapEdge {
  id: string;
  /** SVG path data of the line. */
  d: string;
  /** Arrowhead triangle at the end of the line, when it has one. */
  arrow: { points: string } | null;
  label: MapEdgeLabel | null;
}

/* ------------------------------------------------------------------------- */
/* Constants (from the approved mockup)                                      */
/* ------------------------------------------------------------------------- */

export const COL_W = 219;
export const COL_GAP = 14;
export const COL_PAD = 6;
export const SUB_GAP = 10;
export const CARD_GAP = 8;
export const HEAD_H = 26;
export const COL_BOTTOM = 8;
/** More agents than this in one category splits its column in two. */
export const MAX_PER_COL = 5;

export const SYS_Y = 8;
/** Minimum height of the system row; the measured cards can make it taller. */
export const SYS_H = 96;
/** Gap between the system row and the columns (the bus and its label live here). */
export const ROW_GAP = 42;
/** Distance from the system row's bottom to the bus: where the label sits. */
export const BUS_OFFSET = 26;

/** X and width of each system-row slot; the row's height is shared (see MapLayout.rowH). */
export const SYS_SLOTS: Record<"you" | "orchestrator" | "board" | "reviewer", MapRect> = {
  you: { x: 0, y: SYS_Y, w: 126, h: SYS_H },
  orchestrator: { x: 186, y: SYS_Y, w: 292, h: SYS_H },
  board: { x: 624, y: SYS_Y, w: 126, h: SYS_H },
  reviewer: { x: 896, y: SYS_Y, w: 255, h: SYS_H },
};

export const WORLD_W = SYS_SLOTS.reviewer.x + SYS_SLOTS.reviewer.w;

/**
 * Width a card is measured at. A root card fills its own system-row slot
 * (292 / 255), never a column; any other card its column's card width
 * (207, or 213 when the category splits in two sub-columns). The component
 * builds the probe at this width; nothing here depends on the DOM.
 */
export function cardWidth(key: string, groups: readonly MapGroup[]): number {
  const root = ROOT_KEYS.find((k) => k === key);
  if (root) return SYS_SLOTS[root].w;
  const group = groups.find((g) => g.agents.some((a) => a.key === key));
  if (!group) return COL_W - COL_PAD * 2;
  const specialists = group.agents.filter((a) => !isRootKey(a.key)).length;
  return specialists > MAX_PER_COL ? TWO_COLUMN_CARD_W : COL_W - COL_PAD * 2;
}

/** Card width in a two-sub-column group: (448 - 12 - 10) / 2. */
const TWO_COLUMN_CARD_W = ((COL_W * 2 + SUB_GAP) - COL_PAD * 2 - SUB_GAP) / 2;

/** Height assumed for a card that has not been measured yet. */
export const DEFAULT_CARD_H = 84;

export const MIN_ZOOM = 0.4;
export const MAX_ZOOM = 2;
export const FIT_PAD_X = 16;
export const FIT_PAD_Y = 12;

/** The two roles that live in the system row, by key. */
export const ROOT_KEYS = ["orchestrator", "reviewer"] as const;

/** Category columns, left to right: the order of the approved mockup. */
export const GROUP_ORDER: RoleCategoryId[] = [
  "recon",
  "offensive",
  "infra",
  "report",
  "orchestration",
  "custom",
];

const EDGE_BUS_LABEL = "take tasks, return results";

/* ------------------------------------------------------------------------- */
/* Grouping                                                                  */
/* ------------------------------------------------------------------------- */

function isRootKey(key: string): boolean {
  return key === "orchestrator" || key === "reviewer";
}

/**
 * The agents of one category column, in the order the catalog gave them.
 * `orchestrator` and `reviewer` are grouped too (both list as Custom), but
 * `layoutMap` places them in the system row by their key: their column entry
 * is not drawn, and when the catalog does not carry them their slot stays
 * empty (no node and no line).
 */
export function groupAgents(agents: MapAgent[]): MapGroup[] {
  const buckets = new Map<RoleCategoryId, MapAgent[]>();
  for (const agent of agents) {
    const id = categoryOf(agent.key).id;
    const list = buckets.get(id);
    if (list) list.push(agent);
    else buckets.set(id, [agent]);
  }
  const groups: MapGroup[] = [];
  for (const id of GROUP_ORDER) {
    const list = buckets.get(id);
    if (!list || list.length === 0) continue;
    const info = categoryOf(list[0]!.key);
    groups.push({ id, label: info.label, accentClass: info.accentClass, agents: list });
  }
  return groups;
}

/** One sub-column, or two once the column has more than MAX_PER_COL agents. */
function subColumns(agents: MapAgent[]): MapAgent[][] {
  if (agents.length <= MAX_PER_COL) return [agents];
  const half = Math.ceil(agents.length / 2);
  return [agents.slice(0, half), agents.slice(half)];
}

/* ------------------------------------------------------------------------- */
/* Layout                                                                    */
/* ------------------------------------------------------------------------- */

/**
 * World coordinates of every node and container. `heights` is what the
 * component measured for each agent card (key -> px); a missing entry uses
 * DEFAULT_CARD_H. The whole system row shares one height: the largest of
 * SYS_H and the measured Orchestrator / Reviewer cards (measured at their own
 * 292 / 255 px slot, never at a column's width); the columns and the bus drop
 * by the same amount.
 */
export function layoutMap(
  groups: MapGroup[],
  heights: Readonly<Record<string, number>>,
): MapLayout {
  const present = new Set(groups.flatMap((g) => g.agents.map((a) => a.key)));
  const rowH = rowHeight(heights);
  const nodes: MapBox[] = [
    { key: "you", ...SYS_SLOTS.you, h: rowH },
    { key: "board", ...SYS_SLOTS.board, h: rowH },
  ];
  for (const key of ROOT_KEYS) {
    if (present.has(key)) nodes.push({ key, ...SYS_SLOTS[key], h: rowH });
  }

  const cards: MapBox[] = [];
  const groupLayouts: MapGroupLayout[] = [];
  const top = SYS_Y + rowH + ROW_GAP;
  let x = 0;

  for (const group of groups) {
    // The root keys live in the system row, never in a column.
    const columnAgents = group.agents.filter((a) => !isRootKey(a.key));
    if (columnAgents.length === 0) continue;

    const subs = subColumns(columnAgents);
    const two = subs.length === 2;
    const colW = two ? COL_W * 2 + SUB_GAP : COL_W;
    const innerW = colW - COL_PAD * 2;
    const cardW = two ? (innerW - SUB_GAP) / 2 : innerW;

    let contentH = 0;
    for (const sub of subs) {
      let h = 0;
      sub.forEach((agent, i) => {
        h += heightOf(agent.key, heights) + (i > 0 ? CARD_GAP : 0);
      });
      contentH = Math.max(contentH, h);
    }

    groupLayouts.push({
      id: group.id,
      label: group.label,
      accentClass: group.accentClass,
      count: columnAgents.length,
      x,
      y: top,
      w: colW,
      h: HEAD_H + contentH + COL_BOTTOM,
    });

    subs.forEach((sub, si) => {
      const subX = x + COL_PAD + si * (cardW + SUB_GAP);
      let y = top + HEAD_H;
      for (const agent of sub) {
        const h = heightOf(agent.key, heights);
        cards.push({ key: agent.key, x: subX, y, w: cardW, h });
        y += h + CARD_GAP;
      }
    });

    x += colW + COL_GAP;
  }

  return {
    nodes,
    cards,
    groups: groupLayouts,
    bounds: boundsOf([...nodes, ...cards, ...groupLayouts]),
    busY: top - (ROW_GAP - BUS_OFFSET),
    rowH,
  };
}

/** The row's height: SYS_H or the tallest measured root card, whichever is larger. */
function rowHeight(heights: Readonly<Record<string, number>>): number {
  let h = SYS_H;
  for (const key of ROOT_KEYS) {
    const measured = heights[key];
    if (typeof measured === "number" && Number.isFinite(measured) && measured > 0) {
      h = Math.max(h, measured);
    }
  }
  return h;
}

function heightOf(key: string, heights: Readonly<Record<string, number>>): number {
  const h = heights[key];
  return typeof h === "number" && Number.isFinite(h) && h > 0 ? h : DEFAULT_CARD_H;
}

function boundsOf(boxes: MapRect[]): MapRect {
  let maxX = 0;
  let maxY = 0;
  for (const b of boxes) {
    maxX = Math.max(maxX, b.x + b.w);
    maxY = Math.max(maxY, b.y + b.h);
  }
  return { x: 0, y: 0, w: maxX, h: maxY };
}

/* ------------------------------------------------------------------------- */
/* Edges                                                                     */
/* ------------------------------------------------------------------------- */

/**
 * The lines of the map. Four kinds only, and never one between two
 * specialists:
 *   You -> Orchestrator            (no label: the gap is too narrow for one)
 *   Orchestrator -> Board          "creates tasks"
 *   Board -> Reviewer              "finished work"
 *   Board -> each group            "take tasks, return results" (one bus)
 * A line whose two ends are not both in the layout is not emitted.
 */
export function edgesOf(layout: MapLayout): MapEdge[] {
  const byKey = new Map<string, MapBox>();
  for (const box of [...layout.nodes, ...layout.cards]) byKey.set(box.key, box);

  const edges: MapEdge[] = [];
  const you = byKey.get("you");
  const orch = byKey.get("orchestrator");
  const board = byKey.get("board");
  const reviewer = byKey.get("reviewer");

  const rowMid = (b: MapRect): number => b.y + b.h / 2;

  const rowLink = (
    id: string,
    a: MapBox | undefined,
    b: MapBox | undefined,
    label: string | null,
  ): void => {
    if (!a || !b) return;
    const x1 = a.x + a.w;
    const x2 = b.x;
    const y = rowMid(a);
    edges.push({
      id,
      d: `M${x1},${y} H${x2}`,
      arrow: { points: arrowHead(x2, y, "right") },
      label: label ? { text: label, x: (x1 + x2) / 2, y } : null,
    });
  };

  rowLink("you-orchestrator", you, orch, null);
  rowLink("orchestrator-board", orch, board, "creates tasks");
  rowLink("board-reviewer", board, reviewer, "finished work");

  if (board && layout.groups.length > 0) {
    const sx = board.x + board.w / 2;
    const sy = board.y + board.h;
    const busY = layout.busY;
    const drops = layout.groups.map((g) => ({ g, x: g.x + g.w / 2 }));
    // The bus reaches both sides of the spine: from the first drop to the last,
    // passing through sx. A group left of the board is fed like any other.
    const firstDrop = drops.reduce((min, d) => Math.min(min, d.x), sx);
    const lastDrop = drops.reduce((max, d) => Math.max(max, d.x), sx);

    edges.push({
      id: "board-bus",
      d: `M${sx},${sy} V${busY} M${firstDrop},${busY} H${lastDrop}`,
      arrow: null,
      label: placeBusLabel([sx, ...drops.map((d) => d.x)], busY),
    });
    for (const { g, x } of drops) {
      edges.push({
        id: `board-${g.id}`,
        d: `M${x},${busY} V${g.y}`,
        arrow: { points: arrowHead(x, g.y, "down") },
        label: null,
      });
    }
  }

  return edges;
}

/** Width reserved for the bus label ("take tasks, return results" at 12 px). */
const BUS_LABEL_W = 168;
/** Gap kept between the label and the nearest drop or the spine. */
const BUS_LABEL_CLEAR = 14;

/**
 * Where the bus label can sit: on a real stretch of the bus (between two
 * consecutive cuts — the two ends of the line, every drop and the spine that
 * crosses it) and clear of each of them. The widest stretch wins; when none is
 * wide enough for the label's full width it is not drawn at all — better no
 * words than words over a line or a drop.
 *
 * `cuts` is unordered and may repeat; every value is a cut. Exported so the
 * boundary (exactly the needed room, exactly one px short) is testable.
 */
export function placeBusLabel(cuts: number[], busY: number): MapEdgeLabel | null {
  const sorted = [...new Set(cuts)].sort((a, b) => a - b);
  let best: { from: number; to: number } | null = null;
  for (let i = 0; i < sorted.length - 1; i++) {
    const from = sorted[i]!;
    const to = sorted[i + 1]!;
    if (!best || to - from > best.to - best.from) best = { from, to };
  }
  if (!best) return null;
  if (best.to - best.from - BUS_LABEL_CLEAR * 2 < BUS_LABEL_W) return null;
  return { text: EDGE_BUS_LABEL, x: (best.from + best.to) / 2, y: busY };
}



function arrowHead(x: number, y: number, dir: "down" | "right"): string {
  const m = 4;
  const w = 3;
  return dir === "down"
    ? `${x - w},${y - m} ${x + w},${y - m} ${x},${y}`
    : `${x - m},${y - w} ${x - m},${y + w} ${x},${y}`;
}

/* ------------------------------------------------------------------------- */
/* View: fit, zoom, pan                                                      */
/* ------------------------------------------------------------------------- */

/**
 * Frame the whole map inside the viewport, inside the zoom limits. Horizontally
 * the map is centred (the leftover width is split evenly); vertically it sits
 * at the top with `padY`, never centred: a tall viewport left a large empty
 * band above the system row. When the height is the constraint the map fills
 * `padY` top and bottom either way, so the top-aligned rule only shows when
 * there is height to spare.
 */
export function fitView(
  bounds: MapRect,
  viewportWidth: number,
  viewportHeight: number,
  padX: number = FIT_PAD_X,
  padY: number = FIT_PAD_Y,
): MapView {
  if (viewportWidth <= 0 || viewportHeight <= 0 || bounds.w <= 0 || bounds.h <= 0) {
    return { zoom: 1, panX: 0, panY: 0 };
  }
  const raw = Math.min(
    Math.max(viewportWidth - padX * 2, 1) / bounds.w,
    Math.max(viewportHeight - padY * 2, 1) / bounds.h,
  );
  const zoom = clampZoom(raw);
  return {
    zoom,
    panX: (viewportWidth - bounds.w * zoom) / 2 - bounds.x * zoom,
    panY: padY - bounds.y * zoom,
  };
}

export function clampZoom(z: number): number {
  if (!Number.isFinite(z)) return 1;
  return Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, z));
}

/**
 * Zoom towards a screen point: the world point under (px, py) stays under
 * (px, py) once the new zoom is applied.
 */
export function zoomAt(view: MapView, px: number, py: number, factor: number): MapView {
  const zoom = clampZoom(view.zoom * factor);
  const wx = (px - view.panX) / view.zoom;
  const wy = (py - view.panY) / view.zoom;
  return { zoom, panX: px - wx * zoom, panY: py - wy * zoom };
}

export function panBy(view: MapView, dx: number, dy: number): MapView {
  return { zoom: view.zoom, panX: view.panX + dx, panY: view.panY + dy };
}

/** Where a world point lands on screen under a view. */
export function toScreen(view: MapView, wx: number, wy: number): { x: number; y: number } {
  return { x: view.panX + wx * view.zoom, y: view.panY + wy * view.zoom };
}

/** Distance kept between the anchored popover and its node (both axes). */
export const POPOVER_GAP = 8;
/** Distance kept between the popover and the viewport's edges. */
export const POPOVER_MARGIN = 8;

/**
 * Top-left corner of a popover (screen coordinates, relative to the viewport
 * the node lives in) anchored to a node's world rectangle:
 *
 *   - first choice is below the node, left edges aligned, so it never covers
 *     the node and its text starts in line with the card;
 *   - when it does not fit below, it goes above the node, bottom edges
 *     `POPOVER_GAP` apart (the gap is on the popover's lower edge);
 *   - a left-aligned popover is shifted right if it would cross the viewport's
 *     right edge, and clamped to the left edge and to the top/bottom edges
 *     whenever the viewport is smaller than the popover.
 *
 * A native popover lives in the top layer, which escapes any transformed
 * ancestor: with `position: fixed` and this position it sits beside its node at
 * any zoom and pan, instead of wherever the UA centering puts it (the window's
 * corner).
 */
export function popoverPosition(
  view: MapView,
  anchor: MapRect,
  popoverWidth: number,
  popoverHeight: number,
  viewportWidth: number,
  viewportHeight: number,
): { x: number; y: number } {
  const tl = toScreen(view, anchor.x, anchor.y);
  const w = anchor.w * view.zoom;
  const h = anchor.h * view.zoom;
  const below = tl.y + h + POPOVER_GAP;
  const above = tl.y - POPOVER_GAP - popoverHeight;
  const y =
    below + popoverHeight <= viewportHeight - POPOVER_MARGIN
      ? below
      : above >= POPOVER_MARGIN
        ? above
        : below;
  // Shift right/left so the popover stays inside the viewport, then clamp.
  const shifted =
    tl.x + popoverWidth > viewportWidth - POPOVER_MARGIN
      ? viewportWidth - POPOVER_MARGIN - popoverWidth
      : tl.x;
  return {
    x: clampSpan(shifted, POPOVER_MARGIN, viewportWidth - POPOVER_MARGIN - popoverWidth),
    y: clampSpan(y, POPOVER_MARGIN, viewportHeight - POPOVER_MARGIN - popoverHeight),
  };
}

/** Keep a span starting at `start` inside [min, max]; `max < min` pins it to `min`. */
function clampSpan(start: number, min: number, max: number): number {
  return Math.min(Math.max(start, min), Math.max(min, max));
}

/**
 * The smallest pan that brings `rect` (world coordinates) inside the viewport
 * with a margin. Used when Tab focuses a node that is out of view. Returns
 * null when the node is already visible (no move at all).
 */
export function scrollIntoViewPan(
  view: MapView,
  rect: MapRect,
  viewportWidth: number,
  viewportHeight: number,
  margin: number = 24,
): MapView | null {
  const left = view.panX + rect.x * view.zoom;
  const top = view.panY + rect.y * view.zoom;
  const right = left + rect.w * view.zoom;
  const bottom = top + rect.h * view.zoom;

  let dx = 0;
  let dy = 0;
  if (left < margin) dx = margin - left;
  else if (right > viewportWidth - margin) dx = viewportWidth - margin - right;
  if (top < margin) dy = margin - top;
  else if (bottom > viewportHeight - margin) dy = viewportHeight - margin - bottom;

  if (dx === 0 && dy === 0) return null;
  return panBy(view, dx, dy);
}

/* ------------------------------------------------------------------------- */
/* Text helpers                                                              */
/* ------------------------------------------------------------------------- */

/**
 * Whether a search query names this agent: its name, its key, one of its
 * skills or one of its tools (case-insensitive substring). An empty query
 * matches everyone. While the skills are not loaded only name, key and tools
 * are searched — never a made-up match.
 */
export function matchesSearch(agent: MapAgent, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (q === "") return true;
  const hay: string[] = [agent.name, agent.key, ...(agent.skills ?? []), ...agent.toolNames];
  return hay.some((part) => part.toLowerCase().includes(q));
}

/** The roles of the catalog a search query keeps (the List view's filter). */
export function filterAgents(agents: MapAgent[], query: string): MapAgent[] {
  return agents.filter((agent) => matchesSearch(agent, query));
}

/**
 * The footer of a card: "3 skills · 6 tools", proper singular. With the
 * skills not loaded (`null`) the tools alone are shown: "0 skills" would be
 * a lie, the list simply has not arrived.
 */
export function cardFooter(agent: Pick<MapAgent, "skills" | "toolsCount">): string {
  const tools = agent.toolsCount;
  const toolsText = `${tools} ${tools === 1 ? "tool" : "tools"}`;
  if (agent.skills === null) return toolsText;
  const skills = agent.skills.length;
  return `${skills} ${skills === 1 ? "skill" : "skills"} · ${toolsText}`;
}

/** What the description line of a card can say. */
export type CardLine =
  | { kind: "text"; text: string }
  | { kind: "placeholder"; text: "No description yet" }
  | { kind: "loading" }
  | { kind: "failed"; text: "Details unavailable" };

/**
 * The description line of a card, decided by the detail's state:
 *   - `loading`: nothing (the card paints a muted loading line, no words that
 *     would claim this role has no description);
 *   - `failed`: "Details unavailable";
 *   - `ready` with text: the description;
 *   - `ready` and empty: "No description yet".
 */
export function descriptionLine(
  agent: Pick<MapAgent, "description" | "detailState">,
): CardLine {
  if (agent.detailState === "loading") return { kind: "loading" };
  if (agent.detailState === "failed") return { kind: "failed", text: "Details unavailable" };
  const desc = agent.description?.trim() ?? "";
  if (desc === "") return { kind: "placeholder", text: "No description yet" };
  return { kind: "text", text: desc };
}

/** Accessible name of a card button; the description part follows `descriptionLine`. */
export function cardAriaLabel(agent: MapAgent): string {
  const line = descriptionLine(agent);
  const desc =
    line.kind === "text" || line.kind === "placeholder" || line.kind === "failed"
      ? line.text
      : "Loading details";
  const parts = [cardFooter(agent)];
  if (!agent.enabled) parts.push("Disabled");
  return `${agent.name} — ${desc} (${parts.join(", ")})`;
}
