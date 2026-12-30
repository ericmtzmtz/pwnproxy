/**
 * Pure layout for the cartographer node map ("Map" tab).
 *
 * Input: the opened tree with every card's height. Output: card positions,
 * elbow edges with a shared trunk and 6 px corners, the dashed connection
 * lines of the selection, the total canvas size and the highlighted path to
 * the selection. No DOM, no network; the input tree is never mutated.
 *
 * Columns, left to right: session 168 px, group 176, host 216, branch 216,
 * route 264; 40 px between columns and 8 px between cards. A node's daughter
 * block sits entirely to its right and starts at the mother's height; younger
 * siblings start below the block, so opening a node never moves it or any
 * card above it.
 */

/** One column of the map; the level a card belongs to. */
export type MapNodeKind = "session" | "group" | "host" | "branch" | "route";

/** Card width per column, in px. */
export const COLUMN_WIDTHS: Record<MapNodeKind, number> = {
  session: 168,
  group: 176,
  host: 216,
  branch: 216,
  route: 264,
};

/** Gap between two columns, in px. */
export const COLUMN_GAP = 40;
/** Gap between two cards of the same column, in px. */
export const ROW_GAP = 8;
/** Daughters' trunk: 26 px right of the mother's right edge. A connection
 *  channel never shares an x with a trunk whose vertical run overlaps. */
export const TRUNK_OFFSET = 26;
/** Corner radius of the elbows, in px. The radius shrinks to half the height
 *  difference when the step is small, so the two corners never overlap and
 *  the trunk never runs backwards. */
export const ELBOW_RADIUS = 6;
/** Canvas margin around the outermost cards, in px. */
export const CANVAS_MARGIN = 32;
/** Connection channel through a column gap: 24 px from the column's left
 *  edge, used when no other card of the column sits between the two cards. */
export const GAP_CHANNEL_INSET = 24;
/** Connection channel hugging the right side: 10 px off the cards, used when
 *  cards do sit between (or the gap is too small). */
export const RIGHT_CHANNEL_OFFSET = 10;
/** A vertical gap smaller than this never gets a straight line. */
export const MIN_STRAIGHT_GAP = 28;
/** Clearance a fallback channel keeps from the cards it does not connect.
 *  The preferred channels (24 px inside the column, 10 px right of the cards)
 *  keep their exact offsets whenever their path is free; when it is not, the
 *  nearest free channel wins, stepped past the blocking cards with at least
 *  this much clearance. */
export const CHANNEL_CLEARANCE = 4;

/** A dashed connection of a node: the visible id it points at and the
 *  identifier-key name shown on the chip over the line. */
export interface LayoutConnection {
  targetId: string;
  label: string;
}

/** One card of the input tree. `children` carries only the visible (opened)
 *  ones; `connections` only the ones drawn when this card is the selection. */
export interface LayoutNode {
  id: string;
  kind: MapNodeKind;
  /** Card height in px (the caller computes it; layout only places). */
  height: number;
  children?: readonly LayoutNode[];
  connections?: readonly LayoutConnection[];
}

/** A placed card. */
export interface PlacedNode {
  id: string;
  kind: MapNodeKind;
  parentId: string | null;
  x: number;
  y: number;
  width: number;
  height: number;
  /** 0-based depth (the session card is 0). */
  depth: number;
  /** `aria-setsize`: visible siblings count (the root is 1). */
  setSize: number;
  /** `aria-posinset`: 1-based position among the visible siblings. */
  posInSet: number;
}

/** One mother-daughter elbow edge. */
export interface TreeEdge {
  parentId: string;
  childId: string;
  /** SVG elbow path: shared trunk and 6 px corners. */
  path: string;
  /** x of the shared trunk (mother's right edge + 26). */
  trunkX: number;
}

/** One dashed connection line of the selection. */
export interface ConnectionLine {
  /** Stable key: source, target and id-name label. */
  key: string;
  sourceId: string;
  targetId: string;
  label: string;
  /** SVG path (dashed line). */
  path: string;
  /** The vertical channel the line runs through when it found a free one:
   *  `x` is the channel and `y0..y1` its extent. `null` when the line is a
   *  curve instead (cross-column, or the last resort when no channel is
   *  free — the randomized test fails if that ever happens on server-shaped
   *  trees, so the fallback is never silent). */
  channel: { x: number; y0: number; y1: number } | null;
  /** Centre and size of the id-name chip over the line. The chip never
   *  covers a card. */
  chip: { x: number; y: number; width: number; height: number };
}

/** The whole layout. */
export interface TreeLayout {
  /** Placed cards in document (pre-order) order — the keyboard order. */
  nodes: PlacedNode[];
  byId: ReadonlyMap<string, PlacedNode>;
  edges: TreeEdge[];
  /** id of the first visible daughter of each node that has one. */
  firstKid: ReadonlyMap<string, string>;
  connections: ConnectionLine[];
  /** ids from the root down to the selection (the highlighted path). */
  highlighted: string[];
  width: number;
  height: number;
}

/** Elbow path from a card's right-middle to another card's left-middle,
 *  with the shared trunk at `trunkX` and 6 px corners. The corner radius
 *  shrinks to half the height difference when the step is under 12 px, so
 *  the two corners never overlap and the trunk never runs backwards. */
function elbowPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  trunkX: number,
): string {
  const dy = Math.abs(y2 - y1);
  if (dy < 2) {
    return `M ${x1} ${y1} L ${x2} ${y2}`;
  }
  const r = Math.min(ELBOW_RADIUS, dy / 2);
  const dir = y2 > y1 ? 1 : -1;
  return (
    `M ${x1} ${y1}` +
    ` L ${trunkX - r} ${y1}` +
    ` Q ${trunkX} ${y1} ${trunkX} ${y1 + dir * r}` +
    ` L ${trunkX} ${y2 - dir * r}` +
    ` Q ${trunkX} ${y2} ${trunkX + r} ${y2}` +
    ` L ${x2} ${y2}`
  );
}

/** Place the opened tree: positions, edges, connections, canvas size. */
export function layoutTree(root: LayoutNode, selectedId: string | null): TreeLayout {
  const nodes: PlacedNode[] = [];
  const byId = new Map<string, PlacedNode>();
  const layoutById = new Map<string, LayoutNode>();
  const edges: TreeEdge[] = [];
  const firstKid = new Map<string, string>();
  const navInfo = new Map<string, { setSize: number; posInSet: number }>();
  let cursor = 0;

  const place = (node: LayoutNode, depth: number, x: number, parentId: string | null): number => {
    const width = COLUMN_WIDTHS[node.kind];
    const y = cursor;
    const info = navInfo.get(node.id) ?? { setSize: 1, posInSet: 1 };
    const placed: PlacedNode = {
      id: node.id,
      kind: node.kind,
      parentId,
      x,
      y,
      width,
      height: node.height,
      depth,
      setSize: info.setSize,
      posInSet: info.posInSet,
    };
    nodes.push(placed);
    byId.set(node.id, placed);
    layoutById.set(node.id, node);

    const kids = node.children ?? [];
    if (kids.length === 0) {
      cursor = y + node.height + ROW_GAP;
      return y + node.height;
    }
    firstKid.set(node.id, kids[0].id);
    // The daughter block starts at the mother's height; the younger siblings
    // (placed later, at this same cursor) start below the whole block.
    cursor = y;
    let bottom = y + node.height;
    const kidX = x + width + COLUMN_GAP;
    for (let i = 0; i < kids.length; i += 1) {
      navInfo.set(kids[i].id, { setSize: kids.length, posInSet: i + 1 });
      const kidBottom = place(kids[i], depth + 1, kidX, node.id);
      if (kidBottom > bottom) bottom = kidBottom;
      const mother = byId.get(node.id);
      const kid = byId.get(kids[i].id);
      if (mother && kid) {
        const trunkX = mother.x + mother.width + TRUNK_OFFSET;
        edges.push({
          parentId: mother.id,
          childId: kid.id,
          path: elbowPath(
            mother.x + mother.width,
            mother.y + mother.height / 2,
            kid.x,
            kid.y + kid.height / 2,
            trunkX,
          ),
          trunkX,
        });
      }
    }
    cursor = bottom + ROW_GAP;
    return bottom;
  };

  place(root, 0, 0, null);

  let maxX = 0;
  let maxY = 0;
  for (const p of nodes) {
    if (p.x + p.width > maxX) maxX = p.x + p.width;
    if (p.y + p.height > maxY) maxY = p.y + p.height;
  }

  // Highlighted path: root down to the selection.
  const highlighted: string[] = [];
  if (selectedId !== null && byId.has(selectedId)) {
    let cur: PlacedNode | undefined = byId.get(selectedId);
    const seen = new Set<string>();
    while (cur !== undefined && !seen.has(cur.id)) {
      seen.add(cur.id);
      highlighted.unshift(cur.id);
      cur = cur.parentId !== null ? byId.get(cur.parentId) : undefined;
    }
  }

  return {
    nodes,
    byId,
    edges,
    firstKid,
    connections: connectionLines(layoutById, byId, nodes, edges, selectedId),
    highlighted,
    width: maxX + CANVAS_MARGIN,
    height: maxY + CANVAS_MARGIN,
  };
}

/** The vertical run a trunk draws: its x and the y span between the two
 *  cards' mid-heights. */
interface TrunkSpan {
  x: number;
  y0: number;
  y1: number;
}

function yOverlaps(a0: number, a1: number, b0: number, b1: number): boolean {
  return a0 < b1 && b0 < a1;
}

/** True when the vertical run at `x` (yTop..yBot) stays clear: no card that
 *  is not an endpoint has the run strictly inside its x-span while the y
 *  spans overlap, and no trunk with an overlapping run shares the x. */
function runClear(
  x: number,
  yTop: number,
  yBot: number,
  obstacles: readonly PlacedNode[],
  trunks: readonly TrunkSpan[],
): boolean {
  for (const card of obstacles) {
    if (
      yOverlaps(yTop, yBot, card.y, card.y + card.height) &&
      x > card.x &&
      x < card.x + card.width
    ) {
      return false;
    }
  }
  for (const trunk of trunks) {
    if (yOverlaps(yTop, yBot, trunk.y0, trunk.y1) && x === trunk.x) return false;
  }
  return true;
}

/** True when the horizontal stub at height `y` from x0 to x1 stays clear of
 *  every card that is not an endpoint (a stub may only touch, never cross). */
function stubClear(
  x0: number,
  x1: number,
  y: number,
  obstacles: readonly PlacedNode[],
): boolean {
  const lo = Math.min(x0, x1);
  const hi = Math.max(x0, x1);
  for (const card of obstacles) {
    if (card.y < y && y < card.y + card.height) {
      if (Math.min(hi, card.x + card.width) - Math.max(lo, card.x) > 0) return false;
    }
  }
  return true;
}

/** True when the name chip's rect (centred at `chip.x`, `chip.y`) overlaps
 *  any card — the chip never covers card text, endpoints included. */
function chipClear(
  chip: { x: number; y: number; width: number; height: number },
  cards: readonly PlacedNode[],
): boolean {
  const cx0 = chip.x - chip.width / 2;
  const cx1 = chip.x + chip.width / 2;
  const cy0 = chip.y - chip.height / 2;
  const cy1 = chip.y + chip.height / 2;
  for (const card of cards) {
    if (
      cx0 < card.x + card.width &&
      card.x < cx1 &&
      cy0 < card.y + card.height &&
      card.y < cy1
    ) {
      return false;
    }
  }
  return true;
}

/** A picked channel: the path to draw, its channel rect and the chip. */
interface ChannelPick {
  path: string;
  channel: ConnectionLine["channel"];
  chip: ConnectionLine["chip"];
}

/** Chip centre heights to try along a vertical run, midpoint first then
 *  outward, keeping the chip inside the run's extent (a short run between
 *  two adjacent cards leaves no free band at the midpoint alone). */
function chipCentres(yTop: number, yBot: number, chipHeight: number): number[] {
  const lo = yTop + chipHeight / 2;
  const hi = yBot - chipHeight / 2;
  if (hi < lo) return [(yTop + yBot) / 2];
  return [0.5, 0.25, 0.75, 0.1, 0.9, 0, 1].map((f) => lo + f * (hi - lo));
}

/** Pick the channel of a same-column connection. Rules: no segment of the
 *  line (the vertical run nor the two horizontal stubs) passes over a card
 *  that is not one of its endpoints, the run never shares an x with a trunk
 *  whose run overlaps, and the name chip never covers a card.
 *
 *  Preference order: the 24 px channel inside the column (only through a
 *  clear hole of at least MIN_STRAIGHT_GAP), then the 10 px channel right of
 *  the cards; when neither path is free, the nearest free channel wins —
 *  candidates are the edges of the cards blocking the run's y span plus the
 *  two endpoints' own edges (they shape the chip even when they do not
 *  block the run), stepped past with CHANNEL_CLEARANCE and sorted by
 *  distance to the preferred channel. The name chip floats on the run beside
 *  the channel (right of it first, left of it when a card covers that
 *  spot), starting at the midpoint and sliding outward along the run when
 *  its band is covered. Returns null when no channel is free (the caller
 *  degrades to a curve). */
function pickChannel(
  up: PlacedNode,
  lo: PlacedNode,
  nodes: readonly PlacedNode[],
  trunks: readonly TrunkSpan[],
  chipWidth: number,
  chipHeight: number,
): ChannelPick | null {
  const obstacles = nodes.filter((n) => n.id !== up.id && n.id !== lo.id);
  const ya = up.y + up.height / 2;
  const yb = lo.y + lo.height / 2;
  const hole = lo.y - (up.y + up.height);
  const rightDefault = up.x + up.width + RIGHT_CHANNEL_OFFSET;
  const yTop = Math.min(ya, yb);
  const yBot = Math.max(ya, yb);

  // Candidate channels: the two preferred ones first, then the edges of
  // every card that blocks the run's y span (stepped past with clearance).
  const preferred: number[] = [];
  if (hole >= MIN_STRAIGHT_GAP) preferred.push(up.x + GAP_CHANNEL_INSET);
  preferred.push(rightDefault);
  const sweep: number[] = [];
  const edgesPast = (card: PlacedNode): void => {
    sweep.push(card.x + card.width + CHANNEL_CLEARANCE);
    sweep.push(card.x - CHANNEL_CLEARANCE);
  };
  for (const card of obstacles) {
    if (yOverlaps(yTop, yBot, card.y, card.y + card.height)) edgesPast(card);
  }
  // The endpoints shape the chip even when they do not block the run: a
  // narrow card connecting to a wide one right below needs a channel clear
  // of the wide card's face (the chip never covers it), so their edges are
  // candidates too.
  edgesPast(up);
  edgesPast(lo);
  const sweepCandidates = sweep
    .filter((x, i, all) => all.indexOf(x) === i)
    .sort((a, b) => Math.abs(a - rightDefault) - Math.abs(b - rightDefault));
  const ordered: number[] = [];
  const seen = new Set<number>();
  for (const x of [...preferred, ...sweepCandidates]) {
    if (!seen.has(x)) {
      seen.add(x);
      ordered.push(x);
    }
  }

  for (const x of ordered) {
    const isGap = hole >= MIN_STRAIGHT_GAP && x === up.x + GAP_CHANNEL_INSET;
    if (isGap) {
      // Straight down through the hole: no stubs, chip centred on the line.
      const y0 = up.y + up.height;
      const y1 = lo.y;
      if (!runClear(x, y0, y1, obstacles, trunks)) continue;
      const gapChip = { x, y: (y0 + y1) / 2, width: chipWidth, height: chipHeight };
      if (!chipClear(gapChip, nodes)) continue;
      return {
        path: `M ${x} ${y0} L ${x} ${y1}`,
        channel: { x, y0, y1 },
        chip: gapChip,
      };
    }
    // Elbow shape: run between the two mid-heights, stubs to the card edges.
    // Each corner bulges r px past the trunk, so the checked stub spans
    // include the corner: the top leg reaches up to the trunk, the bottom
    // leg reaches r px beyond it (a stub check that stops at the trunk
    // would miss a corner clipping the next card down the column).
    if (!runClear(x, yTop, yBot, obstacles, trunks)) continue;
    const r = Math.min(ELBOW_RADIUS, Math.abs(yb - ya) / 2);
    const upRight = up.x + up.width;
    const loRight = lo.x + lo.width;
    const topX0 = Math.min(upRight, x - r);
    const topX1 = Math.max(upRight, x);
    const botX0 = Math.min(loRight, x);
    const botX1 = Math.max(loRight, x + r);
    if (!stubClear(topX0, topX1, ya, obstacles)) continue;
    if (!stubClear(botX0, botX1, yb, obstacles)) continue;
    // The chip floats beside the line on the run: right of it first (the
    // usual look), then left of it when a card covers the right side; the
    // centre height starts at the midpoint and slides outward along the run
    // when the midpoint band is covered (short runs between adjacent cards).
    for (const cy of chipCentres(yTop, yBot, chipHeight)) {
      for (const side of [1, -1]) {
        const elbowChip = {
          x: x + side * (4 + chipWidth / 2),
          y: cy,
          width: chipWidth,
          height: chipHeight,
        };
        if (!chipClear(elbowChip, nodes)) continue;
        return {
          path: elbowPath(up.x + up.width, ya, lo.x + lo.width, yb, x),
          channel: { x, y0: yTop, y1: yBot },
          chip: elbowChip,
        };
      }
    }
  }
  return null;
}

/** Dashed connection lines of the selected card (its `connections` list).
 *  A target inside a closed branch must already be resolved by the caller to
 *  its nearest visible ancestor; unresolvable targets are skipped. The deeper
 *  end is lifted to the shallower one's depth so both share a column, like
 *  the approved mock. Same-column lines go through `pickChannel`; when no
 *  channel is free the line degrades to a direct curve so the connection is
 *  never dropped silently. */
function connectionLines(
  layoutById: ReadonlyMap<string, LayoutNode>,
  byId: ReadonlyMap<string, PlacedNode>,
  nodes: readonly PlacedNode[],
  edges: readonly TreeEdge[],
  selectedId: string | null,
): ConnectionLine[] {
  if (selectedId === null) return [];
  const source = layoutById.get(selectedId);
  const sourcePlaced = byId.get(selectedId);
  if (!source || !sourcePlaced || !source.connections || source.connections.length === 0) {
    return [];
  }
  const lines: ConnectionLine[] = [];
  // The vertical run every elbow trunk draws.
  const trunks: TrunkSpan[] = [];
  for (const edge of edges) {
    const mother = byId.get(edge.parentId);
    const kid = byId.get(edge.childId);
    if (!mother || !kid) continue;
    const my = mother.y + mother.height / 2;
    const ky = kid.y + kid.height / 2;
    trunks.push({ x: edge.trunkX, y0: Math.min(my, ky), y1: Math.max(my, ky) });
  }
  for (const conn of source.connections) {
    let a: PlacedNode | undefined = byId.get(conn.targetId);
    if (!a || a.id === sourcePlaced.id) continue;
    // Lift the deeper end until both share a column (same depth).
    let b: PlacedNode | undefined = sourcePlaced;
    let guard = 0;
    while (
      a !== undefined &&
      b !== undefined &&
      a.depth !== b.depth &&
      guard < 64
    ) {
      guard += 1;
      if (a.depth > b.depth) {
        a = a.parentId !== null ? byId.get(a.parentId) : undefined;
      } else {
        b = b.parentId !== null ? byId.get(b.parentId) : undefined;
      }
    }
    if (!a || !b || a.id === b.id) continue;

    const chipWidth = conn.label.length * 5.6 + 10;
    const chipHeight = 18;
    const up = a.y <= b.y ? a : b;
    const lo = a.y <= b.y ? b : a;
    let path: string;
    let channel: ConnectionLine["channel"] = null;
    let chip: ConnectionLine["chip"];

    if (up.x === lo.x) {
      const picked = pickChannel(up, lo, nodes, trunks, chipWidth, chipHeight);
      if (picked !== null) {
        path = picked.path;
        channel = picked.channel;
        chip = picked.chip;
      } else {
        // Last resort: a direct curve bulging right of both cards so the
        // connection stays visible. The randomized test fails on this for
        // server-shaped trees — an example would be reported, not hidden.
        const ya = up.y + up.height / 2;
        const yb = lo.y + lo.height / 2;
        const p0 = { x: up.x + up.width, y: ya };
        const p1 = { x: lo.x + lo.width, y: yb };
        const c1 = { x: p0.x + 28, y: p0.y };
        const c2 = { x: p1.x + 28, y: p1.y };
        path = `M ${p0.x} ${p0.y} C ${c1.x} ${c1.y}, ${c2.x} ${c2.y}, ${p1.x} ${p1.y}`;
        chip = {
          x: (p0.x + 3 * c1.x + 3 * c2.x + p1.x) / 8,
          y: (p0.y + 3 * c1.y + 3 * c2.y + p1.y) / 8,
          width: chipWidth,
          height: chipHeight,
        };
      }
    } else {
      // Cross-column (defensive: the lift aligns columns on server-shaped
      // trees): a soft curve from the upper card's right-middle to the
      // lower card's left-middle (no straight channel to clash with).
      const p0 = { x: up.x + up.width, y: up.y + up.height / 2 };
      const p1 = { x: lo.x, y: lo.y + lo.height / 2 };
      const c1 = { x: p0.x + 28, y: p0.y };
      const c2 = { x: p1.x - 28, y: p1.y };
      path = `M ${p0.x} ${p0.y} C ${c1.x} ${c1.y}, ${c2.x} ${c2.y}, ${p1.x} ${p1.y}`;
      channel = null;
      chip = {
        x: (p0.x + 3 * c1.x + 3 * c2.x + p1.x) / 8,
        y: (p0.y + 3 * c1.y + 3 * c2.y + p1.y) / 8,
        width: chipWidth,
        height: chipHeight,
      };
    }
    lines.push({
      key: `${selectedId}->${conn.targetId}:${conn.label}`,
      sourceId: selectedId,
      targetId: conn.targetId,
      label: conn.label,
      path,
      channel,
      chip,
    });
  }
  return lines;
}

/** A viewport rectangle in px. */
export interface ViewportSize {
  width: number;
  height: number;
}

/** A canvas pan offset in px (world point `p` lands at `p * zoom + pan`). */
export interface PanOffset {
  x: number;
  y: number;
}

function clampValue(value: number, lo: number, hi: number): number {
  return Math.min(Math.max(value, lo), hi);
}

/** Per-side room kept free around the target, in px. The page passes the
 *  same `CHROME_INSETS` the fit uses, so an automatic placement never puts
 *  a card under the floating chrome (the top band is the taller side). */
export interface ViewInsets {
  top: number;
  right: number;
  bottom: number;
  left: number;
}

/**
 * The pan that shows `targetId` with the least movement ("where it is placed
 * alone"): the card ALWAYS lands fully visible with 16 px of margin (plus an
 * optional `gutter` on its right for the connection channel); then its
 * daughters join, but only if the enlarged box still fits; then its mother,
 * the same way. The current pan is clamped into the feasible interval, so a
 * card that is already visible does not move.
 *
 * `insets` replaces the symmetric `margin` with per-side room (the chrome
 * band on top, the legend and zoom on the bottom, 16 px on the sides); the
 * default stays the old symmetric margin.
 */
export function ensureVisibleOffset(
  layout: TreeLayout,
  targetId: string,
  viewport: ViewportSize,
  current: PanOffset,
  options?: { zoom?: number; margin?: number; gutter?: number; insets?: ViewInsets },
): PanOffset {
  const target = layout.byId.get(targetId);
  if (!target) return current;
  const zoom = options?.zoom ?? 1;
  const pad = options?.margin ?? 16;
  const gutter = options?.gutter ?? 0;
  const insets: ViewInsets = options?.insets ?? { top: pad, right: pad, bottom: pad, left: pad };

  const panFor = (x0: number, y0: number, x1: number, y1: number, pan: PanOffset): PanOffset => {
    const bw = (x1 - x0) * zoom;
    const bh = (y1 - y0) * zoom;
    const loX = insets.left - x0 * zoom;
    const hiX = viewport.width - insets.right - x1 * zoom;
    const loY = insets.top - y0 * zoom;
    const hiY = viewport.height - insets.bottom - y1 * zoom;
    return {
      x: bw <= viewport.width - insets.left - insets.right ? clampValue(pan.x, loX, hiX) : loX,
      y: bh <= viewport.height - insets.top - insets.bottom ? clampValue(pan.y, loY, hiY) : loY,
    };
  };
  const fits = (x0: number, y0: number, x1: number, y1: number): boolean =>
    (x1 - x0) * zoom <= viewport.width - insets.left - insets.right &&
    (y1 - y0) * zoom <= viewport.height - insets.top - insets.bottom;

  // Stage 1: the card alone, always fully visible with its margin.
  let box = [target.x, target.y, target.x + target.width + gutter, target.y + target.height];
  let pan = panFor(box[0], box[1], box[2], box[3], current);

  // Stage 2: the daughters join only if card + daughters fit together.
  const kids = layout.nodes.filter((n) => n.parentId === targetId);
  if (kids.length > 0) {
    const expanded = expandBox(box, kids);
    if (fits(expanded[0], expanded[1], expanded[2], expanded[3])) {
      pan = panFor(expanded[0], expanded[1], expanded[2], expanded[3], pan);
      box = expanded;
    }
  }

  // Stage 3: the mother joins only if everything still fits.
  if (target.parentId !== null) {
    const mother = layout.byId.get(target.parentId);
    if (mother) {
      const expanded = expandBox(box, [mother]);
      if (fits(expanded[0], expanded[1], expanded[2], expanded[3])) {
        pan = panFor(expanded[0], expanded[1], expanded[2], expanded[3], pan);
      }
    }
  }

  return pan;
}

/** Bounding box of several placed cards (a box is `[x0, y0, x1, y1]`). */
function expandBox(box: readonly number[], cards: readonly PlacedNode[]): number[] {
  let x0 = box[0];
  let y0 = box[1];
  let x1 = box[2];
  let y1 = box[3];
  for (const card of cards) {
    x0 = Math.min(x0, card.x);
    y0 = Math.min(y0, card.y);
    x1 = Math.max(x1, card.x + card.width);
    y1 = Math.max(y1, card.y + card.height);
  }
  return [x0, y0, x1, y1];
}