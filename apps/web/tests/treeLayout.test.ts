/**
 * Tests for the pure node-map layout (`treeLayout.ts`).
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 * Inventive data only (acme.example hosts, made-up ids).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  CANVAS_MARGIN,
  CHANNEL_CLEARANCE,
  COLUMN_GAP,
  COLUMN_WIDTHS,
  ELBOW_RADIUS,
  GAP_CHANNEL_INSET,
  MIN_STRAIGHT_GAP,
  RIGHT_CHANNEL_OFFSET,
  ROW_GAP,
  TRUNK_OFFSET,
  ensureVisibleOffset,
  layoutTree,
} from "../src/components/cartographer/map/treeLayout.ts";
import type {
  LayoutConnection,
  LayoutNode,
  MapNodeKind,
  PanOffset,
  PlacedNode,
  TreeLayout,
  ViewportSize,
} from "../src/components/cartographer/map/treeLayout.ts";
import { CHROME_INSETS, fitTransform } from "../src/components/cartographer/map/overlayState.ts";

/* ---------- helpers ---------- */

function card(
  id: string,
  kind: MapNodeKind,
  height: number,
  children: LayoutNode[] = [],
  connections: LayoutConnection[] = [],
): LayoutNode {
  return { id, kind, height, children, connections };
}

/** Full-depth tree: session > group > host > branch > routes. */
function deepTree(opts?: {
  branchHeight?: number;
  routeHeight?: number;
  routes?: number;
}): LayoutNode {
  const o = { branchHeight: 56, routeHeight: 38, routes: 1, ...opts };
  const routes: LayoutNode[] = [];
  for (let i = 0; i < o.routes; i += 1) {
    routes.push(card(`route-${i}`, "route", o.routeHeight));
  }
  return card("session", "session", 64, [
    card("group", "group", 60, [
      card("host", "host", 52, [
        card("branch", "branch", o.branchHeight, routes),
      ]),
    ]),
  ]);
}

/**
 * Tree whose target branch sits low: a first group with `routeCount` tall
 * routes pushes the second group (and its target branch) down. The daughter
 * blocks are top-aligned, so the vertical spread comes from the preceding
 * siblings, exactly like the real map.
 */
function treeWithTarget(routeCount: number): LayoutNode {
  const routes: LayoutNode[] = [];
  for (let i = 0; i < routeCount; i += 1) {
    routes.push(card(`big-r-${i}`, "route", 38));
  }
  return card("session", "session", 64, [
    card("g1", "group", 60, [
      card("h1", "host", 52, [card("b1", "branch", 56, routes)]),
    ]),
    card("g2", "group", 60, [
      card("h2", "host", 52, [card("target", "branch", 40)]),
    ]),
  ]);
}

function rectOf(node: PlacedNode): { x: number; y: number; width: number; height: number } {
  return { x: node.x, y: node.y, width: node.width, height: node.height };
}

function overlaps(a: PlacedNode, b: PlacedNode): boolean {
  return (
    a.x < b.x + b.width &&
    b.x < a.x + a.width &&
    a.y < b.y + b.height &&
    b.y < a.y + a.height
  );
}

function assertNoOverlaps(layout: TreeLayout): void {
  const nodes = layout.nodes;
  for (let i = 0; i < nodes.length; i += 1) {
    for (let j = i + 1; j < nodes.length; j += 1) {
      assert.ok(
        !overlaps(nodes[i], nodes[j]),
        `cards ${nodes[i].id} and ${nodes[j].id} overlap`,
      );
    }
  }
}

/** Vertical overlap length between a segment [y0, y1] and a card's span. */
function spanOverlap(y0: number, y1: number, c: PlacedNode): number {
  return Math.min(y1, c.y + c.height) - Math.max(y0, c.y);
}

function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 0x100000000;
  };
}

/** Random tree of the five levels with varied heights and open branches. */
function randomTree(rand: () => number): LayoutNode {
  const h = (): number => 30 + Math.floor(rand() * 61); // 30..90
  const routes: LayoutNode[] = [];
  const routeCount = 1 + Math.floor(rand() * 4);
  for (let i = 0; i < routeCount; i += 1) {
    routes.push(card(`r-${i}`, "route", h()));
  }
  const branches: LayoutNode[] = [];
  const branchCount = 1 + Math.floor(rand() * 3);
  for (let i = 0; i < branchCount; i += 1) {
    // Half of the branches are open with their own routes.
    const open = rand() < 0.5;
    const kids = open ? [card(`br-${i}-kid`, "route", h())] : [];
    branches.push(card(`b-${i}`, "branch", h(), kids));
  }
  const hosts: LayoutNode[] = [];
  const hostCount = 1 + Math.floor(rand() * 2);
  for (let i = 0; i < hostCount; i += 1) {
    hosts.push(card(`h-${i}`, "host", h(), branches));
  }
  const groups: LayoutNode[] = [];
  const groupCount = 1 + Math.floor(rand() * 2);
  for (let i = 0; i < groupCount; i += 1) {
    groups.push(card(`g-${i}`, "group", h(), hosts));
  }
  return card("session", "session", h(), groups);
}

function assertRectVisible(
  rect: { x: number; y: number; width: number; height: number },
  pan: PanOffset,
  zoom: number,
  vp: ViewportSize,
  pad = 16,
): void {
  const sx = rect.x * zoom + pan.x;
  const sy = rect.y * zoom + pan.y;
  assert.ok(sx >= pad - 1e-6, `left edge ${sx} < ${pad}`);
  assert.ok(sy >= pad - 1e-6, `top edge ${sy} < ${pad}`);
  assert.ok(sx + rect.width * zoom <= vp.width - pad + 1e-6, "right edge clipped");
  assert.ok(sy + rect.height * zoom <= vp.height - pad + 1e-6, "bottom edge clipped");
}

/* ---------- exact widths, gaps and column positions ---------- */

test("column widths and 40/8 px gaps are exact", () => {
  const layout = layoutTree(deepTree({ routes: 3 }), null);
  const xs: Record<string, number> = {
    session: 0,
    group: COLUMN_WIDTHS.session + COLUMN_GAP,
    host: COLUMN_WIDTHS.session + COLUMN_GAP + COLUMN_WIDTHS.group + COLUMN_GAP,
    branch:
      COLUMN_WIDTHS.session +
      COLUMN_GAP +
      COLUMN_WIDTHS.group +
      COLUMN_GAP +
      COLUMN_WIDTHS.host +
      COLUMN_GAP,
    route:
      COLUMN_WIDTHS.session +
      COLUMN_GAP +
      COLUMN_WIDTHS.group +
      COLUMN_GAP +
      COLUMN_WIDTHS.host +
      COLUMN_GAP +
      COLUMN_WIDTHS.branch +
      COLUMN_GAP,
  };
  assert.equal(COLUMN_WIDTHS.session, 168);
  assert.equal(COLUMN_WIDTHS.group, 176);
  assert.equal(COLUMN_WIDTHS.host, 216);
  assert.equal(COLUMN_WIDTHS.branch, 216);
  assert.equal(COLUMN_WIDTHS.route, 264);
  assert.equal(COLUMN_GAP, 40);
  assert.equal(ROW_GAP, 8);
  for (const node of layout.nodes) {
    assert.equal(node.x, xs[node.kind], `x of ${node.id}`);
    assert.equal(node.width, COLUMN_WIDTHS[node.kind], `width of ${node.id}`);
  }
  // Three sibling routes: 8 px between cards.
  const routes = layout.nodes.filter((n) => n.kind === "route");
  assert.equal(routes.length, 3);
  for (let i = 1; i < routes.length; i += 1) {
    assert.equal(
      routes[i].y - (routes[i - 1].y + routes[i - 1].height),
      ROW_GAP,
    );
  }
  // The daughter block starts at the mother's height (top-aligned).
  const mother = layout.byId.get("branch");
  const firstKid = layout.byId.get("route-0");
  assert.ok(mother && firstKid);
  assert.equal(firstKid.y, mother.y);
  // A younger sibling of an opened node starts below the whole block.
  const group = layout.byId.get("group");
  assert.ok(group);
  const lastRoute = routes[routes.length - 1];
  assert.ok(lastRoute.y + lastRoute.height > group.y + group.height);
});

test("canvas size covers the outermost cards with the margin", () => {
  const layout = layoutTree(deepTree({ routes: 2 }), null);
  let maxX = 0;
  let maxY = 0;
  for (const n of layout.nodes) {
    maxX = Math.max(maxX, n.x + n.width);
    maxY = Math.max(maxY, n.y + n.height);
  }
  assert.equal(layout.width, maxX + CANVAS_MARGIN);
  assert.equal(layout.height, maxY + CANVAS_MARGIN);
  assert.equal(CANVAS_MARGIN, 32);
});

/* ---------- no card ever overlaps ---------- */

test("no card overlaps on varied trees with two open branches and different heights", () => {
  const rand = lcg(20261228);
  for (let seed = 0; seed < 25; seed += 1) {
    const tree = randomTree(rand);
    const layout = layoutTree(tree, null);
    assertNoOverlaps(layout);
    // Same-column cards keep at least the 8 px row gap.
    const byColumn = new Map<number, PlacedNode[]>();
    for (const n of layout.nodes) {
      const list = byColumn.get(n.x) ?? [];
      list.push(n);
      byColumn.set(n.x, list);
    }
    for (const column of byColumn.values()) {
      const sorted = [...column].sort((a, b) => a.y - b.y);
      for (let i = 1; i < sorted.length; i += 1) {
        assert.ok(
          sorted[i].y >= sorted[i - 1].y + sorted[i - 1].height + ROW_GAP - 1e-9,
          `column cards too close: ${sorted[i - 1].id} / ${sorted[i].id}`,
        );
      }
    }
  }
});

test("two branches open at once do not tangle (explicit fixture)", () => {
  // Two sibling branches under one host, both open, very different heights.
  const tree = card("session", "session", 64, [
    card("group", "group", 60, [
      card("host", "host", 52, [
        card("b1", "branch", 40, [
          card("b1-r1", "route", 90),
          card("b1-r2", "route", 30),
        ]),
        card("b2", "branch", 90, [card("b2-r1", "route", 38)]),
      ]),
    ]),
  ]);
  const layout = layoutTree(tree, null);
  assertNoOverlaps(layout);
  const b1 = layout.byId.get("b1");
  const b2 = layout.byId.get("b2");
  const b1r2 = layout.byId.get("b1-r2");
  assert.ok(b1 && b2 && b1r2);
  // b2 starts below the whole b1 block (its last route ends far below b1).
  assert.ok(b2.y >= b1r2.y + b1r2.height + ROW_GAP - 1e-9);
});

/* ---------- opening a branch moves nothing above it ---------- */

test("opening a branch does not move its card nor the cards above it", () => {
  const closed = layoutTree(deepTree({ routes: 1, branchHeight: 56 }), null);
  // Same tree, but the branch is open (it gains daughters).
  const openTree = card("session", "session", 64, [
    card("group", "group", 60, [
      card("host", "host", 52, [
        card("branch", "branch", 56, [
          card("branch-kid-1", "route", 80),
          card("branch-kid-2", "route", 44),
        ]),
      ]),
    ]),
  ]);
  // A sibling below the branch exists in both layouts: the same host with
  // its own daughters plus one more branch at the end.
  const withSibling = (base: LayoutNode): LayoutNode => {
    const host = base.children?.[0]?.children?.[0];
    return card("session", "session", 64, [
      card("group", "group", 60, [
        card("host", "host", 52, [
          ...(host?.children ?? []),
          card("sibling", "branch", 48),
        ]),
      ]),
    ]);
  };
  const closedL = layoutTree(withSibling(deepTree({ routes: 1 })), null);
  const openL = layoutTree(withSibling(openTree), null);

  const closedIdx = closedL.nodes.findIndex((n) => n.id === "branch");
  assert.ok(closedIdx >= 0);
  for (const before of closedL.nodes) {
    const idx = closedL.nodes.indexOf(before);
    if (idx > closedIdx) continue; // below the opened branch: may move down
    const after = openL.byId.get(before.id);
    assert.ok(after, `${before.id} disappeared`);
    assert.equal(after.x, before.x, `x of ${before.id} moved`);
    assert.equal(after.y, before.y, `y of ${before.id} moved`);
  }
  // The sibling below moved down (the block grew).
  const sibBefore = closedL.byId.get("sibling");
  const sibAfter = openL.byId.get("sibling");
  assert.ok(sibBefore && sibAfter);
  assert.ok(sibAfter.y > sibBefore.y);
  // The closed layout has no daughter of the branch.
  assert.equal(closed.nodes.length, 5);
});

/* ---------- elbows: shared trunk and 6 px corners ---------- */

test("edges are elbows with a shared trunk 26 px right of the mother", () => {
  const layout = layoutTree(deepTree({ routes: 3 }), null);
  assert.equal(TRUNK_OFFSET, 26);
  assert.equal(ELBOW_RADIUS, 6);
  const trunkByMother = new Map<string, number>();
  for (const edge of layout.edges) {
    const mother = layout.byId.get(edge.parentId);
    const kid = layout.byId.get(edge.childId);
    assert.ok(mother && kid);
    assert.equal(edge.trunkX, mother.x + mother.width + TRUNK_OFFSET);
    const seen = trunkByMother.get(edge.parentId);
    if (seen === undefined) trunkByMother.set(edge.parentId, edge.trunkX);
    else assert.equal(edge.trunkX, seen, `trunk of ${edge.parentId} not shared`);
    // The path starts at the mother's right-middle and ends at the daughter's
    // left-middle.
    assert.ok(edge.path.startsWith(`M ${mother.x + mother.width} ${mother.y + mother.height / 2}`));
    assert.ok(edge.path.endsWith(`L ${kid.x} ${kid.y + kid.height / 2}`));
    // The trunk lives in the 40 px column gap: never inside any card.
    for (const n of layout.nodes) {
      const insideX = edge.trunkX > n.x && edge.trunkX < n.x + n.width;
      assert.ok(!insideX, `trunk of ${edge.parentId} crosses card ${n.id}`);
    }
  }
  // Every mother with daughters has its trunk recorded once.
  assert.equal(trunkByMother.size, 4);
});

/* ---------- dashed connections ---------- */

test("connection through a clear hole runs 24 px inside the column", () => {
  // b1 open with a tall route block so the hole between b1 and b2 is big;
  // b2 sits below the whole block. No branch-column card in between.
  const tree = card("session", "session", 64, [
    card("group", "group", 60, [
      card("host", "host", 52, [
        card("b1", "branch", 40, [card("b1-r1", "route", 80)], [
          { targetId: "b2", label: "order_id" },
        ]),
        card("b2", "branch", 40),
      ]),
    ]),
  ]);
  const layout = layoutTree(tree, "b1");
  assert.equal(layout.connections.length, 1);
  const conn = layout.connections[0];
  const b1 = layout.byId.get("b1");
  const b2 = layout.byId.get("b2");
  assert.ok(b1 && b2);
  const hole = b2.y - (b1.y + b1.height);
  assert.ok(hole >= MIN_STRAIGHT_GAP, `fixture hole ${hole} too small`);
  assert.ok(conn.channel);
  assert.equal(conn.channel.x, b1.x + GAP_CHANNEL_INSET);
  assert.equal(conn.channel.y0, b1.y + b1.height);
  assert.equal(conn.channel.y1, b2.y);
  // The channel never crosses another card (the two endpoints may touch).
  for (const n of layout.nodes) {
    if (n.id === "b1" || n.id === "b2") continue;
    const insideX = conn.channel.x > n.x && conn.channel.x < n.x + n.width;
    if (!insideX) continue;
    assert.ok(
      spanOverlap(conn.channel.y0, conn.channel.y1, n) <= 0,
      `channel crosses card ${n.id}`,
    );
  }
  // Chip centred on the line, sized from the label.
  assert.equal(conn.chip.width, "order_id".length * 5.6 + 10);
  assert.equal(conn.chip.height, 18);
  assert.equal(conn.chip.x, conn.channel.x);
  assert.ok(conn.chip.y >= conn.channel.y0 && conn.chip.y <= conn.channel.y1);
  assert.equal(conn.label, "order_id");
  assert.equal(conn.sourceId, "b1");
  assert.equal(conn.targetId, "b2");
});

test("connection with cards between (or a small gap) hugs the right at 10 px", () => {
  // Adjacent closed siblings: the hole is the 8 px row gap, too small.
  const tree = card("session", "session", 64, [
    card("group", "group", 60, [
      card("host", "host", 52, [
        card("b1", "branch", 40, [], [{ targetId: "b2", label: "user_id" }]),
        card("b2", "branch", 40),
      ]),
    ]),
  ]);
  const layout = layoutTree(tree, "b1");
  assert.equal(layout.connections.length, 1);
  const conn = layout.connections[0];
  const b1 = layout.byId.get("b1");
  assert.ok(b1 && conn.channel);
  assert.equal(conn.channel.x, b1.x + b1.width + RIGHT_CHANNEL_OFFSET);
  assert.equal(RIGHT_CHANNEL_OFFSET, 10);
  // The channel never crosses any card.
  for (const n of layout.nodes) {
    const insideX = conn.channel.x > n.x && conn.channel.x < n.x + n.width;
    if (!insideX) continue;
    assert.ok(spanOverlap(conn.channel.y0, conn.channel.y1, n) <= 0, `crosses ${n.id}`);
  }
  // The chip floats beside the line, clear of the cards.
  assert.ok(conn.chip.x - conn.chip.width / 2 >= conn.channel.x);
});

test("connection to a node inside the selection's own subtree is skipped", () => {
  // Selected host, target a route below it: the lift meets the selection
  // itself, and a line to itself is not drawn.
  const tree = card("session", "session", 64, [
    card("group", "group", 60, [
      card("host", "host", 52, [card("b1", "branch", 40, [card("r1", "route", 38)])], [
        { targetId: "r1", label: "cart_id" },
      ]),
    ]),
  ]);
  const layout = layoutTree(tree, "host");
  assert.equal(layout.connections.length, 0);
});

test("connection to a shallower visible ancestor draws in the shared column", () => {
  // Selected branch b1 (depth 3) targets a host h2 (depth 2, visible but
  // closed): the deeper end lifts to the host column, same-column rules.
  const tree = card("session", "session", 64, [
    card("group", "group", 60, [
      card("h1", "host", 52, [
        card("b1", "branch", 40, [], [{ targetId: "h2", label: "session_id" }]),
      ]),
      card("h2", "host", 52),
    ]),
  ]);
  const layout = layoutTree(tree, "b1");
  assert.equal(layout.connections.length, 1);
  const conn = layout.connections[0];
  assert.ok(conn.channel, "same-column connection after the lift");
  const h1 = layout.byId.get("h1");
  const h2 = layout.byId.get("h2");
  assert.ok(h1 && h2);
  // The right-side channel hugs the cards: 10 px past their right edge.
  assert.equal(conn.channel.x, h1.x + h1.width + RIGHT_CHANNEL_OFFSET);
  // h2 is the lower card; the channel ends within its height.
  assert.ok(conn.channel.y1 <= h2.y + h2.height);
});

test("connection trunks and channels never coincide and never cross cards", () => {
  const tree = card("session", "session", 64, [
    card("group", "group", 60, [
      card("host", "host", 52, [
        card("b1", "branch", 40, [card("b1-r1", "route", 80)], [
          { targetId: "b2", label: "order_id" },
        ]),
        card("b2", "branch", 40, [], [{ targetId: "b3", label: "other" }]),
        card("b3", "branch", 40),
      ]),
    ]),
  ]);
  const layout = layoutTree(tree, "b1");
  const trunks = new Set(layout.edges.map((e) => e.trunkX));
  for (const conn of layout.connections) {
    if (!conn.channel) continue;
    for (const trunkX of trunks) {
      assert.notEqual(conn.channel.x, trunkX, "channel shares an x with a trunk");
    }
    for (const n of layout.nodes) {
      if (n.id === conn.sourceId || n.id === conn.targetId) continue;
      const insideX = conn.channel.x > n.x && conn.channel.x < n.x + n.width;
      if (!insideX) continue;
      assert.ok(spanOverlap(conn.channel.y0, conn.channel.y1, n) <= 0, `crosses ${n.id}`);
    }
  }
});

test("unresolvable connection targets are skipped", () => {
  const tree = card("session", "session", 64, [
    card("group", "group", 60, [
      card("host", "host", 52, [
        card("b1", "branch", 40, [], [{ targetId: "gone", label: "order_id" }]),
      ]),
    ]),
  ]);
  const layout = layoutTree(tree, "b1");
  assert.equal(layout.connections.length, 0);
});

/* ---------- channel search: never over a card (probe k1b #1) ---------- */

test("the channel steps past the wide cards of the column (probe k1b #1)", () => {
  // Probe fixture: branch A connects to B across hosts; the host's own wide
  // route rows (r1, r2) sit in the branch column between them. The 10 px
  // right channel (906) crosses them, and the 24 px gap channel crosses the
  // rows too, so the nearest free channel (r1's right edge + clearance) wins.
  const tree = card("s", "session", 40, [
    card("g", "group", 40, [
      card("h1", "host", 40, [
        card("A", "branch", 40, [], [{ targetId: "B", label: "orderId" }]),
        card("r1", "route", 40),
        card("r2", "route", 40),
      ]),
      card("h2", "host", 40, [card("B", "branch", 40)]),
    ]),
  ]);
  const layout = layoutTree(tree, "A");
  assert.equal(layout.connections.length, 1);
  const conn = layout.connections[0];
  assert.ok(conn.channel, "a free channel exists: no Bézier fallback");
  const r1 = layout.byId.get("r1");
  assert.ok(r1);
  assert.equal(conn.channel.x, r1.x + r1.width + CHANNEL_CLEARANCE);
  // The vertical run crosses no card that is not an endpoint.
  for (const n of layout.nodes) {
    if (n.id === "A" || n.id === "B") continue;
    const insideX = conn.channel.x > n.x && conn.channel.x < n.x + n.width;
    if (!insideX) continue;
    assert.ok(spanOverlap(conn.channel.y0, conn.channel.y1, n) <= 0, `crosses ${n.id}`);
  }
  // The chip covers no card.
  const chipX0 = conn.chip.x - conn.chip.width / 2;
  const chipX1 = conn.chip.x + conn.chip.width / 2;
  const chipY0 = conn.chip.y - conn.chip.height / 2;
  const chipY1 = conn.chip.y + conn.chip.height / 2;
  for (const n of layout.nodes) {
    const hit = chipX0 < n.x + n.width && n.x < chipX1 && chipY0 < n.y + n.height && n.y < chipY1;
    assert.ok(!hit, `chip covers ${n.id}`);
  }
});

/* ---------- elbow with a small step (probe k1b #2) ---------- */

test("elbow with a step under 12 px halves the radius and never backtracks", () => {
  // Probe fixture: a 40 px card over a 46 px card, both top-aligned: the
  // mid-heights differ by 3 px. The old fixed 6 px corners overlapped and
  // the trunk ran backwards (Q ... 194 26 L 194 17).
  const layout = layoutTree(card("a", "session", 40, [card("b", "group", 46)]), null);
  const path = layout.edges[0].path;
  // dy = 3 -> r = min(6, 3/2) = 1.5: both corners fit inside the step.
  assert.equal(
    path,
    "M 168 20 L 192.5 20 Q 194 20 194 21.5 L 194 21.5 Q 194 23 195.5 23 L 208 23",
  );
  // Generic: the trunk's vertical runs never go backwards.
  const trunkYs = [...path.matchAll(/L 194 (\d+(?:\.\d+)?)/g)].map((m) => Number(m[1]));
  for (let i = 1; i < trunkYs.length; i += 1) {
    assert.ok(trunkYs[i] >= trunkYs[i - 1], "trunk runs backwards");
  }
});

/* ---------- randomized same-column mix ---------- */

/** Deterministic mixed tree: the depth-3 column mixes branches and routes
 *  (a host's own route rows sit in the branch column, wider than the
 *  branches), some branches are open with their own routes, and the
 *  depth-3 cards connect to each other — branches, routes and cross-host
 *  targets together, the exact mix the channel search must survive. */
function mixedColumnTree(rand: () => number): { tree: LayoutNode; selectedId: string } {
  const h = (): number => 30 + Math.floor(rand() * 61); // 30..90
  const hostCount = 1 + Math.floor(rand() * 2);
  const hosts: LayoutNode[] = [];
  const depth3: LayoutNode[] = [];
  for (let hi = 0; hi < hostCount; hi += 1) {
    const kids: LayoutNode[] = [];
    const kidCount = 2 + Math.floor(rand() * 4);
    for (let i = 0; i < kidCount; i += 1) {
      const kind: MapNodeKind = rand() < 0.5 ? "branch" : "route";
      const grandkids =
        kind === "branch" && rand() < 0.5
          ? [card(`kid-${hi}-${i}`, "route", h())]
          : [];
      const c = card(`d${hi}-${i}`, kind, h(), grandkids);
      kids.push(c);
      depth3.push(c);
    }
    hosts.push(card(`h-${hi}`, "host", h(), kids));
  }
  // Connections between depth-3 cards (they share the column after the
  // lift, whatever their hosts are).
  for (const src of depth3) {
    const targets = depth3.filter((d) => d.id !== src.id && rand() < 0.35).slice(0, 2);
    for (const t of targets) {
      src.connections.push({ targetId: t.id, label: "order_id" });
    }
  }
  const tree = card("session", "session", h(), [card("group", "group", h(), hosts)]);
  // The selected card must have connections; force one when the draw left
  // the first depth-3 card without any.
  let selectedId = depth3[0].id;
  if ((depth3[0].connections ?? []).length === 0 && depth3.length > 1) {
    depth3[0].connections = [{ targetId: depth3[depth3.length - 1].id, label: "order_id" }];
  }
  return { tree, selectedId };
}

interface Seg {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
}

/** Parse an SVG path (M/L/Q/C as emitted by the layout) into straight
 *  segments. A Q corner contributes its two control-polygon edges, which
 *  contain the curve; a C (the Bézier fallback) contributes none — the test
 *  fails earlier on the null channel, so it is never checked here. */
function parseSegments(path: string): Seg[] {
  const segs: Seg[] = [];
  let cur: [number, number] | null = null;
  for (const chunk of path.split(/(?=[MLQC])/)) {
    if (chunk.trim() === "") continue;
    const cmd = chunk[0];
    const nums = chunk.slice(1).trim().split(/\s+/).map(Number);
    if (cmd === "M") {
      cur = [nums[0], nums[1]];
    } else if (cmd === "L") {
      if (cur !== null) segs.push({ x0: cur[0], y0: cur[1], x1: nums[0], y1: nums[1] });
      cur = [nums[0], nums[1]];
    } else if (cmd === "Q") {
      if (cur !== null) {
        segs.push({ x0: cur[0], y0: cur[1], x1: nums[0], y1: nums[1] });
        segs.push({ x0: nums[0], y0: nums[1], x1: nums[2], y1: nums[3] });
      }
      cur = [nums[2], nums[3]];
    } else {
      cur = null;
    }
  }
  return segs;
}

function segHitsCard(s: Seg, c: PlacedNode): boolean {
  const x0 = Math.min(s.x0, s.x1);
  const x1 = Math.max(s.x0, s.x1);
  const y0 = Math.min(s.y0, s.y1);
  const y1 = Math.max(s.y0, s.y1);
  return x0 < c.x + c.width && c.x < x1 && y0 < c.y + c.height && c.y < y1;
}

function containsPoint(c: PlacedNode, x: number, y: number): boolean {
  return x >= c.x && x <= c.x + c.width && y >= c.y && y <= c.y + c.height;
}

test("randomized same-column mix: no segment over a card, no shared trunk x, no covered chip", () => {
  const rand = lcg(20261228);
  let checkedLines = 0;
  const fallbacks: string[] = [];
  for (let seed = 0; seed < 40; seed += 1) {
    const { tree, selectedId } = mixedColumnTree(rand);
    const layout = layoutTree(tree, selectedId);
    assert.ok(layout.connections.length > 0, `seed ${seed}: fixture has no connections`);
    for (const conn of layout.connections) {
      checkedLines += 1;
      const where = `seed ${seed}: ${conn.sourceId}->${conn.targetId}`;
      if (conn.channel === null) {
        // No channel is free: the line degrades to a curve. That is the
        // REPORTED degradation, never a silent one — see the pinned list
        // below; any new example fails the test and gets reviewed.
        fallbacks.push(where);
        continue;
      }
      const ch = conn.channel;
      // The endpoints the line actually touches: the cards whose rect holds
      // the path's start and end points.
      const chunks = conn.path.split(/(?=[MLQC])/).filter((c) => c.trim() !== "");
      const startNums = chunks[0].slice(1).trim().split(/\s+/).map(Number);
      const endChunk = chunks[chunks.length - 1];
      const endNums = endChunk.slice(1).trim().split(/\s+/).map(Number);
      const start: [number, number] = [startNums[0], startNums[1]];
      const end: [number, number] = [
        endNums[endNums.length - 2],
        endNums[endNums.length - 1],
      ];
      const endpointIds = new Set(
        layout.nodes
          .filter((n) => containsPoint(n, start[0], start[1]) || containsPoint(n, end[0], end[1]))
          .map((n) => n.id),
      );
      // No segment (run, stubs, corners) passes over a non-endpoint card.
      for (const s of parseSegments(conn.path)) {
        for (const n of layout.nodes) {
          if (endpointIds.has(n.id)) continue;
          assert.ok(!segHitsCard(s, n), `${where}: segment crosses card ${n.id}`);
        }
      }
      // The run never shares an x with a trunk whose run overlaps.
      for (const e of layout.edges) {
        if (e.trunkX !== ch.x) continue;
        const mother = layout.byId.get(e.parentId);
        const kid = layout.byId.get(e.childId);
        assert.ok(mother && kid);
        const t0 = Math.min(mother.y + mother.height / 2, kid.y + kid.height / 2);
        const t1 = Math.max(mother.y + mother.height / 2, kid.y + kid.height / 2);
        assert.ok(
          !(ch.y0 < t1 && t0 < ch.y1),
          `${where}: channel shares an x with the trunk of ${e.parentId}`,
        );
      }
      // The name chip never covers a card — endpoints included.
      const cx0 = conn.chip.x - conn.chip.width / 2;
      const cx1 = conn.chip.x + conn.chip.width / 2;
      const cy0 = conn.chip.y - conn.chip.height / 2;
      const cy1 = conn.chip.y + conn.chip.height / 2;
      for (const n of layout.nodes) {
        const hit = cx0 < n.x + n.width && n.x < cx1 && cy0 < n.y + n.height && n.y < cy1;
        assert.ok(!hit, `${where}: chip covers card ${n.id}`);
      }
    }
  }
  assert.ok(checkedLines > 20, `only ${checkedLines} connection lines checked`);
  // The one known infeasible mix, reported with its example instead of
  // hidden: seed 11 puts a wide route card (d0-0, x 680..944) directly
  // above an open branch (d0-1, x 680..896) whose own route child starts at
  // x=936. The two faces leave an 8 px gap that cannot hold the 18 px chip;
  // every corridor channel's lower leg or corner clips the kid card, and
  // the gutter channels are blocked by the host column — so the line
  // degrades to its curve. If this list ever grows, each new entry is a new
  // geometry limitation to review (or fix), not something to swallow.
  assert.deepEqual(fallbacks, ["seed 11: d0-0->d0-1"]);
});

/* ---------- highlighted path ---------- */

test("the highlighted path runs from the root to the selection", () => {
  const layout = layoutTree(deepTree(), "branch");
  assert.deepEqual(layout.highlighted, ["session", "group", "host", "branch"]);
  const none = layoutTree(deepTree(), null);
  assert.deepEqual(none.highlighted, []);
  const unknown = layoutTree(deepTree(), "nope");
  assert.deepEqual(unknown.highlighted, []);
});

/* ---------- empty and single-node trees ---------- */

test("empty tree: one card, no edges, canvas is the card plus margin", () => {
  const layout = layoutTree(card("session", "session", 60), null);
  assert.equal(layout.nodes.length, 1);
  assert.equal(layout.edges.length, 0);
  assert.equal(layout.connections.length, 0);
  assert.equal(layout.width, 168 + CANVAS_MARGIN);
  assert.equal(layout.height, 60 + CANVAS_MARGIN);
  const root = layout.byId.get("session");
  assert.ok(root);
  assert.equal(root.setSize, 1);
  assert.equal(root.posInSet, 1);
  assert.equal(root.depth, 0);
});

test("single-node tree with one daughter: setSize/posInSet and firstKid", () => {
  const layout = layoutTree(
    card("session", "session", 60, [card("group", "group", 40)]),
    null,
  );
  assert.equal(layout.nodes.length, 2);
  assert.equal(layout.edges.length, 1);
  const kid = layout.byId.get("group");
  assert.ok(kid);
  assert.equal(kid.setSize, 1);
  assert.equal(kid.posInSet, 1);
  assert.equal(kid.depth, 1);
  assert.equal(layout.firstKid.get("session"), "group");
});

/* ---------- ~2,000 cards without quadratic time ---------- */

test("2,000 cards lay out without quadratic time", () => {
  const wide = (routes: number): LayoutNode => {
    const kids: LayoutNode[] = [];
    for (let i = 0; i < routes; i += 1) kids.push(card(`r-${i}`, "route", 38));
    return card("session", "session", 64, [
      card("group", "group", 60, [card("host", "host", 52, [card("branch", "branch", 56, kids)])]),
    ]);
  };
  const t0 = performance.now();
  const small = layoutTree(wide(500), null);
  const dSmall = performance.now() - t0;
  const t1 = performance.now();
  const big = layoutTree(wide(2000), null);
  const dBig = performance.now() - t1;
  assert.equal(small.nodes.length, 504);
  assert.equal(big.nodes.length, 2004);
  assert.equal(big.edges.length, 2003);
  // 4x the cards: linear grows ~4x, quadratic ~16x. Allow generous slack.
  assert.ok(
    dBig <= Math.max(dSmall * 6, 50),
    `layout time grew superlinearly: ${dSmall.toFixed(1)}ms -> ${dBig.toFixed(1)}ms`,
  );
  assert.ok(dBig < 2000, "layout of 2,000 cards took too long");
  // Sanity: no overlap in a slice of the big layout (first 300 cards).
  const slice: TreeLayout = { ...big, nodes: big.nodes.slice(0, 300) };
  assertNoOverlaps(slice);
});

/* ---------- ensureVisibleOffset: the minimum scroll ---------- */

test("a card that is already visible does not move", () => {
  // The target branch sits at y=276 (six tall routes above it): fully inside
  // a 1000x800 viewport with pan {0, 0}, so nothing moves.
  const layout = layoutTree(treeWithTarget(6), null);
  const target = layout.byId.get("target");
  assert.ok(target);
  assert.ok(target.y >= 16 && target.y + target.height <= 800 - 16, "fixture: visible");
  const vp: ViewportSize = { width: 1000, height: 800 };
  const current: PanOffset = { x: 0, y: 0 };
  const result = ensureVisibleOffset(layout, "target", vp, current);
  assert.deepEqual(result, current);
});

test("an off-screen card lands fully visible with 16 px of margin", () => {
  // Forty routes push the target branch to y=1840, far below a 800x600 fold.
  const layout = layoutTree(treeWithTarget(40), null);
  const target = layout.byId.get("target");
  assert.ok(target);
  assert.ok(target.y > 600, "fixture: off screen");
  const vp: ViewportSize = { width: 800, height: 600 };
  const result = ensureVisibleOffset(layout, "target", vp, { x: 0, y: 0 });
  assertRectVisible(rectOf(target), result, 1, vp);
  // Least movement: the pan sits inside the feasible interval of the card.
  const loY = 16 - target.y;
  const hiY = vp.height - 16 - (target.y + target.height);
  assert.ok(result.y >= Math.min(loY, hiY) - 1e-6 && result.y <= Math.max(loY, hiY) + 1e-6);
});

test("a partially visible card moves the least", () => {
  // Seventeen routes put the target at y=782: top visible, bottom below the
  // 800 px fold. The pan moves exactly until the bottom edge sits on the
  // 16 px margin line; the mother joins (it still fits), so the final pan is
  // the least one that shows card + mother together.
  const vp: ViewportSize = { width: 1000, height: 800 };
  const layout = layoutTree(treeWithTarget(17), null);
  const target = layout.byId.get("target");
  const mother = layout.byId.get("h2");
  assert.ok(target && mother);
  assert.ok(target.y < vp.height && target.y + target.height > vp.height - 16, "fixture: straddles the fold");
  const result = ensureVisibleOffset(layout, "target", vp, { x: 0, y: 0 });
  assertRectVisible(rectOf(target), result, 1, vp);
  assertRectVisible(rectOf(mother), result, 1, vp);
  const lowest = Math.max(target.y + target.height, mother.y + mother.height);
  assert.equal(result.y, vp.height - 16 - lowest);
});

test("daughters that do not fit are not forced into view", () => {
  const tree = card("session", "session", 64, [
    card("group", "group", 60, [
      card("host", "host", 52, [
        card("branch", "branch", 40, [
          card("k1", "route", 200),
          card("k2", "route", 200),
        ]),
      ]),
    ]),
  ]);
  const layout = layoutTree(tree, null);
  const vp: ViewportSize = { width: 900, height: 300 };
  const result = ensureVisibleOffset(layout, "branch", vp, { x: 0, y: 0 });
  // The card alone always lands fully visible.
  assertRectVisible(rectOf(layout.byId.get("branch")), result, 1, vp);
  // The daughter block (400+ px tall) does not fit in 300 px: it may stay
  // off screen; what matters is that the card is not sacrificed for it.
  const kids = layout.nodes.filter((n) => n.parentId === "branch");
  assert.equal(kids.length, 2);
});

test("daughters that fit join the view, then the mother if there is room", () => {
  const tree = card("session", "session", 64, [
    card("group", "group", 60, [
      card("host", "host", 52, [
        card("branch", "branch", 40, [
          card("k1", "route", 38),
          card("k2", "route", 38),
        ]),
      ]),
    ]),
  ]);
  const layout = layoutTree(tree, null);
  const vp: ViewportSize = { width: 900, height: 900 };
  const result = ensureVisibleOffset(layout, "branch", vp, { x: 5000, y: 5000 });
  // Everything fits: the pan shows card + daughters + mother together.
  for (const id of ["branch", "k1", "k2", "host"]) {
    const node = layout.byId.get(id);
    assert.ok(node);
    assertRectVisible(rectOf(node), result, 1, vp);
  }
});

test("unknown target keeps the current pan", () => {
  const layout = layoutTree(deepTree(), null);
  const current: PanOffset = { x: 12, y: -34 };
  const result = ensureVisibleOffset(layout, "nope", { width: 800, height: 600 }, current);
  assert.equal(result, current);
});

test("zoom scales the box and the gutter reserves room for the channel", () => {
  const layout = layoutTree(treeWithTarget(6), null);
  const vp: ViewportSize = { width: 800, height: 600 };
  const target = layout.byId.get("target");
  assert.ok(target);
  // At 50% zoom the card is small: the pan can differ from zoom 100%.
  const zoomed = ensureVisibleOffset(layout, "target", vp, { x: 0, y: 0 }, { zoom: 0.5 });
  assertRectVisible(rectOf(target), zoomed, 0.5, vp);
  // With a gutter the card plus the channel to its right stays visible.
  const withGutter = ensureVisibleOffset(layout, "target", vp, { x: 0, y: 0 }, { gutter: 52 });
  const box = {
    x: target.x,
    y: target.y,
    width: target.width + 52,
    height: target.height,
  };
  assertRectVisible(box, withGutter, 1, vp);
});

/* ---------- ensureVisibleOffset with the chrome insets ---------- */

test("insets: the target stops at the chrome band (top and bottom), not at the 16 px margin", () => {
  // The regression this pins: after the opening fit (which reserves
  // CHROME_INSETS) the ensure pass used a symmetric margin of 16 and pulled
  // the card back under the floating crumbs and search.
  const vp: ViewportSize = { width: 1000, height: 800 };
  const layout = layoutTree(treeWithTarget(6), null);
  const target = layout.byId.get("target");
  assert.ok(target);
  // A pan far below: the card is above the fold, so the pan clamps to its
  // feasible top edge — exactly what the margin/insets decide.
  const withMargin = ensureVisibleOffset(layout, "target", vp, { x: 0, y: -5000 });
  const withInsets = ensureVisibleOffset(layout, "target", vp, { x: 0, y: -5000 }, {
    insets: CHROME_INSETS,
  });
  assert.equal(target.y + withMargin.y, 16);
  assert.equal(target.y + withInsets.y, CHROME_INSETS.top);
  // Left and right are the chrome's own 16 px: the horizontal pan is the same.
  assert.equal(withInsets.x, withMargin.x);

  // The same for the bottom: a card below the fold stops at the bottom band.
  const below = layoutTree(treeWithTarget(40), null);
  const far = below.byId.get("target");
  const mother = below.byId.get("h2");
  assert.ok(far && mother);
  const down = ensureVisibleOffset(below, "target", vp, { x: 0, y: 0 }, { insets: CHROME_INSETS });
  const lowest = Math.max(far.y + far.height, mother.y + mother.height);
  assert.equal(lowest + down.y, vp.height - CHROME_INSETS.bottom);
  const margin = ensureVisibleOffset(below, "target", vp, { x: 0, y: 0 });
  assert.equal(lowest + margin.y, vp.height - 16);
});

test("insets: ensuring from the opening fit leaves every card clear of the top band", () => {
  // fitTransform frames the tree with CHROME_INSETS; the ensure pass that
  // follows for the focused node must not move the first row up into it.
  const vp: ViewportSize = { width: 1000, height: 800 };
  const layout = layoutTree(treeWithTarget(6), null);
  const fit = fitTransform(vp.width, vp.height, layout.width, layout.height, {
    minZoom: 0.8,
    maxZoom: 1,
  });
  const fitted = { zoom: fit.zoom, x: fit.x, y: fit.y };
  const session = layout.byId.get("session");
  assert.ok(session);
  const after = ensureVisibleOffset(layout, "session", vp, fitted, {
    zoom: fit.zoom,
    insets: CHROME_INSETS,
  });
  const firstTop = session.y * fit.zoom + after.y;
  assert.ok(
    firstTop >= CHROME_INSETS.top - 1e-6,
    `first card top ${firstTop} is under the chrome band (${CHROME_INSETS.top})`,
  );
  // It did not drag the tree away from the fit either.
  assert.deepEqual(after, { x: fit.x, y: fit.y });
  // The margin-only call allows the top edge as high as its 16 px margin.
  const old = ensureVisibleOffset(layout, "session", vp, { x: fit.x, y: -5000 }, {
    zoom: fit.zoom,
  });
  assert.equal(session.y * fit.zoom + old.y, 16);
});