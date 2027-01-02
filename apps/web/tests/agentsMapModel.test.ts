/**
 * Behaviour tests for the Roles map's pure model (`agentsMapModel.ts`).
 * Every expectation is an exact value derived by hand from the approved
 * mockup brief (`mockups/agents-map/index.html`) and its `LAYOUT` constants —
 * never from running the implementation. No DOM anywhere: the model is pure.
 *
 * The arithmetic is spelled out in each expected value on purpose: an expected
 * value copied out of the code protects nothing.
 *
 * Run with `npm test` (node --test, type stripping). Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  CARD_GAP,
  COL_BOTTOM,
  COL_GAP,
  COL_PAD,
  COL_W,
  DEFAULT_CARD_H,
  FIT_PAD_X,
  FIT_PAD_Y,
  HEAD_H,
  MAX_PER_COL,
  MAX_ZOOM,
  MIN_ZOOM,
  ROW_GAP,
  SUB_GAP,
  SYS_H,
  SYS_SLOTS,
  SYS_Y,
  cardAriaLabel,
  cardFooter,
  cardWidth,
  descriptionLine,
  edgesOf,
  filterAgents,
  fitView,
  groupAgents,
  layoutMap,
  matchesSearch,
  panBy,
  placeBusLabel,
  popoverPosition,
  scrollIntoViewPan,
  toScreen,
  zoomAt,
} from "../src/components/pwnagent/agentsMapModel.ts";
import type { MapAgent, MapView } from "../src/components/pwnagent/agentsMapModel.ts";

const H = 100;
/** Top of the columns: 8 + 96 + 42. */
const COL_TOP = SYS_Y + SYS_H + ROW_GAP; // 146
/** Y of the bus: column top minus (ROW_GAP - 26) in the brief = 130. */
const BUS_Y = 130;

function agent(key: string, over: Partial<MapAgent> = {}): MapAgent {
  return {
    key,
    name: key
      .split("-")
      .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
      .join(" "),
    description: "Desc.",
    enabled: true,
    skills: [],
    toolNames: [],
    toolsCount: 0,
    detailState: "ready",
    ...over,
  };
}

const keysOf = (agents: MapAgent[]): string[] => agents.map((a) => a.key);

/* ------------------------------------------------------------------------- */
/* Grouping                                                                  */
/* ------------------------------------------------------------------------- */

test("grouping follows the category order, empty groups are absent, root keys never become cards", () => {
  const agents = [
    agent("orchestrator"),
    agent("reviewer"),
    agent("surface-cleaner"), // custom
    agent("web-vulns"), // offensive
    agent("chain-builder"), // recon
    agent("network-auditor"), // infra
  ];
  const groups = groupAgents(agents);
  assert.deepEqual(
    groups.map((g) => ({ id: g.id, label: g.label, keys: keysOf(g.agents) })),
    [
      { id: "recon", label: "Reconnaissance", keys: ["chain-builder"] },
      { id: "offensive", label: "Offensive", keys: ["web-vulns"] },
      { id: "infra", label: "Infrastructure", keys: ["network-auditor"] },
      { id: "custom", label: "Custom", keys: ["orchestrator", "reviewer", "surface-cleaner"] },
    ],
  );
  // Report & triage and Orchestration are empty here: no group for them.
  assert.equal(groups.some((g) => g.id === "report" || g.id === "orchestration"), false);

  // `layoutMap` puts the root keys in the system row: the Custom column holds
  // only the specialist, counted and sized for one card.
  const layout = layoutMap(groups, {});
  assert.deepEqual(layout.nodes.map((n) => n.key), ["you", "board", "orchestrator", "reviewer"]);
  assert.deepEqual(
    layout.cards.map((c) => c.key),
    ["chain-builder", "web-vulns", "network-auditor", "surface-cleaner"],
  );
  assert.deepEqual(
    layout.groups.map((g) => ({ id: g.id, count: g.count, h: g.h })),
    [
      { id: "recon", count: 1, h: 26 + 84 + 8 },
      { id: "offensive", count: 1, h: 26 + 84 + 8 },
      { id: "infra", count: 1, h: 26 + 84 + 8 },
      { id: "custom", count: 1, h: 26 + 84 + 8 },
    ],
  );
  // A catalog with only the two root roles has no column at all.
  const rootsOnly = layoutMap(groupAgents([agent("orchestrator"), agent("reviewer")]), {});
  assert.deepEqual(rootsOnly.groups, []);
  assert.deepEqual(rootsOnly.cards, []);
  assert.deepEqual(rootsOnly.nodes.map((n) => n.key), ["you", "board", "orchestrator", "reviewer"]);
});

test("a 6-agent column splits in two sub-columns with no overlap, container spans both", () => {
  // 6 keys the category table maps to offensive: the four real ones plus two
  // copies (the table is the only source of the bucket).
  const column = [
    agent("web-vulns"),
    agent("api-audit"),
    agent("auth-tester"),
    agent("ai-security-researcher"),
    agent("web-vulns", { key: "web-vulns" }),
    agent("api-audit", { key: "api-audit" }),
  ];
  const groups = groupAgents(column);
  assert.equal(groups.length, 1);
  const big = groups[0]!;
  assert.equal(big.id, "offensive");
  assert.equal(big.agents.length, 6);

  const layout = layoutMap(groups, {});
  assert.equal(layout.groups.length, 1);
  const group = layout.groups[0]!;
  assert.equal(layout.cards.length, 6);

  // No two cards overlap (AABB check).
  for (let i = 0; i < layout.cards.length; i++) {
    for (let j = i + 1; j < layout.cards.length; j++) {
      const a = layout.cards[i]!;
      const b = layout.cards[j]!;
      const overlap = a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
      assert.equal(overlap, false, `${a.key} overlaps ${b.key}`);
    }
  }

  // ceil(6/2) = 3 per sub-column; container 219*2+10 = 448 wide; inner 448-12 =
  // 436; a card (436-10)/2 = 213 wide; the second sub-column starts at 6+213+10.
  const cardW = (448 - 12 - 10) / 2; // 213
  assert.equal(group.x, 0);
  assert.equal(group.w, 448);
  for (const card of layout.cards) {
    assert.equal(card.w, 213);
    assert.equal(card.h, 84);
  }
  assert.deepEqual(
    layout.cards.map((c) => ({ x: c.x, y: c.y })),
    [
      { x: 6, y: 146 + 26 }, // first sub-column, first card
      { x: 6, y: 146 + 26 + (84 + 8) },
      { x: 6, y: 146 + 26 + 2 * (84 + 8) },
      { x: 229, y: 146 + 26 },
      { x: 229, y: 146 + 26 + (84 + 8) },
      { x: 229, y: 146 + 26 + 2 * (84 + 8) },
    ],
  );
  assert.equal(cardW, 213);
  // Container ends where the tallest sub-column ends: 26 + 3*84 + 2*8 + 8 = 302.
  assert.equal(group.h, 302);
  // The world bounds contain the whole column, and the system row's fixed
  // nodes reach x 750 (board) — the card row ends at 448 < 750.
  assert.deepEqual(layout.bounds, { x: 0, y: 0, w: 750, h: 146 + 302 });
});

/* ------------------------------------------------------------------------- */
/* Layout without roots                                                      */
/* ------------------------------------------------------------------------- */

test("without reviewer or orchestrator their box and lines do not exist", () => {
  const withOrch = layoutMap(groupAgents([agent("orchestrator"), agent("web-vulns")]), {});
  assert.deepEqual(
    withOrch.nodes.map((n) => n.key),
    ["you", "board", "orchestrator"],
  );
  assert.deepEqual(
    edgesOf(withOrch).map((e) => e.id),
    ["you-orchestrator", "orchestrator-board", "board-bus", "board-offensive"],
  );

  const bare = layoutMap(groupAgents([agent("web-vulns")]), {});
  assert.deepEqual(
    bare.nodes.map((n) => n.key),
    ["you", "board"],
  );
  assert.deepEqual(
    edgesOf(bare).map((e) => e.id),
    ["board-bus", "board-offensive"],
  );

  // Only the reviewer, no orchestrator: the board still feeds its own line to
  // it; the two links that need the orchestrator are absent.
  const reviewOnly = layoutMap(groupAgents([agent("reviewer"), agent("web-vulns")]), {});
  assert.deepEqual(
    edgesOf(reviewOnly).map((e) => e.id),
    ["board-reviewer", "board-bus", "board-offensive"],
  );
});

/* ------------------------------------------------------------------------- */
/* Geometry: row slots, columns, edges                                       */
/* ------------------------------------------------------------------------- */

test("system row, column positions and the board bus have the mockup's exact geometry", () => {
  const agents = [
    agent("orchestrator"),
    agent("reviewer"),
    agent("web-vulns"),
    agent("chain-builder"),
    agent("surface-cleaner"),
  ];
  // No measured heights at all: the row sits at its minimum SYS_H (96) and the
  // columns at the default card height (84).
  const layout = layoutMap(groupAgents(agents), {});

  const node = (key: string) => layout.nodes.find((n) => n.key === key)!;
  assert.deepEqual(SYS_SLOTS.you, { x: 0, y: 8, w: 126, h: 96 });
  assert.deepEqual(SYS_SLOTS.orchestrator, { x: 186, y: 8, w: 292, h: 96 });
  assert.deepEqual(SYS_SLOTS.board, { x: 624, y: 8, w: 126, h: 96 });
  assert.deepEqual(SYS_SLOTS.reviewer, { x: 896, y: 8, w: 255, h: 96 });
  assert.equal(layout.rowH, 96);
  assert.deepEqual(node("you"), { key: "you", x: 0, y: 8, w: 126, h: 96 });
  assert.deepEqual(node("orchestrator"), { key: "orchestrator", x: 186, y: 8, w: 292, h: 96 });
  assert.deepEqual(node("board"), { key: "board", x: 624, y: 8, w: 126, h: 96 });
  assert.deepEqual(node("reviewer"), { key: "reviewer", x: 896, y: 8, w: 255, h: 96 });

  // Column order and x: recon, offensive, custom; infra / report / orchestration empty.
  assert.deepEqual(
    layout.groups.map((g) => g.id),
    ["recon", "offensive", "custom"],
  );
  assert.equal(layout.groups[0]!.x, 0);
  assert.equal(layout.groups[1]!.x, 233); // 219 + 14
  assert.equal(layout.groups[2]!.x, 466); // 2 * 233
  assert.equal(layout.groups[0]!.y, 146); // 8 + 96 + 42
  assert.deepEqual(
    layout.groups.map((g) => ({ w: g.w, h: g.h, count: g.count })),
    [
      { w: 219, h: 26 + 84 + 8, count: 1 },
      { w: 219, h: 26 + 84 + 8, count: 1 },
      { w: 219, h: 26 + 84 + 8, count: 1 },
    ],
  );

  // The card sits inside its column: padded 6, under the 26 px header.
  assert.deepEqual(layout.cards.find((c) => c.key === "web-vulns"), {
    key: "web-vulns",
    x: 233 + 6,
    y: 146 + 26,
    w: 219 - 12,
    h: 84,
  });

  // Seven edges: three row links, the bus, one drop per group.
  const edges = edgesOf(layout);
  assert.deepEqual(
    edges.map((e) => e.id),
    [
      "you-orchestrator",
      "orchestrator-board",
      "board-reviewer",
      "board-bus",
      "board-recon",
      "board-offensive",
      "board-custom",
    ],
  );
  const mid = 8 + 96 / 2; // 56
  assert.deepEqual(edges[0], {
    id: "you-orchestrator",
    d: "M126,56 H186",
    arrow: { points: "182,53 182,59 186,56" },
    label: null,
  });
  assert.deepEqual(edges[1], {
    id: "orchestrator-board",
    d: "M478,56 H624",
    arrow: { points: "620,53 620,59 624,56" },
    label: { text: "creates tasks", x: 551, y: 56 }, // (478 + 624) / 2
  });
  assert.deepEqual(edges[2], {
    id: "board-reviewer",
    d: "M750,56 H896",
    arrow: { points: "892,53 892,59 896,56" },
    label: { text: "finished work", x: 823, y: 56 }, // (750 + 896) / 2
  });

  // The bus drops from the board's bottom centre (x 687, y 104) and runs at
  // 130 from the first drop (109.5) to the last (575.5). Every drop leaves
  // that same bus down to its column's top edge.
  assert.equal(layout.busY, BUS_Y);
  assert.equal(edges[3]!.d, "M687,104 V130 M109.5,130 H687");
  assert.equal(edges[3]!.arrow, null);
  // Cuts are the three drops (109.5, 342.5, 575.5) and the spine 687; gaps are
  // 233, 233 and 111.5, so the widest is 233 and the first one wins:
  // centre (109.5 + 342.5) / 2 = 226, on the bus and clear of both cuts.
  assert.deepEqual(edges[3]!.label, { text: "take tasks, return results", x: 226, y: 130 });
  assert.deepEqual(edges[4], {
    id: "board-recon",
    d: "M109.5,130 V146",
    arrow: { points: "106.5,142 112.5,142 109.5,146" },
    label: null,
  });
  assert.deepEqual(edges[5], {
    id: "board-offensive",
    d: "M342.5,130 V146",
    arrow: { points: "339.5,142 345.5,142 342.5,146" },
    label: null,
  });
  assert.deepEqual(edges[6], {
    id: "board-custom",
    d: "M575.5,130 V146",
    arrow: { points: "572.5,142 578.5,142 575.5,146" },
    label: null,
  });
});

test("the system row grows to the tallest measured orchestrator / reviewer card and the columns drop with it", () => {
  const agents = [
    agent("orchestrator"),
    agent("reviewer"),
    agent("web-vulns"),
    agent("chain-builder"),
  ];
  const groups = groupAgents(agents);
  // Orchestrator measured at 120 (> 96), reviewer at 90 (< 96): the row is 120,
  // shared by all four nodes; columns start at 8+120+42 = 170, bus at 154.
  const layout = layoutMap(groups, { orchestrator: 120, reviewer: 90 });
  assert.equal(layout.rowH, 120);
  assert.equal(layout.busY, 170 - (42 - 26)); // 154
  assert.deepEqual(
    layout.nodes.map((n) => ({ key: n.key, h: n.h, y: n.y })),
    [
      { key: "you", h: 120, y: 8 },
      { key: "board", h: 120, y: 8 },
      { key: "orchestrator", h: 120, y: 8 },
      { key: "reviewer", h: 120, y: 8 },
    ],
  );
  assert.equal(layout.groups[0]!.y, 170);
  assert.equal(layout.cards.find((c) => c.key === "web-vulns")!.y, 170 + 26);
  // The row links sit at the row's vertical centre: 8 + 120/2 = 68.
  const edges = edgesOf(layout);
  const youOrch = edges.find((e) => e.id === "you-orchestrator")!;
  assert.equal(youOrch.d, "M126,68 H186");
  // The bus leaves the board's bottom at 8 + 120 = 128.
  const bus = edges.find((e) => e.id === "board-bus")!;
  assert.equal(bus.d, "M687,128 V154 M109.5,154 H687");
  // The world ends where the tallest thing ends: the row or the columns.
  assert.equal(layout.bounds.h, 170 + (26 + 84 + 8));

  // Below SYS_H the row stays 96: a short reviewer never shrinks it.
  const short = layoutMap(groups, { orchestrator: 70, reviewer: 70 });
  assert.equal(short.rowH, 96);
  assert.equal(short.busY, 130);
  assert.equal(short.groups[0]!.y, 146);
});

test("the bus spans both sides of the board and the label sits on a real stretch or is not drawn", () => {
  // Preset A: a group left of the board. Its drop is at 109.5 (the first
  // column), the spine at 687, the board's own group (offensive at 233) at
  // 342.5, and a far-right group at 5*233+109.5 = 1274.5. The bus must start
  // at the leftmost drop, not at the spine.
  const both = layoutMap(
    groupAgents([
      agent("orchestrator"),
      agent("chain-builder"), // recon at x 0
      agent("web-vulns"), // offensive at x 233
      agent("network-auditor"), // infra at 466
      agent("triage-finder"), // report at 699
      agent("pwnproxy"), // orchestration at 932
      agent("surface-cleaner"), // custom at 1165
    ]),
    {},
  );
  const busBus = edgesOf(both).find((e) => e.id === "board-bus")!;
  // left = min(687, 109.5) = 109.5; right = max(687, 1274.5) = 1274.5.
  assert.equal(busBus.d, "M687,104 V130 M109.5,130 H1274.5");
  // The cuts are the six drops (109.5, 342.5, 575.5, 808.5, 1041.5, 1274.5)
  // plus the spine 687 which sits between 575.5 and 808.5. The widest gap is
  // 233 (several tie); the first one wins, 109.5..342.5, centre 226.
  assert.deepEqual(busBus.label, { text: "take tasks, return results", x: (109.5 + 342.5) / 2, y: 130 });

  // Preset B: a single group left of the board (x 0..219, centre 109.5). The
  // bus runs from 109.5 to 687 (577.5 wide), so the label fits at its centre;
  // the drop is connected to it (not a loose line).
  const leftOnly = layoutMap(groupAgents([agent("chain-builder")]), {});
  const edges = edgesOf(leftOnly);
  const bus = edges.find((e) => e.id === "board-bus")!;
  assert.equal(bus.d, "M687,104 V130 M109.5,130 H687");
  assert.deepEqual(bus.label, { text: "take tasks, return results", x: (109.5 + 687) / 2, y: 130 });
  assert.deepEqual(
    edges.map((e) => e.id),
    ["board-bus", "board-recon"],
  );
  const drop = edges.find((e) => e.id === "board-recon")!;
  assert.equal(drop.d, "M109.5,130 V146");

  // Preset C — the label never covers a cut or runs off a real stretch.
  // `placeBusLabel` is the rule: a stretch needs 168 (the label) + 14 clear on
  // each side = 196; at 196 exactly it draws, one pixel short it does not.
  assert.deepEqual(placeBusLabel([0, 196], 100), { text: "take tasks, return results", x: 98, y: 100 });
  assert.equal(placeBusLabel([0, 195], 100), null);
  // Two cuts less than the label apart, a wide one beside them: the wide one wins.
  assert.deepEqual(placeBusLabel([0, 100, 400], 50), { text: "take tasks, return results", x: 250, y: 50 });
  // The order of the input never matters, but it must be at least two cuts.
  assert.equal(placeBusLabel([400], 50), null);
  assert.equal(placeBusLabel([], 50), null);
  assert.deepEqual(placeBusLabel([400, 0], 50), { text: "take tasks, return results", x: 200, y: 50 });
  // Order inside the gap: a label between 0 and 400 sits at 200, 14 clear of both.
  const mid = placeBusLabel([0, 400], 50)!;
  assert.equal(mid.x - 14 >= 0, true);
  assert.equal(mid.x + 14 <= 400, true);

  // And with the real geometry, every catalog that has at least one group has
  // its label inside a real stretch and clear of the cuts.
  for (const catalog of [
    [agent("chain-builder")],
    [agent("chain-builder"), agent("web-vulns")],
    [agent("chain-builder"), agent("web-vulns"), agent("network-auditor")],
    [agent("web-vulns"), agent("api-audit"), agent("auth-tester"), agent("ai-security-researcher"), agent("web-vulns")],
  ]) {
    const lay = layoutMap(groupAgents(catalog), {});
    const label = edgesOf(lay).find((e) => e.id === "board-bus")!.label;
    assert.notEqual(label, null, "a label exists whenever there is a group to feed");
    const cuts = [687, ...lay.groups.map((g) => g.x + g.w / 2)].sort((a, b) => a - b);
    const inside = cuts.some((c, i) => i < cuts.length - 1 && label!.x > c + 14 && label!.x < cuts[i + 1]! - 14);
    assert.equal(inside, true, `label x=${label!.x} must sit inside a real stretch, clear of both cuts`);
  }
});

test("a group to the right of the board makes the bus run past the spine", () => {
  // Six categories so the last column is far right: 6 * 233 - 14 = 1384 wide,
  // the last column's centre is 5*233 + 109.5 = 1274.5, beyond the spine 687.
  const agents = [
    agent("orchestrator"),
    agent("chain-builder"), // recon
    agent("web-vulns"), // offensive
    agent("network-auditor"), // infra
    agent("triage-finder"), // report
    agent("pwnproxy"), // orchestration
    agent("surface-cleaner"), // custom
  ];
  const layout = layoutMap(groupAgents(agents), {});
  assert.deepEqual(
    layout.groups.map((g) => g.id),
    ["recon", "offensive", "infra", "report", "orchestration", "custom"],
  );
  assert.deepEqual(
    layout.groups.map((g) => g.x),
    [0, 233, 466, 699, 932, 1165],
  );
  const bus = edgesOf(layout).find((e) => e.id === "board-bus")!;
  // The leftmost drop is the recon column at 109.5, the rightmost 1274.5.
  assert.equal(bus.d, "M687,104 V130 M109.5,130 H1274.5");
  assert.equal(layout.bounds.w, 1384); // 6*219 + 5*14
});

/* ------------------------------------------------------------------------- */
/* Fit, zoom, pan                                                            */
/* ------------------------------------------------------------------------- */

test("fitView frames the whole world inside the viewport, centred and inside the zoom limits", () => {
  const groups = groupAgents([
    agent("orchestrator"),
    agent("reviewer"),
    agent("web-vulns"),
    agent("surface-cleaner"),
  ]);
  // Roots at SYS_H (96) so the row keeps its minimum; specialists at 100.
  // Columns start at 8 + 96 + 42 = 146 and end at 146 + 26 + 100 + 8 = 280.
  const heights: Record<string, number> = { "web-vulns": H, "surface-cleaner": H };
  const b = layoutMap(groups, heights).bounds;
  // The reviewer slot ends at 896 + 255 = 1151 (the world width of the brief).
  assert.deepEqual(b, { x: 0, y: 0, w: 1151, h: 280 });

  // 1440x900: width (1440-32)/1151 = 1.2233, height (900-24)/280 = 3.128 -> width
  // wins. Horizontally the leftover is split evenly; vertically the map is
  // pinned to the TOP margin (FIT_PAD_Y = 12), never centred (a tall viewport
  // left a large empty band above the system row).
  const wide = fitView(b, 1440, 900);
  const wideZoom = (1440 - 32) / 1151;
  assert.deepEqual(wide, {
    zoom: wideZoom,
    panX: (1440 - 1151 * wideZoom) / 2,
    panY: FIT_PAD_Y,
  });
  const tlW = toScreen(wide, b.x, b.y);
  const brW = toScreen(wide, b.x + b.w, b.y + b.h);
  assert.ok(tlW.x >= FIT_PAD_X - 1e-9 && tlW.y >= FIT_PAD_Y - 1e-9);
  assert.ok(brW.x <= 1440 - FIT_PAD_X + 1e-9 && brW.y <= 900 - FIT_PAD_Y + 1e-9);
  // The top edge is exactly at the margin; the leftover height (900 - 280*zoom
  // - 12) hangs BELOW the map, never above it.
  assert.ok(Math.abs(tlW.y - FIT_PAD_Y) < 1e-9);

  // A viewport so wide that the fit would exceed 200%: clamped exactly at 2.
  const huge = fitView(b, 3000, 2000);
  assert.deepEqual(huge, { zoom: 2, panX: (3000 - 1151 * 2) / 2, panY: FIT_PAD_Y });

  // A small viewport: 600x400 -> width (600-32)/1151 = 0.4935 wins over height
  // (376/280 = 1.34), so the map is drawn small: centred across, top at the
  // margin.
  const tight = fitView(b, 600, 400);
  const wantZoom = (600 - FIT_PAD_X * 2) / 1151;
  assert.deepEqual(tight, {
    zoom: wantZoom,
    panX: (600 - 1151 * wantZoom) / 2,
    panY: FIT_PAD_Y,
  });
  const tl = toScreen(tight, b.x, b.y);
  const br = toScreen(tight, b.x + b.w, b.y + b.h);
  assert.ok(tl.x >= FIT_PAD_X - 1e-9 && tl.y >= FIT_PAD_Y - 1e-9);
  assert.ok(br.x <= 600 - FIT_PAD_X + 1e-9 && br.y <= 400 - FIT_PAD_Y + 1e-9);

  // Height-limited: a very wide, short viewport where the world's height is
  // the constraint. width 3968/1151 = 3.45, height 376/280 = 1.3428 -> the
  // height wins, and the map fills padY top and bottom: panY is 12 either way
  // (the top-aligned rule and the centred rule agree here).
  const tall = fitView(b, 4000, 400);
  const tallZoom = (400 - FIT_PAD_Y * 2) / 280;
  assert.equal(tall.zoom, tallZoom);
  assert.equal(tall.panX, (4000 - 1151 * tallZoom) / 2);
  assert.ok(Math.abs(tall.panY - 12) < 1e-9);

  // A tiny viewport never goes below MIN_ZOOM.
  assert.equal(fitView(b, 200, 120).zoom, MIN_ZOOM);
  // A zero viewport is a no-op view, never NaN.
  assert.deepEqual(fitView(b, 0, 0), { zoom: 1, panX: 0, panY: 0 });
});

test("popoverPosition anchors beside its node, keeps the gap and stays inside the viewport", () => {
  // A node at world (624, 8), 126 wide and 96 tall, at 100% with no pan.
  const anchor = { x: 624, y: 8, w: 126, h: 96 };
  const view: MapView = { zoom: 1, panX: 0, panY: 0 };
  // Below the node, left edges aligned: 8 + 96 + 8 = 112.
  assert.deepEqual(popoverPosition(view, anchor, 320, 130, 1440, 800), { x: 624, y: 112 });

  // Zoomed to 150% and panned: the anchor follows the node's screen box.
  // screen x = 100 + 624*1.5 = 1036; bottom = 50 + (8+96)*1.5 = 206; +8 = 214.
  const zoomed: MapView = { zoom: 1.5, panX: 100, panY: 50 };
  assert.deepEqual(popoverPosition(zoomed, anchor, 320, 130, 1440, 800), { x: 1036, y: 214 });

  // No room below: the popover goes above, bottom-gap 8. Node screen box:
  // x 624..750, y 640..736 at 100%; viewport 800 tall leaves 800-736-8 = 56
  // -> 130 does not fit below, and 640 - 8 - 130 = 502 fits above.
  const low = { x: 624, y: 640, w: 126, h: 96 };
  assert.deepEqual(popoverPosition(view, low, 320, 130, 1440, 800), { x: 624, y: 502 });

  // A node near the right edge: the left-aligned popover would cross the edge,
  // so it is shifted left, `POPOVER_MARGIN` from it (1440 - 8 - 320 = 1112).
  const right = { x: 1300, y: 40, w: 120, h: 60 };
  assert.deepEqual(popoverPosition(view, right, 320, 130, 1440, 800), { x: 1112, y: 108 });

  // A node off-screen to the left and above: the x is pulled back to
  // POPOVER_MARGIN (8). Vertically the node's bottom is -50 + 60 = 10, so
  // "below" is 10 + 8 = 18, which fits, and the clamp keeps it there; a node
  // whose computed y would be negative is clamped to POPOVER_MARGIN.
  const off = { x: -400, y: -50, w: 120, h: 60 };
  assert.deepEqual(popoverPosition(view, off, 320, 130, 1440, 800), { x: 8, y: 18 });
  const wayAbove = { x: 0, y: -400, w: 120, h: 60 };
  assert.deepEqual(popoverPosition(view, wayAbove, 320, 130, 1440, 800), { x: 8, y: 8 });

  // A viewport smaller than the popover pins it to the top-left margin, never
  // negative.
  assert.deepEqual(popoverPosition(view, anchor, 320, 130, 200, 100), { x: 8, y: 8 });
});

test("zoomAt keeps the world point under the cursor fixed and clamps at 40% and 200%", () => {
  // At zoom 1 pan (40, -20) the point under screen (300, 250) is world (260, 270).
  const view: MapView = { zoom: 1, panX: 40, panY: -20 };
  const worldX = 300 - 40; // 260
  const worldY = 250 - -20; // 270

  const zoomed = zoomAt(view, 300, 250, 1.25);
  assert.deepEqual(zoomed, { zoom: 1.25, panX: 300 - 260 * 1.25, panY: 250 - 270 * 1.25 });
  const onScreen = toScreen(zoomed, worldX, worldY);
  assert.ok(Math.abs(onScreen.x - 300) < 1e-9 && Math.abs(onScreen.y - 250) < 1e-9);

  // The clamp lands exactly on the limit and still keeps the anchor.
  const out = zoomAt(view, 300, 250, 0.01);
  assert.equal(out.zoom, 0.4);
  assert.ok(Math.abs(toScreen(out, worldX, worldY).x - 300) < 1e-9);
  const inn = zoomAt(view, 300, 250, 100);
  assert.equal(inn.zoom, 2);
  assert.ok(Math.abs(toScreen(inn, worldX, worldY).y - 250) < 1e-9);

  // At zoom 2 the anchor rule is the same: (300 - panX)/2 = 260.
  assert.deepEqual(zoomAt({ zoom: 2, panX: 100, panY: 0 }, 300, 250, 1), {
    zoom: 2,
    panX: 300 - 100 * 2, // world under the cursor: (300-100)/2 = 100
    panY: 250 - 125 * 2, // world under the cursor: 250/2 = 125
  });

  // panBy moves only the pan, never the zoom.
  assert.deepEqual(panBy(view, -15, 30), { zoom: 1, panX: 25, panY: 10 });
});

test("scrollIntoViewPan nudges an off-screen node into view and does nothing when visible", () => {
  // At pan -300 the world x=1650 sits at screen 1350..1450: the right edge is
  // 34 px past the 1440 - 24 margin, so the map pans left by exactly 34.
  const view: MapView = { zoom: 1, panX: -300, panY: 0 };
  assert.deepEqual(scrollIntoViewPan(view, { x: 1650, y: 100, w: 100, h: 80 }, 1440, 900), {
    zoom: 1,
    panX: -334,
    panY: 0,
  });

  // Fully inside: no move at all (null), never a jump.
  assert.equal(scrollIntoViewPan(view, { x: 400, y: 100, w: 100, h: 80 }, 1440, 900), null);

  // Only the vertical axis needs to move: y -50..-10 (screen -50..-10) drops
  // down 74 px so its top sits at the 24 px margin; x 400..500 is already
  // inside the left margin.
  assert.deepEqual(scrollIntoViewPan(view, { x: 400, y: -50, w: 100, h: 40 }, 1440, 900), {
    zoom: 1,
    panX: -300,
    panY: 74,
  });

  // Left of the margin: the right edge is the one that moves the map, because
  // the right half of the viewport is not wide enough for the biggest card at
  // this zoom. x 100..180 -> screen -200..-120; 1416 - (-120) = 1536 -> pan -76.
  assert.deepEqual(scrollIntoViewPan(view, { x: 100, y: 100, w: 80, h: 80 }, 1440, 900), {
    zoom: 1,
    panX: -76,
    panY: 0,
  });

  // A node that fits the right half: its left edge goes to the 24 px margin.
  // x -50..-10 at pan 0 -> screen -50..-10, 40 wide, 1416 - (-10) = 1426 and
  // 24 - (-50) = 74 is the smaller move, so the left edge wins here.
  assert.deepEqual(scrollIntoViewPan({ zoom: 1, panX: 0, panY: 0 }, { x: -50, y: 100, w: 40, h: 40 }, 1440, 900), {
    zoom: 1,
    panX: 74,
    panY: 0,
  });
});

test("scrollIntoViewPan brings a node far past the right edge back inside the margin", () => {
  const view: MapView = { zoom: 1, panX: -300, panY: 0 };
  // x 5000..5080 at pan -300 is screen 4700..4780: both edges are past the
  // viewport, so the right edge lands on the 1440 - 24 margin: pan = 1416 - 5080.
  assert.deepEqual(scrollIntoViewPan(view, { x: 5000, y: 100, w: 80, h: 80 }, 1440, 900), {
    zoom: 1,
    panX: 1416 - 5080,
    panY: 0,
  });
});

/* ------------------------------------------------------------------------- */
/* Search and footer                                                         */
/* ------------------------------------------------------------------------- */

test("matchesSearch finds by name, key, skill or tool; empty query matches everyone", () => {
  const a = agent("api-audit", {
    name: "API Audit",
    skills: ["Parameter map", "Evidence rules"],
    toolNames: ["trigger_scan", "list_findings"],
    toolsCount: 2,
  });
  assert.equal(matchesSearch(a, ""), true);
  assert.equal(matchesSearch(a, "   "), true);
  assert.equal(matchesSearch(a, "audit"), true); // name and key
  assert.equal(matchesSearch(a, "API-AUDIT"), true); // key, case-insensitive
  assert.equal(matchesSearch(a, "parameter map"), true); // skill
  assert.equal(matchesSearch(a, "FINDINGS"), true); // tool
  assert.equal(matchesSearch(a, "gRPC"), false);

  // skills not loaded yet: only name, key and tools are searched
  const bare = agent("api-audit", { name: "API Audit", skills: null, toolNames: ["trigger_scan"], toolsCount: 1 });
  assert.equal(matchesSearch(bare, "audit"), true);
  assert.equal(matchesSearch(bare, "scan"), true);
  assert.equal(matchesSearch(bare, "parameter"), false);
});

test("descriptionLine follows the detail state: loading has no words, failed says unavailable, ready can say empty", () => {
  // ready + text → the description, trimmed.
  assert.deepEqual(
    descriptionLine({ description: "Audits the API.", detailState: "ready" }),
    { kind: "text", text: "Audits the API." },
  );
  // ready + empty (or whitespace) → the honest "No description yet".
  assert.deepEqual(
    descriptionLine({ description: "", detailState: "ready" }),
    { kind: "placeholder", text: "No description yet" },
  );
  assert.deepEqual(
    descriptionLine({ description: "   ", detailState: "ready" }),
    { kind: "placeholder", text: "No description yet" },
  );
  assert.deepEqual(
    descriptionLine({ description: null, detailState: "ready" }),
    { kind: "placeholder", text: "No description yet" },
  );
  // loading → no sentence at all (a bar is painted, nothing is claimed).
  assert.deepEqual(descriptionLine({ description: null, detailState: "loading" }), {
    kind: "loading",
  });
  // failed → "Details unavailable", never "No description yet": this role may
  // well have a description; the read is what failed.
  assert.deepEqual(descriptionLine({ description: null, detailState: "failed" }), {
    kind: "failed",
    text: "Details unavailable",
  });
  // failed with a stale description in memory: the failure wins.
  assert.deepEqual(
    descriptionLine({ description: "Old text.", detailState: "failed" }),
    { kind: "failed", text: "Details unavailable" },
  );
});

test("cardAriaLabel says the state, not a false 'No description yet'", () => {
  // loading: "Loading details" (the card is not claiming an empty role).
  assert.equal(
    cardAriaLabel(
      agent("api-audit", { name: "API Audit", description: null, detailState: "loading", skills: null, toolsCount: 3 }),
    ),
    "API Audit — Loading details (3 tools)",
  );
  // failed.
  assert.equal(
    cardAriaLabel(
      agent("api-audit", {
        name: "API Audit",
        description: null,
        detailState: "failed",
        skills: null,
        toolsCount: 3,
        enabled: false,
      }),
    ),
    "API Audit — Details unavailable (3 tools, Disabled)",
  );
  // ready + empty.
  assert.equal(
    cardAriaLabel(
      agent("api-audit", { name: "API Audit", description: null, detailState: "ready", skills: ["a", "b"], toolsCount: 6 }),
    ),
    "API Audit — No description yet (2 skills · 6 tools)",
  );
});

test("filterAgents keeps the roles matching the query and lets an empty query through", () => {
  const list = [
    agent("api-audit", { name: "API Audit", skills: ["parameter map"], toolNames: ["trigger_scan"], toolsCount: 1 }),
    agent("web-vulns", { name: "Web Vulns", skills: ["csp"], toolNames: ["get_flow"], toolsCount: 1 }),
    agent("surface-cleaner", { name: "Surface Cleaner", skills: null, toolNames: [], toolsCount: 2 }),
  ];
  assert.deepEqual(
    filterAgents(list, "scan").map((a) => a.key),
    ["api-audit"],
  );
  assert.deepEqual(
    filterAgents(list, "WEB").map((a) => a.key),
    ["web-vulns"],
  );
  assert.deepEqual(
    filterAgents(list, "nope").map((a) => a.key),
    [],
  );
  // The skills not loaded: a role is not matched by a skill nobody read.
  assert.deepEqual(
    filterAgents(list, "cleaner").map((a) => a.key),
    ["surface-cleaner"],
  );
  assert.deepEqual(
    filterAgents(list, "csp").map((a) => a.key),
    ["web-vulns"],
  );
  assert.deepEqual(
    filterAgents(list, "").map((a) => a.key),
    ["api-audit", "web-vulns", "surface-cleaner"],
  );
});

test("cardFooter counts skills and tools with proper singular and never a fake zero", () => {
  assert.equal(cardFooter({ skills: ["a", "b", "c"], toolsCount: 6 }), "3 skills · 6 tools");
  assert.equal(cardFooter({ skills: ["a"], toolsCount: 1 }), "1 skill · 1 tool");
  assert.equal(cardFooter({ skills: [], toolsCount: 0 }), "0 skills · 0 tools");
  // skills not loaded: the tools alone, no invented count
  assert.equal(cardFooter({ skills: null, toolsCount: 6 }), "6 tools");
  assert.equal(cardFooter({ skills: null, toolsCount: 1 }), "1 tool");
  assert.equal(cardFooter({ skills: null, toolsCount: 0 }), "0 tools");

  // The card's aria-label: name, description (or the empty fallback), footer, Disabled only when off.
  assert.equal(
    cardAriaLabel(agent("api-audit", { name: "API Audit", description: "Audits REST.", skills: ["a", "b"], toolsCount: 6 })),
    "API Audit — Audits REST. (2 skills · 6 tools)",
  );
  assert.equal(
    cardAriaLabel(agent("api-audit", { name: "API Audit", description: null, enabled: false, skills: null, toolsCount: 3 })),
    "API Audit — No description yet (3 tools, Disabled)",
  );
});

/* ------------------------------------------------------------------------- */
/* Measured heights                                                          */
/* ------------------------------------------------------------------------- */

test("unmeasured cards fall back to DEFAULT_CARD_H and measured heights drive the column", () => {
  const groups = groupAgents([agent("web-vulns"), agent("auth-tester")]);
  const unmeasured = layoutMap(groups, {});
  assert.deepEqual(
    unmeasured.cards.map((c) => c.h),
    [84, 84],
  );
  assert.equal(unmeasured.cards[0]!.y, 146 + 26);
  assert.equal(unmeasured.cards[1]!.y, 146 + 26 + (84 + 8));

  const measured = layoutMap(groups, { "web-vulns": 132, "auth-tester": 70 });
  assert.deepEqual(
    measured.cards.map((c) => c.h),
    [132, 70],
  );
  assert.equal(measured.groups[0]!.h, 26 + 132 + 8 + 70 + 8);
  assert.equal(measured.cards[1]!.y, 146 + 26 + 132 + 8);
  // Deterministic: the same input always gives the same layout.
  assert.deepEqual(layoutMap(groups, { "web-vulns": 132, "auth-tester": 70 }), measured);
  // 5 agents stay in one column; the sixth is what splits it.
  const five = groupAgents([
    agent("web-vulns"),
    agent("api-audit"),
    agent("auth-tester"),
    agent("ai-security-researcher"),
    agent("web-vulns"),
  ]);
  assert.equal(five[0]!.agents.length, MAX_PER_COL);
  const fiveLayout = layoutMap(five, {});
  assert.equal(fiveLayout.groups[0]!.w, 219);
  assert.equal(
    fiveLayout.cards.every((c) => c.x === 6),
    true,
  );
  assert.equal(fiveLayout.groups[0]!.h, 26 + 5 * 84 + 4 * 8 + 8);
});

test("cardWidth measures a root at its own row slot and a specialist at its column's card width", () => {
  const groups = groupAgents([
    agent("orchestrator"),
    agent("reviewer"),
    agent("chain-builder"), // recon, single column
    agent("web-vulns"),
    agent("api-audit"),
    agent("auth-tester"),
    agent("ai-security-researcher"),
    agent("web-vulns", { key: "web-vulns" }),
    agent("api-audit", { key: "api-audit" }), // 6 offensive: two sub-columns
  ]);
  // The two system-row cards use their own slot widths (292 and 255), never a
  // column's, so a 3-line description is measured at the width it really has.
  assert.equal(cardWidth("orchestrator", groups), 292);
  assert.equal(cardWidth("reviewer", groups), 255);
  // A single-column specialist: 219 - 2*6 = 207.
  assert.equal(cardWidth("chain-builder", groups), 207);
  // Every offensive card is in the two-sub-column group: (448 - 12 - 10)/2 = 213.
  assert.equal(cardWidth("web-vulns", groups), 213);
  assert.equal(cardWidth("api-audit", groups), 213);
  assert.equal(cardWidth("auth-tester", groups), 213);
  // An unknown key falls back to the single-column width, never 0 or NaN.
  assert.equal(cardWidth("nobody", groups), 207);
});
