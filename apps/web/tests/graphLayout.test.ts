/**
 * Behaviour tests for the Graph view's pure layout (`graphLayout.ts`):
 *
 * - the model (`buildGraphModel`): stations in BOARD_AREAS order, specialists
 *   under them, folded "done" nodes, station state with "needs you" winning
 *   over "working", the origin (`parent_id`) lines and the cases that drop one;
 * - the route plan (`layoutGraph`): the function the component really calls,
 *   fed the rectangles the component measures. Every expectation is an exact
 *   value: the number of rails and branches, the node each branch enters, the
 *   path its polyline takes, and that no origin line ever gets closer than
 *   `GRAPH_GAP_MIN` to a foreign box in every distribution we care about.
 *
 * Run with `npm test` (node --test, type stripping). Expected values come from
 * the brief, never from the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  GRAPH_AGENT_RAIL_INSET,
  GRAPH_CHANNEL_GAP,
  GRAPH_CHANNEL_MARGIN,
  GRAPH_EMPTY_COLUMN,
  GRAPH_GUTTER_LEAN,
  GRAPH_LANE_GAP,
  GRAPH_WORK_CAP,
  branchKeys,
  buildEdges,
  buildGraphModel,
  columnMinWidths,
  columnWordWidth,
  foldedNodeKey,
  gutterWidths,
  isFinishedTask,
  layoutGraph,
  originLit,
  roundedPolyline,
  samplePolyline,
  stationCountLabel,
  stationStateLabel,
  taskColumns,
  taskKey,
  type GraphEdge,
  type GraphMeasure,
  type GraphStation,
  type GraphTextMeasure,
  type MeasuredBox,
  type RailTone,
} from "../src/components/agents/graphLayout.ts";
import { BOARD_AREAS } from "../src/components/agents/boardModel.ts";
import type { PwnAgentTask } from "../src/api/pwnagent/types.ts";

function task(over: Partial<PwnAgentTask> = {}): PwnAgentTask {
  return {
    id: "t1",
    run_id: "run-1",
    title: "Task",
    role: "api-audit",
    role_version: 1,
    host: null,
    question: null,
    hypothesis: null,
    request: null,
    expected: null,
    budget: null,
    status: "proposed",
    priority: 50,
    parent_id: null,
    created_by: "orchestrator",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    closed_at: null,
    summary: null,
    agent_state: null,
    ...over,
  };
}

/* ------------------------------------------------------------------------- */
/* Model                                                                      */
/* ------------------------------------------------------------------------- */

test("every area of BOARD_AREAS is a station in order; `other` only with a task", () => {
  const model = buildGraphModel([task({ id: "t1", role: "api-audit", status: "in_progress" })]);
  // Scope, Surface, Testing, Chains, Validation, Report — never `other`.
  assert.deepEqual(
    model.stations.map((s) => s.area.id),
    ["scope", "surface", "testing", "chains", "validation", "report"],
  );
  assert.equal(model.stations[2]!.hasWork, true);
  assert.equal(model.stations[0]!.hasWork, false);
  assert.equal(model.stations[0]!.state, "empty");
  assert.equal(model.stations[0]!.agents.length, 0);

  const withOther = buildGraphModel([task({ id: "t1", role: "mystery-role", status: "proposed" })]);
  assert.deepEqual(
    withOther.stations.map((s) => s.area.id),
    ["scope", "surface", "testing", "chains", "validation", "report", "other"],
  );
  assert.equal(withOther.stations[6]!.hasWork, true);
  assert.equal(withOther.stations[6]!.agents[0]!.role, "mystery-role");
});

test("specialists are rows under their station, tasks under them, in Board order", () => {
  const model = buildGraphModel([
    task({ id: "t1", role: "api-audit", status: "proposed", priority: 50 }),
    task({ id: "t2", role: "api-audit", status: "in_progress", priority: 10 }),
    task({ id: "t3", role: "web-vulns", status: "awaiting_human", priority: 80 }),
  ]);
  const testing = model.stations.find((s) => s.area.id === "testing")!;
  // The Board ranks "needs you" ahead of "working": web-vulns (awaiting_human)
  // comes first, api-audit second.
  assert.deepEqual(testing.agents.map((a) => a.role), ["web-vulns", "api-audit"]);

  const webVulns = testing.agents[0]!;
  assert.equal(webVulns.working, false);
  assert.equal(webVulns.needsYou, true);
  assert.equal(webVulns.stateLabel, "Needs you");
  assert.equal(webVulns.tone, "idle");

  const apiAudit = testing.agents[1]!;
  assert.equal(apiAudit.working, true);
  assert.equal(apiAudit.stateLabel, "Working");
  // Active tasks inside an agent are sorted needs-you -> working -> priority.
  assert.deepEqual(apiAudit.tasks.map((t) => t.id), ["t2", "t1"]);
  assert.equal(apiAudit.tone, "active");
  assert.equal(apiAudit.needsYou, false);
});

test("graph of a paused run: an in-progress task reads Paused, but Needs you wins over Paused (specialist and station)", () => {
  const tasks = [
    task({ id: "t1", role: "api-audit", status: "in_progress", priority: 10 }),
    task({ id: "t2", role: "web-vulns", status: "awaiting_human", priority: 80 }),
  ];
  // Not paused: the in-progress task is Working, as always.
  const live = buildGraphModel(tasks, undefined, new Set(), false);
  const liveApi = live.stations.find((s) => s.area.id === "testing")!.agents.find((a) => a.role === "api-audit")!;
  assert.equal(liveApi.stateLabel, "Working");
  // Paused: `in_progress` reads Paused...
  const model = buildGraphModel(tasks, undefined, new Set(), true);
  const testing = model.stations.find((s) => s.area.id === "testing")!;
  const apiAudit = testing.agents.find((a) => a.role === "api-audit")!;
  assert.equal(apiAudit.stateLabel, "Paused");
  // ...but the task waiting for the person still says Needs you (it can be
  // answered during the pause), and the station prefers it over Paused.
  const webVulns = testing.agents.find((a) => a.role === "web-vulns")!;
  assert.equal(webVulns.stateLabel, "Needs you");
  assert.equal(testing.state, "needs_you");
  assert.equal(stationStateLabel(testing.state), "Needs you");
  // Negative: paused with a blocked task next to the in-progress one -> Paused wins.
  const blockedModel = buildGraphModel(
    [
      task({ id: "b1", role: "api-audit", status: "blocked" }),
      task({ id: "p1", role: "api-audit", status: "in_progress" }),
    ],
    undefined,
    new Set(),
    true,
  );
  const blockedStation = blockedModel.stations.find((s) => s.area.id === "testing")!;
  assert.equal(blockedStation.state, "paused");
  assert.equal(stationStateLabel(blockedStation.state), "Paused");
});

test("a finished task folds into its specialist's `done` node; discarded counted apart", () => {
  const tasks = [
    task({ id: "d1", role: "api-audit", status: "done", closed_at: "2026-01-01T01:00:00Z" }),
    task({ id: "d2", role: "api-audit", status: "done", closed_at: "2026-01-01T02:00:00Z" }),
    task({ id: "x1", role: "api-audit", status: "discarded", closed_at: "2026-01-01T03:00:00Z" }),
  ];
  const closed = buildGraphModel(tasks);
  const agent = closed.stations.find((s) => s.area.id === "testing")!.agents[0]!;
  assert.equal(agent.foldedKey, foldedNodeKey("testing", "api-audit"));
  // Two done, one discarded: the label counts each kind, never adds up the
  // discarded into the done count.
  assert.equal(agent.foldedLabel, "2 done · 1 discarded");
  assert.equal(agent.tasks.length, 0);
  assert.equal(agent.onlyFinished, true);
  assert.equal(agent.stateLabel, "Done");
  assert.equal(agent.tone, "done");

  // Opening the node keeps the row as the open/close header (it keeps the
  // count) and the finished lists, so the component draws each task under it
  // and the header can close it again.
  const open = buildGraphModel(tasks, undefined, new Set([foldedNodeKey("testing", "api-audit")]));
  const openAgent = open.stations.find((s) => s.area.id === "testing")!.agents[0]!;
  assert.equal(openAgent.foldedKey, foldedNodeKey("testing", "api-audit"));
  // Newest first, as the Board lists finished tasks.
  assert.deepEqual(openAgent.foldedDone.map((t) => t.id), ["d2", "d1"]);
  assert.deepEqual(openAgent.foldedDiscarded.map((t) => t.id), ["x1"]);
});

test("a specialist or station whose finished tasks were only discarded never says Done", () => {
  // One discarded task: "1 discarded", specialist "Discarded", station "Discarded".
  const onlyDiscarded = buildGraphModel([
    task({ id: "x1", role: "triage-finder", status: "discarded", closed_at: "2026-01-01T03:00:00Z" }),
  ]);
  const report = onlyDiscarded.stations.find((s) => s.area.id === "report")!;
  assert.equal(report.state, "discarded");
  assert.equal(stationStateLabel(report.state), "Discarded");
  assert.equal(report.countLabel, "1 discarded");
  const triage = report.agents[0]!;
  assert.equal(triage.foldedLabel, "1 discarded");
  assert.equal(triage.stateLabel, "Discarded");
  assert.equal(triage.tone, "done");

  // 2 done + 1 discarded: the label counts both, "done" first.
  const mixed = buildGraphModel([
    task({ id: "d1", role: "triage-finder", status: "done" }),
    task({ id: "d2", role: "triage-finder", status: "done" }),
    task({ id: "x1", role: "triage-finder", status: "discarded" }),
  ]);
  const mixedTriage = mixed.stations.find((s) => s.area.id === "report")!.agents[0]!;
  assert.equal(mixedTriage.foldedLabel, "2 done · 1 discarded");
  assert.equal(mixedTriage.stateLabel, "Done");
  assert.equal(mixed.stations.find((s) => s.area.id === "report")!.state, "done");

  // Only done: "1 done" and a station that is done.
  const onlyDone = buildGraphModel([task({ id: "d1", role: "triage-finder", status: "done" })]);
  const doneTriage = onlyDone.stations.find((s) => s.area.id === "report")!.agents[0]!;
  assert.equal(doneTriage.foldedLabel, "1 done");
  assert.equal(doneTriage.stateLabel, "Done");
  assert.equal(onlyDone.stations.find((s) => s.area.id === "report")!.state, "done");
});

test("the station circle reads the area's own state; needs you wins over working", () => {
  const model = buildGraphModel([
    task({ id: "w1", role: "api-audit", status: "in_progress" }),
    task({ id: "n1", role: "web-vulns", status: "awaiting_human" }),
  ]);
  const testing = model.stations.find((s) => s.area.id === "testing")!;
  assert.equal(testing.working, true);
  assert.equal(testing.needsYou, true);
  // `areaStationState` answers "working"; the graph keeps both facts so the
  // station circle can show "needs you" first (stationStateLabel picks it).
  assert.equal(testing.state, "working");
  assert.equal(stationStateLabel("needs_you"), "Needs you");
});

test("the line under a station name counts each state, then done and discarded", () => {
  const model = buildGraphModel([
    task({ id: "w1", role: "api-audit", status: "in_progress" }),
    task({ id: "n1", role: "api-audit", status: "awaiting_human" }),
    task({ id: "b1", role: "api-audit", status: "blocked" }),
    task({ id: "d1", role: "api-audit", status: "done" }),
    task({ id: "x1", role: "api-audit", status: "discarded" }),
  ]);
  const testing = model.stations.find((s) => s.area.id === "testing")!;
  assert.equal(testing.countLabel, "1 working · 1 needs you · 1 blocked · 1 done · 1 discarded");
  assert.equal(stationCountLabel(testing.column), testing.countLabel);
});

test("isFinishedTask: done and discarded fold; every other state stays a node", () => {
  const done = ["in_progress", "awaiting_human", "blocked", "proposed", "weird", "done", "discarded"].map(
    (status) => [status, isFinishedTask({ status })] as const,
  );
  assert.deepEqual(done, [
    ["in_progress", false],
    ["awaiting_human", false],
    ["blocked", false],
    ["proposed", false],
    ["weird", false],
    ["done", true],
    ["discarded", true],
  ]);
});

/* ------------------------------------------------------------------------- */
/* Origin lines (`parent_id`)                                                 */
/* ------------------------------------------------------------------------- */

test("an origin line joins the child to its parent when both are active", () => {
  const tasks = [
    task({ id: "parent", role: "api-audit", status: "in_progress" }),
    task({ id: "child", role: "exploit-validator", status: "proposed", parent_id: "parent" }),
  ];
  const model = buildGraphModel(tasks);
  assert.deepEqual(model.edges, [{ child: "task:child", parent: "task:parent", parentId: "parent" }]);
});

test("a null, blank or unknown parent_id is not an edge; a self-parent is not one", () => {
  const tasks = [
    task({ id: "a", role: "api-audit", status: "in_progress", parent_id: null }),
    task({ id: "b", role: "api-audit", status: "proposed", parent_id: "   " }),
    task({ id: "c", role: "api-audit", status: "proposed", parent_id: "not-in-this-run" }),
    task({ id: "d", role: "api-audit", status: "proposed", parent_id: "d" }),
  ];
  const model = buildGraphModel(tasks);
  assert.deepEqual(model.edges, []);
});

test("a circular parent chain draws no cycle-closing edge", () => {
  // a -> b -> a: neither line can be routed (each closes the loop).
  const cycle = buildGraphModel([
    task({ id: "a", role: "api-audit", status: "in_progress", parent_id: "b" }),
    task({ id: "b", role: "web-vulns", status: "proposed", parent_id: "a" }),
  ]);
  assert.deepEqual(cycle.edges, []);

  // A cycle elsewhere is irrelevant: c -> d is drawn, d -> c is the loop.
  const one = buildGraphModel([
    task({ id: "c", role: "api-audit", status: "in_progress", parent_id: "d" }),
    task({ id: "d", role: "api-audit", status: "proposed", parent_id: "c" }),
  ]);
  assert.deepEqual(one.edges, []);
});

test("a finished parent folds: the line starts at its `done` node until opened", () => {
  const tasks = [
    task({ id: "p", role: "api-audit", status: "done" }),
    task({ id: "c", role: "exploit-validator", status: "proposed", parent_id: "p" }),
  ];
  const closed = buildGraphModel(tasks);
  assert.deepEqual(closed.edges, [
    { child: "task:c", parent: foldedNodeKey("testing", "api-audit"), parentId: "p" },
  ]);

  const opened = buildGraphModel(tasks, undefined, new Set([foldedNodeKey("testing", "api-audit")]));
  assert.deepEqual(opened.edges, [{ child: "task:c", parent: "task:p", parentId: "p" }]);
});

test("both ends folded into the same node: no line (it would self-loop)", () => {
  const tasks = [
    task({ id: "p", role: "api-audit", status: "done" }),
    task({ id: "c", role: "api-audit", status: "done", parent_id: "p" }),
  ];
  const model = buildGraphModel(tasks);
  assert.deepEqual(model.edges, []);
});

test("a folded child leaves its node while closed, its own task when open", () => {
  const tasks = [
    task({ id: "p", role: "exploit-validator", status: "in_progress" }),
    task({ id: "c", role: "api-audit", status: "done", parent_id: "p" }),
  ];
  assert.deepEqual(buildGraphModel(tasks).edges, [
    { child: foldedNodeKey("testing", "api-audit"), parent: "task:p", parentId: "p" },
  ]);
  assert.deepEqual(buildGraphModel(tasks, undefined, new Set([foldedNodeKey("testing", "api-audit")])).edges, [
    { child: "task:c", parent: "task:p", parentId: "p" },
  ]);
});

test("buildEdges is pure and handles an empty task list", () => {
  assert.deepEqual(buildEdges([], new Map()), []);
  assert.deepEqual(buildEdges([task({ id: "a" })], new Map()).length, 0);
});

/* ------------------------------------------------------------------------- */
/* ------------------------------------------------------------------------- */
/* Route plan: the geometry the component paints                             */
/* ------------------------------------------------------------------------- */

/**
 * One measured box at an exact place. A station carries the circle geometry
 * (`markCx/markCy/markR`), a task or folded node carries its status dot, and a
 * specialist pill carries no mark.
 */
function box(
  key: string,
  column: number,
  left: number,
  right: number,
  top: number,
  bottom: number,
  tone: RailTone = "idle",
  columnRight = right + 30,
): MeasuredBox {
  const kind = key.startsWith("station:")
    ? "station"
    : key.startsWith("agent:")
      ? "agent"
      : key.startsWith("done:")
        ? "done"
        : "task";
  const base: MeasuredBox = {
    key,
    kind,
    column,
    columnLeft: left,
    columnRight,
    tone,
    left,
    right,
    top,
    bottom,
  };
  if (kind === "station") {
    base.mark = "station";
    base.markCx = left + 12;
    base.markCy = top + 12;
    base.markR = 8;
  }
  if (kind === "task" || kind === "done") {
    base.mark = "status";
    base.markCx = left + 12;
    base.markCy = (top + bottom) / 2;
    base.markR = 3;
  }
  return base;
}

interface ColumnSpec {
  area: string;
  left: number;
  right: number;
  top?: number;
  agents: Array<{
    key: string;
    top: number;
    bottom: number;
    tone?: RailTone;
    children?: Array<{ key: string; top: number; bottom: number; tone?: RailTone }>;
  }>;
}

/**
 * A measure laid out the way `TaskGraph` really lays it out: a station box per
 * area (circle 12 px in from its left), the pills indented 12 px from the
 * column's left edge, and a task/folded node indented 32 px with a 12 px
 * status dot. The gap between `right` and the next `left` is the channel.
 */
function measureFor(columns: ColumnSpec[]): GraphMeasure {
  const stations: MeasuredBox[] = [];
  const agents: MeasuredBox[] = [];
  const tasks: MeasuredBox[] = [];
  const done: MeasuredBox[] = [];
  for (let ci = 0; ci < columns.length; ci += 1) {
    const col = columns[ci]!;
    const stationTop = col.top ?? 0;
    stations.push(box(`station:${col.area}`, ci, col.left, col.right, stationTop, stationTop + 44, "idle", col.right));
    for (const ag of col.agents) {
      agents.push(box(ag.key, ci, col.left + 12, col.right - 4, ag.top, ag.bottom, ag.tone ?? "idle", col.right));
      for (const ch of ag.children ?? []) {
        const kind = ch.key.startsWith("done:") ? "done" : "task";
        const target = kind === "done" ? done : tasks;
        target.push(box(ch.key, ci, col.left + 32, col.right - 4, ch.top, ch.bottom, ch.tone ?? "idle", col.right));
      }
    }
  }
  const all = [...stations, ...agents, ...tasks, ...done];
  const width = Math.max(...all.map((b) => b.right));
  return {
    width,
    height: Math.max(...all.map((b) => b.bottom)),
    stations,
    agents,
    tasks,
    done,
    bottom: Math.max(...all.map((b) => b.bottom)),
  };
}

function launchesOf(columns: ColumnSpec[]): {
  taskLaunch: Map<string, string>;
  doneLaunch: Map<string, string>;
} {
  const taskLaunch = new Map<string, string>();
  const doneLaunch = new Map<string, string>();
  for (const col of columns) {
    for (const ag of col.agents) {
      for (const ch of ag.children ?? []) {
        if (ch.key.startsWith("done:")) doneLaunch.set(ch.key, ag.key);
        else taskLaunch.set(ch.key, ag.key);
      }
    }
  }
  return { taskLaunch, doneLaunch };
}

const zero = { taskLaunch: new Map<string, string>(), doneLaunch: new Map<string, string>() };

const pathD = (route: { points: Array<{ x: number; y: number }> }): string =>
  route.points.map((p) => `${p.x.toFixed(2)},${p.y.toFixed(2)}`).join(" ");

test("station rail is born at the bottom of the circle and ends at the last specialist's elbow", () => {
  const cols: ColumnSpec[] = [
    {
      area: "testing",
      left: 0,
      right: 200,
      agents: [
        { key: "agent:auth-tester", top: 80, bottom: 110, tone: "active" },
        { key: "agent:api-audit", top: 180, bottom: 210, tone: "active" },
      ],
    },
  ];
  const m = measureFor(cols);
  const routes = layoutGraph(m, zero.doneLaunch, zero.taskLaunch, [], cols.length);
  const rails = routes.rails.filter((r) => r.id.startsWith("rail:station:"));
  assert.equal(rails.length, 2);
  // The circle's x is the rail's x (left 0 + 12); the circle bottom is 0 + 12 + 8 = 20.
  assert.equal(pathD(rails[0]!), "12.00,20.00 12.00,95.00");
  // Second segment runs from the first pill's mid (95) to the last pill's mid (195).
  assert.equal(pathD(rails[1]!), "12.00,95.00 12.00,195.00");
  // A branch per specialist, each entering the pill's left edge (left 12) at its mid.
  const branches = routes.branches.filter((b) => b.id.startsWith("branch:agent:"));
  assert.equal(branches.length, 2);
  assert.deepEqual(branches.map((b) => b.node), ["agent:auth-tester", "agent:api-audit"]);
  assert.deepEqual(branches.map((b) => b.points[b.points.length - 1]!.x), [12, 12]);
});

test("specialist rail leaves the pill bottom under the avatar and ends at its last task's elbow; branch reaches the dot", () => {
  const cols: ColumnSpec[] = [
    {
      area: "testing",
      left: 0,
      right: 200,
      agents: [
        {
          key: "agent:api-audit",
          top: 80,
          bottom: 110,
          tone: "active",
          children: [
            { key: "task:t1", top: 130, bottom: 160, tone: "active" },
            { key: "task:t2", top: 170, bottom: 200, tone: "active" },
          ],
        },
      ],
    },
  ];
  const m = measureFor(cols);
  const { taskLaunch } = launchesOf(cols);
  const routes = layoutGraph(m, zero.doneLaunch, taskLaunch, [], cols.length);
  const rails = routes.rails.filter((r) => r.id.startsWith("rail:agent:"));
  assert.equal(rails.length, 2);
  // The agent rail x: pill left (12) + GRAPH_AGENT_RAIL_INSET (16).
  assert.equal(rails[0]!.points[0]!.x, 12 + GRAPH_AGENT_RAIL_INSET);
  assert.equal(rails[0]!.points[0]!.y, 110); // pill bottom
  assert.equal(rails[0]!.points[1]!.y, 145); // first dot's mid
  assert.equal(rails[1]!.points[0]!.y, 145);
  assert.equal(rails[1]!.points[1]!.y, 185); // last dot's mid, never beyond
  // Branch enters the dot's left edge: dot cx = task left (32) + 12, r = 3 => 41.
  const branches = routes.branches.filter((b) => b.id.startsWith("branch:task:"));
  assert.equal(branches.length, 2);
  assert.deepEqual(
    branches.map((b) => b.points[b.points.length - 1]!.x),
    [41, 41],
  );
  assert.deepEqual(
    branches.map((b) => b.points[b.points.length - 1]!.y),
    [145, 185],
  );
});

test("guides join consecutive circles edge to edge at circle-centre height; a lone station has no guide", () => {
  const cols: ColumnSpec[] = [
    { area: "scope", left: 0, right: 100, agents: [] },
    { area: "testing", left: 140, right: 300, agents: [] },
  ];
  const m = measureFor(cols);
  const routes = layoutGraph(m, zero.doneLaunch, zero.taskLaunch, [], cols.length);
  assert.equal(routes.guides.length, 1);
  assert.equal(pathD(routes.guides[0]!), "20.00,12.00 144.00,12.00");
  assert.deepEqual(routes.guides[0]!.nodes, ["station:scope", "station:testing"]);
  const lone = layoutGraph(measureFor([cols[0]!]), zero.doneLaunch, zero.taskLaunch, [], 1);
  assert.equal(lone.guides.length, 0);
});

test("origin line, same column: leaves the child's right edge, runs in that column's channel and enters the mother's right edge", () => {
  const cols: ColumnSpec[] = [
    {
      area: "testing",
      left: 0,
      right: 200,
      agents: [
        {
          key: "agent:api-audit",
          top: 80,
          bottom: 110,
          children: [
            { key: "task:t1", top: 130, bottom: 150 },
            { key: "task:t2", top: 180, bottom: 200 },
          ],
        },
      ],
    },
  ];
  const m = measureFor(cols);
  const { taskLaunch } = launchesOf(cols);
  const edges: GraphEdge[] = [{ child: "task:t2", parent: "task:t1" }];
  const routes = layoutGraph(m, zero.doneLaunch, taskLaunch, edges, cols.length);
  // The channel right of the column opens at 200; the first lane is 6 px in.
  const laneX = 200 + GRAPH_CHANNEL_MARGIN;
  const pts = routes.origins.flatMap((o) => o.points);
  assert.ok(
    pts.some((p) => p.x === laneX && p.y === 190),
    "the child's exit at its mid (190) lands on the channel lane",
  );
  assert.ok(
    pts.some((p) => p.x === laneX && p.y === 140),
    "the lane turns into the mother at her mid (140)",
  );
  // Never on the left side of a task: the exit leaves the child's right edge
  // (196) and every other x stays in the channel (>= 200).
  for (const p of pts) assert.ok(p.x >= 196, `x ${p.x} must not go left of the child's right edge`);
  // One arrow head, at the mother's right edge + 2 (task right 196).
  const arrows = routes.origins.filter((o) => o.arrow !== "");
  assert.equal(arrows.length, 1);
});

test("origin line, adjacent columns from the right and from the left: one corridor between station text and first pill", () => {
  const cols: ColumnSpec[] = [
    {
      area: "testing",
      left: 0,
      right: 200,
      agents: [{ key: "agent:a", top: 80, bottom: 110, children: [{ key: "task:left", top: 130, bottom: 150 }] }],
    },
    {
      area: "chains",
      left: 240,
      right: 440,
      agents: [{ key: "agent:b", top: 80, bottom: 110, children: [{ key: "task:right", top: 130, bottom: 150 }] }],
    },
  ];
  const m = measureFor(cols);
  const { taskLaunch } = launchesOf(cols);
  // The corridor must live between station bottom (44) and first pill top (80):
  // 44 + 6 = 50 .. 80 - 6 = 74.
  const inBand = (routes: ReturnType<typeof layoutGraph>): Array<{ x: number; y: number }> =>
    routes.origins.flatMap((o) => o.points).filter((p) => p.y >= 50 && p.y <= 74);
  const rtl = layoutGraph(m, zero.doneLaunch, taskLaunch, [{ child: "task:right", parent: "task:left" }], cols.length);
  assert.ok(inBand(rtl).length > 0, "right-to-left has a corridor in the free band");
  const ltr = layoutGraph(m, zero.doneLaunch, taskLaunch, [{ child: "task:left", parent: "task:right" }], cols.length);
  assert.ok(inBand(ltr).length > 0, "left-to-right has a corridor in the free band");
  // The corridor is horizontal and crosses both columns' channels.
  const xs = new Set(inBand(rtl).map((p) => p.x));
  assert.ok([...xs].some((x) => x >= 206 && x <= 234), "corridor starts in the child's channel");
  assert.ok([...xs].some((x) => x >= 446 && x <= 474), "corridor ends in the mother's channel");
});

test("three daughters of one mother share lane and corridor, the shared span is drawn once", () => {
  const cols: ColumnSpec[] = [
    {
      area: "testing",
      left: 0,
      right: 200,
      agents: [
        { key: "agent:a", top: 80, bottom: 110, children: [{ key: "task:mother", top: 130, bottom: 150 }] },
        { key: "agent:b", top: 200, bottom: 230, children: [{ key: "task:d1", top: 250, bottom: 270 }] },
        { key: "agent:c", top: 300, bottom: 330, children: [{ key: "task:d2", top: 350, bottom: 370 }] },
        { key: "agent:d", top: 400, bottom: 430, children: [{ key: "task:d3", top: 450, bottom: 470 }] },
      ],
    },
  ];
  const m = measureFor(cols);
  const { taskLaunch } = launchesOf(cols);
  const edges: GraphEdge[] = [
    { child: "task:d1", parent: "task:mother" },
    { child: "task:d2", parent: "task:mother" },
    { child: "task:d3", parent: "task:mother" },
  ];
  const routes = layoutGraph(m, zero.doneLaunch, taskLaunch, edges, cols.length);
  // All three daughters sit with the mother in the same column: ONE lane (206).
  const laneXs = [...new Set(
    routes.origins.flatMap((o) => o.points).map((p) => p.x).filter((x) => x > 200 && x < 240),
  )];
  assert.deepEqual(laneXs, [206]);
  // ONE arrow head for the mother (the shared stub, drawn once).
  assert.equal(routes.origins.filter((o) => o.arrow !== "").length, 1);
  // ONE vertical run, from the mother's mid (140) to the farthest daughter's mid (460).
  const runs = routes.origins.filter((o) => o.id.startsWith("run:"));
  assert.equal(runs.length, 1);
  assert.deepEqual(
    runs[0]!.points.map((p) => p.y),
    [140, 460],
  );
});

test("two mothers use separate lanes at least 6 px apart", () => {
  const cols: ColumnSpec[] = [
    {
      area: "testing",
      left: 0,
      right: 200,
      agents: [
        { key: "agent:a", top: 80, bottom: 110, children: [{ key: "task:m1", top: 130, bottom: 150 }] },
        { key: "agent:b", top: 200, bottom: 230, children: [{ key: "task:m2", top: 250, bottom: 270 }] },
      ],
    },
    {
      area: "chains",
      left: 240,
      right: 440,
      agents: [
        { key: "agent:c", top: 80, bottom: 110, children: [{ key: "task:x1", top: 130, bottom: 150 }] },
        { key: "agent:d", top: 200, bottom: 230, children: [{ key: "task:x2", top: 250, bottom: 270 }] },
      ],
    },
  ];
  const m = measureFor(cols);
  const { taskLaunch } = launchesOf(cols);
  const edges: GraphEdge[] = [
    { child: "task:x1", parent: "task:m1" },
    { child: "task:x2", parent: "task:m1" },
    { child: "task:x1", parent: "task:m2" },
  ];
  const routes = layoutGraph(m, zero.doneLaunch, taskLaunch, edges, cols.length);
  // m1 and m2 are both in "testing": two lanes in the channel right of it (200..240).
  const laneXs = [...new Set(
    routes.origins.flatMap((o) => o.points).map((p) => p.x).filter((x) => x > 200 && x < 240),
  )].sort((a, b) => a - b);
  assert.equal(laneXs.length, 2);
  assert.ok(laneXs[1]! - laneXs[0]! >= GRAPH_LANE_GAP, `lanes ${laneXs} are 6 px apart`);
});

test("origin line: the last column has its own channel to the right", () => {
  const cols: ColumnSpec[] = [
    {
      area: "report",
      left: 0,
      right: 200,
      agents: [
        {
          key: "agent:a",
          top: 80,
          bottom: 110,
          children: [
            { key: "task:t1", top: 130, bottom: 150 },
            { key: "task:t2", top: 180, bottom: 200 },
          ],
        },
      ],
    },
  ];
  const m = { ...measureFor(cols), width: 260 };
  const { taskLaunch } = launchesOf(cols);
  const routes = layoutGraph(m, zero.doneLaunch, taskLaunch, [{ child: "task:t2", parent: "task:t1" }], cols.length);
  assert.ok(
    routes.origins.flatMap((o) => o.points).some((p) => p.x === 206),
    "the last column's channel starts 6 px right of its content (200)",
  );
});

test("no origin line for an absent parent, a self parent, a circular pair or folded nodes", () => {
  const cols: ColumnSpec[] = [
    {
      area: "testing",
      left: 0,
      right: 200,
      agents: [
        {
          key: "agent:a",
          top: 80,
          bottom: 110,
          children: [
            { key: "task:t1", top: 130, bottom: 150 },
            { key: "task:t2", top: 180, bottom: 200 },
          ],
        },
      ],
    },
  ];
  const m = measureFor(cols);
  const { taskLaunch } = launchesOf(cols);
  // A box that is not measured draws nothing.
  assert.equal(
    layoutGraph(m, zero.doneLaunch, taskLaunch, [{ child: "task:ghost", parent: "task:t1" }], cols.length).origins.length,
    0,
  );
  assert.equal(
    layoutGraph(m, zero.doneLaunch, taskLaunch, [{ child: "task:t1", parent: "task:ghost" }], cols.length).origins.length,
    0,
  );
  // A finished parent folds: the edge starts at its folded node (`done:` key),
  // never at the folded task's own id, until the folded node is opened.
  const foldedModel = buildGraphModel([
    task({ id: "t1", role: "api-audit", status: "done" }),
    task({ id: "t2", role: "auth-tester", status: "in_progress", parent_id: "t1" }),
  ]);
  assert.deepEqual(foldedModel.edges, [
    { child: "task:t2", parent: "done:testing:api-audit", parentId: "t1" },
  ]);
  // Both ends folded into the same node: no line at all (it would self-loop).
  const sameFolded = buildGraphModel([
    task({ id: "t1", role: "api-audit", status: "done" }),
    task({ id: "t2", role: "api-audit", status: "discarded", parent_id: "t1" }),
  ]);
  assert.deepEqual(sameFolded.edges, []);
  // Self and circular parents are dropped by buildEdges itself.
  const self = [task({ id: "t1", parent_id: "t1", status: "in_progress" })];
  assert.deepEqual(buildEdges(self, new Map(self.map((t) => [t.id, t]))), []);
  // A two-node cycle drops both edges (neither end can be drawn without looping).
  const pair = [
    task({ id: "t1", parent_id: "t2", status: "in_progress" }),
    task({ id: "t2", parent_id: "t1", status: "in_progress" }),
  ];
  assert.deepEqual(buildEdges(pair, new Map(pair.map((t) => [t.id, t]))), []);
});

test("8 tasks in Testing with origins in every direction: a rail per task and no line inside a foreign box", () => {
  const cols: ColumnSpec[] = [
    {
      area: "testing",
      left: 0,
      right: 240,
      agents: [
        {
          key: "agent:api-audit",
          top: 80,
          bottom: 110,
          tone: "active",
          children: Array.from({ length: 8 }, (_, i) => ({
            key: `task:t${i + 1}`,
            top: 130 + i * 40,
            bottom: 150 + i * 40,
            tone: i < 4 ? ("active" as RailTone) : ("idle" as RailTone),
          })),
        },
      ],
    },
    {
      area: "chains",
      left: 280,
      right: 520,
      agents: [
        {
          key: "agent:chain-builder",
          top: 80,
          bottom: 110,
          tone: "active",
          children: [{ key: "task:p1", top: 130, bottom: 150, tone: "active" }],
        },
      ],
    },
  ];
  const m = measureFor(cols);
  const { taskLaunch } = launchesOf(cols);
  const edges: GraphEdge[] = [
    { child: "task:t5", parent: "task:p1" },
    { child: "task:t6", parent: "task:p1" },
    { child: "task:t7", parent: "task:p1" },
    { child: "task:t8", parent: "task:t1" },
  ];
  const routes = layoutGraph(m, zero.doneLaunch, taskLaunch, edges, cols.length);
  // Eight rail segments for the eight tasks in Testing, plus one for chains' task.
  assert.equal(routes.rails.filter((r) => r.id.startsWith("rail:agent:api-audit:")).length, 8);
  assert.equal(routes.rails.filter((r) => r.id.startsWith("rail:agent:chain-builder:")).length, 1);
  const boxes = [...m.agents, ...m.tasks, ...m.done];
  for (const o of routes.origins) {
    for (const p of samplePolyline(o.points, 2)) {
      for (const b of boxes) {
        const inside =
          p.x > b.left + 0.5 && p.x < b.right - 0.5 && p.y > b.top + 0.5 && p.y < b.bottom - 0.5;
        assert.ok(!inside, `origin ${o.id} enters ${b.key} at ${p.x},${p.y}`);
      }
    }
  }
  const bottom = Math.max(...boxes.map((b) => b.bottom));
  for (const o of routes.origins) {
    for (const p of samplePolyline(o.points, 2)) {
      assert.ok(p.y <= bottom + 20, `point ${p.y} runs under the canvas bottom`);
    }
  }
});

/* ------------------------------------------------------------------------- */
/* Origin lighting: which segments of an origin line light up                 */
/* ------------------------------------------------------------------------- */

/** Two columns; Testing holds the mother and two of its daughters, Chains a third. */
function originLightingCols(): ColumnSpec[] {
  return [
    {
      area: "testing",
      left: 0,
      right: 200,
      agents: [
        {
          key: "agent:api-audit",
          top: 80,
          bottom: 110,
          children: [
            { key: "task:mother", top: 130, bottom: 150 },
            { key: "task:a", top: 180, bottom: 200 },
            { key: "task:b", top: 230, bottom: 250 },
          ],
        },
        {
          key: "agent:web-vulns",
          top: 300,
          bottom: 330,
          children: [{ key: "task:lonely", top: 350, bottom: 370 }],
        },
      ],
    },
    {
      area: "chains",
      left: 240,
      right: 440,
      agents: [
        {
          key: "agent:chain-builder",
          top: 80,
          bottom: 110,
          children: [{ key: "task:c", top: 130, bottom: 150 }],
        },
      ],
    },
  ];
}

test("origin lighting: a shared span lights when the mother and one daughter are in the branch", () => {
  const cols = originLightingCols();
  const m = measureFor(cols);
  const { taskLaunch } = launchesOf(cols);
  const edges: GraphEdge[] = [
    { child: "task:a", parent: "task:mother" },
    { child: "task:b", parent: "task:mother" },
    { child: "task:c", parent: "task:mother" },
  ];
  const routes = layoutGraph(m, zero.doneLaunch, taskLaunch, edges, cols.length);
  const shared = routes.origins.filter((o) => o.kind === "shared");
  // One mother's lane + arrow stub; both shared, both serving the mother.
  assert.ok(shared.length >= 2, "the mother's lane and arrow are shared");
  for (const o of shared) assert.equal(o.nodes[0], "task:mother");

  // Station Testing pinned: mother, a and b in the branch; c (Chains) is not.
  const testing = new Set(["task:mother", "task:a", "task:b", "agent:api-audit"]);
  for (const o of shared) {
    assert.equal(originLit(o, testing), true, `${o.id} lights: mother + a daughter in branch`);
  }
  // The lane must also light with the mother and the FAR daughter (b), not
  // only the first daughter of the group.
  const onlyB = new Set(["task:mother", "task:b", "agent:api-audit"]);
  for (const o of shared) assert.equal(originLit(o, onlyB), true, `${o.id} lights through b`);
  // A daughter's own lane lights only with her AND the mother.
  const ownA = routes.origins.find((o) => o.id === "task:a->task:mother");
  assert.ok(ownA && ownA.kind === "own");
  assert.equal(originLit(ownA, new Set(["task:a"])), false, "daughter alone: mother missing");
  assert.equal(originLit(ownA, onlyB), false, "another daughter's branch does not light a's lane");
  assert.equal(originLit(ownA, testing), true, "daughter + mother: lit");
  // A foreign branch (the lonely task and its station) lights nothing.
  const foreign = new Set(["task:lonely", "agent:web-vulns", "station:testing"]);
  for (const o of routes.origins) {
    assert.equal(originLit(o, foreign), false, `${o.id} stays dim for a foreign branch`);
  }
});

test("origin lighting: a shared span stays dim when the mother is out of the branch", () => {
  const cols = originLightingCols();
  const m = measureFor(cols);
  const { taskLaunch } = launchesOf(cols);
  const unable = layoutGraph(
    m,
    zero.doneLaunch,
    taskLaunch,
    [{ child: "task:a", parent: "task:mother" }],
    cols.length,
  );
  const shared = unable.origins.filter((o) => o.kind === "shared");
  assert.ok(shared.length >= 2);
  // Only the daughter in the set: neither the mother nor its shared span lights.
  const daughterOnly = new Set(["task:a"]);
  for (const o of shared) assert.equal(originLit(o, daughterOnly), false);
  // Mother alone: the shared lane (no daughter in the set) stays dim too.
  const motherOnly = new Set(["task:mother"]);
  for (const o of shared) assert.equal(originLit(o, motherOnly), false);
  // Both: lit.
  for (const o of shared) assert.equal(originLit(o, new Set(["task:mother", "task:a"])), true);
});

/* ------------------------------------------------------------------------- */
/* Branch: the nodes a focus lights up                                        */
/* ------------------------------------------------------------------------- */

function branchModel(): ReturnType<typeof buildGraphModel> {
  // testing: t1 (mother) -> t2, t3 ; t2 -> t4 ; chains: t5 -> t4 ; report: t6 done folded
  const tasks = [
    task({ id: "t1", role: "api-audit", status: "in_progress" }),
    task({ id: "t2", role: "auth-tester", status: "in_progress", parent_id: "t1" }),
    task({ id: "t3", role: "web-vulns", status: "proposed", parent_id: "t1" }),
    task({ id: "t4", role: "api-audit", status: "proposed", parent_id: "t2" }),
    task({ id: "t5", role: "chain-builder", status: "done", parent_id: "t4" }),
    task({ id: "t6", role: "pentest-report", status: "done" }),
  ];
  return buildGraphModel(tasks);
}

test("branch of a task: itself, its ancestors and descendants, and the specialist and station of every node touched", () => {
  const model = branchModel();
  const lit = branchKeys(model, "task:t1", new Set());
  // t1 -> t2, t3 ; t2 -> t4 ; t4 -> t5 (folded in chains) ; plus the owners of each.
  assert.ok(lit.has("task:t1"));
  assert.ok(lit.has("task:t2"));
  assert.ok(lit.has("task:t3"));
  assert.ok(lit.has("task:t4"));
  assert.ok(lit.has("done:chains:chain-builder"));
  assert.ok(lit.has("agent:api-audit"));
  assert.ok(lit.has("agent:auth-tester"));
  assert.ok(lit.has("agent:web-vulns"));
  assert.ok(lit.has("agent:chain-builder"));
  assert.ok(lit.has("station:testing"));
  assert.ok(lit.has("station:chains"));
  // A folded finished node of an unrelated station is not in the branch.
  assert.ok(!lit.has("done:report:pentest-report"));
  assert.ok(!lit.has("station:report"));
});

test("branch of a specialist: its station, its tasks and their ancestors and descendants", () => {
  const model = branchModel();
  const lit = branchKeys(model, "agent:api-audit", new Set());
  assert.ok(lit.has("agent:api-audit"));
  assert.ok(lit.has("station:testing"));
  assert.ok(lit.has("task:t1"));
  assert.ok(lit.has("task:t4"));
  // t2 is a descendant of t1 and t3 too, and t5 is the descendant of t4.
  assert.ok(lit.has("task:t2"));
  assert.ok(lit.has("task:t3"));
  assert.ok(lit.has("done:chains:chain-builder"));
  assert.ok(lit.has("agent:chain-builder"));
  assert.ok(!lit.has("done:report:pentest-report"));
});

test("branch of a station: its specialists and tasks plus their ancestors and descendants", () => {
  const model = branchModel();
  const lit = branchKeys(model, "station:testing", new Set());
  assert.ok(lit.has("station:testing"));
  for (const a of ["api-audit", "auth-tester", "web-vulns"]) assert.ok(lit.has(`agent:${a}`));
  assert.ok(lit.has("task:t1"));
  assert.ok(lit.has("task:t2"));
  assert.ok(lit.has("task:t3"));
  assert.ok(lit.has("task:t4"));
  assert.ok(lit.has("done:chains:chain-builder"));
  assert.ok(!lit.has("station:report"));
  assert.ok(!lit.has("done:report:pentest-report"));
});

test("branch: a folded finished task uses the folded node key while closed and its own key when opened", () => {
  const model = branchModel();
  const closed = branchKeys(model, "done:report:pentest-report", new Set());
  assert.ok(closed.has("done:report:pentest-report"));
  assert.ok(closed.has("agent:pentest-report"));
  assert.ok(closed.has("station:report"));
  // t5 folds in chains when closed; t1 -> ... -> t5 path: t5 is in the closed branch.
  const litT4 = branchKeys(model, "task:t4", new Set());
  assert.ok(litT4.has("done:chains:chain-builder"));
  const openDone = new Set<string>(["done:chains:chain-builder"]);
  const modelOpen = buildGraphModel(
    [
      task({ id: "t1", role: "api-audit", status: "in_progress" }),
      task({ id: "t2", role: "auth-tester", status: "in_progress", parent_id: "t1" }),
      task({ id: "t3", role: "web-vulns", status: "proposed", parent_id: "t1" }),
      task({ id: "t4", role: "api-audit", status: "proposed", parent_id: "t2" }),
      task({ id: "t5", role: "chain-builder", status: "done", parent_id: "t4" }),
      task({ id: "t6", role: "pentest-report", status: "done" }),
    ],
    undefined,
    openDone,
  );
  const openLit = branchKeys(modelOpen, "task:t4", openDone);
  assert.ok(openLit.has("task:t5"));
  assert.ok(!openLit.has("done:chains:chain-builder"));
});

/* ------------------------------------------------------------------------- */
/* Column widths: the longest word of every column sets its floor             */
/* ------------------------------------------------------------------------- */

/**
 * A deterministic measure: 0.6 em per character at weight 400, 0.65 at 500 and
 * 0.7 at 600. Exact numbers a test can state, so the floors are read off by
 * hand.
 */
const measureAt: GraphTextMeasure = (text, size, weight) => {
  const em = weight === 600 ? 0.7 : weight === 500 ? 0.65 : 0.6;
  return Math.round(text.length * size * em * 100) / 100;
};

/** One work station: a title per specialist, and the station name from the area. */
function station(areaId: string, titles: string[], agentLabel = "Api audit", stateLabel = "Working"): GraphStation {
  const area = BOARD_AREAS.find((a) => a.id === areaId) ?? BOARD_AREAS[0]!;
  const tasks = titles.map((title, i) => task({ id: `${areaId}-${i}`, title, role: "api-audit", status: "in_progress" }));
  return {
    area,
    state: "working",
    needsYou: false,
    working: true,
    column: "active",
    agents: [
      {
        role: "api-audit",
        label: agentLabel,
        stateLabel,
        tone: "active",
        working: true,
        needsYou: false,
        onlyFinished: false,
        foldedKey: null,
        foldedLabel: "",
        foldedDone: [],
        foldedDiscarded: [],
        tasks,
      },
    ],
    hasWork: true,
    countLabel: "1 working",
  };
}

/** One work station whose specialist has a finished task folded under `foldedKey`. */
function foldedStation(areaId: string, foldedTitle: string, foldedKey: string): GraphStation {
  const base = station(areaId, ["check"]);
  const agent = base.agents[0]!;
  const finished = task({ id: `${areaId}-f`, title: foldedTitle, role: "api-audit", status: "done" });
  return {
    ...base,
    agents: [
      {
        ...agent,
        tasks: agent.tasks,
        foldedKey,
        foldedLabel: "1 done",
        foldedDone: [finished],
        foldedDiscarded: [],
      },
    ],
  };
}

function emptyStation(areaId: string): GraphStation {
  const area = BOARD_AREAS.find((a) => a.id === areaId) ?? BOARD_AREAS[0]!;
  return {
    area,
    state: "empty",
    needsYou: false,
    working: false,
    column: "empty",
    agents: [],
    hasWork: false,
    countLabel: "",
  };
}

test("column widths: a long word sets its column's floor, over GRAPH_WORK_FLOOR", () => {
  // "enumeration" (11 chars) at 11 px normal: 11 * 11 * 0.6 = 72.6, plus the
  // task indent (50 left + 8 right) and the 1 px slack = 131.6 -> ceil 132.
  const a = station("testing", ["enumeration job"]);
  assert.equal(columnWordWidth(a, measureAt), 132);
  // The other column's longest word is the station name "Validation":
  // 10 * 12 * 0.7 = 84, plus the station indent (20 left) and the slack = 105.
  // Under the floor, so its floor is GRAPH_WORK_FLOOR.
  const b = station("validation", ["check"]);
  assert.equal(columnWordWidth(b, measureAt), 105);
  assert.deepEqual(columnMinWidths([a, b], 0, [24, 8], measureAt), [132, 112]);
});

test("column widths: the widest word sets the floor, not the longest one", () => {
  // Two words of the same length, one of them wider: the floor comes from the
  // wider one ("checkout" 48 px, not "Validate" 41 px).
  const table: Record<string, number> = { Validate: 41, checkout: 48, chain: 28 };
  const measure: GraphTextMeasure = (text, size, weight) => {
    if (text === "Validate" || text === "checkout" || text === "chain") return table[text]!;
    return measureAt(text, size, weight);
  };
  const a = station("validation", ["Validate the checkout chain"]);
  // 48 + 50 + 8 + 1 = 107.
  assert.equal(columnWordWidth(a, measure), 107);
});

test("column widths: a word wider than GRAPH_WORK_CAP stops at the cap", () => {
  // "supercalifragilistic" (20 chars): 20 * 11 * 0.6 = 132 + 58 + 1 = 191.
  // "antiestablishmentarianism" (26 chars): 26 * 11 * 0.6 = 171.6 + 59 = 230.6
  // -> 231, capped at GRAPH_WORK_CAP (200).
  const under = station("testing", ["supercalifragilistic"]);
  assert.equal(columnWordWidth(under, measureAt), 191);
  const over = station("testing", ["antiestablishmentarianism"]);
  assert.equal(columnWordWidth(over, measureAt), GRAPH_WORK_CAP);
  assert.equal(GRAPH_WORK_CAP, 200);
});

test("column widths: with just enough room every column keeps its floor", () => {
  const a = station("testing", ["enumeration job"]); // floor 132
  const b = station("validation", ["check"]); // floor 112
  // furniture = PAD*2 (16) + gutters ([24, 8] = 32) = 48; floors sum 244.
  assert.deepEqual(columnMinWidths([a, b], 48 + 244, [24, 8], measureAt), [132, 112]);
  // One pixel less: the column above its word need gives what it has (112 -> 111).
  assert.deepEqual(columnMinWidths([a, b], 48 + 243, [24, 8], measureAt), [132, 111]);
});

test("column widths: no room at all keeps the word floors and does not squeeze further", () => {
  const a = station("testing", ["enumeration job"]); // floor 132, word need 132
  const b = station("validation", ["check"]); // floor 112, word need 105
  // Room 52: b gives its 7 px of floor above its word, a keeps 132; the
  // canvas then asks for 237 and the scroller scrolls.
  assert.deepEqual(columnMinWidths([a, b], 100, [24, 8], measureAt), [132, 105]);
  // Room 0: nothing shrinks under its word.
  assert.deepEqual(columnMinWidths([a, b], 48, [24, 8], measureAt), [132, 105]);
});

test("column widths: an opened folded node's task titles set a floor of their own", () => {
  // The folded task's title "cartografiar" (12 chars at 11 px, 0.6 em) is
  // 12 * 11 * 0.6 = 79.2 + 50 + 8 + 1 = 138.2 -> ceil 139 once the node is
  // opened; closed, the column only carries "1 done" and "check".
  const s = foldedStation("testing", "cartografiar", "done:testing:api-audit");
  assert.equal(columnWordWidth(s, measureAt), columnWordWidth(station("testing", ["check"]), measureAt));
  assert.equal(columnWordWidth(s, measureAt, new Set(["done:testing:api-audit"])), 139);
});

test("column widths: an empty column is counted once against the room", () => {
  // Work column whose word asks less than GRAPH_WORK_FLOOR (wordFloor 105 ->
  // floor 112) plus one empty column (56). The row spends 16 px of padding and
  // its gutters ([8, 8] = 16) before the columns: 32. The floors sum 112 + 56
  // = 168. Just enough space: 32 + 168 = 200 -> [112, 56], nothing shrinks.
  const a = station("validation", ["check"]);
  const e = emptyStation("surface");
  assert.deepEqual(columnMinWidths([a, e], 32 + 168, [8, 8], measureAt), [112, 56]);
  // One pixel less: the work column gives 1 px of its floor above its word
  // need (112 -> 111); the empty column stays 56.
  assert.deepEqual(columnMinWidths([a, e], 32 + 167, [8, 8], measureAt), [111, 56]);
});

test("column widths: an empty column is GRAPH_EMPTY_COLUMN and gives nothing", () => {
  const a = station("testing", ["enumeration job"]);
  const e = emptyStation("surface");
  // furniture = 16 + 0 + gutters ([8, 8] = 16) + one empty (56) = 88.
  assert.deepEqual(columnMinWidths([a, e], 0, [8, 8], measureAt), [132, GRAPH_EMPTY_COLUMN]);
  assert.equal(GRAPH_EMPTY_COLUMN, 56);
  // Empty stays 56 even with almost no room: it is not a work column.
  assert.deepEqual(columnMinWidths([a, e], 60, [8, 8], measureAt), [132, 56]);
});

/* ------------------------------------------------------------------------- */
/* Gutters: only the ones an origin line needs                                */
/* ------------------------------------------------------------------------- */

test("gutterWidths: no edges every gutter stays lean (the trailing channel too)", () => {
  const model = branchModel();
  const cols = new Map<string, number>();
  model.stations.forEach((s, i) => {
    for (const a of s.agents) for (const t of a.tasks) cols.set(t.id, i);
  });
  const widths = gutterWidths(model.stations, [], cols);
  // One entry per gap the row draws: stations.length entries, the last one
  // the trailing channel right of the last column.
  assert.deepEqual(widths, model.stations.map(() => GRAPH_GUTTER_LEAN));
  assert.equal(widths.length, model.stations.length);
});

test("gutterWidths: a child and mother widen their own channels and every gutter between them", () => {
  const model = branchModel();
  const cols = new Map<string, number>();
  model.stations.forEach((s, i) => {
    for (const a of s.agents) for (const t of a.tasks) cols.set(t.id, i);
  });
  // t1 (testing) -> t2 (testing): same column, only that column's channel.
  const sameCol = gutterWidths(model.stations, [{ child: "task:t2", parent: "task:t1" }], cols);
  const testingIdx = model.stations.findIndex((s) => s.area.id === "testing");
  sameCol.forEach((w, i) => {
    assert.equal(w, i === testingIdx ? GRAPH_CHANNEL_GAP : GRAPH_GUTTER_LEAN, String(i));
  });

  // t4 (testing) <- t5 folded (chains): testing and chains widen, and the
  // corridor crosses the gutters strictly between them.
  const across = gutterWidths(
    model.stations,
    [{ child: "done:chains:chain-builder", parent: "task:t4" }],
    cols,
  );
  const chainsIdx = model.stations.findIndex((s) => s.area.id === "chains");
  const lo = Math.min(testingIdx, chainsIdx);
  const hi = Math.max(testingIdx, chainsIdx);
  for (let i = 0; i < across.length; i += 1) {
    const used = i >= lo && i <= hi;
    assert.equal(across[i], used ? GRAPH_CHANNEL_GAP : GRAPH_GUTTER_LEAN, String(i));
  }
});

test("taskColumns: a finished task of an opened folded node keeps its station", () => {
  // t2 is done (chains, chain-builder) and its mother t1 is active (testing,
  // api-audit). Opened, the line leaves the child's own task: `task:t2`, which
  // `taskColumns` must place in chains, or the gutter stays lean.
  const tasks = [
    task({ id: "t1", role: "api-audit", status: "in_progress" }),
    task({ id: "t2", role: "chain-builder", status: "done", parent_id: "t1" }),
  ];
  const openDone = new Set(["done:chains:chain-builder"]);
  const model = buildGraphModel(tasks, undefined, openDone);
  assert.deepEqual(
    model.edges.map((e) => [e.child, e.parent]),
    [["task:t2", "task:t1"]],
  );
  const cols = taskColumns(model);
  const chainsIdx = model.stations.findIndex((s) => s.area.id === "chains");
  const testingIdx = model.stations.findIndex((s) => s.area.id === "testing");
  assert.equal(cols.get("t2"), chainsIdx);
  assert.equal(cols.get("t1"), testingIdx);
  // The gutter between testing and chains is the corridor; the lineage runs
  // from the testing column to the chains one: both their channels widen and
  // every gutter strictly between them, the rest stays lean.
  const widths = gutterWidths(model.stations, model.edges, cols);
  const lo = Math.min(testingIdx, chainsIdx);
  const hi = Math.max(testingIdx, chainsIdx);
  for (let i = 0; i < widths.length; i += 1) {
    const used = i >= lo && i <= hi;
    assert.equal(widths[i], used ? GRAPH_CHANNEL_GAP : GRAPH_GUTTER_LEAN, String(i));
  }
});

test("gutterWidths: an edge end with no station widens nothing", () => {
  const model = branchModel();
  const cols = new Map<string, number>();
  const widths = gutterWidths(
    model.stations,
    [{ child: "task:missing", parent: "task:also-missing" }],
    cols,
  );
  assert.deepEqual(widths, model.stations.map(() => GRAPH_GUTTER_LEAN));
});
