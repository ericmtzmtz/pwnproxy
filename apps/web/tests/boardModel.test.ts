/**
 * Behaviour tests for the Agents board model (`agents/boardModel.ts`): role ->
 * area mapping with an open catalog, every task state, done folded apart from
 * discarded, unknown roles in Other, several active areas in the headline,
 * approval plus working tasks, terminal runs, missing data ("No data", never
 * an invented 0) and titles with acronyms.
 *
 * Run with `npm test` (node --test, type stripping). Expected values come from
 * the brief, never from the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  ACTIVE_STATE_ORDER,
  BOARD_AREAS,
  activeDetail,
  approvalDetail,
  approvalTitle,
  areaOf,
  boardBanner,
  columnSummary,
  costLabel,
  countFindings,
  countTasks,
  elapsedSeconds,
  needsYouDetail,
  runCostSummary,
  filterCount,
  filterTasks,
  formatDuration,
  groupAgents,
  groupBoard,
  isActiveTask,
  orchestratorState,
  proposedByLabel,

  requestsBandLabel,
  specialistLabel,
  stateCountLabel,
  taskStateOf,
  workingTitle,
} from "../src/components/agents/boardModel.ts";
import type { PwnAgentTask, PwnAgentTurn } from "../src/api/pwnagent/types.ts";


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
    status: "in_progress",
    priority: 50,
    parent_id: null,
    created_by: "orchestrator",
    created_at: "2026-12-31T10:00:00Z",
    updated_at: "2026-12-31T10:05:00Z",
    closed_at: null,
    summary: null,
    agent_state: null,
    ...over,
  };
}

function turn(over: Partial<PwnAgentTurn> = {}): PwnAgentTurn {
  return {
    id: 1,
    run_id: "run-1",
    state: "done",
    trigger: "kickoff",
    trigger_ref: null,
    created_at: "2026-12-31T10:00:00Z",
    started_at: "2026-12-31T10:00:01Z",
    ended_at: "2026-12-31T10:01:00Z",
    cost: 0.25,
    cost_unknown_calls: 0,
    model: "x/y",
    error: null,
    cancel_requested: false,
    ...over,
  };
}

// --- area mapping ---------------------------------------------------------

test("every known role key lands in its area; unknown keys land in Other", () => {
  assert.deepEqual(
    BOARD_AREAS.map((a) => [a.id, a.label]),
    [
      ["scope", "Scope"],
      ["surface", "Surface"],
      ["testing", "Testing"],
      ["chains", "Chains"],
      ["validation", "Validation"],
      ["report", "Report"],
      ["other", "Other"],
    ],
  );
  const expected: Record<string, string> = {
    "pwnproxy-scope": "Scope",
    pwnproxy: "Surface",
    "pentest-discovery": "Surface",
    "taxonomy-planner": "Surface",
    "api-audit": "Testing",
    "web-vulns": "Testing",
    "auth-tester": "Testing",
    "ai-security-researcher": "Testing",
    "binary-auditor": "Testing",
    "cloud-auditor": "Testing",
    "mobile-auditor": "Testing",
    "network-auditor": "Testing",
    "chain-builder": "Chains",
    "exploit-validator": "Validation",
    "triage-finder": "Report",
    "pentest-report": "Report",
  };
  for (const [key, label] of Object.entries(expected)) {
    assert.equal(areaOf(key).label, label, key);
  }
});

test("unknown, empty, mixed-case and custom role keys fall back to Other", () => {
  for (const key of ["my-reviewer", "zephyr", "web-vulns-2", "", "   ", null, undefined, "WEB-VULNS "]) {
    const area = key === "WEB-VULNS " ? "Testing" : "Other";
    assert.equal(areaOf(key).label, area, String(key));
  }
});

test("specialist label keeps acronyms as typed and turns separators into spaces", () => {
  assert.equal(specialistLabel("api-audit"), "Api audit");
  assert.equal(specialistLabel("web-vulns"), "Web vulns");
  assert.equal(specialistLabel("pwnproxy"), "Pwnproxy");
  assert.equal(specialistLabel("pentest-report"), "Pentest report");
  assert.equal(specialistLabel("BOLA-checker"), "BOLA checker");
  assert.equal(specialistLabel("  "), "Unknown specialist");
  assert.equal(specialistLabel(null), "Unknown specialist");
});

// --- «Proposed by»: created_by from the server ----------------------------

test("proposedByLabel reads the server's created_by: orchestrator tag, agent role, person, unknown", () => {
  const names = { "api-audit": "API audit", "web-vulns": "Web vulns" };
  const participantId = "7c0a1c55-1111-4222-8333-444455556666";
  const participants = { [participantId]: "Eric" };
  // The fixed tag the orchestrator loop writes (`orchestrator.py:2110`).
  assert.equal(proposedByLabel("agent:orchestrator", names), "Orchestrator");
  assert.equal(proposedByLabel("agent:orchestrator"), "Orchestrator");
  assert.equal(proposedByLabel(" AGENT:Orchestrator ", names), "Orchestrator");
  // The server's own machine tags: in words, never as a specialist.
  assert.equal(proposedByLabel("agent:proposal", names), "Agent proposal");
  assert.equal(proposedByLabel("agent:verification", names), "Automatic review");
  assert.equal(proposedByLabel(" AGENT:Proposal ", names, participants), "Agent proposal");
  // `agent:<role>` -> the specialist's display name, catalog name when known.
  assert.equal(proposedByLabel("agent:api-audit", names), "API audit");
  assert.equal(proposedByLabel("agent:api-audit"), "Api audit");
  // A participant id the workspace knows -> that person's name, never the id.
  assert.equal(proposedByLabel(participantId, names, participants), "Eric");
  // A participant id the workspace does not know -> "A person", never the uuid.
  assert.equal(proposedByLabel("7c0a1c55-1111-4222-8333-444455556666", names, {}), "A person");
  assert.equal(proposedByLabel("7c0a1c55-1111-4222-8333-444455556666", names), "A person");
  assert.equal(proposedByLabel("7C0A1C55-1111-4222-8333-444455556666", names), "A person");
  assert.equal(proposedByLabel("7c0a1c55-1111-4222-8333-444455556666", names, { "7C0A1C55-1111-4222-8333-444455556666": "Eric" }), "Eric");
  // The server's default author when no participant header was sent.
  assert.equal(proposedByLabel("human"), "A person");
  // A free-form name typed by a person stays as typed.
  assert.equal(proposedByLabel("Eric"), "Eric");
  // An unknown kind:value tag is shown as is, never guessed.
  assert.equal(proposedByLabel("bot:scanner", names), "bot:scanner");
  assert.equal(proposedByLabel("agent:", names), "agent:");
  // Empty -> "Unknown".
  assert.equal(proposedByLabel("", names), "Unknown");
  assert.equal(proposedByLabel("   "), "Unknown");
  assert.equal(proposedByLabel(null), "Unknown");
  assert.equal(proposedByLabel(undefined), "Unknown");
});

// --- task states ----------------------------------------------------------

test("only in_progress is Working; each status has its own state and label", () => {
  assert.deepEqual(taskStateOf("awaiting_human"), { id: "needs_you", label: "Needs you" });
  assert.deepEqual(taskStateOf("in_progress"), { id: "working", label: "Working" });
  assert.deepEqual(taskStateOf("blocked"), { id: "blocked", label: "Blocked" });
  assert.deepEqual(taskStateOf("proposed"), { id: "proposed", label: "Proposed" });
  assert.deepEqual(taskStateOf("done"), { id: "done", label: "Done" });
  assert.deepEqual(taskStateOf("discarded"), { id: "discarded", label: "Discarded" });
  assert.deepEqual(taskStateOf("proposed"), { id: "proposed", label: "Proposed" });
  // An unknown status keeps the server's text and is neither working nor proposed.
  assert.deepEqual(taskStateOf("paused"), { id: "unknown", label: "paused" });
  assert.deepEqual(taskStateOf("  awaiting_review "), { id: "unknown", label: "awaiting_review" });
  assert.deepEqual(taskStateOf(""), { id: "unknown", label: "Unknown" });
  assert.deepEqual(taskStateOf(null), { id: "unknown", label: "Unknown" });
  assert.deepEqual([...ACTIVE_STATE_ORDER], ["needs_you", "working", "paused", "blocked", "proposed"]);
  assert.equal(stateCountLabel("working", 2), "2 working");
  assert.equal(stateCountLabel("needs_you", 1), "1 needs you");
  assert.equal(stateCountLabel("unknown", 2, "awaiting_review"), "2 awaiting_review");
});

test("an unknown status is opened, not counted as working nor proposed, and keeps its server text in the summary", () => {
  const counts = countTasks([
    task({ id: "u1", role: "api-audit", status: "awaiting_review" }),
    task({ id: "u2", role: "api-audit", status: "awaiting_review" }),
    task({ id: "p", role: "api-audit", status: "proposed" }),
    task({ id: "w", role: "api-audit", status: "in_progress" }),
  ]);
  assert.deepEqual(counts, {
    active: 4,
    needsYou: 0,
    working: 1,
    paused: 0,
    blocked: 0,
    proposed: 1,
    unknown: 2,
    done: 0,
    discarded: 0,
    total: 4,
    activeAreas: 1,
  });
  const board = groupBoard([
    task({ id: "u1", role: "api-audit", status: "awaiting_review" }),
    task({ id: "w", role: "api-audit", status: "in_progress" }),
  ]);
  assert.equal(columnSummary(board.columns[0]), "1 working · 1 awaiting_review");
  assert.equal(isActiveTask({ status: "awaiting_review" }), true);
  assert.equal(isActiveTask({ status: "done" }), false);
  // Never "Working" and never "Proposed".
  assert.equal(taskStateOf("awaiting_review").label, "awaiting_review");
});

test("reviewer is a Validation role", () => {
  assert.equal(areaOf("reviewer").label, "Validation");
});

// --- grouping -------------------------------------------------------------

test("groupBoard splits by role area, sorts states, and folds done apart from discarded", () => {
  const tasks = [
    task({ id: "p1", role: "api-audit", status: "proposed", title: "Proposed test", priority: 10 }),
    task({ id: "p2", role: "api-audit", status: "in_progress", title: "Working test", priority: 90 }),
    task({ id: "p3", role: "web-vulns", status: "blocked", title: "Blocked test" }),
    task({ id: "p4", role: "web-vulns", status: "done", title: "Done test", closed_at: "2026-12-31T11:00:00Z" }),
    task({ id: "p5", role: "api-audit", status: "discarded", title: "Discarded test", closed_at: "2026-12-31T09:00:00Z" }),
  ];
  const board = groupBoard(tasks);
  assert.deepEqual(
    board.columns.map((c) => [c.area.id, c.active.map((t) => t.title), c.done.map((t) => t.title), c.discarded.map((t) => t.title), c.total]),
    [["testing", ["Working test", "Blocked test", "Proposed test"], ["Done test"], ["Discarded test"], 5]],
  );
  assert.equal(board.activeCount, 3);
  assert.equal(board.doneCount, 1);
  assert.equal(board.discardedCount, 1);
  assert.deepEqual(board.activeAreas.map((a) => a.id), ["testing"]);
  assert.deepEqual(board.emptyAreas.map((a) => a.id), ["scope", "surface", "chains", "validation", "report", "other"]);
  assert.equal(board.empty, false);
  assert.equal(board.noActive, false);
  // Working before Blocked before Proposed inside the column.
  assert.deepEqual(board.columns[0].active.map((t) => t.id), ["p2", "p3", "p1"]);
});

test("needs-you comes before working inside a column", () => {
  const board = groupBoard([
    task({ id: "w", status: "in_progress", title: "Working" }),
    task({ id: "n", status: "awaiting_human", title: "Needs you" }),
  ]);
  assert.deepEqual(board.columns[0].active.map((t) => t.id), ["n", "w"]);
});

test("groupBoard with no tasks: empty, every area listed as empty, counts zero", () => {
  const board = groupBoard([]);
  assert.deepEqual(board.columns, []);
  assert.equal(board.empty, true);
  assert.equal(board.noActive, true);
  assert.equal(board.activeCount, 0);
  assert.equal(board.doneCount, 0);
  assert.equal(board.discardedCount, 0);
  assert.equal(board.emptyAreas.length, 7);
});

test("a run with only finished tasks has no active tasks and still groups them", () => {
  const board = groupBoard([
    task({ id: "d", role: "pentest-report", status: "done", title: "Write report" }),
  ]);
  assert.equal(board.noActive, true);
  assert.equal(board.activeCount, 0);
  assert.deepEqual(board.columns.map((c) => c.area.id), ["report"]);
  assert.equal(board.columns[0].done.length, 1);
});

test("unknown role goes to Other; Other is the last column", () => {
  const board = groupBoard([
    task({ id: "x", role: "my-custom-agent", status: "in_progress" }),
    task({ id: "s", role: "pwnproxy-scope", status: "done" }),
  ]);
  assert.deepEqual(board.columns.map((c) => c.area.id), ["scope", "other"]);
  assert.equal(board.columns[1].area.label, "Other");
});

test("columnSummary counts every state and discarded apart", () => {
  const board = groupBoard([
    task({ id: "1", role: "api-audit", status: "in_progress" }),
    task({ id: "2", role: "api-audit", status: "in_progress" }),
    task({ id: "3", role: "api-audit", status: "done" }),
    task({ id: "4", role: "api-audit", status: "discarded" }),
  ]);
  assert.equal(columnSummary(board.columns[0]), "2 working · 1 done · 1 discarded");
});

test("countTasks counts every state once and counts active areas", () => {
  const counts = countTasks([
    task({ id: "1", role: "api-audit", status: "in_progress" }),
    task({ id: "2", role: "api-audit", status: "in_progress" }),
    task({ id: "3", role: "web-vulns", status: "blocked" }),
    task({ id: "4", role: "chain-builder", status: "proposed" }),
    task({ id: "5", role: "pentest-report", status: "awaiting_human" }),
    task({ id: "6", role: "triage-finder", status: "done" }),
    task({ id: "7", role: "triage-finder", status: "discarded" }),
  ]);
  assert.deepEqual(counts, {
    active: 5,
    needsYou: 1,
    working: 2,
    paused: 0,
    blocked: 1,
    proposed: 1,
    unknown: 0,
    done: 1,
    discarded: 1,
    total: 7,
    activeAreas: 3,
  });
});

// --- agents ---------------------------------------------------------------

test("groupAgents lists only agents with tasks, never invents one, active first", () => {
  const agents = groupAgents([
    task({ id: "1", role: "web-vulns", status: "done" }),
    task({ id: "2", role: "api-audit", status: "in_progress", title: "Test BOLA" }),
    task({ id: "3", role: "api-audit", status: "awaiting_human", title: "Reset link" }),
  ]);
  assert.deepEqual(
    agents.agents.map((a) => [a.role, a.label, a.active.map((t) => t.title), a.done, a.discarded]),
    [
      ["api-audit", "Api audit", ["Reset link", "Test BOLA"], 0, 0],
      ["web-vulns", "Web vulns", [], 1, 0],
    ],
  );
  assert.equal(agents.empty, false);
  assert.equal(groupAgents([]).empty, true);
  assert.deepEqual(groupAgents([]).agents, []);
});

test("groupAgents order: needs you, working, blocked, proposed, unknown, then finished only; ties by BOARD_AREAS order", () => {
  const agents = groupAgents([
    task({ id: "1", role: "pentest-report", status: "done" }),
    task({ id: "2", role: "chain-builder", status: "blocked" }),
    task({ id: "3", role: "web-vulns", status: "proposed" }),
    task({ id: "4", role: "api-audit", status: "in_progress" }),
    task({ id: "5", role: "auth-tester", status: "awaiting_human" }),
    task({ id: "6", role: "triage-finder", status: "done" }),
    task({ id: "7", role: "my-agent", status: "in_progress" }),
    // Two roles with working only, same area (Testing), ordered by BOARD_AREAS? They tie in area,
    // so by label: Api audit before Web vulns.
    task({ id: "8", role: "web-vulns", status: "awaiting_human" }),
  ]);
  assert.deepEqual(
    agents.agents.map((a) => a.role),
    ["auth-tester", "web-vulns", "api-audit", "my-agent", "chain-builder", "pentest-report", "triage-finder"],
  );
  // Scope (pwnproxy-scope) before Surface (pwnproxy) before Testing (api-audit) with the same rank.
  const byArea = groupAgents([
    task({ id: "1", role: "api-audit", status: "in_progress" }),
    task({ id: "2", role: "pwnproxy", status: "in_progress" }),
    task({ id: "3", role: "pwnproxy-scope", status: "in_progress" }),
  ]);
  assert.deepEqual(byArea.agents.map((a) => a.role), ["pwnproxy-scope", "pwnproxy", "api-audit"]);
  // An unknown-status agent sits after proposed and before finished-only.
  const unknownLast = groupAgents([
    task({ id: "1", role: "pentest-report", status: "done" }),
    task({ id: "2", role: "api-audit", status: "proposed" }),
    task({ id: "3", role: "web-vulns", status: "awaiting_review" }),
  ]);
  assert.deepEqual(unknownLast.agents.map((a) => a.role), ["api-audit", "web-vulns", "pentest-report"]);
  assert.equal(unknownLast.agents[1].unknown, 1);
});

// --- headline (band) ------------------------------------------------------

test("headline names the area and the agents working on a single host", () => {
  const tasks = [
    task({ id: "1", role: "api-audit", status: "in_progress", title: "Test order endpoints for BOLA", host: "api.example-shop.test" }),
    task({ id: "2", role: "web-vulns", status: "in_progress", title: "Test search endpoint", host: "api.example-shop.test" }),
  ];
  assert.equal(workingTitle(tasks), "Testing - 2 agents working on api.example-shop.test");
  const banner = boardBanner({
    runStatus: "running",
    runSummary: null,
    tasks,
    approvesPending: 0,
    lastTurn: turn(),
    loading: false,
  });
  assert.deepEqual(banner, {
    kind: "running",
    title: "Testing - 2 agents working on api.example-shop.test",
    detail: "Api audit: Test order endpoints for BOLA · Web vulns: Test search endpoint",
    approvalNote: null,
  });
});

test("headline with several active areas joins their names and omits the host when it differs", () => {
  const tasks = [
    task({ id: "1", role: "api-audit", status: "in_progress", host: "a.example-shop.test" }),
    task({ id: "2", role: "web-vulns", status: "in_progress", host: "a.example-shop.test" }),
    task({ id: "3", role: "exploit-validator", status: "in_progress", host: "b.example-shop.test" }),
  ];
  assert.equal(workingTitle(tasks), "Testing and Validation - 3 agents working on 2 hosts");
  // Same area twice, two agents, one host.
  assert.equal(
    workingTitle([
      task({ id: "1", role: "api-audit", status: "in_progress", host: "a.example-shop.test" }),
      task({ id: "2", role: "web-vulns", status: "in_progress", host: "a.example-shop.test" }),
    ]),
    "Testing - 2 agents working on a.example-shop.test",
  );
  // One agent (one role), one task, no host.
  assert.equal(
    workingTitle([task({ id: "1", role: "api-audit", status: "in_progress" })]),
    "Testing - 1 agent working",
  );
  // Three areas: comma list plus and.
  assert.equal(
    workingTitle([
      task({ id: "1", role: "pwnproxy-scope", status: "in_progress" }),
      task({ id: "2", role: "api-audit", status: "in_progress" }),
      task({ id: "3", role: "exploit-validator", status: "in_progress" }),
    ]),
    "Scope, Testing and Validation - 3 agents working",
  );
  // Unknown role counts as Other work.
  assert.equal(
    workingTitle([task({ id: "1", role: "my-agent", status: "in_progress" })]),
    "Other work - 1 agent working",
  );
});

test("activeDetail lists at most three cards and adds +N more", () => {
  const tasks = [
    task({ id: "1", role: "api-audit", status: "in_progress", title: "Test BOLA" }),
    task({ id: "2", role: "api-audit", status: "in_progress", title: "Test IDOR" }),
    task({ id: "3", role: "web-vulns", status: "in_progress", title: "Check XSS" }),
    task({ id: "4", role: "web-vulns", status: "in_progress", title: "Check SSRF" }),
  ];
  assert.equal(activeDetail(tasks), "Api audit: Test BOLA · Api audit: Test IDOR · Web vulns: Check XSS · +1 more");
  assert.equal(activeDetail([]), "");
});

test("activeDetail lists only the tasks being worked on, never proposed/blocked/awaiting ones", () => {
  assert.equal(
    activeDetail([
      task({ id: "1", role: "web-vulns", status: "in_progress", title: "Check XSS" }),
      task({ id: "2", role: "auth-tester", status: "awaiting_human", title: "Probe reset link" }),
      task({ id: "3", role: "api-audit", status: "proposed", title: "Test BOLA" }),
      task({ id: "4", role: "api-audit", status: "blocked", title: "Test IDOR" }),
    ]),
    "Web vulns: Check XSS",
  );
});

test("only a task in progress makes the working headline: a single proposed task is not '1 agent working'", () => {
  assert.equal(workingTitle([task({ id: "p", role: "api-audit", status: "proposed" })]), "");
  assert.equal(
    workingTitle([
      task({ id: "p", role: "api-audit", status: "proposed" }),
      task({ id: "b", role: "web-vulns", status: "blocked" }),
      task({ id: "n", role: "auth-tester", status: "awaiting_human" }),
    ]),
    "",
  );
  // Only the in_progress task counts for areas, agents and hosts.
  assert.equal(
    workingTitle([
      task({ id: "w", role: "api-audit", status: "in_progress", host: "a.example-shop.test" }),
      task({ id: "n", role: "exploit-validator", status: "awaiting_human", host: "b.example-shop.test" }),
    ]),
    "Testing - 1 agent working on a.example-shop.test",
  );
});

test("awaiting_human without a pending approval: 'Waiting for you - 1 task needs your answer'", () => {
  const tasks = [
    task({ id: "n", role: "auth-tester", status: "awaiting_human", title: "Probe reset link" }),
  ];
  assert.deepEqual(
    boardBanner({ runStatus: "running", runSummary: null, tasks, approvesPending: 0, lastTurn: turn({ state: "done" }), loading: false }),
    {
      kind: "needs_you",
      title: "Waiting for you - 1 task needs your answer",
      detail: "No task is in progress until you answer.",
      approvalNote: null,
    },
  );
  const two = boardBanner({
    runStatus: "running",
    runSummary: null,
    tasks: [
      task({ id: "n1", role: "auth-tester", status: "awaiting_human" }),
      task({ id: "n2", role: "api-audit", status: "awaiting_human" }),
    ],
    approvesPending: 0,
    lastTurn: null,
    loading: false,
  });
  assert.equal(two.title, "Waiting for you - 2 tasks need your answer");
  assert.equal(two.kind, "needs_you");
});

test("awaiting_human while other tasks keep working: the needs-you title wins and the detail says how many keep working", () => {
  const banner = boardBanner({
    runStatus: "running",
    runSummary: null,
    tasks: [
      task({ id: "n", role: "auth-tester", status: "awaiting_human" }),
      task({ id: "w1", role: "api-audit", status: "in_progress" }),
      task({ id: "w2", role: "web-vulns", status: "in_progress" }),
    ],
    approvesPending: 0,
    lastTurn: turn({ state: "done" }),
    loading: false,
  });
  assert.deepEqual(banner, {
    kind: "needs_you",
    title: "Waiting for you - 1 task needs your answer",
    detail: "2 tasks keep working while you decide.",
    approvalNote: null,
  });
  assert.equal(needsYouDetail([task({ id: "n", status: "awaiting_human" }), task({ id: "w", status: "in_progress" })]), "1 task keeps working while you decide.");
});

test("only proposed/blocked: the orchestrator's turn is named when running or queued, else 'No one is working - ...'", () => {
  const tasks = [
    task({ id: "p1", role: "api-audit", status: "proposed" }),
    task({ id: "p2", role: "api-audit", status: "proposed" }),
    task({ id: "b", role: "web-vulns", status: "blocked" }),
  ];
  assert.deepEqual(
    boardBanner({ runStatus: "running", runSummary: null, tasks, approvesPending: 0, lastTurn: turn({ state: "running" }), loading: false }),
    {
      kind: "idle",
      title: "Orchestrator is thinking",
      detail: "No one is working - 2 proposed, 1 blocked",
      approvalNote: null,
    },
  );
  assert.equal(
    boardBanner({ runStatus: "running", runSummary: null, tasks, approvesPending: 0, lastTurn: turn({ state: "queued" }), loading: false }).title,
    "A turn is queued",
  );
  assert.deepEqual(
    boardBanner({ runStatus: "running", runSummary: null, tasks, approvesPending: 0, lastTurn: turn({ state: "done" }), loading: false }),
    {
      kind: "idle",
      title: "No one is working - 2 proposed, 1 blocked",
      detail: "No task is in progress; the orchestrator resumes on the next turn or message.",
      approvalNote: null,
    },
  );
  assert.equal(
    boardBanner({ runStatus: "running", runSummary: null, tasks: [task({ id: "b", status: "blocked" })], approvesPending: 0, lastTurn: null, loading: false }).title,
    "No one is working - 1 blocked",
  );
  assert.equal(
    boardBanner({ runStatus: "running", runSummary: null, tasks: [task({ id: "u", status: "awaiting_review" })], approvesPending: 0, lastTurn: null, loading: false }).title,
    "No one is working - 1 with no known state",
  );
});

test("approval plus working tasks: the band says the tasks keep working", () => {
  const tasks = [
    task({ id: "1", role: "auth-tester", status: "awaiting_human", title: "Probe the reset link" }),
    task({ id: "2", role: "api-audit", status: "in_progress", title: "Test order endpoints" }),
    task({ id: "3", role: "web-vulns", status: "in_progress", title: "Test search endpoint" }),
  ];
  const banner = boardBanner({
    runStatus: "awaiting_approval",
    runSummary: null,
    tasks,
    approvesPending: 1,
    lastTurn: turn(),
    loading: false,
  });
  assert.equal(banner.kind, "approval");
  assert.equal(banner.title, "Waiting for you - approve 1 request to continue");
  assert.equal(banner.approvalNote, "1 waiting for you");
  assert.equal(banner.detail, "The 2 tasks in progress keep working and still reach the orchestrator.");
  assert.doesNotMatch(banner.detail, /stopped|all work/i);
  assert.equal(approvalTitle(2), "Waiting for you - approve 2 requests to continue");
  assert.equal(approvalTitle(1), "Waiting for you - approve 1 request to continue");
  assert.equal(
    approvalDetail([task({ id: "1", status: "awaiting_human" }), task({ id: "2", status: "in_progress" })]),
    "The task in progress keeps working and still reaches the orchestrator.",
  );
  assert.equal(
    approvalDetail([task({ id: "1", status: "awaiting_human" })]),
    "No task is in progress while the request waits for your decision.",
  );
  assert.equal(
    approvalDetail([]),
    "No task is open while the request waits for your decision.",
  );
});

test("a pending approval on a terminal run: the terminal state wins, never 'Waiting for you to continue'", () => {
  const tasks = [task({ id: "1", status: "in_progress", title: "Test" })];
  const banner = boardBanner({
    runStatus: "completed",
    runSummary: "checkout chain",
    tasks,
    approvesPending: 1,
    lastTurn: turn(),
    loading: false,
  });
  assert.deepEqual(banner, {
    kind: "done",
    title: "Run completed",
    detail: "checkout chain",
    approvalNote: null,
  });
  assert.equal(
    boardBanner({ runStatus: "failed", runSummary: null, tasks, approvesPending: 2, lastTurn: turn({ state: "failed", error: "boom" }), loading: false }).title,
    "Run failed",
  );
  assert.equal(
    boardBanner({ runStatus: "abandoned", runSummary: null, tasks, approvesPending: 1, lastTurn: null, loading: false }).title,
    "Run abandoned",
  );
});

test("approval takes precedence over the terminal status is not possible; running without approval shows the headline", () => {
  const banner = boardBanner({
    runStatus: "running",
    runSummary: null,
    tasks: [task({ id: "1", role: "api-audit", status: "in_progress", title: "Test" })],
    approvesPending: 0,
    lastTurn: turn(),
    loading: false,
  });
  assert.equal(banner.kind, "running");
  assert.equal(banner.approvalNote, null);
});

test("terminal runs: completed, failed with its reason, stopped and abandoned", () => {
  const tasks = [
    task({ id: "1", role: "pentest-report", status: "done", title: "Write report" }),
    task({ id: "2", role: "api-audit", status: "blocked", title: "Enumerate surface", summary: "No flows captured for the host." }),
  ];
  assert.deepEqual(
    boardBanner({ runStatus: "completed", runSummary: "checkout chain", tasks, approvesPending: 0, lastTurn: turn(), loading: false }),
    { kind: "done", title: "Run completed", detail: "checkout chain", approvalNote: null },
  );
  assert.deepEqual(
    boardBanner({
      runStatus: "failed",
      runSummary: null,
      tasks,
      approvesPending: 0,
      lastTurn: turn({ state: "failed", error: "Provider error: the model endpoint returned 503 after 3 retries." }),
      loading: false,
    }),
    {
      kind: "failed",
      title: "Run failed",
      detail: "Provider error: the model endpoint returned 503 after 3 retries.",
      approvalNote: null,
    },
  );
  assert.equal(
    boardBanner({ runStatus: "stopped_on_proof", runSummary: null, tasks, approvesPending: 0, lastTurn: turn(), loading: false }).title,
    "Run stopped on proof",
  );
  assert.equal(
    boardBanner({ runStatus: "abandoned", runSummary: null, tasks, approvesPending: 0, lastTurn: turn(), loading: false }).title,
    "Run abandoned",
  );
  // Failed with nothing recorded: the blocked task's reason, never silence.
  assert.equal(
    boardBanner({ runStatus: "failed", runSummary: null, tasks: [tasks[1]], approvesPending: 0, lastTurn: null, loading: false }).detail,
    "Task blocked: No flows captured for the host.",
  );
  assert.equal(
    boardBanner({ runStatus: "completed", runSummary: null, tasks: [], approvesPending: 0, lastTurn: null, loading: false }).detail,
    "No reason recorded",
  );
});

test("no active tasks: the orchestrator's turn speaks (running, queued, failed, waiting)", () => {
  const tasks = [task({ id: "1", role: "api-audit", status: "done" })];
  assert.deepEqual(
    boardBanner({ runStatus: "running", runSummary: null, tasks, approvesPending: 0, lastTurn: turn({ state: "running" }), loading: false }),
    { kind: "idle", title: "Orchestrator is thinking", detail: "No task is in progress; the orchestrator is running a turn.", approvalNote: null },
  );
  assert.equal(
    boardBanner({ runStatus: "running", runSummary: null, tasks, approvesPending: 0, lastTurn: turn({ state: "queued" }), loading: false }).title,
    "A turn is queued",
  );
  assert.deepEqual(
    boardBanner({ runStatus: "running", runSummary: null, tasks, approvesPending: 0, lastTurn: turn({ state: "failed", error: "boom" }), loading: false }),
    { kind: "failed", title: "The last turn failed", detail: "boom", approvalNote: null },
  );
  assert.deepEqual(
    boardBanner({ runStatus: "running", runSummary: null, tasks, approvesPending: 0, lastTurn: turn({ state: "done" }), loading: false }),
    { kind: "idle", title: "Waiting for results", detail: "No task is in progress; the orchestrator resumes on the next turn or message.", approvalNote: null },
  );
  assert.equal(
    boardBanner({ runStatus: "running", runSummary: null, tasks: [], approvesPending: 0, lastTurn: null, loading: false }).title,
    "Waiting for results",
  );
});

test("loading and no run are their own banner states", () => {
  assert.deepEqual(
    boardBanner({ runStatus: null, runSummary: null, tasks: [], approvesPending: 0, lastTurn: null, loading: true }),
    { kind: "idle", title: "Loading run…", detail: "", approvalNote: null },
  );
  assert.equal(
    boardBanner({ runStatus: null, runSummary: null, tasks: [], approvesPending: 0, lastTurn: null, loading: false, noRun: true }).title,
    "No agent run is open in this session",
  );
  assert.equal(
    boardBanner({ runStatus: "running", runSummary: null, tasks: [], approvesPending: 0, lastTurn: turn(), loading: false }).approvalNote,
    null,
  );
});

// --- metrics: time, cost, requests ("No data", never 0) ------------------

test("elapsed time: live count, fixed at end, No data without start", () => {
  assert.equal(elapsedSeconds("2026-12-31T10:00:00Z", null, Date.parse("2026-12-31T10:12:40Z")), 760);
  assert.equal(elapsedSeconds("2026-12-31T10:00:00Z", "2026-12-31T10:00:45Z", Date.parse("2026-12-31T11:00:00Z")), 45);
  assert.equal(elapsedSeconds(null, null, Date.parse("2026-12-31T10:00:00Z")), null);
  assert.equal(elapsedSeconds("", null, 0), null);
  assert.equal(elapsedSeconds("not-a-date", null, 0), null);
  // Live value never goes negative if the clock is behind.
  assert.equal(elapsedSeconds("2026-12-31T10:00:00Z", null, Date.parse("2026-12-31T09:00:00Z")), 0);
});

test("formatDuration: seconds, minutes, hours, days, and No data", () => {
  assert.equal(formatDuration(0), "0s");
  assert.equal(formatDuration(45), "45s");
  assert.equal(formatDuration(760), "12m 40s");
  assert.equal(formatDuration(6 * 60 + 5), "6m 05s");
  assert.equal(formatDuration(4 * 3600 + 5 * 60), "4h 05m");
  assert.equal(formatDuration(3 * 86400 + 2 * 3600), "3d 2h");
  assert.equal(formatDuration(null), "No data");
  assert.equal(formatDuration(-5), "No data");
  assert.equal(formatDuration(Number.NaN), "No data");
});

test("cost: No data without turns, sum when priced, partial note when calls have no price", () => {
  assert.equal(costLabel([]), "No data");
  assert.equal(costLabel([turn({ cost: 0.1 }), turn({ id: 2, cost: 0.32 })]), "$0.42");
  assert.equal(costLabel([turn({ cost: 0.41, cost_unknown_calls: 3 })]), "~$0.41 (3 calls with no price)");
  assert.equal(costLabel([turn({ cost: null })]), "~$0.00 (1 call with no price)");
  assert.equal(
    costLabel([turn({ cost: 0.41, cost_unknown_calls: 2 }), turn({ id: 2, cost: null })]),
    "~$0.41 (3 calls with no price)",
  );
});

test("runCostSummary counts every unpriced call once: a null-cost turn with unknown calls is 1 + its unknown, never twice", () => {
  assert.deepEqual(runCostSummary([]), { total: 0, unpricedCalls: 0, incomplete: false });
  assert.deepEqual(runCostSummary([turn({ cost: 0.1 }), turn({ id: 2, cost: 0.2 })]), {
    total: 0.30000000000000004,
    unpricedCalls: 0,
    incomplete: false,
  });
  // A null cost turn with cost_unknown_calls 3: 1 (itself) + 3 = 4, not 3 and not 5.
  assert.deepEqual(runCostSummary([turn({ cost: null, cost_unknown_calls: 3 })]), {
    total: 0,
    unpricedCalls: 4,
    incomplete: true,
  });
  assert.deepEqual(
    runCostSummary([
      turn({ cost: 0.41, cost_unknown_calls: 2 }),
      turn({ id: 2, cost: null, cost_unknown_calls: 1 }),
    ]),
    { total: 0.41, unpricedCalls: 4, incomplete: true },
  );
  assert.equal(costLabel([turn({ cost: null, cost_unknown_calls: 3 })]), "~$0.00 (4 calls with no price)");
});

test("band cost and orchestrator cost agree: both read runCostSummary", () => {
  const turns = [
    turn({ cost: 0.41, cost_unknown_calls: 2 }),
    turn({ id: 2, cost: null, cost_unknown_calls: 1 }),
  ];
  assert.equal(costLabel(turns), "~$0.41 (4 calls with no price)");
  const state = orchestratorState(turns, "running", 0, false);
  assert.equal(state.cost, "~$0.41");
  assert.equal(state.unpricedCalls, 4);
  // Fully priced: no tilde in either.
  const priced = [turn({ cost: 0.25 }), turn({ id: 2, cost: 0.25 })];
  assert.equal(costLabel(priced), "$0.50");
  assert.equal(orchestratorState(priced, "running", 0, false).cost, "$0.50");
  assert.equal(orchestratorState(priced, "running", 0, false).unpricedCalls, 0);
});

test("requests: the run total only, and No data (the per-host limit is never divided against it)", () => {
  assert.equal(requestsBandLabel(214), "214");
  assert.equal(requestsBandLabel(0), "0");
  assert.equal(requestsBandLabel(null), "No data");
  assert.equal(requestsBandLabel(undefined), "No data");
});

// --- orchestrator strip ---------------------------------------------------

test("orchestrator state: last turn, count, approval and terminal wording", () => {
  const turns = [turn(), turn({ id: 2, state: "running" })];
  assert.deepEqual(orchestratorState(turns, "running", 0, false), {
    label: "Running a turn",
    turns: 2,
    lastTurnId: 2,
    error: null,
    cost: "$0.50",
    unpricedCalls: 0,
  });
  assert.equal(orchestratorState([], "running", 0, false).label, "No turns yet");
  assert.equal(orchestratorState([], "running", 0, false).cost, null);
  assert.equal(orchestratorState([], "running", 0, false).turns, 0);
  assert.equal(orchestratorState(turns, "awaiting_approval", 1, false).label, "Waiting for your approval");
  assert.equal(orchestratorState(turns, "awaiting_approval", 2, false).label, "Waiting for your approvals");
  assert.equal(orchestratorState([turn({ state: "done" })], "completed", 0, true).label, "Run closed");
  assert.equal(orchestratorState([turn({ state: "failed", error: "x" })], "failed", 0, true).label, "Run failed");
  assert.equal(orchestratorState([turn({ state: "failed", error: "x" })], "failed", 0, true).error, "x");
  assert.equal(orchestratorState([turn({ state: "done" })], "running", 0, false).label, "Waiting for results");
  assert.equal(orchestratorState([turn({ state: "cancelled" })], "running", 0, false).label, "Last turn cancelled");
  assert.equal(
    orchestratorState([turn({ cost: 0.1, cost_unknown_calls: 2 })], "running", 0, false).unpricedCalls,
    2,
  );
});

// --- findings and filters -------------------------------------------------

test("findings count candidates per state and report the total", () => {
  assert.deepEqual(
    countFindings([
      { status: "proposed" },
      { status: "testing" },
      { status: "testing" },
      { status: "confirmed" },
      { status: "rejected" },
      { status: "rejected" },
      { status: "weird" },
    ]),
    { proposed: 1, testing: 2, confirmed: 1, rejected: 2, total: 7 },
  );
  assert.deepEqual(countFindings([]), { proposed: 0, testing: 0, confirmed: 0, rejected: 0, total: 0 });
});

test("drawer filters: Needs you is only awaiting_human, Open is every open task, Done puts discarded after done", () => {
  const tasks = [
    task({ id: "w", status: "in_progress" }),
    task({ id: "n", status: "awaiting_human" }),
    task({ id: "b", status: "blocked" }),
    task({ id: "p", status: "proposed" }),
    task({ id: "u", status: "awaiting_review" }),
    task({ id: "d", status: "done", closed_at: "2026-12-31T11:00:00Z" }),
    task({ id: "x", status: "discarded", closed_at: "2026-12-31T11:30:00Z" }),
  ];
  assert.deepEqual(filterTasks(tasks, "open").map((t) => t.id), ["n", "w", "b", "p", "u"]);
  assert.deepEqual(filterTasks(tasks, "needs_you").map((t) => t.id), ["n"]);
  // Discarded after done, so it reads apart and its row says Discarded.
  assert.deepEqual(filterTasks(tasks, "done").map((t) => t.id), ["d", "x"]);
  assert.deepEqual(filterTasks(tasks, "all").map((t) => t.id), ["n", "w", "b", "p", "u", "d", "x"]);
  const counts = countTasks(tasks);
  assert.equal(filterCount(tasks, "open"), counts.active);
  assert.equal(filterCount(tasks, "needs_you"), counts.needsYou);
  assert.equal(filterCount(tasks, "all"), counts.total);
  assert.equal(filterCount(tasks, "done"), counts.done + counts.discarded);
  assert.equal(filterCount(tasks, "open"), 5);
  assert.equal(filterCount(tasks, "needs_you"), 1);
  assert.equal(filterCount(tasks, "done"), 2);
  assert.equal(filterCount(tasks, "all"), 7);
});
