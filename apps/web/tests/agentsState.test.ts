/**
 * Tests for the pure Agents page rules (`agents/agentsState.ts`):
 * every server vocabulary is shown in words with a fallback, the default
 * view follows the run origin, run preference is running ->
 * awaiting_approval -> newest, the URL state round-trips, permissions
 * follow origin and state, and the budget text is requests, never money.
 *
 * Run with `npm test` (node --test, type stripping; no extra
 * dependencies). Expected values come from the contract, never from
 * the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  activeBlockingRun,
  authorKindLabel,
  brakeLabel,
  budgetPercent,
  buildAgentsQuery,
  candidateStatusLabel,
  chatAuthorLabel,
  chatScrollAction,
  createdByLabel,
  decideCursorStep,
  effectiveRunStatus,
  newRunBlockNotice,
  newRunFailureMessage,
  nextAgentsQuery,
  runNotFoundNotice,
  approvalStatusLabel,
  defaultRunId,
  defaultViewForRun,
  endpointSummary,
  emptyRunsAction,
  errorMessage,
  eventsLabel,
  eventTypeLabel,
  formatHostBudget,
  formatStopResult,
  humanizeToken,
  chatComposerState,
  isActiveRunConflict,
  isOverBudget,
  isSystemEventType,
  isTerminalRunStatus,
  normalizeRunOrigin,
  parseAgentsQuery,
  pauseReasonLabel,
  participantCapLabel,
  requestsLabel,
  resolveRunId,
  roleLabel,
  runOptionLabel,
  runOriginLabel,
  runStatusLabel,
  runTitle,
  taskStatusLabel,
  triggerLabel,
  turnStateLabel,
  workspaceCapabilities,
  workspaceNotice,
} from "../src/components/agents/agentsState.ts";

/* ---------- label vocabularies in words ---------- */

test("humanizeToken: snake_case and kebab-case become capitalised words", () => {
  assert.equal(humanizeToken("foo_bar"), "Foo bar");
  assert.equal(humanizeToken("stopped_on_proof"), "Stopped on proof");
  assert.equal(humanizeToken("api-audit"), "Api audit");
  assert.equal(humanizeToken("  running  "), "Running");
  assert.equal(humanizeToken(""), "Unknown");
  assert.equal(humanizeToken(null), "Unknown");
  assert.equal(humanizeToken("   "), "Unknown");
});

test("runStatusLabel: every contract status in words, unknown falls back, missing says so", () => {
  assert.equal(runStatusLabel("running"), "Running");
  assert.equal(runStatusLabel("awaiting_approval"), "Waiting for approval");
  assert.equal(runStatusLabel("paused"), "Paused");
  assert.equal(runStatusLabel("completed"), "Completed");
  assert.equal(runStatusLabel("failed"), "Failed");
  assert.equal(runStatusLabel("stopped_on_proof"), "Stopped on proof");
  assert.equal(runStatusLabel("abandoned"), "Abandoned");
  // A status from a newer server is still readable, never raw snake_case.
  assert.equal(runStatusLabel("pending_cleanup"), "Pending cleanup");
  assert.equal(runStatusLabel(""), "Unknown status");
  assert.equal(runStatusLabel(null), "Unknown status");
});

test("a paused run is not terminal and does not hold the active slot: another run can be kicked", () => {
  // The server's active statuses are `running` and `awaiting_approval` only:
  // a paused run is alive (it resumes from its checkpoint), not closed.
  assert.equal(isTerminalRunStatus("paused"), false);
  assert.deepEqual(
    activeBlockingRun([
      { id: "paused-1", status: "paused", origin: "pwnagent" },
      { id: "done", status: "completed", origin: "pwnagent" },
    ]),
    null,
  );
  // A paused run stays in the list, but a live run still wins the default.
  assert.equal(
    defaultRunId([
      { id: "paused-1", status: "paused" },
      { id: "live", status: "running" },
    ]),
    "live",
  );
  // Nothing active: a paused run (alive, waiting to resume) still beats a
  // closed row; only when nothing is alive does the newest row win.
  assert.equal(defaultRunId([{ id: "done", status: "completed" }, { id: "paused-1", status: "paused" }]), "paused-1");
  assert.equal(defaultRunId([{ id: "done", status: "completed" }, { id: "failed", status: "failed" }]), "done");
  // The effective status keeps a paused status when the list says paused.
  assert.equal(effectiveRunStatus("paused", "paused"), "paused");
  // Its pause reason reads in the server's words: a known code, else the
  // server's own text, else its code in words (never a derived sentence).
  assert.equal(pauseReasonLabel("requested"), "Paused by a person");
  assert.equal(pauseReasonLabel("cost_cap", "Paused by the cost limit"), "Paused by the cost limit");
  assert.equal(pauseReasonLabel(null, "Paused by the supervisor"), "Paused by the supervisor");
  assert.equal(pauseReasonLabel("cost_cap"), "Cost cap");
  assert.equal(pauseReasonLabel(null), "Paused");
});

test("event types, roles, triggers, turn states and task statuses are in words", () => {
  assert.equal(eventTypeLabel("progress"), "Progress");
  assert.equal(eventTypeLabel("awaiting_approval"), "Awaiting approval");
  assert.equal(eventTypeLabel("approval_decided"), "Approval decided");
  assert.equal(eventTypeLabel("run_closed"), "Run closed");
  assert.equal(eventTypeLabel("new_event"), "New event");
  assert.equal(eventTypeLabel(""), "Unknown event");

  assert.equal(roleLabel("chain_builder"), "Chain builder");
  assert.equal(roleLabel("system"), "System");
  assert.equal(roleLabel("orchestrator"), "Orchestrator");
  assert.equal(roleLabel("auditor_x"), "Auditor x");
  assert.equal(roleLabel(undefined), "Unknown role");

  assert.equal(triggerLabel("kickoff"), "Kickoff");
  assert.equal(triggerLabel("human_message"), "Human message");
  assert.equal(triggerLabel("approval_decided"), "Approval decided");
  assert.equal(triggerLabel("task_result"), "Task result");
  assert.equal(triggerLabel("manual"), "Manual");
  assert.equal(triggerLabel("timeout"), "Timeout");
  assert.equal(triggerLabel(""), "Unknown trigger");

  assert.equal(turnStateLabel("queued"), "Queued");
  assert.equal(turnStateLabel("running"), "Running");
  assert.equal(turnStateLabel("done"), "Done");
  assert.equal(turnStateLabel("failed"), "Failed");
  assert.equal(turnStateLabel("cancelled"), "Cancelled");
  assert.equal(turnStateLabel("paused_x"), "Paused x");
  assert.equal(turnStateLabel(null), "Unknown state");

  assert.equal(taskStatusLabel("proposed"), "Proposed");
  assert.equal(taskStatusLabel("in_progress"), "In progress");
  assert.equal(taskStatusLabel("awaiting_human"), "Needs you");
  assert.equal(taskStatusLabel("blocked"), "Blocked");
  assert.equal(taskStatusLabel("done"), "Done");
  assert.equal(taskStatusLabel("discarded"), "Discarded");
  assert.equal(taskStatusLabel("weird_state"), "Weird state");
  assert.equal(taskStatusLabel(""), "Unknown status");
});

test("candidate, approval, participant, author and brake labels", () => {
  assert.equal(candidateStatusLabel("proposed"), "Proposed");
  assert.equal(candidateStatusLabel("testing"), "Testing");
  assert.equal(candidateStatusLabel("confirmed"), "Confirmed");
  assert.equal(candidateStatusLabel("rejected"), "Rejected");
  assert.equal(candidateStatusLabel("archived_now"), "Archived now");
  assert.equal(candidateStatusLabel(""), "Unknown status");

  assert.equal(approvalStatusLabel("pending"), "Pending");
  assert.equal(approvalStatusLabel("approved"), "Approved");
  assert.equal(approvalStatusLabel("rejected"), "Rejected");
  assert.equal(approvalStatusLabel("cancelled"), "Cancelled");
  assert.equal(approvalStatusLabel(""), "Unknown status");

  assert.equal(participantCapLabel("owner"), "Owner");
  assert.equal(participantCapLabel("tester"), "Tester");
  assert.equal(participantCapLabel("observer"), "Observer");
  assert.equal(participantCapLabel(""), "Unknown capability");

  assert.equal(authorKindLabel("human"), "Human");
  assert.equal(authorKindLabel("agent"), "Agent");
  assert.equal(authorKindLabel("system"), "System");
  assert.equal(authorKindLabel("bot"), "Bot");
  assert.equal(authorKindLabel(""), "Unknown author");

  assert.equal(brakeLabel("cost"), "Cost limit");
  assert.equal(brakeLabel("turns"), "Turn limit");
  assert.equal(brakeLabel("manual"), "Manual");
  assert.equal(brakeLabel(""), "Brake engaged");
});

/* ---------- origin, default view and run selection ---------- */

test("origin normalizes and labels: PwnAgent, External, unknown never invented", () => {
  assert.equal(normalizeRunOrigin("pwnagent"), "pwnagent");
  assert.equal(normalizeRunOrigin("external"), "external");
  assert.equal(normalizeRunOrigin(" EXTERNAL "), "external");
  assert.equal(normalizeRunOrigin(""), "unknown");
  assert.equal(normalizeRunOrigin(null), "unknown");
  assert.equal(normalizeRunOrigin("imported"), "unknown");
  assert.equal(runOriginLabel("pwnagent"), "PwnAgent");
  assert.equal(runOriginLabel("external"), "External");
  assert.equal(runOriginLabel(undefined), "Unknown origin");
  assert.equal(runOriginLabel("other"), "Unknown origin");
});

test("default view follows the run origin: pwnagent -> workspace, else activity", () => {
  assert.equal(defaultViewForRun("pwnagent"), "workspace");
  assert.equal(defaultViewForRun("external"), "activity");
  assert.equal(defaultViewForRun(null), "activity");
  assert.equal(defaultViewForRun("mystery"), "activity");
});

test("run preference: running -> awaiting_approval -> newest", () => {
  const runs = [
    { id: "newest-completed", status: "completed" },
    { id: "awaiting", status: "awaiting_approval" },
    { id: "running", status: "running" },
    { id: "old", status: "abandoned" },
  ];
  assert.equal(defaultRunId(runs), "running");
  assert.equal(defaultRunId(runs.filter((r) => r.status !== "running")), "awaiting");
  assert.equal(defaultRunId(runs.slice(0, 1)), "newest-completed");
  assert.equal(defaultRunId([]), null);
});

test("resolveRunId keeps a wanted run that exists and falls back otherwise", () => {
  const runs = [
    { id: "run-2", status: "completed" },
    { id: "run-1", status: "running" },
  ];
  assert.equal(resolveRunId(runs, "run-2"), "run-2");
  assert.equal(resolveRunId(runs, "missing"), "run-1");
  assert.equal(resolveRunId(runs, null), "run-1");
  assert.equal(resolveRunId([], "run-2"), null);
});

/* ---------- URL state ---------- */

test("parseAgentsQuery reads view and run, ignores anything else", () => {
  assert.deepEqual(parseAgentsQuery("?view=workspace&run=run-1"), {
    view: "workspace",
    run: "run-1",
    layout: null,
  });
  assert.deepEqual(parseAgentsQuery("?run=run-9&view=activity"), {
    view: "activity",
    run: "run-9",
    layout: null,
  });
  assert.deepEqual(parseAgentsQuery("view=activity"), {
    view: "activity",
    run: null,
    layout: null,
  });
  assert.deepEqual(parseAgentsQuery("?view=bogus&run="), { view: null, run: null, layout: null });
  assert.deepEqual(parseAgentsQuery("?run=%20run-3%20"), {
    view: null,
    run: "run-3",
    layout: null,
  });
  assert.deepEqual(parseAgentsQuery(""), { view: null, run: null, layout: null });
});

test("parseAgentsQuery reads layout: board or graph, anything else is the default", () => {
  assert.deepEqual(parseAgentsQuery("?view=workspace&run=run-1&layout=graph"), {
    view: "workspace",
    run: "run-1",
    layout: "graph",
  });
  assert.deepEqual(parseAgentsQuery("?layout=board&run=run-1"), {
    view: null,
    run: "run-1",
    layout: "board",
  });
  assert.deepEqual(parseAgentsQuery("?layout=graph"), { view: null, run: null, layout: "graph" });
  // Unknown or malformed layout never breaks the page: it is the default (board).
  for (const bad of ["?layout=tree", "?layout=GRAPH", "?layout=", "?layout=gra ph"]) {
    assert.deepEqual(parseAgentsQuery(bad), { view: null, run: null, layout: null }, bad);
  }
});

test("buildAgentsQuery omits empty parts and round-trips", () => {
  assert.equal(buildAgentsQuery({ view: "workspace", run: "run-1" }), "?view=workspace&run=run-1");
  assert.equal(buildAgentsQuery({ view: "activity", run: null }), "?view=activity");
  assert.equal(buildAgentsQuery({ view: null, run: "run-1" }), "?run=run-1");
  assert.equal(buildAgentsQuery({}), "");
  assert.equal(buildAgentsQuery({ view: "workspace", run: "run-1", layout: "graph" }), "?view=workspace&layout=graph&run=run-1");
  assert.equal(buildAgentsQuery({ layout: "board", run: "run-1" }), "?layout=board&run=run-1");
  assert.deepEqual(parseAgentsQuery(buildAgentsQuery({ view: "activity", run: "run-7" })), {
    view: "activity",
    run: "run-7",
    layout: null,
  });
  assert.deepEqual(
    parseAgentsQuery(buildAgentsQuery({ view: "workspace", run: "run-7", layout: "graph" })),
    { view: "workspace", run: "run-7", layout: "graph" },
  );
});

test("nextAgentsQuery: choosing another run drops the pinned view so the origin decides", () => {
  // Pinned on Workspace, then picking an external run: the view resets.
  assert.deepEqual(nextAgentsQuery({ view: "workspace", run: "run-a", layout: null }, { run: "run-b" }), {
    view: null,
    run: "run-b",
    layout: null,
  });
  // Same run again keeps the view I chose.
  assert.deepEqual(
    nextAgentsQuery({ view: "activity", run: "run-a", layout: null }, { run: "run-a" }),
    { view: "activity", run: "run-a", layout: null },
  );
  // Switching the tab only keeps the run.
  assert.deepEqual(
    nextAgentsQuery({ view: "activity", run: "run-a", layout: null }, { view: "workspace" }),
    { view: "workspace", run: "run-a", layout: null },
  );
  // An explicit view in the same patch always wins.
  assert.deepEqual(
    nextAgentsQuery({ view: "workspace", run: "run-a", layout: null }, { run: "run-b", view: "activity" }),
    { view: "activity", run: "run-b", layout: null },
  );
  assert.deepEqual(nextAgentsQuery({ view: null, run: null, layout: null }, { run: "run-a" }), {
    view: null,
    run: "run-a",
    layout: null,
  });
});

test("nextAgentsQuery: the layout is the Workspace's own choice and survives run and view changes", () => {
  // Board -> Graph sets the layout and keeps everything else.
  assert.deepEqual(
    nextAgentsQuery({ view: "workspace", run: "run-a", layout: "board" }, { layout: "graph" }),
    { view: "workspace", run: "run-a", layout: "graph" },
  );
  // Picking another run resets the view but not the layout.
  assert.deepEqual(
    nextAgentsQuery({ view: "workspace", run: "run-a", layout: "graph" }, { run: "run-b" }),
    { view: null, run: "run-b", layout: "graph" },
  );
  // Switching to Activity and back keeps the layout.
  assert.deepEqual(
    nextAgentsQuery({ view: "activity", run: "run-a", layout: "graph" }, { view: "workspace" }),
    { view: "workspace", run: "run-a", layout: "graph" },
  );
  // A patch with no layout keeps the current one; an explicit null clears it.
  assert.deepEqual(
    nextAgentsQuery({ view: "workspace", run: "run-a", layout: "graph" }, { view: "activity" }),
    { view: "activity", run: "run-a", layout: "graph" },
  );
  assert.deepEqual(
    nextAgentsQuery({ view: "workspace", run: "run-a", layout: "graph" }, { layout: null }),
    { view: "workspace", run: "run-a", layout: null },
  );
});

test("decideCursorStep: only a consecutive id moves the cursor; a hole keeps it and asks for catch-up", () => {
  assert.deepEqual(decideCursorStep(0, 1), { advanceTo: 1, catchUp: false, duplicate: false });
  assert.deepEqual(decideCursorStep(14, 15), { advanceTo: 15, catchUp: false, duplicate: false });
  assert.deepEqual(decideCursorStep(17, 18), { advanceTo: 18, catchUp: false, duplicate: false });
  // Cursor 17, live 20: never jump to 20 — 18 and 19 would be lost.
  assert.deepEqual(decideCursorStep(17, 20), { advanceTo: null, catchUp: true, duplicate: false });
  assert.deepEqual(decideCursorStep(0, 5), { advanceTo: null, catchUp: true, duplicate: false });
  // Already seen (same id or older) is a no-op.
  assert.deepEqual(decideCursorStep(17, 17), { advanceTo: null, catchUp: false, duplicate: true });
  assert.deepEqual(decideCursorStep(17, 3), { advanceTo: null, catchUp: false, duplicate: true });
});

/* ---------- permissions by origin and state ---------- */

test("workspace capabilities: a live pwnagent run gets every control", () => {
  assert.deepEqual(workspaceCapabilities("pwnagent", "running"), {
    terminal: false,
    notice: null,
    canCompose: true,
    canEditBoard: true,
    canAddTask: true,
    canAddParticipant: true,
    canRunTurn: true,
    canStop: true,
    canEndRun: true,
    canDecideApprovals: true,
    showBoard: true,
    showConversation: true,
  });
});

test("workspace capabilities: a live external run only decides approvals", () => {
  assert.deepEqual(workspaceCapabilities("external", "awaiting_approval"), {
    terminal: false,
    notice: "External run: another agent client controls it",
    canCompose: false,
    canEditBoard: false,
    canAddTask: false,
    canAddParticipant: false,
    canRunTurn: false,
    canStop: false,
    canEndRun: false,
    canDecideApprovals: true,
    showBoard: false,
    showConversation: false,
  });
});

test("workspace capabilities: a terminal run hides every write action", () => {
  for (const status of ["completed", "failed", "stopped_on_proof", "abandoned"]) {
    const caps = workspaceCapabilities("pwnagent", status);
    assert.equal(caps.terminal, true, status);
    assert.equal(caps.canCompose, false, status);
    assert.equal(caps.canEditBoard, false, status);
    assert.equal(caps.canAddTask, false, status);
    assert.equal(caps.canAddParticipant, false, status);
    assert.equal(caps.canRunTurn, false, status);
    assert.equal(caps.canStop, false, status);
    assert.equal(caps.canEndRun, false, status);
    assert.equal(caps.canDecideApprovals, false, status);
    // Read-only views of the pwnagent run stay visible.
    assert.equal(caps.showBoard, true, status);
    assert.equal(caps.showConversation, true, status);
    assert.equal(caps.notice, null, status);
  }
});

test("workspace capabilities: an unknown origin is read-only with its own notice", () => {
  const caps = workspaceCapabilities(undefined, "running");
  assert.equal(caps.terminal, false);
  assert.equal(caps.notice, "Run origin is unknown: controls are hidden to stay safe");
  assert.equal(caps.canCompose, false);
  assert.equal(caps.canStop, false);
  assert.equal(caps.canEndRun, false);
  assert.equal(caps.showBoard, false);
  assert.equal(caps.canDecideApprovals, true);
});

test("workspaceNotice: null for pwnagent, exact sentence for external and unknown", () => {
  assert.equal(workspaceNotice("pwnagent"), null);
  assert.equal(workspaceNotice("external"), "External run: another agent client controls it");
  assert.equal(workspaceNotice(null), "Run origin is unknown: controls are hidden to stay safe");
});

test("chat composer: live pwnagent composes, finished pwnagent offers New run, another client only explains", () => {
  // A live run this page controls keeps the normal textarea.
  assert.deepEqual(chatComposerState("pwnagent", "running"), { kind: "compose" });
  assert.deepEqual(chatComposerState("pwnagent", "awaiting_approval"), { kind: "compose" });
  // A finished pwnagent run says so and offers the page's New run dialog.
  for (const status of ["completed", "failed", "stopped_on_proof", "abandoned"]) {
    assert.deepEqual(chatComposerState("pwnagent", status), { kind: "ended" }, status);
  }
  // Another client controls the run whatever its status: the page's own
  // notice, and no button (nothing is started from here).
  for (const status of ["running", "awaiting_approval", "completed", "abandoned"]) {
    assert.deepEqual(
      chatComposerState("external", status),
      { kind: "notice", reason: "External run: another agent client controls it" },
      status,
    );
  }
  assert.deepEqual(chatComposerState(undefined, "running"), {
    kind: "notice",
    reason: "Run origin is unknown: controls are hidden to stay safe",
  });
  assert.deepEqual(chatComposerState(null, "completed"), {
    kind: "notice",
    reason: "Run origin is unknown: controls are hidden to stay safe",
  });
});

/* ---------- endpoints, requests and budget ---------- */

test("endpointSummary: method and host/route, or No data", () => {
  assert.equal(
    endpointSummary({ method: "POST", host: "api.example-shop.test", route_template: "/checkout" }),
    "POST api.example-shop.test/checkout",
  );
  assert.equal(endpointSummary({ method: "", host: "", route_template: "" }), "No data");
  assert.equal(endpointSummary(null), "No data");
  assert.equal(endpointSummary(undefined), "No data");
});

test("eventsLabel: plural, singular and No data for a missing count", () => {
  assert.equal(eventsLabel(0), "0 events");
  assert.equal(eventsLabel(1), "1 event");
  assert.equal(eventsLabel(12), "12 events");
  assert.equal(eventsLabel(null), "No data");
  assert.equal(eventsLabel(undefined), "No data");
  assert.equal(eventsLabel(Number.NaN), "No data");
});

test("requestsLabel: plural, singular and No data for a missing count", () => {
  assert.equal(requestsLabel(0), "0 requests");
  assert.equal(requestsLabel(1), "1 request");
  assert.equal(requestsLabel(7), "7 requests");
  assert.equal(requestsLabel(null), "No data");
  assert.equal(requestsLabel(undefined), "No data");
  assert.equal(requestsLabel(Number.NaN), "No data");
});

test("formatHostBudget: N of M requests, no limit declared, never money", () => {
  assert.equal(formatHostBudget(48, 200), "48 of 200 requests");
  assert.equal(formatHostBudget(243, 200), "243 of 200 requests");
  assert.equal(formatHostBudget(12, null), "12 requests · No limit declared");
  assert.equal(formatHostBudget(null, 100), "No data · limit 100 requests");
  assert.equal(formatHostBudget(null, null), "No data");
  for (const text of [
    formatHostBudget(48, 200),
    formatHostBudget(12, null),
    formatHostBudget(null, null),
    formatHostBudget(null, 100),
  ]) {
    assert.ok(!text.includes("$"), text);
  }
});

test("isOverBudget and budgetPercent clamp to the declared limit", () => {
  assert.equal(isOverBudget(243, 200), true);
  assert.equal(isOverBudget(200, 200), false);
  assert.equal(isOverBudget(48, 200), false);
  assert.equal(isOverBudget(48, null), false);
  assert.equal(isOverBudget(null, 200), false);

  assert.equal(budgetPercent(48, 200), 24);
  assert.equal(budgetPercent(243, 200), 100);
  assert.equal(budgetPercent(0, 100), 0);
  assert.equal(budgetPercent(50, null), 0);
  assert.equal(budgetPercent(10, 0), 0);
  assert.equal(budgetPercent(null, 100), 0);
});

/* ---------- stop result, conflicts, title and errors ---------- */

test("formatStopResult explains every boolean combination", () => {
  assert.equal(
    formatStopResult({ cancelled_queued: true, flagged_running: true }),
    "Queued turn cancelled and the running turn was flagged to stop.",
  );
  assert.equal(
    formatStopResult({ cancelled_queued: true, flagged_running: false }),
    "Queued turn cancelled.",
  );
  assert.equal(
    formatStopResult({ cancelled_queued: false, flagged_running: true }),
    "The running turn was flagged to stop.",
  );
  assert.equal(
    formatStopResult({ cancelled_queued: false, flagged_running: false }),
    "Nothing queued or running to stop.",
  );
});

test("isActiveRunConflict only matches the already-active refusal", () => {
  assert.equal(isActiveRunConflict("A pwnagent run is already active"), true);
  assert.equal(isActiveRunConflict("RUN IS ALREADY ACTIVE"), true);
  assert.equal(
    isActiveRunConflict("Pwnagent blocked: Target scope is off — enable a scope first"),
    false,
  );
  assert.equal(isActiveRunConflict(""), false);
  assert.equal(isActiveRunConflict(null), false);
});

test("runTitle: summary first, start date next, never empty", () => {
  const stamp = (ts: string) => `DATE(${ts})`;
  assert.equal(
    runTitle({ summary: "  Check checkout\n price tampering ", started_at: "t1" }, stamp),
    "Check checkout price tampering",
  );
  assert.equal(
    runTitle({ summary: null, started_at: "2026-12-29T10:00:00Z" }, stamp),
    "Started DATE(2026-12-29T10:00:00Z)",
  );
  assert.equal(runTitle({ summary: "   ", started_at: "" }, stamp), "Run");
  const long = "a".repeat(85);
  assert.equal(runTitle({ summary: long, started_at: "t1" }, stamp), `${"a".repeat(77)}…`);
});

test("runOptionLabel: title, status in words, origin and id secondary", () => {
  const stamp = (ts: string) => `DATE(${ts})`;
  assert.equal(
    runOptionLabel(
      {
        id: "run-1",
        status: "awaiting_approval",
        started_at: "2026-12-29T10:00:00Z",
        summary: "Check checkout",
        origin: "pwnagent",
      },
      stamp,
    ),
    "Check checkout — Waiting for approval · PwnAgent · run-1",
  );
  assert.equal(
    runOptionLabel(
      {
        id: "run-2",
        status: "completed",
        started_at: "2026-12-29T10:00:00Z",
        summary: null,
        origin: "external",
      },
      stamp,
    ),
    "Started DATE(2026-12-29T10:00:00Z) — Completed · External · run-2",
  );
});

test("chatAuthorLabel names agent and system roles in words and leaves people untouched", () => {
  assert.equal(chatAuthorLabel("orchestrator", "agent"), "Orchestrator");
  assert.equal(chatAuthorLabel("chain_builder", "agent"), "Chain builder");
  assert.equal(chatAuthorLabel("system", "system"), "System");
  assert.equal(chatAuthorLabel("Eric", "human"), "Eric");
  assert.equal(chatAuthorLabel("mary ann", "human"), "mary ann");
  assert.equal(chatAuthorLabel("", "human"), "Human");
  assert.equal(chatAuthorLabel("", "agent"), "Unknown author");
  assert.equal(chatAuthorLabel(null, null), "Unknown author");
});

test("createdByLabel words role keys and keeps people as typed", () => {
  assert.equal(createdByLabel("orchestrator"), "Orchestrator");
  assert.equal(createdByLabel("chain_builder"), "Chain builder");
  assert.equal(createdByLabel("api-audit"), "Api audit");
  assert.equal(createdByLabel("Eric"), "Eric");
  assert.equal(createdByLabel("mary ann"), "mary ann");
  assert.equal(createdByLabel(""), "Unknown");
  assert.equal(createdByLabel(null), "Unknown");
});

test("effectiveRunStatus: a terminal status wins from either source", () => {
  // List says closed, live state lags behind on running.
  assert.equal(effectiveRunStatus("completed", "running"), "completed");
  assert.equal(effectiveRunStatus("stopped_on_proof", "running"), "stopped_on_proof");
  assert.equal(effectiveRunStatus("abandoned", "running"), "abandoned");
  // Live state says closed, list still shows the old live status.
  assert.equal(effectiveRunStatus("running", "completed"), "completed");
  assert.equal(effectiveRunStatus("awaiting_approval", "failed"), "failed");
  assert.equal(effectiveRunStatus(null, "abandoned"), "abandoned");
  // Both live: the live state is the freshest.
  assert.equal(effectiveRunStatus("awaiting_approval", "running"), "running");
  assert.equal(effectiveRunStatus("running", null), "running");
  assert.equal(effectiveRunStatus(null, null), "");
});

test("activeBlockingRun: any live run holds the slot, running first", () => {
  assert.equal(activeBlockingRun([]), null);
  assert.equal(
    activeBlockingRun([
      { id: "done", status: "completed", origin: "pwnagent" },
      { id: "failed", status: "failed", origin: "pwnagent" },
    ]),
    null,
  );
  assert.deepEqual(
    activeBlockingRun([
      { id: "ext", status: "awaiting_approval", origin: "external" },
      { id: "live", status: "running", origin: "pwnagent" },
    ]),
    { id: "live", status: "running", origin: "pwnagent" },
  );
  assert.deepEqual(
    activeBlockingRun([
      { id: "done", status: "completed", origin: "pwnagent" },
      { id: "ext", status: "awaiting_approval", origin: "external" },
    ]),
    { id: "ext", status: "awaiting_approval", origin: "external" },
  );
});

test("newRunBlockNotice and newRunFailureMessage: plain wording per origin, never the raw 409", () => {
  assert.equal(
    newRunBlockNotice("pwnagent"),
    "An agent run is still open. End it before starting a new one.",
  );
  assert.equal(
    newRunBlockNotice("external"),
    "An external run is still open. A new run can start once its client closes it.",
  );
  assert.equal(
    newRunBlockNotice(null),
    "An agent run is still open. End it before starting a new one.",
  );
  assert.equal(
    newRunFailureMessage("A pwnagent run is already active", "external"),
    "An external run is still open. A new run can start once its client closes it.",
  );
  assert.equal(
    newRunFailureMessage("A pwnagent run is already active", "pwnagent"),
    "An agent run is still open. End it before starting a new one.",
  );
  // A different 409 (e.g. scope) keeps its own detail.
  assert.equal(
    newRunFailureMessage("Target scope is off — enable a scope first", "pwnagent"),
    "Target scope is off — enable a scope first",
  );
});

test("chatScrollAction: bottom on load and own message, offer only when scrolled up", () => {
  assert.equal(chatScrollAction(0, 5, false, false), "bottom");
  assert.equal(chatScrollAction(0, 1, true, false), "bottom");
  assert.equal(chatScrollAction(5, 6, true, false), "bottom");
  assert.equal(chatScrollAction(5, 6, false, false), "offer");
  assert.equal(chatScrollAction(5, 6, false, true), "bottom");
  assert.equal(chatScrollAction(5, 6, true, true), "bottom");
  assert.equal(chatScrollAction(5, 5, true, true), "stay");
  assert.equal(chatScrollAction(14, 14, false, false), "stay");
});

test("runNotFoundNotice names the run that is shown instead", () => {
  const stamp = (ts: string) => `DATE(${ts})`;
  assert.equal(
    runNotFoundNotice({ summary: "Check checkout", started_at: "t1" }, stamp),
    "Run not found. Showing Check checkout.",
  );
  assert.equal(
    runNotFoundNotice({ summary: null, started_at: "t1" }, stamp),
    "Run not found. Showing Started DATE(t1).",
  );
});

test("terminal statuses, system event types and error messages", () => {
  for (const status of ["completed", "failed", "stopped_on_proof", "abandoned"]) {
    assert.equal(isTerminalRunStatus(status), true, status);
  }
  for (const status of ["running", "awaiting_approval", ""]) {
    assert.equal(isTerminalRunStatus(status), false, status);
  }
  for (const type of [
    "awaiting_approval",
    "approval_decided",
    "chain_proposed",
    "chain_updated",
    "run_closed",
    "run_abandoned",
  ]) {
    assert.equal(isSystemEventType(type), true, type);
  }
  assert.equal(isSystemEventType("progress"), false);
  assert.equal(isSystemEventType(""), false);

  assert.equal(errorMessage(new Error("boom"), "fallback"), "boom");
  assert.equal(errorMessage("  plain text ", "fallback"), "plain text");
  assert.equal(errorMessage(null, "fallback"), "fallback");
  assert.equal(errorMessage(new Error(""), "fallback"), "fallback");
});

test("the empty-runs next step: Workspace starts a run, Activity only points to the Workspace", () => {
  // The Workspace is where a run begins: its next step is the new-run dialog.
  assert.equal(emptyRunsAction("workspace"), "new-run");
  // Activity is a read-only monitor: nothing is started there; its next step
  // is opening the Workspace, never a "New run" button.
  assert.equal(emptyRunsAction("activity"), "open-workspace");
});

test("AgentsPage's empty Activity view offers Open Workspace, never New run", () => {
  const src = readFileSync(new URL("../src/components/agents/AgentsPage.tsx", import.meta.url), "utf8");
  // The Activity branch of EmptyRuns renders "Open Workspace" and calls the
  // callback that switches the view; the "New run" button lives only in the
  // Workspace branch (the second return of EmptyRuns).
  const start = src.indexOf('action === "open-workspace"');
  const marker = src.indexOf("Open Workspace", start);
  assert.ok(start > 0 && marker > start, "the Activity branch must exist");
  // The Activity branch is the first `return (...)` of EmptyRuns, which ends
  // where the Workspace branch's `return (` begins.
  const workspaceReturn = src.indexOf("return (", src.indexOf("</div>", marker));
  const stripComments = (s: string) => s.replace(/\/\/[^\n]*/g, "");
  const activityBranch = stripComments(src.slice(start, workspaceReturn));
  assert.match(activityBranch, /Open Workspace/);
  assert.doesNotMatch(activityBranch, /New run/);
  // ...and the Workspace branch still carries the primary New run button.
  const workspaceBranch = stripComments(src.slice(workspaceReturn));
  assert.match(workspaceBranch, /onNewRun/);
  assert.match(workspaceBranch, /New run/);
});
