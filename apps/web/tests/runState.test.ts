import { test } from "node:test";
import assert from "node:assert/strict";
import {
  failedRunText,
  runMetrics,
  runStateChipClass,
  runStateLabel,
  runStateView,
  runTimeView,
} from "../src/components/agents/runState.ts";
import { taskStateOf } from "../src/components/agents/boardModel.ts";
import type { HuntApprovalItem, HuntRunItem } from "../src/api/hunt/types.ts";
import type { PwnAgentTask, PwnAgentTurn, RunAutonomy } from "../src/api/pwnagent/types.ts";

function run(over: Partial<HuntRunItem> = {}): HuntRunItem {
  return {
    id: "run-1",
    origin: "pwnagent",
    status: "running",
    started_at: "2026-12-31T11:00:00Z",
    ended_at: null,
    model_policy: null,
    host_request_budget: 400,
    summary: null,
    last_event_id: 1,
    ...over,
  } as HuntRunItem;
}

function task(id: string, status: string): PwnAgentTask {
  return {
    id,
    run_id: "run-1",
    title: `Task ${id}`,
    role: "api-audit",
    role_version: 1,
    host: null,
    question: null,
    hypothesis: null,
    request: null,
    expected: null,
    budget: 40,
    status,
    priority: 50,
    parent_id: null,
    created_by: "orchestrator",
    created_at: "2026-12-31T11:00:00Z",
    updated_at: "2026-12-31T11:00:00Z",
    closed_at: null,
    summary: null,
    agent_state: null,
  } as PwnAgentTask;
}

function turn(state: string, over: Partial<PwnAgentTurn> = {}): PwnAgentTurn {
  return {
    id: 1,
    run_id: "run-1",
    state,
    trigger: "kickoff",
    trigger_ref: null,
    created_at: "2026-12-31T11:00:00Z",
    started_at: "2026-12-31T11:00:01Z",
    ended_at: null,
    cost: null,
    cost_unknown_calls: 0,
    model: null,
    error: null,
    cancel_requested: false,
    ...over,
  } as PwnAgentTurn;
}

function approval(id: number): HuntApprovalItem {
  return {
    id,
    run_id: "run-1",
    action: { method: "POST", host: "juice.test", route_template: "/api/basket", reason: "r" },
    status: "pending",
    requested_at: "2026-12-31T11:00:00Z",
    decided_at: null,
    decided_by: null,
  } as HuntApprovalItem;
}

const NOW = Date.parse("2026-12-31T11:00:30Z");

/** The data half of the run state (no clock anywhere). */
function dataView(over: {
  run?: HuntRunItem;
  runStatus?: string;
  tasks?: PwnAgentTask[];
  turns?: PwnAgentTurn[];
  loading?: boolean;
  terminal?: boolean;
  pwnagent?: boolean;
  totalRequests?: number | null;
  pendingApprovals?: HuntApprovalItem[];
  waitingForPerson?: number;
  originNote?: string | null;
} = {}) {
  return runStateView({
    run: over.run ?? run(),
    runStatus: over.runStatus ?? "running",
    tasks: over.tasks ?? [],
    turns: over.turns ?? [],
    loading: over.loading ?? false,
    terminal: over.terminal ?? false,
    pwnagent: over.pwnagent ?? true,
    totalRequests: over.totalRequests ?? null,
    pendingApprovals: over.pendingApprovals ?? [],
    waitingForPerson: over.waitingForPerson ?? 0,
    originNote: over.originNote ?? null,
    formatDate: (ts) => ts,
  });
}

/** The time half as a leaf computes it, with the clock reading given. */
function timeOf(view: ReturnType<typeof dataView>, over: { nowMs?: number; formatDate?: (ts: string) => string } = {}) {
  return runTimeView({
    time: view.time,
    nowMs: over.nowMs ?? NOW,
    costText: view.costText,
    requestsText: view.requestsText,
    formatDate: over.formatDate ?? ((ts) => ts),
  });
}

test("runStateLabel gives the compact word and tone per banner kind", () => {
  assert.deepEqual(runStateLabel("running", false, "running"), { word: "Working", tone: "active" });
  assert.deepEqual(runStateLabel("approval", false, "awaiting_approval"), { word: "Waiting for you", tone: "waiting" });
  assert.deepEqual(runStateLabel("needs_you", false, "running"), { word: "Waiting for you", tone: "waiting" });
  assert.deepEqual(runStateLabel("done", false, "completed"), { word: "Finished", tone: "success" });
  assert.deepEqual(runStateLabel("failed", false, "failed"), { word: "Failed", tone: "danger" });
  assert.deepEqual(runStateLabel("stopped", false, "abandoned"), { word: "Stopped", tone: "neutral" });
  assert.deepEqual(runStateLabel("idle", false, "running"), { word: "Idle", tone: "neutral" });
  assert.deepEqual(runStateLabel("empty", false, ""), { word: "No run", tone: "neutral" });
});

test("runStateLabel: an external live run says the SERVER's word for its status, neutral — never «Paused»", () => {
  // A live run this page does not drive keeps its real status: Running,
  // Waiting for approval… in the neutral tone. "Paused" only if the server says it.
  assert.deepEqual(runStateLabel("idle", true, "running"), { word: "Running", tone: "neutral" });
  assert.deepEqual(runStateLabel("approval", true, "awaiting_approval"), {
    word: "Waiting for approval",
    tone: "neutral",
  });
  assert.deepEqual(runStateLabel("idle", true, "queued"), { word: "Queued", tone: "neutral" });
});

test("runMetrics: a datum the page does not have («No data») is left out of the header, kept in the title", () => {
  assert.deepEqual(
    runMetrics({ elapsedText: "2h 40m", costText: "$0.41", requestsText: "No data" }),
    { elapsed: "2h 40m", cost: "$0.41", requests: "", title: "2h 40m · $0.41 · No data req" },
  );
  assert.deepEqual(
    runMetrics({ elapsedText: "No data", costText: "No data", requestsText: "No data" }),
    { elapsed: "", cost: "", requests: "", title: "No data · No data · No data req" },
  );
  assert.deepEqual(
    runMetrics({ elapsedText: "30s", costText: "$0.41", requestsText: "214" }),
    { elapsed: "30s", cost: "$0.41", requests: "214 req", title: "30s · $0.41 · 214 req" },
  );
});

test("runStateChipClass uses tokens per tone", () => {
  assert.equal(runStateChipClass("active"), "border-primary-600 bg-primary-900/20 text-primary-300");
  assert.equal(runStateChipClass("waiting"), "border-warning-600 bg-warning-900/20 text-warning-300");
  assert.equal(runStateChipClass("success"), "border-success-600 bg-success-900/20 text-success-300");
  assert.equal(runStateChipClass("danger"), "border-danger-700 bg-danger-900/20 text-danger-300");
  assert.equal(runStateChipClass("neutral"), "border-neutral-700 bg-neutral-900 text-neutral-300");
});

test("failedRunText only for a failed banner and keeps the literal error", () => {
  const failed = {
    kind: "failed" as const,
    title: "Run failed",
    detail: "Provider error: the model endpoint returned 503 after 3 retries.",
    approvalNote: null,
  };
  assert.equal(
    failedRunText(failed),
    "Run failed: Provider error: the model endpoint returned 503 after 3 retries.",
  );
  assert.equal(failedRunText({ ...failed, detail: "" }), "Run failed");
  assert.equal(
    failedRunText({ kind: "running", title: "Working", detail: "x", approvalNote: null }),
    null,
  );
});

test("runStateView: working run with tasks and cost; the DATA half reads no clock (elapsed lives in the time half)", () => {
  const view = dataView({
    tasks: [task("w", "in_progress")],
    turns: [turn("done", { cost: 0.41 })],
    totalRequests: 214,
  });
  assert.deepEqual(view.label, { word: "Working", tone: "active" });
  assert.equal(view.statusText, "Running");
  assert.equal(view.costText, "$0.41");
  assert.equal(view.requestsText, "214");
  assert.equal(view.failure, null);
  assert.equal(view.waitingTaskId, null);
  assert.equal(view.external, false);
  // No time text on the data half: the leaf computes it from `view.time`.
  assert.equal("elapsedText" in view, false);
  assert.equal("metrics" in view, false);
  assert.deepEqual(view.time, {
    run: { started_at: "2026-12-31T11:00:00Z", ended_at: null },
    terminal: false,
    pwnagent: true,
    loading: false,
    paused: false,
    frozenElapsedSeconds: null,
  });
  // The time half, at the same clock, gives the same words the view used to.
  const time = timeOf(view);
  assert.equal(time.elapsedText, "30s");
  assert.equal(time.range, "2026-12-31T11:00:00Z – now");
  assert.deepEqual(time.metrics, { elapsed: "30s", cost: "$0.41", requests: "214 req", title: "30s · $0.41 · 214 req" });
  assert.equal(time.ticks, true);
});

test("runTimeView: the elapsed moves with the clock and the range closes on the end stamp when terminal", () => {
  const live = dataView({ run: run({ started_at: "2026-12-31T11:00:00Z" }) });
  assert.equal(timeOf(live, { nowMs: NOW }).elapsedText, "30s");
  assert.equal(timeOf(live, { nowMs: NOW + 30_000 }).elapsedText, "1m 00s");
  assert.equal(timeOf(live, { nowMs: NOW }).range, "2026-12-31T11:00:00Z – now");
  assert.equal(timeOf(live).ticks, true);

  const done = dataView({
    run: run({ status: "completed", started_at: "2026-12-31T11:00:00Z", ended_at: "2026-12-31T11:01:00Z" }),
    terminal: true,
  });
  assert.equal(timeOf(done, { nowMs: NOW }).elapsedText, "1m 00s");
  assert.equal(timeOf(done, { nowMs: NOW + 3_600_000 }).elapsedText, "1m 00s");
  assert.equal(timeOf(done).range, "2026-12-31T11:00:00Z – 2026-12-31T11:01:00Z");
  assert.equal(timeOf(done).ticks, false);
});

test("runStateView: approvals waiting take the waiting tone and count", () => {
  const view = dataView({
    run: run({ status: "awaiting_approval" }),
    runStatus: "awaiting_approval",
    tasks: [task("a", "awaiting_human")],
    pendingApprovals: [approval(1), approval(2)],
    waitingForPerson: 3,
  });
  assert.deepEqual(view.label, { word: "Waiting for you", tone: "waiting" });
  assert.equal(view.waitingForPerson, 3);
  assert.equal(view.requestsText, "No data");
  assert.equal(view.waitingTaskId, "a");
});

test("runStateView: a failed run exposes the literal failure with a stable key", () => {
  const input = {
    run: run({ status: "failed", ended_at: "2026-12-31T11:00:20Z" }),
    runStatus: "failed",
    turns: [turn("failed", { error: "Provider error: 503" })],
    terminal: true,
    totalRequests: 0,
  };
  const view = dataView(input);
  assert.deepEqual(view.label, { word: "Failed", tone: "danger" });
  assert.deepEqual(view.failure, {
    key: "run-1|Run failed: Provider error: 503",
    text: "Run failed: Provider error: 503",
  });
  // Same inputs give the same key: the notice is not reopened on a refresh.
  assert.deepEqual(dataView(input).failure, view.failure);
});

test("runStateView: external live run reads the server's Running (neutral), keeps its origin note, and hides «No data» metrics", () => {
  const view = dataView({
    run: run({ origin: "external" }),
    pwnagent: false,
    originNote: "External run: another agent client controls it",
  });
  // Not "Paused": its real status is Running, and the word is the server's.
  assert.deepEqual(view.label, { word: "Running", tone: "neutral" });
  assert.equal(view.external, true);
  assert.equal(view.costText, "No data");
  assert.equal(view.waitingTaskId, null);
  assert.match(view.banner.title, /external run/i);
  // The header leaves out what the page has no data for (elapsed is known).
  const time = timeOf(view);
  assert.equal(time.elapsedText, "30s");
  assert.deepEqual(time.metrics, { elapsed: "30s", cost: "", requests: "", title: "30s · No data · No data req" });
});

test("runStateView: a run whose requests and cost are unknown keeps only the known metrics in the header", () => {
  const view = dataView({
    run: run({ status: "awaiting_approval" }),
    runStatus: "awaiting_approval",
    tasks: [task("a", "awaiting_human")],
    pendingApprovals: [approval(1)],
    waitingForPerson: 1,
  });
  assert.deepEqual(timeOf(view).metrics, {
    elapsed: "30s",
    cost: "",
    requests: "",
    title: "30s · No data · No data req",
  });
});

test("runStateView: completed run reads Finished with its elapsed time", () => {
  const view = dataView({
    run: run({ status: "completed", ended_at: "2026-12-31T11:01:00Z" }),
    runStatus: "completed",
    tasks: [task("d", "done")],
    turns: [turn("done"), turn("done")],
    terminal: true,
    totalRequests: 12,
  });
  assert.deepEqual(view.label, { word: "Finished", tone: "success" });
  assert.equal(timeOf(view).elapsedText, "1m 00s");
  assert.equal(view.failure, null);
  assert.equal(timeOf(view).ticks, false);
});

/** The server's autonomy object of a paused run (`docs/api.md`). */
function autonomy(over: Partial<RunAutonomy> = {}): RunAutonomy {
  return {
    state: "paused",
    state_label: "Paused: Paused by a person",
    can_pause: false,
    can_resume: true,
    resume_blocked_reason: null,
    pause: {
      by: "person",
      reason: "requested",
      text: "Paused by a person",
      since: "2026-12-31T11:00:10Z",
    },
    end_reason: null,
    mode: null,
    next_attempt: null,
    limits: null,
    usage: null,
    ...over,
  };
}

test("runStateView: a paused run reads Paused (neutral), never Working, and the server's pause text is the banner detail", () => {
  // Tasks still in progress and a turn still `running` (a stale row): the
  // banner derived from them would say «Working». The server says paused, and
  // that wins, with its own sentence as the detail.
  const view = runStateView({
    run: run({ status: "paused" }),
    runStatus: "paused",
    tasks: [task("w", "in_progress")],
    turns: [turn("running")],
    loading: false,
    terminal: false,
    pwnagent: true,
    totalRequests: 4,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: autonomy(),
  });
  assert.deepEqual(view.label, { word: "Paused", tone: "neutral" });
  assert.equal(view.banner.kind, "idle");
  assert.equal(view.banner.title, "Run paused");
  assert.equal(view.banner.detail, "Paused by a person");
  assert.equal(view.statusText, "Paused");
  assert.equal(view.failure, null);
  // The pause object alone (state pausing) reads Pausing, same neutral tone.
  const pausing = runStateView({
    run: run({ status: "paused" }),
    runStatus: "paused",
    tasks: [],
    turns: [],
    loading: false,
    terminal: false,
    pwnagent: true,
    totalRequests: null,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: autonomy({ state: "pausing", state_label: "Pausing", pause: null }),
  });
  assert.deepEqual(pausing.label, { word: "Pausing", tone: "neutral" });
  assert.equal(pausing.banner.title, "Pausing the run");
  // No `pause.text` yet (pausing): the fallback sentence says the pause lands
  // when the current TURN ends (the pause cuts the in-flight model call, not
  // the current step) — the server emits no sentence of its own for this.
  assert.equal(pausing.banner.detail, "The run pauses when the current turn ends.");
});

test("runStateView: a PAUSING run keeps its banner word but its in-progress tasks are still working (never Paused)", () => {
  // `pausing`: accepted, the turn not cut yet. The header says «Pausing» and
  // the banner «Pausing the run», but the task is still being worked on: the
  // board-groups flag passed to `boardBanner` is `paused` (false here), so
  // nothing reads Paused until the server says `paused`.
  const view = runStateView({
    run: run({ status: "paused" }),
    runStatus: "paused",
    tasks: [task("w", "in_progress")],
    turns: [turn("running")],
    loading: false,
    terminal: false,
    pwnagent: true,
    totalRequests: null,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: autonomy({ state: "pausing", state_label: "Pausing", pause: null }),
  });
  assert.deepEqual(view.label, { word: "Pausing", tone: "neutral" });
  assert.equal(view.banner.title, "Pausing the run");
  // `time.paused` is false too: the readout keeps moving until the cut lands.
  assert.equal(view.time.paused, false);
  // The board model a pausing run gets (paused=false) reads the task Working.
  assert.deepEqual(taskStateOf("in_progress", view.time.paused), { id: "working", label: "Working" });
});

test("runStateView: no autonomy (older server / external run) keeps the derived word — never an invented Paused", () => {
  const live = dataView({
    tasks: [task("w", "in_progress")],
    turns: [turn("running")],
  });
  assert.deepEqual(live.label, { word: "Working", tone: "active" });
  assert.equal(live.time.paused, false);
  // An external run with a paused status and no autonomy keeps the server's
  // word through the neutral external path, and does not freeze as ours.
  const ext = runStateView({
    run: run({ origin: "external", status: "paused" }),
    runStatus: "paused",
    tasks: [],
    turns: [],
    loading: false,
    terminal: false,
    pwnagent: false,
    totalRequests: null,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: null,
  });
  assert.deepEqual(ext.label, { word: "Paused", tone: "neutral" });
  assert.equal(ext.external, true);
  assert.equal(ext.time.paused, false);
});

test("runTimeView: a paused run freezes the readout (ticks false) and does not count time as if working", () => {
  const view = runStateView({
    run: run({ status: "paused" }),
    runStatus: "paused",
    tasks: [],
    turns: [],
    loading: false,
    terminal: false,
    pwnagent: true,
    totalRequests: null,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: autonomy(),
  });
  // The elapsed comes from the pause's own `since` (11:00:10 → 10s), the same
  // at any clock reading: a paused run is not working.
  assert.equal(timeOf(view, { nowMs: NOW }).elapsedText, "10s");
  assert.equal(timeOf(view, { nowMs: NOW + 3_600_000 }).elapsedText, "10s");
  assert.equal(timeOf(view).ticks, false);
  assert.equal(view.time.paused, true);
  assert.equal(view.time.frozenElapsedSeconds, 10);
  // A run with no pause stamp and no usage figure says "No data", never a count-up.
  const noFigure = runStateView({
    run: run({ status: "paused" }),
    runStatus: "paused",
    tasks: [],
    turns: [],
    loading: false,
    terminal: false,
    pwnagent: true,
    totalRequests: null,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: autonomy({ pause: null, usage: null }),
  });
  assert.equal(timeOf(noFigure, { nowMs: NOW }).elapsedText, "No data");
  assert.equal(timeOf(noFigure).ticks, false);
  // The server's working time (`autonomy.usage.duration_s`, `docs/api.md`)
  // wins over the pause stamp while paused; `elapsed_seconds` is not part of
  // the contract and never stands in for it.
  const withUsage = runStateView({
    run: run({ status: "paused" }),
    runStatus: "paused",
    tasks: [],
    turns: [],
    loading: false,
    terminal: false,
    pwnagent: true,
    totalRequests: null,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: autonomy({ usage: { duration_s: 42 } }),
  });
  assert.equal(withUsage.time.frozenElapsedSeconds, 42);
  assert.equal(timeOf(withUsage, { nowMs: NOW + 3_600_000 }).elapsedText, "42s");
  const legacyName = runStateView({
    run: run({ status: "paused" }),
    runStatus: "paused",
    tasks: [],
    turns: [],
    loading: false,
    terminal: false,
    pwnagent: true,
    totalRequests: null,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: autonomy({
      usage: { elapsed_seconds: 42 } as unknown as RunAutonomy["usage"],
    }),
  });
  assert.equal(legacyName.time.frozenElapsedSeconds, 10);
});

test("end_reason: a closed run shows the server's sentence verbatim, as the closed banner detail and the view field", () => {
  const closed = autonomy({
    state: "closed",
    state_label: "Closed",
    can_pause: false,
    can_resume: false,
    pause: null,
    end_reason: { code: "closed_by_person", text: "Closed by a person" },
  });
  const view = runStateView({
    run: run({ status: "completed", ended_at: "2026-12-31T11:01:00Z" }),
    runStatus: "completed",
    tasks: [task("d", "done")],
    turns: [turn("done")],
    loading: false,
    terminal: true,
    pwnagent: true,
    totalRequests: 3,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: closed,
  });
  assert.deepEqual(view.label, { word: "Finished", tone: "success" });
  assert.equal(view.banner.kind, "done");
  assert.equal(view.banner.title, "Run completed");
  assert.equal(view.banner.detail, "Closed by a person");
  assert.equal(view.endReasonText, "Closed by a person");
});

test("end_reason: a closed run with no reason (null, absent or blank text) keeps the derived detail and exposes no end reason", () => {
  const base = {
    run: run({ status: "completed", ended_at: "2026-12-31T11:01:00Z" }),
    runStatus: "completed",
    tasks: [task("d", "done")],
    turns: [turn("done")],
    loading: false,
    terminal: true,
    pwnagent: true,
    totalRequests: 3,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts: string) => ts,
  };
  const closedBase = { state: "closed", state_label: "Closed", can_pause: false, can_resume: false, pause: null };
  for (const end_reason of [null, undefined, { code: "closed_by_person", text: "" }, { code: "closed_by_person", text: "   " }]) {
    const view = runStateView({ ...base, autonomy: autonomy({ ...closedBase, end_reason }) });
    assert.equal(view.endReasonText, null);
    // The closed run keeps its own derived reason (the summary here, "No reason recorded" otherwise).
    assert.equal(view.banner.detail, "No reason recorded");
  }
  // An older server's raw string is not an object: no reason, never invented.
  const raw = runStateView({
    ...base,
    autonomy: autonomy({ ...closedBase, end_reason: "closed_by_person" as unknown as RunAutonomy["end_reason"] }),
  });
  assert.equal(raw.endReasonText, null);
  assert.equal(raw.banner.detail, "No reason recorded");
});

test("end_reason: a paused run keeps the pause's own reason even when the server sends an end_reason", () => {
  const view = runStateView({
    run: run({ status: "paused" }),
    runStatus: "paused",
    tasks: [],
    turns: [],
    loading: false,
    terminal: false,
    pwnagent: true,
    totalRequests: null,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: autonomy({
      end_reason: { code: "closed_by_person", text: "Closed by a person" },
    }),
  });
  assert.equal(view.banner.title, "Run paused");
  assert.equal(view.banner.detail, "Paused by a person");
  assert.equal(view.endReasonText, null);
});

test("end_reason: an unknown code with a sentence is shown as it comes (no code is translated nor invented)", () => {
  const view = runStateView({
    run: run({ status: "completed", ended_at: "2026-12-31T11:01:00Z" }),
    runStatus: "completed",
    tasks: [],
    turns: [],
    loading: false,
    terminal: true,
    pwnagent: true,
    totalRequests: null,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: autonomy({
      state: "closed",
      state_label: "Closed",
      can_pause: false,
      can_resume: false,
      pause: null,
      end_reason: { code: "some_future_code", text: "Ended by some future rule" },
    }),
  });
  assert.equal(view.endReasonText, "Ended by some future rule");
  assert.equal(view.banner.detail, "Ended by some future rule");
});
