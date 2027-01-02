/**
 * Refused orchestrator actions shown on each turn (Preact + happy-dom, real
 * mount). Contract: `GET /hunt/events` rows with `role: "orchestrator"`,
 * `event_type: "progress"` and a payload detail
 * `orchestrator_rejected: <action>: <reason>`; the informational
 * `orchestrator_ignored_field: ` detail is never shown.
 *
 * Covers what the pure model cannot see:
 *
 * - `parseRejection` splits on the FIRST ": " after the action (a reason with
 *   colons stays whole), drops `ignored_field`, a missing/null/non-whole
 *   `turn_id` and another run, and never throws on a strange payload;
 * - the read pages from id 0 by cursor and stops on a short page or a cursor
 *   that does not move;
 * - a live `hunt.event` notice adds its refusal, and a notice that lands
 *   while a page read is in flight is not lost;
 * - switching runs clears the list and discards the late page of the old run;
 * - a failed read marks the list, keeps the turns, and Retry re-reads;
 * - HTML inside the reason is rendered as text, never as markup;
 * - a `<details>` a person opened stays open when another refusal arrives;
 * - no limit reads as «Saved, not enforced yet.»: `requests_per_host` hints
 *   only its range.
 *
 * Invented data only: the network is stubbed at `apiFetch`.
 */

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { Window } from "happy-dom";
import { createRequire, registerHooks } from "node:module";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SRC_BASE = pathToFileURL(ROOT.replace(/\\/g, "/") + "/src/").href;

function withExtension(url: string): string {
  const path = fileURLToPath(url);
  if (!/\.[cm]?[jt]sx?$/.test(path)) {
    for (const ext of [".ts", ".tsx", "/index.ts", "/index.tsx"]) {
      if (existsSync(path + ext)) return url.replace(/\/$/, "") + ext;
    }
  }
  return url;
}

function jsxToJs(url: string): { source: string; format: string; shortCircuit: boolean } | null {
  if (!url.startsWith("file:")) return null;
  const path = fileURLToPath(url);
  if (!path.endsWith(".tsx")) return null;
  const source = readFileSync(path, "utf8");
  const out = ts.transpileModule(source, {
    compilerOptions: {
      jsx: ts.JsxEmit.ReactJSX,
      jsxImportSource: "preact",
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
    },
    fileName: path,
  });
  return { source: out.outputText, format: "module", shortCircuit: true };
}

interface RoutedAnswer {
  method: string;
  path: string;
  status: number;
  body: unknown;
  /** Hold the answer until the gate resolves. */
  gate?: Promise<void>;
  /** Repeatable answer: never consumed (a re-read re-reads it). */
  sticky?: boolean;
}

interface TransportState {
  calls: Array<{ method: string; path: string; query: Record<string, string>; body: unknown }>;
  answers: RoutedAnswer[];
  unexpected: string[];
  delivered: number;
  gated: number;
}

const transport: TransportState = { calls: [], answers: [], unexpected: [], delivered: 0, gated: 0 };
(globalThis as Record<string, unknown>).__turnRejectionsTransport = transport;

const require = createRequire(import.meta.url);
const PREACT_DIST = pathToFileURL(require.resolve("preact/package.json")).href.replace(/\/package\.json$/, "");
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;
const HOOKS_URL = pathToFileURL(require.resolve("preact/hooks")).href;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "preact/jsx-runtime" || specifier === "preact/jsx-dev-runtime") {
      return next(JSX_RUNTIME_URL, context);
    }
    if (specifier === "preact") {
      return next(`${PREACT_DIST}/dist/preact.mjs`, context);
    }
    if (specifier === "preact/hooks") {
      return next(HOOKS_URL, context);
    }
    if (specifier === "@/core") {
      return next(
        "data:text/javascript," +
          encodeURIComponent("export const API_BASE = 'http://127.0.0.1:17171/api/v1';"),
        context,
      );
    }
    if (specifier === "@/api/client") {
      return next(
        "data:text/javascript," +
          encodeURIComponent(
            [
              "export async function apiFetch(input, init) {",
              "  const t = globalThis.__turnRejectionsTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  const hasBody = Boolean(init && init.body);",
              "  const body = hasBody ? JSON.parse(String(init.body)) : null;",
              "  const query = Object.fromEntries(url.searchParams.entries());",
              "  t.calls.push({ method, path: bare, query, body });",
              "  const hit = t.answers.find((a) => a.method === method && a.path === bare);",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  const bodyOfHit = hit.body;",
              "  if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "  if (hit.gate) { t.gated += 1; await hit.gate; }",
              "  t.delivered += 1;",
              "  return new Response(JSON.stringify(bodyOfHit), {",
              "    status: hit.status,",
              "    headers: { 'Content-Type': 'application/json' },",
              "  });",
              "}",
              "export function getToken() { return 'test-token'; }",
              "export function wsUrl() { return 'ws://127.0.0.1:17171/ws'; }",
            ].join("\n"),
          ),
        context,
      );
    }
    if (specifier.startsWith("@/")) {
      return next(withExtension(new URL(specifier.slice(2), SRC_BASE).href), context);
    }
    if (specifier.startsWith(".") && context.parentURL?.startsWith("file:")) {
      return next(withExtension(new URL(specifier, context.parentURL).href), context);
    }
    return next(specifier, context);
  },
  load(url, context, next) {
    const jsx = jsxToJs(url);
    if (jsx !== null) return jsx;
    return next(url, context);
  },
});

const win = new Window({ url: "http://127.0.0.1:17172/agents" });
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;
(globalThis as Record<string, unknown>).Node = win.Node;
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;

// `node --test` waits for the event loop to drain; a mounted component and
// happy-dom leave timers behind, so the suite says when it is done.
process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

const preact = await import("preact");
const { ParticipantsTurns } = await import(
  pathToFileURL(ROOT + "/src/components/agents/RightPanel.tsx").href
);
const { RunModeFields } = await import(
  pathToFileURL(ROOT + "/src/components/agents/RunModeFields.tsx").href
);
const { draftFrom } = await import(
  pathToFileURL(ROOT + "/src/components/agents/runLimitsModel.ts").href
);
const { groupByTurn, mergeRejections, parseRejection, rejectionActionLabel, rejectionSummary } = await import(
  pathToFileURL(ROOT + "/src/components/agents/turnRejections.ts").href
);
const { useTurnRejections } = await import(
  pathToFileURL(ROOT + "/src/components/agents/useTurnRejections.ts").href
);

/* ------------------------------------------------------------------------- */
/* Fixtures and helpers                                                      */
/* ------------------------------------------------------------------------- */

const RUN = "r-1";
const SESSION = "sess-a";

/** Wait until `predicate` is true, yielding to the event loop between checks. */
async function waitFor(what: string, predicate: () => boolean, timeoutMs = 10000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error(`waitFor timed out after ${timeoutMs} ms waiting for: ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function reset(): void {
  transport.calls = [];
  transport.answers = [];
  transport.unexpected = [];
  transport.delivered = 0;
  transport.gated = 0;
}

function answer(method: string, path: string, body: unknown, status = 200, extra: Partial<RoutedAnswer> = {}): void {
  transport.answers.push({ method, path, status, body, ...extra });
}

/** One `GET /hunt/events` page, in the shape the route answers with. */
function eventsPage(events: unknown[], nextAfterId: number): { events: unknown[]; next_after_id: number } {
  return { events, next_after_id: nextAfterId };
}

/** A refusal row: `progress` from the orchestrator, detail prefixed. */
function rejectionEvent(
  id: number,
  turnId: number | null | undefined,
  detail: string,
  over: Record<string, unknown> = {},
): Record<string, unknown> {
  const payload: Record<string, unknown> = { detail };
  if (turnId !== undefined) payload.turn_id = turnId;
  return {
    id,
    run_id: RUN,
    ts: "2027-01-01T10:00:00Z",
    role: "orchestrator",
    event_type: "progress",
    target_host: null,
    payload,
    model_used: null,
    request_count: 0,
    ...over,
  };
}

/** A turn of the list as `useWorkspaceRun` holds it. */
function turn(id: number): Record<string, unknown> {
  return {
    id,
    run_id: RUN,
    state: "done",
    trigger: "kickoff",
    trigger_ref: null,
    created_at: "2027-01-01T10:00:00Z",
    started_at: null,
    ended_at: null,
    cost: null,
    cost_unknown_calls: 0,
    model: null,
    error: null,
    cancel_requested: false,
  };
}

type WsHandler = (msg: Record<string, unknown>) => void;

/** A registerWsHandler stand-in: keeps the handlers so a test can fire notices. */
function socket() {
  const handlers: WsHandler[] = [];
  return {
    registerWsHandler: (handler: WsHandler): (() => void) => {
      handlers.push(handler);
      return () => {
        const at = handlers.indexOf(handler);
        if (at !== -1) handlers.splice(at, 1);
      };
    },
    handlers,
    /** Fire `hunt.event` for the session/run with `data`. */
    notice(data: Record<string, unknown>, sessionId = SESSION): void {
      const msg = { type: "hunt.event", session_id: sessionId, data };
      for (const handler of [...handlers]) handler(msg);
    },
  };
}

interface TurnsProps {
  turns: unknown[];
  participants: unknown[];
  canAddParticipant: boolean;
  addingParticipant: boolean;
  onAddParticipant: (name: string) => Promise<string | null>;
  newParticipantName: string;
  onNewParticipantName: (value: string) => void;
  sessionName: string;
  runId: string;
  registerWsHandler: (handler: WsHandler) => () => void;
}

interface HookProps {
  sessionName: string;
  runId: string;
  registerWsHandler: (handler: WsHandler) => () => void;
  turnsKey: string;
}

let host: HTMLElement | null = null;

function mount(props: TurnsProps): HTMLElement {
  host = win.document.createElement("div") as unknown as HTMLElement;
  win.document.body.appendChild(host as never);
  preact.render(preact.h(ParticipantsTurns as never, props as never), host as never);
  return host;
}

function unmount(): void {
  if (host !== null) {
    preact.render(null, host as never);
    host.remove();
    host = null;
  }
}

afterEach(() => {
  unmount();
  reset();
});

function turnsProps(over: Partial<TurnsProps> = {}): TurnsProps {
  return {
    turns: [turn(12)],
    participants: [],
    canAddParticipant: false,
    addingParticipant: false,
    onAddParticipant: async () => null,
    newParticipantName: "",
    onNewParticipantName: () => {},
    sessionName: SESSION,
    runId: RUN,
    registerWsHandler: socket().registerWsHandler,
    ...over,
  };
}

/** Wait until the turn on screen shows a rejected-actions disclosure. */
async function rejectionShown(root: HTMLElement, turnId: number, timeoutMs = 10000): Promise<void> {
  await waitFor(
    `the rejected actions of turn ${turnId} to render`,
    () => root.querySelector(`[data-turn-rejections="${turnId}"]`) !== null,
    timeoutMs,
  );
}

function summaryText(root: HTMLElement, turnId: number): string {
  const node = root
    .querySelector(`[data-turn-rejections="${turnId}"] summary`)
    ?.textContent?.trim();
  assert.equal(typeof node, "string", `expected the disclosure of turn ${turnId}`);
  return node as string;
}

/** Text of the rejection rows of a turn: `<action> <reason>` lines, in order. */
function rejectionRows(root: HTMLElement, turnId: number): string[][] {
  return Array.from(
    root.querySelectorAll(`[data-turn-rejections="${turnId}"] li[data-rejection-id]`),
  ).map((row) =>
    Array.from(row.children).map((child) => (child.textContent ?? "").trim()),
  );
}

function failedLine(root: HTMLElement): string | null {
  const node = root.querySelector("[data-turn-rejections-failed]");
  return node === null ? null : (node.textContent ?? "").trim();
}

/* Visualization of what each section asserts below. */
const REASON_WITH_COLON = "scope: host not in scope";
const INFO_DETAIL = "orchestrator_ignored_field: turn_id";

/* ------------------------------------------------------------------------- */
/* Parser                                                                    */
/* ------------------------------------------------------------------------- */

test("parseRejection keeps a reason with colons whole and reads the action out", () => {
  const event = rejectionEvent(5, 12, `orchestrator_rejected: create_task: ${REASON_WITH_COLON}`);
  const parsed = parseRejection(event, RUN);
  assert.deepEqual(parsed, {
    id: 5,
    turnId: 12,
    action: "create_task",
    reason: REASON_WITH_COLON,
  });
});

test("parseRejection drops the informational ignored_field detail", () => {
  const event = rejectionEvent(6, 12, INFO_DETAIL);
  assert.equal(parseRejection(event, RUN), null);
});

test("parseRejection drops a refusal with no usable turn_id and a foreign run", () => {
  assert.equal(parseRejection(rejectionEvent(7, null, "orchestrator_rejected: create_task: no"), RUN), null);
  assert.equal(parseRejection(rejectionEvent(8, undefined, "orchestrator_rejected: create_task: no"), RUN), null);
  assert.equal(parseRejection(rejectionEvent(9, 12.5, "orchestrator_rejected: create_task: no"), RUN), null);
  assert.equal(parseRejection(rejectionEvent(10, "12" as unknown, "orchestrator_rejected: create_task: no"), RUN), null);
  assert.equal(
    parseRejection(rejectionEvent(11, 12, "orchestrator_rejected: create_task: no", { run_id: "r-2" }), RUN),
    null,
  );
});

test("parseRejection never throws on a strange row and rejects a non-refusal detail", () => {
  assert.equal(parseRejection(null, RUN), null);
  assert.equal(parseRejection(undefined, RUN), null);
  assert.equal(parseRejection({} as never, RUN), null);
  assert.equal(parseRejection(rejectionEvent(12, 12, "progress: still working"), RUN), null);
  assert.equal(
    parseRejection({ ...rejectionEvent(13, 12, "orchestrator_rejected: x: y"), payload: "nope" }, RUN),
    null,
  );
  // No ": " to split on: the whole body is the reason, the action is unknown.
  const bare = parseRejection(rejectionEvent(14, 12, "orchestrator_rejected: create_task"), RUN);
  assert.deepEqual(bare, { id: 14, turnId: 12, action: "unknown", reason: "create_task" });
});

test("groupByTurn groups parsed refusals by turn in ascending id order, each id once", () => {
  const events = [
    rejectionEvent(3, 12, "orchestrator_rejected: create_task: budget: host over limit"),
    rejectionEvent(1, 12, "orchestrator_rejected: spawn_specialist: allowlist"),
    rejectionEvent(2, 13, "orchestrator_rejected: create_task: allowlist"),
    rejectionEvent(4, null, "orchestrator_rejected: create_task: allowlist"),
    rejectionEvent(5, 12, INFO_DETAIL),
    rejectionEvent(6, 12, "orchestrator_rejected: create_task: allowlist", { run_id: "r-2" }),
    // the same event again, as a page and a live notice would hand it over
    rejectionEvent(3, 12, "orchestrator_rejected: create_task: budget: host over limit"),
  ];
  const parsed = events.map((event) => parseRejection(event, RUN)).filter((item) => item !== null);
  const grouped = groupByTurn(parsed);
  assert.deepEqual(
    [...grouped.keys()].sort((a, b) => a - b),
    [12, 13],
  );
  assert.deepEqual(grouped.get(12), [
    { id: 1, turnId: 12, action: "spawn_specialist", reason: "allowlist" },
    { id: 3, turnId: 12, action: "create_task", reason: "budget: host over limit" },
  ]);
  assert.deepEqual(grouped.get(13), [{ id: 2, turnId: 13, action: "create_task", reason: "allowlist" }]);
});

test("mergeRejections adds new ids in ascending order and returns prev when nothing is new", () => {
  const first = [
    { id: 5, turnId: 12, action: "create_task", reason: "a" },
    { id: 9, turnId: 12, action: "create_task", reason: "b" },
  ];
  assert.equal(mergeRejections(first, []), first);
  assert.equal(
    mergeRejections(first, [{ id: 5, turnId: 12, action: "create_task", reason: "a" }]),
    first,
  );
  assert.deepEqual(mergeRejections(first, [{ id: 7, turnId: 13, action: "spawn_specialist", reason: "c" }]), [
    { id: 5, turnId: 12, action: "create_task", reason: "a" },
    { id: 7, turnId: 13, action: "spawn_specialist", reason: "c" },
    { id: 9, turnId: 12, action: "create_task", reason: "b" },
  ]);
  assert.deepEqual(mergeRejections([], [{ id: 2, turnId: 12, action: "x", reason: "y" }]), [
    { id: 2, turnId: 12, action: "x", reason: "y" },
  ]);
});

test("action and summary labels read as words", () => {
  assert.equal(rejectionActionLabel("create_task"), "Create task");
  assert.equal(rejectionActionLabel("unknown"), "Unknown action");
  assert.equal(rejectionActionLabel(""), "Unknown action");
  assert.equal(rejectionActionLabel("update_scope"), "Update scope");
  assert.equal(rejectionSummary(1), "1 action rejected");
  assert.equal(rejectionSummary(3), "3 actions rejected");
});

/* ------------------------------------------------------------------------- */
/* Screen                                                                    */
/* ------------------------------------------------------------------------- */

test("the read pages from id 0 and stops on a short page; only refusals are shown", async () => {
  answer("GET", "hunt/events", eventsPage(
    Array.from({ length: 500 }, (_, i) => ({ id: i + 1, run_id: RUN, role: "discovery", event_type: "progress", payload: { detail: "working" } })),
    500,
  ));
  answer("GET", "hunt/events", eventsPage(
    [
      rejectionEvent(501, 12, "orchestrator_rejected: create_task: host outside scope"),
      rejectionEvent(502, 12, INFO_DETAIL),
    ],
    502,
  ));
  const root = mount(turnsProps());
  await rejectionShown(root, 12);
  assert.equal(transport.calls.length, 2);
  assert.deepEqual(transport.calls[0].query, { after_id: "0", run_id: RUN, limit: "500" });
  assert.deepEqual(transport.calls[1].query, { after_id: "500", run_id: RUN, limit: "500" });
  assert.equal(summaryText(root, 12), "1 action rejected");
  assert.deepEqual(rejectionRows(root, 12), [["Create task", "host outside scope"]]);
});

test("a cursor that does not move ends the read instead of looping", async () => {
  const page = eventsPage(
    [rejectionEvent(1, 12, "orchestrator_rejected: create_task: host outside scope")],
    0,
  );
  answer("GET", "hunt/events", page, 200, { sticky: true });
  const root = mount(turnsProps());
  await rejectionShown(root, 12);
  await waitFor("a settle after the first page", () => transport.delivered >= 1);
  assert.equal(transport.calls.length, 1);
  assert.deepEqual(rejectionRows(root, 12), [["Create task", "host outside scope"]]);
});

test("a live hunt.event notice adds its refusal and ignores another run or session", async () => {
  answer("GET", "hunt/events", eventsPage([], 0));
  const sock = socket();
  const root = mount(turnsProps({ registerWsHandler: sock.registerWsHandler }));
  await waitFor("the read to settle", () => transport.delivered >= 1);
  // another run: dropped
  sock.notice({ ...rejectionEvent(20, 12, "orchestrator_rejected: create_task: other run"), run_id: "r-2" });
  // another session: dropped
  sock.notice(rejectionEvent(21, 12, "orchestrator_rejected: create_task: other session"), "sess-b");
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(root.querySelector('[data-turn-rejections="12"]'), null);
  sock.notice(rejectionEvent(22, 12, "orchestrator_rejected: spawn_specialist: allowlist"));
  await rejectionShown(root, 12);
  assert.equal(summaryText(root, 12), "1 action rejected");
  assert.deepEqual(rejectionRows(root, 12), [["Spawn specialist", "allowlist"]]);
});

test("a notice that lands while the page read is in flight is not lost", async () => {
  const gate = Promise.withResolvers<void>();
  answer("GET", "hunt/events", eventsPage(
    [rejectionEvent(1, 12, "orchestrator_rejected: create_task: allowlist")],
    1,
  ), 200, { gate: gate.promise });
  const sock = socket();
  const root = mount(turnsProps({ registerWsHandler: sock.registerWsHandler }));
  await waitFor("the read to be in flight", () => transport.gated === 1);
  sock.notice(rejectionEvent(2, 12, "orchestrator_rejected: spawn_specialist: budget: over"));
  gate.resolve();
  await waitFor("both refusals of turn 12 to render", () => rejectionRows(root, 12).length === 2);
  assert.equal(summaryText(root, 12), "2 actions rejected");
  assert.deepEqual(rejectionRows(root, 12), [
    ["Create task", "allowlist"],
    ["Spawn specialist", "budget: over"],
  ]);
});

test("switching runs clears the list and drops the late page of the old run", async () => {
  const gate = Promise.withResolvers<void>();
  answer("GET", "hunt/events", eventsPage(
    [rejectionEvent(1, 12, "orchestrator_rejected: create_task: old run")],
    1,
  ), 200, { gate: gate.promise });
  const sock = socket();
  const shared = {
    turns: [turn(12), turn(13)],
    registerWsHandler: sock.registerWsHandler,
  };
  const root = mount(turnsProps({ ...shared, runId: RUN }));
  await waitFor("the old read to be in flight", () => transport.gated === 1);
  // a page of the new run laid out before its read starts, so the switch
  // below answers it: the old page is still on the wire meanwhile
  answer("GET", "hunt/events", eventsPage(
    [
      rejectionEvent(4, 12, "orchestrator_rejected: create_task: new run", { run_id: "r-2" }),
      // a row that still names the run left behind: dropped by the read
      rejectionEvent(9, 13, "orchestrator_rejected: spawn_specialist: allowlist", {
        run_id: RUN,
      }),
    ],
    4,
  ));
  // the run on screen changes: the old answer is late and must not paint
  preact.render(
    preact.h(ParticipantsTurns as never, turnsProps({ ...shared, runId: "r-2" }) as never),
    host as never,
  );
  await waitFor("the new run's read to start", () => transport.calls.length === 2);
  assert.equal(transport.calls[1].query.run_id, "r-2");
  // the old page answers now: it belongs to a run the list left behind
  gate.resolve();
  await waitFor(
    "the refusal of the new run to render",
    () => rejectionRows(root, 12).length === 1,
  );
  assert.equal(root.querySelector('[data-turn-rejections="13"]'), null);
  assert.deepEqual(
    Array.from(root.querySelectorAll("details")).map((node) =>
      node.getAttribute("data-turn-rejections"),
    ),
    ["12"],
  );
  assert.deepEqual(rejectionRows(root, 12), [["Create task", "new run"]]);
});

test("a failed read keeps the turns, says so, and Retry re-reads", async () => {
  answer("GET", "hunt/events", { detail: "boom" }, 500);
  const root = mount(turnsProps());
  await waitFor("the failure line to render", () => failedLine(root) !== null);
  assert.equal((root.textContent ?? "").includes("#12"), true);
  const line = failedLine(root) as string;
  assert.equal(line.startsWith("Could not load rejected actions."), true);
  assert.equal(line.endsWith("Retry"), true);
  assert.equal(root.querySelector('[data-turn-rejections="12"]'), null);
  answer("GET", "hunt/events", eventsPage(
    [rejectionEvent(1, 12, "orchestrator_rejected: create_task: allowlist")],
    1,
  ));
  const retry = Array.from(root.querySelectorAll("button")).find(
    (button) => (button.textContent ?? "").trim() === "Retry",
  );
  assert.ok(retry, "the Retry button");
  retry.click();
  await rejectionShown(root, 12);
  await waitFor("the failure line to go away", () => failedLine(root) === null);
  assert.deepEqual(rejectionRows(root, 12), [["Create task", "allowlist"]]);
});

test("HTML inside the reason is shown as text, never as markup", async () => {
  const hostile = '<img src="x" onerror="alert(1)"> <b>bold</b>';
  answer("GET", "hunt/events", eventsPage(
    [rejectionEvent(1, 12, `orchestrator_rejected: create_task: ${hostile}`)],
    1,
  ));
  const root = mount(turnsProps());
  await rejectionShown(root, 12);
  assert.deepEqual(rejectionRows(root, 12), [["Create task", hostile]]);
  assert.equal(root.querySelector(`[data-turn-rejections="12"] img`), null);
  assert.equal(root.querySelector(`[data-turn-rejections="12"] b`), null);
});

test("a disclosure a person opened stays open when another refusal arrives", async () => {
  answer("GET", "hunt/events", eventsPage(
    [rejectionEvent(1, 12, "orchestrator_rejected: create_task: allowlist")],
    1,
  ));
  const sock = socket();
  const root = mount(turnsProps({ registerWsHandler: sock.registerWsHandler }));
  await rejectionShown(root, 12);
  const details = root.querySelector(`[data-turn-rejections="12"]`) as unknown as HTMLElement;
  assert.equal(details.hasAttribute("open"), false);
  details.setAttribute("open", "");
  sock.notice(rejectionEvent(2, 12, "orchestrator_rejected: spawn_specialist: budget: over"));
  await waitFor("the second refusal to render", () => rejectionRows(root, 12).length === 2);
  assert.equal(
    (root.querySelector(`[data-turn-rejections="12"]`) as unknown as HTMLElement).hasAttribute("open"),
    true,
  );
  assert.equal(summaryText(root, 12), "2 actions rejected");
});

test("a turn without refusals reads exactly as before", async () => {
  answer("GET", "hunt/events", eventsPage([], 0));
  const root = mount(turnsProps());
  await waitFor("the read to settle", () => transport.delivered >= 1);
  assert.equal(root.querySelector('[data-turn-rejections]'), null);
  assert.equal(root.querySelector("details"), null);
  assert.equal((root.textContent ?? "").includes("rejected"), false);
});

/* ------------------------------------------------------------------------- */
/* The hook keeps only refusals and never re-renders for nothing             */
/* ------------------------------------------------------------------------- */

/**
 * Mount the hook itself with a probe that records, on every render, the
 * reference of the Map it was handed. A state change that Preact batches
 * between renders simply never reaches the probe: the last recorded entry is
 * the Map of the latest render.
 */
function mountHook(over: Partial<HookProps> = {}) {
  const sock = socket();
  const renders: Array<Map<number, unknown[]>> = [];
  const reports: Array<{ failed: boolean; retry: () => void }> = [];
  function Probe(props: HookProps): null {
    const state = useTurnRejections(props);
    renders.push(state.byTurn);
    reports.push({ failed: state.failed, retry: state.retry });
    return null;
  }
  const p: HookProps = {
    sessionName: SESSION,
    runId: RUN,
    registerWsHandler: sock.registerWsHandler,
    turnsKey: "12:done",
    ...over,
  };
  const el = win.document.createElement("div") as unknown as HTMLElement;
  win.document.body.appendChild(el as never);
  preact.render(preact.h(Probe as never, p as never), el as never);
  return {
    p,
    sock,
    el,
    lastMap: (): Map<number, unknown[]> => renders[renders.length - 1],
    renderCount: (): number => renders.length,
    lastReport: () => reports[reports.length - 1],
    rerender(next: Partial<HookProps>): void {
      Object.assign(p, next);
      preact.render(preact.h(Probe as never, p as never), el as never);
    },
    unmount(): void {
      preact.render(null, el as never);
      el.remove();
    },
  };
}

test("a 500-event page with one refusal and a non-refusal notice keep the same Map reference", async () => {
  const page = Array.from({ length: 500 }, (_, i) =>
    i === 437
      ? rejectionEvent(i + 1, 12, "orchestrator_rejected: create_task: host outside scope")
      : { id: i + 1, run_id: RUN, role: "discovery", event_type: "progress", payload: { detail: "working" } },
  );
  answer("GET", "hunt/events", eventsPage(page, 500));
  answer("GET", "hunt/events", eventsPage([], 500));
  const hook = mountHook();
  await waitFor("the refusal of the 500-event page to land", () =>
    (hook.lastMap().get(12) ?? []).length === 1,
  );
  const first = hook.lastMap();
  assert.deepEqual(first.get(12), [
    { id: 438, turnId: 12, action: "create_task", reason: "host outside scope" },
  ]);
  assert.equal(transport.calls.length, 2);
  assert.deepEqual(transport.calls[0].query, { after_id: "0", run_id: RUN, limit: "500" });
  assert.deepEqual(transport.calls[1].query, { after_id: "500", run_id: RUN, limit: "500" });
  const rendersBefore = hook.renderCount();
  // a notice that is not a refusal and one that is an informational detail:
  // `parseRejection` drops both, so no state changes and no render happens
  hook.sock.notice({ id: 501, run_id: RUN, role: "discovery", event_type: "progress", payload: { detail: "working" } });
  hook.sock.notice(rejectionEvent(502, 12, INFO_DETAIL));
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(hook.renderCount(), rendersBefore);
  assert.equal(hook.lastMap(), first);
  // the notice of a refusal that is already held changes nothing either
  hook.sock.notice(page[437] as Record<string, unknown>);
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(hook.renderCount(), rendersBefore);
  assert.equal(hook.lastMap(), first);
  hook.unmount();
});

test("Retry keeps what is painted and asks from the cursor already reached", async () => {
  answer("GET", "hunt/events", eventsPage(
    [
      rejectionEvent(1, 12, "orchestrator_rejected: create_task: allowlist"),
      rejectionEvent(2, 12, "orchestrator_rejected: spawn_specialist: budget: over"),
    ],
    2,
  ));
  const hook = mountHook();
  await waitFor("both refusals to land", () => (hook.lastMap().get(12) ?? []).length === 2);
  const held = hook.lastMap();
  assert.deepEqual(held.get(12), [
    { id: 1, turnId: 12, action: "create_task", reason: "allowlist" },
    { id: 2, turnId: 12, action: "spawn_specialist", reason: "budget: over" },
  ]);
  // the next read fails: the list on screen stays, with the failure flag
  answer("GET", "hunt/events", { detail: "boom" }, 500);
  hook.lastReport().retry();
  await waitFor("the failure flag to be set", () => hook.lastReport().failed === true);
  assert.equal(hook.lastMap().get(12)?.length, 2);
  assert.equal(hook.lastMap(), held);
  // the retry goes on from the cursor reached (2), not from 0, and merges
  answer("GET", "hunt/events", eventsPage(
    [
      // a refusal seen live is handed again by the page: never duplicated
      rejectionEvent(2, 12, "orchestrator_rejected: spawn_specialist: budget: over"),
      rejectionEvent(3, 12, "orchestrator_rejected: create_task: host outside scope"),
    ],
    3,
  ));
  hook.lastReport().retry();
  await waitFor("the third refusal to land", () => (hook.lastMap().get(12) ?? []).length === 3);
  assert.equal(hook.lastReport().failed, false);
  assert.deepEqual(transport.calls.map((call) => call.query.after_id), ["0", "2", "2"]);
  assert.deepEqual(hook.lastMap().get(12), [
    { id: 1, turnId: 12, action: "create_task", reason: "allowlist" },
    { id: 2, turnId: 12, action: "spawn_specialist", reason: "budget: over" },
    { id: 3, turnId: 12, action: "create_task", reason: "host outside scope" },
  ]);
  hook.unmount();
});

test("a turn change re-reads from the cursor and never overlaps two reads", async () => {
  answer("GET", "hunt/events", eventsPage(
    [rejectionEvent(1, 12, "orchestrator_rejected: create_task: allowlist")],
    1,
  ));
  const hook = mountHook({ turnsKey: "12:done" });
  await waitFor("the first refusal to land", () => (hook.lastMap().get(12) ?? []).length === 1);
  // the turns list moves: a new turn starts, the hook re-reads from cursor 1
  const gate = Promise.withResolvers<void>();
  answer("GET", "hunt/events", eventsPage(
    [rejectionEvent(2, 13, "orchestrator_rejected: spawn_specialist: allowlist")],
    2,
  ), 200, { gate: gate.promise });
  hook.rerender({ turnsKey: "12:done,13:running" });
  await waitFor("the re-read to be in flight", () => transport.gated === 1);
  assert.deepEqual(transport.calls.map((call) => call.query.after_id), ["0", "1"]);
  // two more turn changes while that read is on the wire: one single pending
  hook.rerender({ turnsKey: "12:done,13:done" });
  hook.rerender({ turnsKey: "12:done,13:done,14:queued" });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(transport.calls.length, 2, "no read starts while one is in flight");
  // the gated page moves the cursor to 2; the pending read then starts there
  answer("GET", "hunt/events", eventsPage([], 2));
  gate.resolve();
  await waitFor("the refusal of the new turn to land", () =>
    (hook.lastMap().get(13) ?? []).length === 1,
  );
  await waitFor("the single pending read to run and settle", () => transport.calls.length === 4);
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.deepEqual(transport.calls.map((call) => call.query.after_id), ["0", "1", "2", "2"]);
  assert.deepEqual(hook.lastMap().get(12), [
    { id: 1, turnId: 12, action: "create_task", reason: "allowlist" },
  ]);
  assert.deepEqual(hook.lastMap().get(13), [
    { id: 2, turnId: 13, action: "spawn_specialist", reason: "allowlist" },
  ]);
  hook.unmount();
});

/* ------------------------------------------------------------------------- */
/* every limit is enforced                                                    */
/* ------------------------------------------------------------------------- */

const LIMITS = {
  mode: "ask_me",
  modes: [
    { id: "ask_me", label: "Ask me" },
    { id: "yolo", label: "YOLO" },
  ],
  limits: [
    { key: "cost_usd", label: "Cost", unit: "usd", value: 5, default: 5, min: 0.5, max: 500, required_in: ["ask_me", "yolo"] },
    { key: "requests_per_host", label: "Requests per host", unit: "requests", value: 1000, default: 1000, min: 1, max: 100000, required_in: ["ask_me", "yolo"] },
    { key: "idle_turns", label: "Turns without progress", unit: "turns", value: 5, default: 5, min: 1, max: 50, required_in: ["ask_me", "yolo"] },
  ],
};

test("no limit reads as not enforced; each hint is only its range", async () => {
  const fieldHost = win.document.createElement("div") as unknown as HTMLElement;
  win.document.body.appendChild(fieldHost as never);
  preact.render(
    preact.h(RunModeFields as never, {
      data: LIMITS,
      draft: draftFrom(LIMITS),
      errors: {},
      onChange: () => {},
      idPrefix: "a",
      limitsOpen: false,
      onLimitsOpenChange: () => {},
      fieldsOnly: true,
    } as never),
    fieldHost as never,
  );
  const hintOf = (root: HTMLElement, key: string): string => {
    const input = root.querySelector(`input[id="a-${key}"]`);
    const describedBy = input?.getAttribute("aria-describedby") ?? "";
    const hint = root.querySelector(`p[id="${describedBy.split(" ")[0]}"]`);
    return (hint?.textContent ?? "").trim();
  };
  const idleHint = hintOf(fieldHost, "idle_turns");
  const hostHint = hintOf(fieldHost, "requests_per_host");
  const everyHint = Array.from(fieldHost.querySelectorAll("p[id$='-hint']")).map((hint) =>
    (hint.textContent ?? "").trim(),
  );
  preact.render(null, fieldHost as never);
  fieldHost.remove();
  assert.equal(idleHint, "1–50 turns");
  assert.equal(
    hostHint,
    "1–100000 requests · Requests you send by hand are not counted.",
  );
  // Only `requests_per_host` carries the note (the server counts what agents
  // send and never counts what a person launches by hand).
  assert.equal(
    everyHint.filter((hint) => hint.includes("are not counted")).join(" | "),
    hostHint,
  );
  assert.equal(
    everyHint.some((hint) => hint.includes("not enforced")),
    false,
    `no limit hint carries the not-enforced note: ${JSON.stringify(everyHint)}`,
  );
});
