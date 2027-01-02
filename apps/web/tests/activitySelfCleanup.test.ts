/**
 * The Activity timeline (Preact + happy-dom, real mount) renders a cleanup the
 * server let through WITHOUT asking as that, not as one more «Progress».
 *
 * Contract: `GET /hunt/events` rows with `event_type: "progress"` and payload
 * `{reason: "self_cleanup", tool, created_by_task}` (emitted by
 * `services/pwnagent/turn.py` from `loop.py`, BEFORE the DELETE is sent). The
 * line shows the note in the event type's place, never the task uuid (the
 * payload block still shows the raw payload), and an ordinary `progress` keeps
 * its own label.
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
  sticky?: boolean;
}

interface TransportState {
  calls: Array<{ method: string; path: string; body: unknown }>;
  answers: RoutedAnswer[];
  unexpected: string[];
}

const transport: TransportState = { calls: [], answers: [], unexpected: [] };
(globalThis as Record<string, unknown>).__activitySelfCleanupTransport = transport;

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
              "  const t = globalThis.__activitySelfCleanupTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  t.calls.push({ method, path: bare, body: null });",
              "  const hit = t.answers.find((a) => a.method === method && a.path === bare);",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  if (!hit.sticky) t.answers = t.answers.filter((a) => a !== hit);",
              "  return new Response(JSON.stringify(hit.body), {",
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

process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

const preact = await import("preact");
const { ActivityView } = await import(
  pathToFileURL(ROOT + "/src/components/agents/ActivityView.tsx").href
);

const RUN = "r-1";
const SESSION = "sess-a";
const CLEANUP_NOTE = "Allowed to delete a resource this run created, without asking";
const CREATED_BY_TASK = "9f1e2d3c-4b5a-4678-9012-3456789abcde";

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
}

function answer(method: string, path: string, body: unknown, status = 200): void {
  transport.answers.push({ method, path, status, body });
}

function runItem(): Record<string, unknown> {
  return {
    id: RUN,
    origin: "pwnagent",
    status: "running",
    started_at: "2027-01-01T10:00:00Z",
    ended_at: null,
    model_policy: null,
    host_request_budget: null,
    summary: null,
    last_event_id: 2,
  };
}

/** One `GET /hunt/events` row. */
function huntEvent(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: 1,
    run_id: RUN,
    ts: "2027-01-01T10:05:00Z",
    role: "checker",
    event_type: "progress",
    target_host: "api.target.test",
    payload: null,
    model_used: null,
    request_count: 0,
    ...overrides,
  };
}

let mounted: HTMLElement | null = null;

function registerWsHandler(): () => void {
  return () => {};
}

async function mount(run: Record<string, unknown>): Promise<HTMLElement> {
  const host = win.document.createElement("div") as unknown as HTMLElement;
  win.document.body.appendChild(host as never);
  mounted = host;
  preact.render(
    preact.h(ActivityView as never, {
      sessionName: SESSION,
      runId: RUN,
      run,
      hasActiveRuns: false,
      registerWsHandler,
      onOpenWorkspace: () => {},
    } as never),
    host as never,
  );
  return host;
}

/**
 * The text of every event line, as its parts (the `span`s of the line, in
 * order). Reading the parts instead of one concatenated string keeps clock
 * formatting and the spans' boundaries out of the assertion (`textContent` of
 * a `span` list pads every pair on its own).
 */
function eventLines(root: HTMLElement): string[][] {
  const list = root.querySelector('section[aria-label="Event timeline"] ul');
  if (!list) return [];
  return Array.from(list.querySelectorAll("li")).map((li) => {
    const line = li.querySelector("summary")?.firstElementChild ?? li.firstElementChild;
    return Array.from(line?.children ?? []).map((part) =>
      (part.textContent ?? "").replace(/\s+/g, " ").trim(),
    );
  });
}

afterEach(() => {
  if (mounted !== null) {
    preact.render(null, mounted as never);
    mounted.remove();
    mounted = null;
  }
});

reset();
answer("GET", "hunt/events", {
  events: [
    // A cleanup the server allowed without a pause — and, next to it, one
    // ordinary `progress` that must keep its own label.
    huntEvent({
      id: 1,
      payload: { reason: "self_cleanup", tool: "replay_flow", created_by_task: CREATED_BY_TASK },
    }),
    huntEvent({ id: 2, payload: { note: "plain step" } }),
  ],
  next_after_id: 2,
});
answer("GET", "hunt/runs/r-1/candidates", { candidates: [] });
answer("GET", "hunt/runs/r-1/approvals", { approvals: [] });
answer("GET", "hunt/runs/r-1/budget", {
  run_id: RUN,
  budget: null,
  hosts: [],
  total_spent: 0,
});

test("the cleanup line shows the note in the event type's place and an ordinary progress keeps its label", async () => {
  const root = await mount(runItem());
  await waitFor("the two event lines", () => eventLines(root).length === 2);

  // Newest first: the ordinary progress, then the cleanup. Each line is the
  // parts of its spans: clock, role, then either the event type or the note.
  const lines = eventLines(root);
  assert.equal(lines.length, 2, `two event lines: ${JSON.stringify(lines)}`);
  const progressParts = lines[0];
  const cleanupParts = lines[1];
  assert.equal(progressParts[2], "Progress", JSON.stringify(progressParts));
  assert.equal(progressParts.includes(CLEANUP_NOTE), false, JSON.stringify(progressParts));
  assert.equal(cleanupParts[2], CLEANUP_NOTE, JSON.stringify(cleanupParts));
  // The note takes the event type's place: no «Progress» word on that line.
  assert.equal(cleanupParts.includes("Progress"), false, JSON.stringify(cleanupParts));
  // The uuid of `created_by_task` stays out of the line.
  assert.equal(
    cleanupParts.some((part) => part.includes(CREATED_BY_TASK)),
    false,
    JSON.stringify(cleanupParts),
  );
  // The payload block of the cleanup still holds the raw payload, uuid and all.
  const cleanupLi = Array.from(
    root.querySelectorAll('section[aria-label="Event timeline"] ul li'),
  ).find((li) => (li.textContent ?? "").includes(CLEANUP_NOTE));
  assert.equal(cleanupLi === undefined, false, "the cleanup event line exists");
  const preText = cleanupLi?.querySelector("pre")?.textContent ?? "";
  assert.equal(preText.includes('"reason": "self_cleanup"'), true, preText);
  assert.equal(preText.includes(CREATED_BY_TASK), true, preText);
  // The note is painted in the warning colour (it stands out of the timeline).
  const noteSpan = Array.from(cleanupLi?.querySelectorAll("span") ?? []).find(
    (span) => (span.textContent ?? "").trim() === CLEANUP_NOTE,
  );
  assert.equal(
    noteSpan?.className.includes("text-warning-200") ?? false,
    true,
    noteSpan?.className ?? "(no span with the note)",
  );
  // Nothing else on screen claims the delete succeeded.
  const body = (root.textContent ?? "").toLowerCase();
  assert.equal(body.includes("deleted"), false, "the note never says it happened");
  assert.equal(body.includes("succeeded"), false, "the note never says it happened");
});
