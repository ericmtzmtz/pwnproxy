/**
 * The light-board contract at the calls boundary
 * (`api/pwnagent/calls.ts`, `docs/api.md` «Light board and task detail»):
 *
 * - `GET /pwnagent/board?summary=preview` is what a board read asks for;
 * - `GET /pwnagent/board/{task_id}` is the whole task (`{data: task}`), and a
 *   `404` reaches the caller as a `PwnAgentRequestError` with `status: 404`;
 * - a `401`/`500` keeps the status too (the panel tells «gone» from «failed»).
 *
 * The network is stubbed at `apiFetch`; the real calls module runs. Every
 * assertion reads the URL's parsed query (never a substring search over the
 * URL: CodeQL flags `includes` on URLs as an incomplete check).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { existsSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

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

interface Answer {
  status: number;
  body: unknown;
}
const transport: { calls: string[]; answers: Answer[] } = { calls: [], answers: [] };
(globalThis as Record<string, unknown>).__agentBoardCallsTransport = transport;

registerHooks({
  resolve(specifier, context, next) {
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
              "export async function apiFetch(input) {",
              "  const t = globalThis.__agentBoardCallsTransport;",
              "  const url = String(input);",
              "  t.calls.push(url);",
              "  const answer = t.answers.shift();",
              "  if (!answer) throw new Error('no stubbed answer for ' + url);",
              "  return new Response(JSON.stringify(answer.body), {",
              "    status: answer.status,",
              "    headers: { 'Content-Type': 'application/json' },",
              "  });",
              "}",
              "export function getToken() { return 'test-token'; }",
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
});

const calls = await import("../src/api/pwnagent/calls.ts");

function parseCall(raw: string): { path: string; query: Record<string, string> } {
  const url = new URL(raw);
  return {
    path: url.pathname,
    query: Object.fromEntries(url.searchParams.entries()),
  };
}

const PREVIEW_TASK = {
  id: "task-1",
  run_id: "run-1",
  title: "Check the login form",
  role: "api-audit",
  role_version: 1,
  host: null,
  question: null,
  hypothesis: null,
  request: null,
  expected: null,
  budget: null,
  status: "done",
  priority: 50,
  parent_id: null,
  created_by: "human",
  created_at: "2026-12-31T00:00:00Z",
  updated_at: "2026-12-31T00:01:00Z",
  closed_at: null,
  summary: "x".repeat(300),
  summary_truncated: true,
  agent_state: null,
};

test("listPwnAgentBoard asks the preview mode by its query parameter, keeping the filters", async () => {
  transport.calls.length = 0;
  transport.answers.length = 0;
  transport.answers.push({ status: 200, body: { data: [PREVIEW_TASK] } });
  const res = await calls.listPwnAgentBoard({ runId: "run-7", status: "done", summary: "preview" });
  assert.deepEqual(res, { data: [PREVIEW_TASK] });
  assert.equal(transport.calls.length, 1);
  assert.deepEqual(parseCall(transport.calls[0] ?? ""), {
    path: "/api/v1/pwnagent/board",
    query: { run_id: "run-7", status: "done", summary: "preview" },
  });
});

test("listPwnAgentBoard without summary sends no summary parameter (whole board)", async () => {
  transport.calls.length = 0;
  transport.answers.length = 0;
  transport.answers.push({ status: 200, body: { data: [] } });
  await calls.listPwnAgentBoard({ runId: "run-7" });
  assert.deepEqual(parseCall(transport.calls[0] ?? ""), {
    path: "/api/v1/pwnagent/board",
    query: { run_id: "run-7" },
  });
});

test("getPwnAgentTask asks GET /pwnagent/board/{task_id} and unwraps {data}", async () => {
  transport.calls.length = 0;
  transport.answers.length = 0;
  const whole = { ...PREVIEW_TASK, summary: `${"x".repeat(300)} and the rest`, summary_truncated: false };
  transport.answers.push({ status: 200, body: { data: whole } });
  const task = await calls.getPwnAgentTask("task 1/2");
  assert.deepEqual(task, whole);
  assert.deepEqual(parseCall(transport.calls[0] ?? ""), {
    path: "/api/v1/pwnagent/board/task%201%2F2",
    query: {},
  });
});

test("getPwnAgentTask: a 404 is a PwnAgentRequestError carrying status 404 and the detail", async () => {
  transport.calls.length = 0;
  transport.answers.length = 0;
  transport.answers.push({ status: 404, body: { detail: "Task not found" } });
  await assert.rejects(
    () => calls.getPwnAgentTask("task-9"),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.equal((err as { status?: unknown }).status, 404);
      assert.equal(err.message, "Task not found");
      return true;
    },
  );
});

test("getPwnAgentTask: a 500 keeps its own status (never mistaken for «gone»)", async () => {
  transport.calls.length = 0;
  transport.answers.length = 0;
  transport.answers.push({ status: 500, body: {} });
  await assert.rejects(
    () => calls.getPwnAgentTask("task-9"),
    (err: unknown) => {
      assert.equal((err as { status?: unknown }).status, 500);
      assert.equal((err as Error).message, "Request failed (500)");
      return true;
    },
  );
});

test("getPwnAgentTask: a 409 (no active session) keeps its own status too", async () => {
  transport.calls.length = 0;
  transport.answers.length = 0;
  transport.answers.push({ status: 409, body: { detail: "No active session" } });
  await assert.rejects(
    () => calls.getPwnAgentTask("task-9"),
    (err: unknown) => {
      assert.equal((err as { status?: unknown }).status, 409);
      assert.equal((err as Error).message, "No active session");
      return true;
    },
  );
});
