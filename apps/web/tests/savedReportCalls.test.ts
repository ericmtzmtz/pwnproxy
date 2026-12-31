/**
 * Saved-reports API calls (`api/pwnagent/reports/calls.ts`).
 *
 * The contract is the four routes under `/api/v1/pwnagent/reports` in
 * `docs/api.md`: `GET /` with `run_id`/`limit`/`offset`, `GET /{id}`, and
 * `GET /{id}/download` (Markdown attachment), plus `409` without a session and
 * `404` for an unknown report. The transport is stubbed by replacing the
 * module's `apiFetch` through a resolver shim: the REAL calls module runs and
 * only the network is replaced.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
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
  if (!/\.[cm]?[jt]sx?$/.test(path) && existsSync(path + ".ts")) return url.replace(/\/$/, "") + ".ts";
  if (existsSync(path + "/index.ts")) return url.replace(/\/$/, "") + "/index.ts";
  return url;
}

function virtual(source: string): string {
  return "data:text/javascript," + encodeURIComponent(source);
}

/**
 * A stubbed transport: `apiFetch` answers what the next queued response says
 * and records the URL it was asked for, so the test asserts both.
 */
const transport = {
  calls: [] as string[],
  next: null as { status: number; body: unknown; isBlob?: boolean } | null,
};
(globalThis as Record<string, unknown>).__savedReportTransport = transport;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "@/core") {
      return next(
        virtual(
          "export const API_BASE = 'http://127.0.0.1:17171/api/v1'; export const API_HOST = '127.0.0.1:17171';",
        ),
        context,
      );
    }
    // `api/client.ts` would pull in `localStorage`; the calls module only needs
    // `apiFetch`, so the stub records the URL and answers the queued response.
    if (specifier === "@/api/client") {
      return next(
        virtual(
          [
            "export async function apiFetch(input) {",
            "  const t = globalThis.__savedReportTransport;",
            "  t.calls.push(String(input));",
            "  const answer = t.next ?? { status: 500, body: null };",
            "  if (answer.isBlob) return new Response(answer.body, { status: answer.status });",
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

const calls = await import(
  pathToFileURL(ROOT + "/src/api/pwnagent/reports/calls.ts").href
);
const { ApiRequestError } = await import(
  pathToFileURL(ROOT + "/src/api/requestError.ts").href
);

function queue(status: number, body: unknown) {
  transport.next = { status, body };
}

test("listSavedReports asks for the contract's query and returns the parsed page", async () => {
  transport.calls = [];
  queue(200, { items: [], total: 0 });
  const result = await calls.listSavedReports({ runId: "run-1", limit: 50, offset: 100 });
  assert.deepEqual(result, { items: [], total: 0 });
  assert.deepEqual(transport.calls, [
    "http://127.0.0.1:17171/api/v1/pwnagent/reports?run_id=run-1&limit=50&offset=100",
  ]);
});

test("listSavedReports without filters asks the bare route", async () => {
  transport.calls = [];
  queue(200, { items: [], total: 0 });
  await calls.listSavedReports();
  assert.deepEqual(transport.calls, ["http://127.0.0.1:17171/api/v1/pwnagent/reports"]);
});

test("getSavedReport asks /reports/{id} and reads the detail", async () => {
  transport.calls = [];
  const detail = {
    id: 12,
    version: 2,
    title: "Report",
    run_id: "run-1",
    task_id: "task-1",
    agent: "pentest-report",
    created_at: "2026-12-30T10:00:00Z",
    finding_ids: [1, 2],
    source: "tool",
    validation: "confirmed",
    validation_label: "Confirmed",
    may_be_truncated: false,
    markdown: "# Report",
    versions: [{ id: 12, version: 2, created_at: "2026-12-30T10:00:00Z" }],
  };
  queue(200, detail);
  assert.deepEqual(await calls.getSavedReport(12), detail);
  assert.deepEqual(transport.calls, ["http://127.0.0.1:17171/api/v1/pwnagent/reports/12"]);
});

test("a 409 from the list is an ApiRequestError carrying the status", async () => {
  queue(409, { detail: "No active session - select or create a session first" });
  await assert.rejects(
    calls.listSavedReports(),
    (err: unknown) => {
      assert.ok(err instanceof ApiRequestError);
      assert.equal(err.status, 409);
      return true;
    },
  );
});

test("a 404 from a report detail is an ApiRequestError carrying the status", async () => {
  queue(404, { detail: "Report 99 not found" });
  await assert.rejects(
    calls.getSavedReport(99),
    (err: unknown) => {
      assert.ok(err instanceof ApiRequestError);
      assert.equal(err.status, 404);
      return true;
    },
  );
});

test("a 422 keeps the server's detail message", async () => {
  queue(422, { detail: "markdown is too large" });
  await assert.rejects(calls.getSavedReport(1), /markdown is too large/);
});

test("the download reads the blob from /reports/{id}/download", async () => {
  transport.calls = [];
  transport.next = { status: 200, body: "# Body", isBlob: true };
  const blob = await calls.fetchSavedReportMarkdown(5);
  assert.equal(await blob.text(), "# Body");
  assert.deepEqual(transport.calls, [
    "http://127.0.0.1:17171/api/v1/pwnagent/reports/5/download",
  ]);
});

test("a failed download throws with its status", async () => {
  transport.next = { status: 404, body: JSON.stringify({ detail: "Report 5 not found" }), isBlob: true };
  await assert.rejects(
    calls.fetchSavedReportMarkdown(5),
    (err: unknown) => err instanceof ApiRequestError && err.status === 404,
  );
});

test("the attachment name is `pwnagent-report-<id>.md`", () => {
  assert.equal(calls.savedReportFilename({ id: 7 }), "pwnagent-report-7.md");
  assert.equal(calls.savedReportFilename({ id: 1234 }), "pwnagent-report-1234.md");
});
