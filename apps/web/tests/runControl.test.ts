/**
 * Pause / resume logic (`src/components/agents/runControl.ts`), pure: the
 * view reads the server's `autonomy` object (`docs/api.md` "Pause and
 * resume") and the error the call throws keeps `status`, `code`, `text` and
 * `run_id`.
 *
 * The calls module is imported through the same resolver hook the other
 * `*Calls` tests use, so `runControlError` is exercised against the REAL
 * thrown error and not a hand-built look-alike.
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
(globalThis as Record<string, unknown>).__runControlCallsTransport = transport;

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
              "  const t = globalThis.__runControlCallsTransport;",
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
const { runControlError, runControlView } = await import(
  "../src/components/agents/runControl.ts"
);
import type { RunAutonomy } from "../src/api/pwnagent/types.ts";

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
      since: "2026-12-31T11:05:00Z",
    },
    end_reason: null,
    mode: null,
    next_attempt: null,
    limits: null,
    usage: null,
    ...over,
  };
}

test("paused: Continue offered, Pause not, server text kept", () => {
  assert.deepEqual(runControlView(autonomy()), {
    showPause: false,
    showResume: true,
    pausing: false,
    resumeNote: null,
    label: "Paused: Paused by a person",
    pauseText: "Paused by a person",
    paused: true,
    endReasonText: null,
  });
});

test("pausing: Pause not offered, Continue only when the server says can_resume, and it is NOT paused yet", () => {
  // The in-flight turn was accepted but not cut yet: the server still allows
  // resuming (it cancels the pause), so Continue appears. `paused` stays false
  // (only `state === "paused"`): the tasks are still being worked on.
  const pausing = runControlView(
    autonomy({
      state: "pausing",
      state_label: "Pausing",
      can_pause: false,
      can_resume: true,
    }),
  );
  assert.equal(pausing.pausing, true);
  assert.equal(pausing.paused, false);
  assert.equal(pausing.showResume, true);
  assert.equal(pausing.showPause, false);
  // can_resume false: no Continue, and no invented note either (the server
  // sent no reason).
  const blocked = runControlView(
    autonomy({ state: "pausing", state_label: "Pausing", can_pause: false, can_resume: false }),
  );
  assert.equal(blocked.showResume, false);
  assert.equal(blocked.resumeNote, null);
  // Already active again: no resume on a run the server says is running.
  const live = runControlView(
    autonomy({ state: "running", state_label: "Running", can_pause: true, can_resume: true }),
  );
  assert.deepEqual(live.showPause, true);
  assert.equal(live.showResume, false);
  assert.equal(live.paused, false);
  assert.equal(live.pauseText, null);
});

test("resume_blocked_reason is shown as the note, never a derived sentence", () => {
  const blocked = runControlView(
    autonomy({
      can_resume: false,
      can_pause: true,
      resume_blocked_reason: "Another run is active; finish or pause it first",
    }),
  );
  assert.equal(blocked.showResume, false);
  // can_pause true is the server's flag; the page does not second-guess it.
  assert.equal(blocked.showPause, true);
  assert.equal(blocked.resumeNote, "Another run is active; finish or pause it first");
  // Blank reasons are no note.
  const blank = runControlView(autonomy({ can_resume: false, resume_blocked_reason: "   " }));
  assert.equal(blank.resumeNote, null);
});

test("absent or null autonomy offers no button at all (older server, external run)", () => {
  for (const value of [null, undefined]) {
    assert.deepEqual(runControlView(value), {
      showPause: false,
      showResume: false,
      pausing: false,
      resumeNote: null,
      label: "",
      pauseText: null,
      paused: false,
      endReasonText: null,
    });
  }
  // A closed run: the server says it cannot pause or resume.
  const closed = runControlView(
    autonomy({
      state: "closed",
      state_label: "Closed",
      can_pause: false,
      can_resume: false,
      pause: null,
    }),
  );
  assert.equal(closed.showPause, false);
  assert.equal(closed.showResume, false);
  assert.equal(closed.paused, false);
});

test("end_reason is accepted as null and as {code, text}", () => {
  assert.equal(runControlView(autonomy({ end_reason: null })).paused, true);
  const withReason = runControlView(
    autonomy({ end_reason: { code: "completed", text: "Run completed" } }),
  );
  // The pause view does not invent a word for it; the state still reads paused.
  assert.equal(withReason.paused, true);
  // On a PAUSED run the pause's reason is the one that shows: the end reason
  // is not surfaced there.
  assert.equal(withReason.endReasonText, null);
});

test("closed: endReasonText is the server's sentence verbatim; null, blank or a raw string shows nothing", () => {
  const closed = autonomy({
    state: "closed",
    state_label: "Closed",
    can_pause: false,
    can_resume: false,
    pause: null,
  });
  assert.equal(
    runControlView({ ...closed, end_reason: { code: "closed_by_person", text: "Closed by a person" } })
      .endReasonText,
    "Closed by a person",
  );
  // An unknown code with a sentence is shown as it comes; the code is not translated.
  assert.equal(
    runControlView({ ...closed, end_reason: { code: "some_future_code", text: "Ended by a future rule" } })
      .endReasonText,
    "Ended by a future rule",
  );
  for (const end_reason of [null, undefined, { code: "closed_by_person", text: "" }, { code: "inactive", text: "   " }]) {
    assert.equal(runControlView({ ...closed, end_reason }).endReasonText, null);
  }
  // An older server's raw string is not the {code, text} object: never invented.
  assert.equal(
    runControlView({ ...closed, end_reason: "closed_by_person" as unknown as RunAutonomy["end_reason"] })
      .endReasonText,
    null,
  );
  // A run that is not closed (running) never surfaces an end reason.
  assert.equal(
    runControlView({
      ...autonomy({ state: "running", state_label: "Running", pause: null, can_pause: true, can_resume: false }),
      end_reason: { code: "inactive", text: "Ended after a period without activity" },
    }).endReasonText,
    null,
  );
});

test("pausePwnAgentRun: POST /runs/{id}/pause with no body, answers the run (200 {run})", async () => {
  transport.calls.length = 0;
  transport.answers.length = 0;
  const run = {
    id: "run-1",
    origin: "pwnagent",
    status: "paused",
    started_at: "2026-12-31T11:00:00Z",
    ended_at: null,
    model_policy: null,
    host_request_budget: 400,
    summary: null,
    last_event_id: 1,
    autonomy: autonomy(),
  };
  transport.answers.push({ status: 200, body: { run } });
  assert.deepEqual(await calls.pausePwnAgentRun("run-1"), { run });
  assert.deepEqual(transport.calls, ["http://127.0.0.1:17171/api/v1/pwnagent/runs/run-1/pause"]);
});

test("resumePwnAgentRun: encodes the id and keeps the 409 code, text and run_id of the other run", async () => {
  transport.calls.length = 0;
  transport.answers.length = 0;
  transport.answers.push({
    status: 409,
    body: {
      detail: {
        code: "other_run_active",
        text: "Another run is active; finish or pause it first",
        run_id: "run-active-9",
      },
    },
  });
  await assert.rejects(
    () => calls.resumePwnAgentRun("run 1/2"),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      const cause = err as {
        name?: unknown;
        status?: unknown;
        code?: unknown;
        text?: unknown;
        runId?: unknown;
      };
      assert.equal(cause.name, "PwnAgentRunControlError");
      assert.equal(cause.status, 409);
      assert.equal(cause.code, "other_run_active");
      assert.equal(cause.text, "Another run is active; finish or pause it first");
      assert.equal(cause.runId, "run-active-9");
      // And the reader built on it: the sentence plus the slot holder's id.
      assert.deepEqual(runControlError(err), {
        text: "Another run is active; finish or pause it first",
        otherRunId: "run-active-9",
      });
      return true;
    },
  );
  assert.deepEqual(transport.calls, [
    "http://127.0.0.1:17171/api/v1/pwnagent/runs/run%201%2F2/resume",
  ]);
});

test("pause/resume errors without a run_id: run_closed keeps its code, 404/403 keep their text", async () => {
  const cases: Array<{
    status: number;
    body: unknown;
    code: string | null;
    text: string;
  }> = [
    {
      status: 409,
      body: { detail: { code: "run_closed", text: "The run is already closed" } },
      code: "run_closed",
      text: "The run is already closed",
    },
    {
      status: 409,
      body: { detail: { code: "scope_disabled", text: "Target scope is off" } },
      code: "scope_disabled",
      text: "Target scope is off",
    },
    { status: 404, body: { detail: "run not found" }, code: null, text: "run not found" },
    { status: 403, body: { detail: "This token cannot write" }, code: null, text: "This token cannot write" },
  ];
  for (const item of cases) {
    transport.calls.length = 0;
    transport.answers.length = 0;
    transport.answers.push({ status: item.status, body: item.body });
    await assert.rejects(
      () => calls.pausePwnAgentRun("run-1"),
      (err: unknown) => {
        const cause = err as { status?: unknown; code?: unknown; text?: unknown; runId?: unknown };
        assert.equal(cause.status, item.status);
        assert.equal(cause.code, item.code);
        assert.equal(cause.text, item.text);
        assert.equal(cause.runId, null);
        // The reader: the server's text, no other run named.
        assert.deepEqual(runControlError(err), { text: item.text, otherRunId: null });
        return true;
      },
    );
  }
  // A generic Error keeps its message; garbage falls back to a sentence.
  assert.deepEqual(runControlError(new Error("boom")), { text: "boom", otherRunId: null });
  assert.deepEqual(runControlError(null), { text: "The request failed.", otherRunId: null });
  assert.deepEqual(runControlError({}), { text: "The request failed.", otherRunId: null });
});
