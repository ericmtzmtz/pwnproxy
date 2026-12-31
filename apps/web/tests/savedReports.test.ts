/**
 * The saved-reports section (`components/reports/SavedReports.tsx`), mounted.
 *
 * The section reads the active session's reports (`/api/v1/pwnagent/reports*`)
 * and shows the list beside the reader, with the open report and the run
 * filter in the query string. These tests pin the behaviour the brief asks
 * for: the list shows title, label, agent, date, version; clicking one opens
 * it and writes `?report=`; a `404` says it is not in this session and keeps
 * the list; a `409` says there is no session; a late answer for a previous
 * report or a previous version never overwrites the current one; the download
 * goes through the token (no `<a href>` to the API) and names the file
 * `pwnagent-report-<id>.md`; a report older than the latest offers View latest;
 * `may_be_truncated` shows the contract sentence and `task_summary` says where
 * it came from.
 *
 * The network is stubbed at the calls-module boundary, so the real component
 * runs and only `apiFetch` is replaced. Invented data only.
 *
 * Run with `npm test` (node --test + happy-dom + typescript, already installed).
 */

import { test } from "node:test";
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

/** A queued network answer: the URL pattern, the status and the body. */
interface QueuedAnswer {
  /** Substring the requested URL must contain; `*` matches anything. */
  match: string;
  status: number;
  body: unknown;
  /** Resolve after this promise (used to make a late answer arrive last). */
  after?: Promise<void>;
  isBlob?: boolean;
}

interface Transport {
  answers: QueuedAnswer[];
  calls: string[];
  /** >0 while a held (`after`) answer has been delivered to the component. */
  heldDelivered: number;
}
const transport: Transport = { answers: [], calls: [], heldDelivered: 0 };
(globalThis as Record<string, unknown>).__savedReportsTransport = transport;

// `ts.transpileModule` emits `import { jsx } from "preact/jsx-runtime"`, the
// ESM entry of the package (`jsxRuntime.mjs`). Resolve it to that real file so
// the transpiled component uses the same Preact runtime the test renders with.
const require = createRequire(import.meta.url);
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "preact/jsx-runtime" || specifier === "preact/jsx-dev-runtime") {
      return next(JSX_RUNTIME_URL, context);
    }
    if (specifier === "@/core") {
      return next(
        "data:text/javascript," + encodeURIComponent("export const API_BASE = 'http://127.0.0.1:17171/api/v1';"),
        context,
      );
    }
    if (specifier === "@/api/client") {
      return next(
        "data:text/javascript," +
          encodeURIComponent(
            [
              "export async function apiFetch(input) {",
              "  const t = globalThis.__savedReportsTransport;",
              "  const url = String(input);",
              "  t.calls.push(url);",
              "  const hit = t.answers.findIndex((a) => a.match === '*' || url.includes(a.match));",
              "  if (hit === -1) throw new Error('unexpected request ' + url);",
              "  const answer = t.answers.splice(hit, 1)[0];",
              "  if (answer.after) await answer.after;",
              "  if (answer.isBlob) { const res = new Response(answer.body, { status: answer.status }); if (answer.after) t.heldDelivered += 1; return res; }",
              "  const res = new Response(JSON.stringify(answer.body), {",
              "    status: answer.status,",
              "    headers: { 'Content-Type': 'application/json' },",
              "  });",
              // A held answer is only counted once it is really handed back: the
              // tests that assert a late answer is dropped wait on this number.
              "  if (answer.after) t.heldDelivered += 1;",
              "  return res;",
              "}",
              "export function getToken() { return 'test-token'; }",
            ].join("\n"),
          ),
        context,
      );
    }
    // The role-name catalog and the copy helper touch browser APIs we do not
    // need here: empty catalog (raw role keys stay readable) and a no-op copy.
    if (specifier === "@/api/agents/calls") {
      return next(
        "data:text/javascript," +
          encodeURIComponent("export async function listAgents() { return { data: [] }; }"),
        context,
      );
    }
    if (specifier === "@/components/proxy/useCopyText") {
      return next(
        "data:text/javascript," +
          encodeURIComponent("export function useCopyText() { return async () => {}; }"),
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

// The DOM the island renders into (assigned before the component import). The
// window needs a real origin so the component's history calls are allowed.
const win = new Window({ url: "http://127.0.0.1:17172/reports" });
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;
// The section uses `window.dispatchEvent(new CustomEvent(...))` for toasts:
// happy-dom provides both. `navigator.clipboard` is unused (copy is stubbed).

const preact = await import("preact");
const { SavedReports } = await import(
  pathToFileURL(ROOT + "/src/components/reports/SavedReports.tsx").href
);

/** A summary row as the contract defines it. */
function summary(over: Record<string, unknown> = {}) {
  return {
    id: 1,
    version: 1,
    title: "Report one",
    run_id: "run-1",
    task_id: "task-1",
    agent: "pentest-report",
    created_at: "2026-12-30T10:00:00Z",
    finding_ids: [],
    source: "tool",
    validation: "unvalidated",
    validation_label: "Not validated",
    may_be_truncated: false,
    ...over,
  };
}

function detail(over: Record<string, unknown> = {}) {
  return {
    ...summary(over),
    markdown: "# Report body",
    versions: [{ id: 1, version: 1, created_at: "2026-12-30T10:00:00Z" }],
    ...over,
  };
}

/** Wait for pending microtasks and a couple of macrotasks (fetch stubs resolve at once). */
async function settle(): Promise<void> {
  for (let i = 0; i < 8; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * Wait until `predicate` is true, yielding to the event loop between checks.
 *
 * On a loaded machine a fixed number of macrotasks is not always enough: the
 * fetch stub chain and the component's render can take longer, and the
 * assertion would fail on a healthy render. Bounded, and a timeout is a
 * failure of its own: it names what was waited for instead of letting the
 * assertion after it report a confusing symptom.
 */
async function waitFor(
  predicate: () => boolean,
  what: string,
  timeoutMs = 5000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error(`waitFor timed out after ${timeoutMs} ms waiting for: ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/** Wait until the stubbed transport has been asked for `fragment`. */
function waitForCall(fragment: string, timeoutMs = 5000): Promise<void> {
  return waitFor(
    () => transport.calls.some((u) => u.includes(fragment)),
    `a request to ${fragment}`,
    timeoutMs,
  );
}

/** Wait until the transport has handed back `n` held (`after`) answers. */
function waitForHeldDelivered(n = 1, timeoutMs = 5000): Promise<void> {
  return waitFor(
    () => transport.heldDelivered >= n,
    `${n} held answer(s) delivered by the transport`,
    timeoutMs,
  );
}

/** Wait until the rendered text of `host` includes `fragment`. */
function waitForText(host: HTMLElement, fragment: string, timeoutMs = 5000): Promise<void> {
  return waitFor(
    () => (host.textContent ?? "").includes(fragment),
    `the rendered text to include ${JSON.stringify(fragment)} (got ${JSON.stringify((host.textContent ?? "").slice(0, 400))})`,
    timeoutMs,
  );
}

/** Mount the section with a given query string; returns the host element. */
function mount(search = ""): HTMLElement {
  win.history.replaceState({}, "", `http://127.0.0.1:17172/reports${search}`);
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  preact.render(preact.h(SavedReports as never, {}), host as never);
  return host as unknown as HTMLElement;
}

function unmount(host: HTMLElement): void {
  preact.render(null, host as never);
  host.remove();
}

test("the list shows title, validation label, agent, date and version", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary()], total: 1 } },
  ];
  transport.calls = [];
  const host = mount();
  await waitForText(host, "Report one");
  const text = host.textContent ?? "";
  assert.ok(text.includes("Report one"), "title");
  assert.ok(text.includes("Not validated"), "validation label verbatim");
  assert.ok(text.includes("Pentest report"), "agent name (from the role key)");
  assert.ok(text.includes("v1"), "version");
  // The date is rendered in the short locale format ("30 dic, …"); the day of
  // the stamp shows, which proves a formatted date is there.
  assert.ok(text.includes("30"), "date day");
  unmount(host);
});

test("nothing is asked before the reader is opened: `?report` opens the reader on mount", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 4 })], total: 1 } },
    { match: "/pwnagent/reports/4", status: 200, body: detail({ id: 4, markdown: "# Four" }) },
  ];
  transport.calls = [];
  const host = mount("?report=4");
  await waitForText(host, "Four");
  assert.ok(transport.calls.some((u) => u.includes("/pwnagent/reports/4")));
  assert.ok((host.textContent ?? "").includes("Four"));
  unmount(host);
});

test("choosing a report writes `?report=<id>` and opens it in the reader", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 7, title: "Seven" })], total: 1 } },
    { match: "/pwnagent/reports/7", status: 200, body: detail({ id: 7, title: "Seven", markdown: "# Seven body" }) },
  ];
  transport.calls = [];
  const host = mount();
  await waitForText(host, "Seven");
  const row = Array.from(host.querySelectorAll("button")).find((b) =>
    (b.textContent ?? "").includes("Seven"),
  ) as HTMLButtonElement | undefined;
  assert.ok(row, "report row button");
  row!.click();
  await waitForText(host, "Seven body");
  await waitForCall("/pwnagent/reports/7");
  assert.equal(win.location.search, "?report=7");
  assert.ok((host.textContent ?? "").includes("Seven body"));
  unmount(host);
});

test("a 404 on the open report says it is not in this session and keeps the list", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 2, title: "Kept" })], total: 1 } },
    { match: "/pwnagent/reports/9", status: 404, body: { detail: "Report 9 not found" } },
  ];
  const host = mount("?report=9");
  await waitForText(host, "Report not found");
  await waitForText(host, "Kept");
  const text = host.textContent ?? "";
  assert.ok(text.includes("not in this session"), "the missing message");
  assert.ok(text.includes("Report not found"));
  assert.ok(text.includes("Kept"), "the list is still rendered");
  unmount(host);
});

test("a 409 on the list says there is no active session", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 409, body: { detail: "No active session" } },
  ];
  const host = mount();
  await waitForText(host, "No active session");
  const text = host.textContent ?? "";
  assert.ok(text.includes("No active session"));
  assert.ok(text.toLowerCase().includes("sidebar"));
  unmount(host);
});

test("an older version warns and offers View latest, which opens the newest", async () => {
  const versions = [
    { id: 11, version: 1, created_at: "2026-12-30T10:00:00Z" },
    { id: 12, version: 2, created_at: "2026-12-30T11:00:00Z" },
  ];
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 12, version: 2 })], total: 1 } },
    { match: "/pwnagent/reports/11", status: 200, body: detail({ id: 11, version: 1, versions, markdown: "v1 body" }) },
    { match: "/pwnagent/reports/12", status: 200, body: detail({ id: 12, version: 2, versions, markdown: "v2 body" }) },
  ];
  const host = mount("?report=11");
  await waitForText(host, "newer version exists");
  let text = host.textContent ?? "";
  assert.ok(text.includes("newer version exists"), "the older-version warning");
  const latestButton = Array.from(host.querySelectorAll("button")).find((b) =>
    (b.textContent ?? "").includes("View latest"),
  ) as HTMLButtonElement | undefined;
  assert.ok(latestButton, "View latest button");
  latestButton!.click();
  await waitForText(host, "v2 body");
  await waitFor(() => !(host.textContent ?? "").includes("newer version exists"), "the warning gone on the latest");
  text = host.textContent ?? "";
  assert.equal(win.location.search, "?report=12");
  assert.ok(text.includes("v2 body"));
  assert.ok(!text.includes("newer version exists"), "the warning is gone on the latest");
  unmount(host);
});

test("may_be_truncated shows the contract sentence; false shows no such claim", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 5 })], total: 1 } },
    {
      match: "/pwnagent/reports/5",
      status: 200,
      body: detail({ id: 5, may_be_truncated: true, markdown: "cut" }),
    },
  ];
  const host = mount("?report=5");
  await waitForText(host, "This report may be incomplete.");
  assert.ok((host.textContent ?? "").includes("This report may be incomplete."));
  unmount(host);

  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 6 })], total: 1 } },
    {
      match: "/pwnagent/reports/6",
      status: 200,
      body: detail({ id: 6, may_be_truncated: false, markdown: "whole" }),
    },
  ];
  const host2 = mount("?report=6");
  await waitForText(host2, "whole");
  const text2 = host2.textContent ?? "";
  assert.ok(!text2.includes("This report may be incomplete."));
  assert.ok(!text2.toLowerCase().includes("complete"), "false is not a completeness claim");
  unmount(host2);
});

test("a task_summary source says 'Recovered from the task summary'", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 8 })], total: 1 } },
    {
      match: "/pwnagent/reports/8",
      status: 200,
      body: detail({ id: 8, source: "task_summary", markdown: "summary body" }),
    },
  ];
  const host = mount("?report=8");
  await waitForText(host, "Recovered from the task summary");
  assert.ok((host.textContent ?? "").includes("Recovered from the task summary"));
  unmount(host);
});

test("validation_label is shown as the server sent it", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 3, validation: "rejected", validation_label: "Rejected" })], total: 1 } },
    {
      match: "/pwnagent/reports/3",
      status: 200,
      body: detail({ id: 3, validation: "rejected", validation_label: "Rejected", markdown: "x" }),
    },
  ];
  const host = mount("?report=3");
  await waitForText(host, "Rejected");
  const text = host.textContent ?? "";
  assert.ok(text.includes("Rejected"));
  // Never colour alone: the badge carries a glyph too.
  const badge = host.querySelector("[data-validation=rejected]");
  assert.ok(badge, "validation badge present");
  assert.ok((badge?.textContent ?? "").length > "Rejected".length, "glyph before the label");
  unmount(host);
});

test("a late answer for an older report never overwrites the one now open", async () => {
  // Report 20 answers slowly; the reader moves to 21 and gets it immediately;
  // then 20's answer lands and must be dropped.
  let releaseSlow: () => void = () => {};
  const slow = new Promise<void>((resolve) => {
    releaseSlow = resolve;
  });
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 20, title: "Twenty" }), summary({ id: 21, title: "TwentyOne" })], total: 2 } },
    { match: "/pwnagent/reports/20", status: 200, body: detail({ id: 20, title: "Twenty", markdown: "OLD BODY" }), after: slow },
    { match: "/pwnagent/reports/21", status: 200, body: detail({ id: 21, title: "TwentyOne", markdown: "NEW BODY" }) },
  ];
  const host = mount("?report=20");
  await waitForText(host, "TwentyOne");
  // Wait for the held request to be issued (it is the one that blocks on `slow`).
  await waitForCall("/pwnagent/reports/20");
  // While 20 is still waiting, the reader opens 21 through the list row.
  const row = Array.from(host.querySelectorAll("button")).find((b) =>
    (b.textContent ?? "").includes("TwentyOne"),
  ) as HTMLButtonElement | undefined;
  assert.ok(row, "row for 21");
  row!.click();
  await waitForText(host, "NEW BODY");
  assert.ok((host.textContent ?? "").includes("NEW BODY"));
  // Release the slow answer now; it must not replace the newer report.
  releaseSlow();
  // Positive, observable event first: the transport handed the late answer
  // back to the component. Only then can the next render be inspected.
  await waitForHeldDelivered(1);
  await settle();
  const text = host.textContent ?? "";
  assert.ok(text.includes("NEW BODY"), "the newer report stays");
  assert.ok(!text.includes("OLD BODY"), "the late answer was dropped");
  unmount(host);
});

test("a late answer for a previous version never overwrites the current one", async () => {
  // v1 loads; v2 is asked for and answers slowly; the reader goes back to v1
  // (fast) before v2's answer lands; that answer must be dropped.
  let releaseSlow: () => void = () => {};
  const slow = new Promise<void>((resolve) => {
    releaseSlow = resolve;
  });
  const versions = [
    { id: 31, version: 1, created_at: "2026-12-30T10:00:00Z" },
    { id: 32, version: 2, created_at: "2026-12-30T11:00:00Z" },
  ];
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 31, version: 1 })], total: 1 } },
    { match: "/pwnagent/reports/31", status: 200, body: detail({ id: 31, version: 1, versions, markdown: "V1 BODY" }) },
    { match: "/pwnagent/reports/32", status: 200, body: detail({ id: 32, version: 2, versions, markdown: "V2 BODY" }), after: slow },
    { match: "/pwnagent/reports/31", status: 200, body: detail({ id: 31, version: 1, versions, markdown: "V1 BODY" }) },
  ];
  const host = mount("?report=31");
  await waitForText(host, "V1 BODY");
  assert.ok((host.textContent ?? "").includes("V1 BODY"));
  // Open v2 through the version selector: its answer is held.
  const select = host.querySelector("select[aria-label='Report version']") as HTMLSelectElement | null;
  assert.ok(select, "version selector");
  select!.value = "32";
  select!.dispatchEvent(new win.Event("change") as unknown as Event);
  // The held request must be issued before moving on (it is the one that blocks on `slow`).
  await waitForCall("/pwnagent/reports/32");
  await waitFor(() => win.location.search === "?report=32", "the query string to move to ?report=32");
  assert.equal(win.location.search, "?report=32");
  // Go back to v1 (fast answer) while v2 is still in flight.
  select!.value = "31";
  select!.dispatchEvent(new win.Event("change") as unknown as Event);
  await waitFor(() => win.location.search === "?report=31", "the query string to move back to ?report=31");
  await waitForText(host, "V1 BODY");
  assert.equal(win.location.search, "?report=31");
  assert.ok((host.textContent ?? "").includes("V1 BODY"));
  // Release v2's answer; it must not replace the version now on screen.
  releaseSlow();
  // Positive, observable event first: the transport handed the late answer
  // back to the component. Only then can the next render be inspected.
  await waitForHeldDelivered(1);
  await settle();
  const text = host.textContent ?? "";
  assert.ok(text.includes("V1 BODY"), "the current version stays");
  assert.ok(!text.includes("V2 BODY"), "the late answer of the previous version was dropped");
  unmount(host);
});

test("the version selector lists the versions and switches the open report", async () => {
  const versions = [
    { id: 41, version: 1, created_at: "2026-12-30T10:00:00Z" },
    { id: 42, version: 2, created_at: "2026-12-30T11:00:00Z" },
  ];
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 42, version: 2 })], total: 1 } },
    { match: "/pwnagent/reports/42", status: 200, body: detail({ id: 42, version: 2, versions, markdown: "V2 BODY" }) },
    { match: "/pwnagent/reports/41", status: 200, body: detail({ id: 41, version: 1, versions, markdown: "V1 BODY" }) },
  ];
  const host = mount("?report=42");
  await waitForText(host, "V2 BODY");
  const select = host.querySelector("select[aria-label='Report version']") as HTMLSelectElement | null;
  assert.ok(select, "version selector");
  assert.equal(select!.options.length, 2);
  select!.value = "41";
  select!.dispatchEvent(new win.Event("change") as unknown as Event);
  await waitForText(host, "V1 BODY");
  await waitForCall("/pwnagent/reports/41");
  assert.equal(win.location.search, "?report=41");
  assert.ok((host.textContent ?? "").includes("V1 BODY"));
  unmount(host);
});

test("the download goes through the token and names the file pwnagent-report-<id>.md", async () => {
  const downloads: string[] = [];
  const originalCreate = win.URL.createObjectURL;
  const originalRevoke = win.URL.revokeObjectURL;
  let revoked = 0;
  (win.URL as unknown as { createObjectURL: (b: Blob) => string }).createObjectURL = () => "blob:test-url";
  (win.URL as unknown as { revokeObjectURL: (u: string) => void }).revokeObjectURL = () => {
    revoked += 1;
  };
  (globalThis.URL as unknown as { createObjectURL: (b: Blob) => string }).createObjectURL = () => "blob:test-url";
  (globalThis.URL as unknown as { revokeObjectURL: (u: string) => void }).revokeObjectURL = () => {
    revoked += 1;
  };
  // Intercept the synthetic anchor click the download makes.
  const originalClick = win.HTMLAnchorElement.prototype.click;
  win.HTMLAnchorElement.prototype.click = function patched(this: HTMLAnchorElement) {
    downloads.push(`${this.download}|${this.href}`);
  } as never;

  transport.calls = [];
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 55 })], total: 1 } },
    { match: "/pwnagent/reports/55", status: 200, body: detail({ id: 55, markdown: "BODY" }) },
    {
      match: "/pwnagent/reports/55/download",
      status: 200,
      body: "# Downloaded",
      isBlob: true,
    },
  ];
  const host = mount("?report=55");
  await waitForText(host, "BODY");
  // No anchor anywhere points straight at the API (a direct href would send no token).
  const anchors = Array.from(host.querySelectorAll("a"));
  assert.ok(
    anchors.every((a) => !(a.getAttribute("href") ?? "").includes("/download")),
    "download must not be a plain <a href>",
  );
  const button = Array.from(host.querySelectorAll("button")).find((b) =>
    (b.textContent ?? "").includes("Download .md"),
  ) as HTMLButtonElement | undefined;
  assert.ok(button, "Download button");
  button!.click();
  await waitForCall("/pwnagent/reports/55/download");
  await waitFor(() => downloads.length === 1, "the download anchor to be clicked");
  assert.ok(
    transport.calls.some((u) => u.includes("/pwnagent/reports/55/download")),
    "the download asked the authenticated endpoint",
  );
  assert.deepEqual(downloads, ["pwnagent-report-55.md|blob:test-url"]);
  // The URL is released after a short grace period (the dedicated timing test
  // lives in savedReportsUi.test.ts); unmounting releases anything pending.
  unmount(host);
  // Preact runs effect cleanups after the commit; wait for the release itself.
  await waitFor(() => revoked >= 1, "the object URL to be released on unmount");
  assert.ok(revoked >= 1, "the object URL is released");

  win.HTMLAnchorElement.prototype.click = originalClick;
  win.URL.createObjectURL = originalCreate;
  win.URL.revokeObjectURL = originalRevoke;
});

test("a failed download shows the error instead of saving nothing silently", async () => {
  const toasts: string[] = [];
  const listener = (event: Event) => {
    const detail = (event as CustomEvent).detail as { message?: string; severity?: string } | undefined;
    toasts.push(`${detail?.severity ?? ""}:${detail?.message ?? ""}`);
  };
  win.addEventListener("pwnproxy-toast", listener as EventListener);
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 66 })], total: 1 } },
    { match: "/pwnagent/reports/66", status: 200, body: detail({ id: 66, markdown: "BODY" }) },
    { match: "/pwnagent/reports/66/download", status: 500, body: { detail: "boom" }, isBlob: true },
  ];
  const host = mount("?report=66");
  await waitForText(host, "BODY");
  const button = Array.from(host.querySelectorAll("button")).find((b) =>
    (b.textContent ?? "").includes("Download .md"),
  ) as HTMLButtonElement | undefined;
  button!.click();
  await waitForCall("/pwnagent/reports/66/download");
  await waitFor(
    () => toasts.some((t) => t.startsWith("error:") && t.includes("Download failed")),
    `an error toast for the failed download (got ${JSON.stringify(toasts)})`,
  );
  assert.ok(
    toasts.some((t) => t.startsWith("error:") && t.includes("Download failed")),
    `error toast expected, got ${JSON.stringify(toasts)}`,
  );
  win.removeEventListener("pwnproxy-toast", listener as EventListener);
  unmount(host);
});

test("the run filter is visible, filters the list, and one click removes it", async () => {
  transport.answers = [
    { match: "run_id=run-9", status: 200, body: { items: [summary({ id: 70, run_id: "run-9", title: "Filtered" })], total: 1 } },
    { match: "/pwnagent/reports", status: 200, body: { items: [summary({ id: 71, title: "Every report" })], total: 1 } },
  ];
  transport.calls = [];
  const host = mount("?run_id=run-9");
  await waitForText(host, "Filtered");
  let text = host.textContent ?? "";
  assert.ok(text.includes("Showing reports from one run"), "the chip says the list is filtered");
  // The run id is an internal UUID: it travels in the query, never on screen.
  assert.ok(!text.includes("run-9"), "the filter does not print the run id");
  assert.ok(text.includes("Filtered"));
  const clear = Array.from(host.querySelectorAll("button")).find((b) =>
    (b.textContent ?? "").includes("Clear filter"),
  ) as HTMLButtonElement | undefined;
  assert.ok(clear, "Clear filter button");
  clear!.click();
  await waitForText(host, "Every report");
  await waitFor(() => win.location.search === "", "the query string to clear the run filter");
  text = host.textContent ?? "";
  assert.equal(win.location.search, "");
  assert.ok(text.includes("Every report"));
  assert.ok(text.includes("run-9") === false, "the run id is never printed");
  assert.ok(transport.calls.some((u) => u.includes("run_id=run-9")), "the filter was sent to the server");
  unmount(host);
});

test("with more than a page of reports, Load more asks the next offset and shows the total", async () => {
  const firstPage = Array.from({ length: 50 }, (_, i) => summary({ id: 100 - i, title: `R${100 - i}` }));
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: firstPage, total: 120 } },
    { match: "/pwnagent/reports?limit=50&offset=50", status: 200, body: { items: [summary({ id: 50, title: "R50" })], total: 120 } },
  ];
  transport.calls = [];
  const host = mount();
  await waitForText(host, "R100");
  const more = Array.from(host.querySelectorAll("button")).find((b) =>
    (b.textContent ?? "").includes("Load more"),
  ) as HTMLButtonElement | undefined;
  assert.ok(more, "Load more button");
  assert.ok((more!.textContent ?? "").includes("120"), "shows the total");
  more!.click();
  await waitForText(host, "R50");
  await waitForCall("offset=50");
  assert.ok(transport.calls.some((u) => u.includes("offset=50")));
  assert.ok((host.textContent ?? "").includes("R50"), "the second page is appended");
  unmount(host);
});

test("an empty session explains how a report appears", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [], total: 0 } },
  ];
  const host = mount();
  await waitForText(host, "No agent reports saved yet");
  const text = host.textContent ?? "";
  assert.ok(text.includes("No agent reports saved yet"));
  assert.ok(text.includes("save_report"));
  unmount(host);
});

test("a failed list shows Retry, and Retry asks again", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 500, body: { detail: "boom" } },
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 90, title: "Recovered" })], total: 1 } },
  ];
  const host = mount();
  await waitForText(host, "Reports unavailable");
  assert.ok((host.textContent ?? "").includes("Reports unavailable"));
  const retry = Array.from(host.querySelectorAll("button")).find((b) =>
    (b.textContent ?? "").includes("Retry"),
  ) as HTMLButtonElement | undefined;
  assert.ok(retry, "Retry button");
  retry!.click();
  await waitForText(host, "Recovered");
  assert.ok((host.textContent ?? "").includes("Recovered"));
  unmount(host);
});

test("the reader links to the run of the report, never to a route that does not exist", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 95 })], total: 1 } },
    { match: "/pwnagent/reports/95", status: 200, body: detail({ id: 95, run_id: "run-77", task_id: "task-9" }) },
  ];
  const host = mount("?report=95");
  await waitFor(() => host.querySelector("a[data-view-run]") !== null, "the reader with its View run link");
  const anchors = Array.from(host.querySelectorAll("a")).map((a) => a.getAttribute("href") ?? "");
  assert.ok(anchors.some((h) => h.startsWith("/agents?run=run-77")), `run link: ${JSON.stringify(anchors)}`);
  assert.ok(
    anchors.every((h) => !h.includes("/finding") && !h.includes("/task/")),
    "no invented finding/task route",
  );
  unmount(host);
});
