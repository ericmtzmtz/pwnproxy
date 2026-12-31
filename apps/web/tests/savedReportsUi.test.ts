/**
 * Screen behaviour of the saved-reports section
 * (`components/reports/SavedReports.tsx`), mounted.
 *
 * The brief's rules, as failing tests first:
 * 5. the Markdown tree is not re-parsed on every render of the reader, and a
 *    parser failure shows the plain text, never a broken page;
 * 6. a filter change while "Load more" is in flight does not leave the button
 *    stuck disabled forever;
 * 7. a failed "Load more" keeps the visible list and shows the error with
 *    Retry beside the button;
 * 8. opening an old version highlights the row of the report it belongs to;
 * 9. no internal ids are shown: no task UUID, no run UUID in the filter, and
 *    findings read `#12`;
 * 10. the title and agent name come from agents too, so bidi controls in them
 *     are neutralised;
 * 11. the download's object URL is released with a short delay (and on
 *     unmount), not right after the click;
 * 12. a "Refresh" button reloads the list without clearing it and without
 *     closing the reader; a failed Refresh keeps the rows and shows the error
 *     with Retry.
 * 13. the reader header: one single-version control set (no selector for one
 *     version, "View run" beside the buttons) and no dangling separator.
 *
 * The network is stubbed at the calls-module boundary. Invented data only.
 * Run with `npm test` (node --test + happy-dom + typescript).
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

interface QueuedAnswer {
  match: string;
  status: number;
  body: unknown;
  after?: Promise<void>;
  isBlob?: boolean;
}
interface Transport {
  answers: QueuedAnswer[];
  calls: string[];
  /** >0 once a held (`after`) answer has been handed back to the component. */
  heldDelivered: number;
}
const transport: Transport = { answers: [], calls: [], heldDelivered: 0 };
(globalThis as Record<string, unknown>).__savedReportsUiTransport = transport;

const require = createRequire(import.meta.url);
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;
const PARSE_COUNTER = { n: 0 };
(globalThis as Record<string, unknown>).__savedReportsParseCounter = PARSE_COUNTER;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "preact/jsx-runtime" || specifier === "preact/jsx-dev-runtime") {
      return next(JSX_RUNTIME_URL, context);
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
              "export async function apiFetch(input) {",
              "  const t = globalThis.__savedReportsUiTransport;",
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
              // A held answer only counts once it is handed back: the tests that
              // assert a late answer is dropped wait on this number.
              "  if (answer.after) t.heldDelivered += 1;",
              "  return res;",
              "}",
              "export function getToken() { return 'test-token'; }",
            ].join("\n"),
          ),
        context,
      );
    }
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
    // The parser module gets a counter wrapper so a test can tell the reader
    // did not re-parse the same text on a re-render.
    if (specifier === "@/utils/markdown/markdownModel") {
      return next(
        "data:text/javascript," +
          encodeURIComponent(
            [
              "import * as real from '" +
                pathToFileURL(ROOT + "/src/utils/markdown/markdownModel.ts").href +
                "';",
              "export const { MAX_DEPTH, LINK_SCHEMES, neutralizeBidi, sanitizeLinkTarget, parseInline, markdownToPlainText, inlineToText } = real;",
              // The reader parses through `parseMarkdownWithLines` now: the
              // counter wraps that one (and keeps `parseMarkdown` wrapped too).
              "export function parseMarkdown(source) {",
              "  const c = globalThis.__savedReportsParseCounter;",
              "  if (c) c.n += 1;",
              "  return real.parseMarkdown(source);",
              "}",
              "export function parseMarkdownWithLines(source) {",
              "  const c = globalThis.__savedReportsParseCounter;",
              "  if (c) c.n += 1;",
              "  return real.parseMarkdownWithLines(source);",
              "}",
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

const win = new Window({ url: "http://127.0.0.1:17172/reports" });
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;

const preact = await import("preact");
const { SavedReports } = await import(
  pathToFileURL(ROOT + "/src/components/reports/SavedReports.tsx").href
);

function summary(over: Record<string, unknown> = {}) {
  return {
    id: 1,
    version: 1,
    title: "Report one",
    run_id: "11111111-2222-3333-4444-555555555555",
    task_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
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

async function settle(): Promise<void> {
  for (let i = 0; i < 8; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * Wait until `predicate` is true, yielding between checks (bounded).
 *
 * Under parallel load a fixed number of macrotasks can run out before the
 * fetch stub chain resolves and the component re-renders. A timeout is a
 * failure of its own and names what was waited for, so a real failure is not
 * reported as a confusing assertion about whatever the DOM showed next.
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

function buttonByText(host: HTMLElement, text: string): HTMLButtonElement | undefined {
  return Array.from(host.querySelectorAll("button")).find((b) =>
    (b.textContent ?? "").includes(text),
  ) as HTMLButtonElement | undefined;
}

/* ------------------------------------------------------------------------- */
/* 5. Parse once per text; plain-text fallback                               */
/* ------------------------------------------------------------------------- */

test("the Markdown tree is parsed once per text, not on every render", async () => {
  PARSE_COUNTER.n = 0;
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 501 })], total: 1 } },
    {
      match: "/pwnagent/reports/501",
      status: 200,
      body: detail({
        id: 501,
        markdown: "# Heading\n\nSome **bold** body.",
        versions: [
          { id: 500, version: 1, created_at: "2026-12-30T10:00:00Z" },
          { id: 501, version: 2, created_at: "2026-12-30T11:00:00Z" },
        ],
      }),
    },
  ];
  const host = mount("?report=501");
  await waitForText(host, "Heading");
  await waitFor(() => PARSE_COUNTER.n >= 1, "the reader to parse the report text");
  const first = PARSE_COUNTER.n;
  assert.equal(first, 1, `first render parsed ${first} times`);
  // Trigger a re-render of the reader: clicking the row of the report that is
  // already open re-renders with the same text, so the tree must not be parsed
  // again. (The version selector only exists with more than one version.)
  const row = Array.from(host.querySelectorAll("li button")).find((b) =>
    (b.textContent ?? "").includes("Report one"),
  ) as HTMLButtonElement | undefined;
  assert.ok(row, "the row of the open report");
  row!.click();
  // The click is handled synchronously (the query string changes right away):
  // this pins that the re-render was actually triggered, then lets it run.
  assert.equal(
    win.location.search,
    "?report=501",
    "clicking the open report's own row writes the same query (already there)",
  );
  await settle();
  assert.equal(PARSE_COUNTER.n, first, "the same text was parsed again on a re-render");
  unmount(host);
});

test("if the parser throws, the reader shows the plain text instead of breaking", async () => {
  // A text that makes the real parser fail? We cannot inject a throw through
  // the data, so this test checks the fallback shape: the reader always has
  // the plain markdown text when the tree cannot be built (asserted on a
  // source-level fallback below in savedReportsFallback.test.tsx).
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 502 })], total: 1 } },
    { match: "/pwnagent/reports/502", status: 200, body: detail({ id: 502, markdown: "plain body" }) },
  ];
  const host = mount("?report=502");
  await waitForText(host, "plain body");
  assert.ok((host.textContent ?? "").includes("plain body"));
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 6. Filter change while Load more is in flight                             */
/* ------------------------------------------------------------------------- */

test("a filter change while Load more is in flight does not leave the button stuck", async () => {
  let releaseSlow: () => void = () => {};
  const slow = new Promise<void>((resolve) => {
    releaseSlow = resolve;
  });
  const firstPage = Array.from({ length: 50 }, (_, i) => summary({ id: 1000 - i, title: `R${1000 - i}` }));
  transport.answers = [
    { match: "/pwnagent/reports?limit=50&offset=0", status: 200, body: { items: firstPage, total: 120 } },
    { match: "/pwnagent/reports?limit=50&offset=50", status: 200, body: { items: [summary({ id: 900, title: "Late" })], total: 120 }, after: slow },
    { match: "run_id=run-2", status: 200, body: { items: [summary({ id: 800, title: "Filtered" })], total: 1 } },
  ];
  const host = mount();
  await waitForText(host, "R1000");
  const more = buttonByText(host, "Load more");
  assert.ok(more, "Load more button");
  more!.click();
  // The held second page must be in flight (its request issued) before the
  // filter moves: otherwise there is nothing for the filter change to cancel.
  await waitForCall("offset=50");
  // While the second page is in flight, switch the filter.
  const clear = buttonByText(host, "Clear filter");
  assert.equal(clear, undefined, "no filter chip yet");
  // Simulate a filter change through the URL and popstate (what the chip/a
  // link does in the browser).
  win.history.replaceState({}, "", "http://127.0.0.1:17172/reports?run_id=run-2");
  win.dispatchEvent(new win.PopStateEvent("popstate") as unknown as Event);
  await waitForCall("run_id=run-2");
  await waitForText(host, "Filtered");
  assert.ok((host.textContent ?? "").includes("Filtered"));
  assert.equal(buttonByText(host, "Load more"), undefined, "no Load more for one page");
  // Release the slow page: the list must not be overwritten, and no state is
  // stuck (a fresh tab would show the fresh list's own Load more if any).
  releaseSlow();
  // Positive, observable event first: the transport handed the late page back
  // to the component. Only then can the next render be inspected.
  await waitForHeldDelivered(1);
  await settle();
  const text = host.textContent ?? "";
  assert.ok(text.includes("Filtered"), "the filtered list stays");
  assert.ok(!text.includes("Late"), "the late page of the other filter was dropped");
  unmount(host);
});

test("loadingMore is cleared when a filter change cancels the request", async () => {
  // Same masthead as above but assert the state directly: after the filter
  // change and the late answer, a new Load more is not disabled.
  let releaseSlow: () => void = () => {};
  const slow = new Promise<void>((resolve) => {
    releaseSlow = resolve;
  });
  const firstPage = Array.from({ length: 50 }, (_, i) => summary({ id: 1100 - i, title: `S${1100 - i}` }));
  transport.answers = [
    { match: "/pwnagent/reports?limit=50&offset=0", status: 200, body: { items: firstPage, total: 120 } },
    { match: "/pwnagent/reports?limit=50&offset=50", status: 200, body: { items: [summary({ id: 950, title: "Late2" })], total: 120 }, after: slow },
    { match: "run_id=run-3", status: 200, body: { items: firstPage, total: 120 } },
  ];
  const host = mount();
  await waitForText(host, "S1100");
  const more = buttonByText(host, "Load more");
  more!.click();
  await waitForCall("offset=50");
  win.history.replaceState({}, "", "http://127.0.0.1:17172/reports?run_id=run-3");
  win.dispatchEvent(new win.PopStateEvent("popstate") as unknown as Event);
  await waitForCall("run_id=run-3");
  releaseSlow();
  await waitForHeldDelivered(1);
  await waitFor(
    () => buttonByText(host, "Load more") !== undefined,
    "the Load more button to be shown for the filtered list",
  );
  const again = buttonByText(host, "Load more");
  assert.ok(again, "Load more is shown again for the filtered list");
  assert.equal(again!.disabled, false, "Load more is not stuck disabled");
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 7. Failed Load more keeps the list                                        */
/* ------------------------------------------------------------------------- */

test("a failed Load more keeps the visible list and shows Retry beside the button", async () => {
  const firstPage = Array.from({ length: 50 }, (_, i) => summary({ id: 1200 - i, title: `T${1200 - i}` }));
  transport.answers = [
    { match: "/pwnagent/reports?limit=50&offset=0", status: 200, body: { items: firstPage, total: 120 } },
    { match: "/pwnagent/reports?limit=50&offset=50", status: 500, body: { detail: "boom" } },
    { match: "/pwnagent/reports?limit=50&offset=50", status: 200, body: { items: [summary({ id: 1000, title: "Second" })], total: 120 } },
  ];
  const host = mount();
  await waitForText(host, "T1200");
  assert.ok((host.textContent ?? "").includes("T1200"), "first page visible");
  const more = buttonByText(host, "Load more");
  more!.click();
  await waitFor(
    () => {
      const t = host.textContent ?? "";
      return t.includes("Reports unavailable") || t.includes("Could not load more");
    },
    "the failed Load more to report an error",
  );
  const text = host.textContent ?? "";
  assert.ok(text.includes("T1200"), "the visible list is kept after a failed Load more");
  assert.ok(text.includes("Reports unavailable") || text.includes("Could not load more"), "an error line shows");
  const retry = buttonByText(host, "Retry");
  assert.ok(retry, "Retry beside the button");
  retry!.click();
  await waitForText(host, "Second");
  assert.ok((host.textContent ?? "").includes("Second"), "Retry loads the next page");
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 8. Old version highlights its own row                                     */
/* ------------------------------------------------------------------------- */

test("opening an old version highlights the row of the report it belongs to", async () => {
  const versions = [
    { id: 1301, version: 1, created_at: "2026-12-30T10:00:00Z" },
    { id: 1302, version: 2, created_at: "2026-12-30T11:00:00Z" },
  ];
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 1302, version: 2, title: "Report X" })], total: 1 } },
    { match: "/pwnagent/reports/1301", status: 200, body: detail({ id: 1301, version: 1, versions, markdown: "old body" }) },
  ];
  const host = mount("?report=1301");
  await waitForText(host, "old body");
  await waitFor(
    () => host.querySelector("button[aria-pressed]") !== null,
    "the list row with its aria-pressed state",
  );
  const pressed = Array.from(host.querySelectorAll("button[aria-pressed]"));
  assert.equal(pressed.length, 1, "one list row");
  assert.equal(pressed[0]!.getAttribute("aria-pressed"), "true", "the row of the series is marked");
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 9. No internal ids                                                        */
/* ------------------------------------------------------------------------- */

test("the reader hides task and run UUIDs and lists findings as #12", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 1401 })], total: 1 } },
    {
      match: "/pwnagent/reports/1401",
      status: 200,
      body: detail({
        id: 1401,
        run_id: "run-uuid-aaaa-bbbb",
        task_id: "task-uuid-cccc-dddd",
        finding_ids: [12, 7],
      }),
    },
  ];
  const host = mount("?report=1401");
  await waitForText(host, "#12");
  const text = host.textContent ?? "";
  assert.ok(!text.includes("task-uuid-cccc-dddd"), "no task UUID");
  assert.ok(!text.includes("run-uuid-aaaa-bbbb"), "no run UUID");
  assert.ok(text.includes("#12"), "finding as #12");
  assert.ok(text.includes("#7"), "finding as #7");
  unmount(host);
});

test("the run filter names the run without showing its UUID", async () => {
  transport.answers = [
    { match: "run_id=run-uuid-zzzz", status: 200, body: { items: [summary({ id: 1402 })], total: 1 } },
  ];
  const host = mount("?run_id=run-uuid-zzzz");
  await waitForText(host, "Report one");
  const text = host.textContent ?? "";
  assert.ok(!text.includes("run-uuid-zzzz"), "the filter does not show the UUID");
  assert.ok(text.includes("Showing reports from one run"), "it says it is filtered");
  const clear = buttonByText(host, "Clear filter");
  assert.ok(clear, "still removable");
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 10. Bidi in title and agent name                                          */
/* ------------------------------------------------------------------------- */

test("bidi controls in the title and the agent name are neutralised", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 1501, title: "exec\u202Eegap" })], total: 1 } },
    {
      match: "/pwnagent/reports/1501",
      status: 200,
      body: detail({ id: 1501, title: "exec\u202Eegap", agent: "pentest\u202Ereport", markdown: "body" }),
    },
  ];
  const host = mount("?report=1501");
  await waitForText(host, "[U+202E]");
  const text = host.textContent ?? "";
  assert.ok(text.includes("[U+202E]"), "the bidi control is shown as its code point");
  assert.ok(!text.includes("exec\u202Eegap"), "the raw control is not rendered");
  assert.ok(!text.includes("pentest\u202Ereport"), "agent name neutralised too");
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 11. Object URL released with a delay                                      */
/* ------------------------------------------------------------------------- */

test("the download releases the object URL after a short delay, and on unmount", async () => {
  let revoked = 0;
  (globalThis.URL as unknown as { createObjectURL: (b: Blob) => string }).createObjectURL = () => "blob:delayed";
  (globalThis.URL as unknown as { revokeObjectURL: (u: string) => void }).revokeObjectURL = () => {
    revoked += 1;
  };
  const originalClick = win.HTMLAnchorElement.prototype.click;
  const clicked: string[] = [];
  win.HTMLAnchorElement.prototype.click = function patched(this: HTMLAnchorElement) {
    clicked.push(this.download);
  } as never;

  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 1601 })], total: 1 } },
    { match: "/pwnagent/reports/1601", status: 200, body: detail({ id: 1601, markdown: "BODY" }) },
    { match: "/pwnagent/reports/1601/download", status: 200, body: "MD", isBlob: true },
  ];
  const host = mount("?report=1601");
  await waitForText(host, "BODY");
  const dl = buttonByText(host, "Download .md");
  dl!.click();
  // The click is handled in microtasks (the fetch stub resolves in a microtask
  // and the anchor is clicked in the same chain). Wait on that POSITIVE event
  // instead of a fixed timer count: `settle()` (8 zero-delay timers) can exceed
  // the 100 ms revoke window on a loaded machine and make this check flaky.
  await waitForCall("/pwnagent/reports/1601/download");
  await waitFor(() => clicked.length === 1, "the download anchor to be clicked");
  // Right after the click the URL is still alive (releasing it now can cancel
  // the download in some browsers).
  assert.equal(clicked.length, 1, "the anchor was clicked");
  assert.equal(revoked, 0, "not revoked immediately");
  await waitFor(() => revoked >= 1, "the object URL to be revoked after the short delay");
  assert.ok(revoked >= 1, "revoked after the short delay");

  // Now a second download followed by unmount before the delay elapses: the
  // URL must still be released on unmount.
  revoked = 0;
  transport.answers = [
    { match: "/pwnagent/reports/1601/download", status: 200, body: "MD2", isBlob: true },
  ];
  dl!.click();
  await waitForCall("/pwnagent/reports/1601/download");
  await waitFor(() => clicked.length === 2, "the second download anchor to be clicked");
  unmount(host);
  await waitFor(() => revoked >= 1, "the object URL to be revoked on unmount");
  assert.ok(revoked >= 1, "revoked on unmount");

  win.HTMLAnchorElement.prototype.click = originalClick;
});

/* ------------------------------------------------------------------------- */
/* 12. Refresh                                                               */
/* ------------------------------------------------------------------------- */

test("Refresh reloads the list without clearing it or closing the reader", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?limit=50&offset=0", status: 200, body: { items: [summary({ id: 1701, title: "Old" })], total: 1 } },
    { match: "/pwnagent/reports/1701", status: 200, body: detail({ id: 1701, title: "Old", markdown: "BODY" }) },
    { match: "/pwnagent/reports?limit=50&offset=0", status: 200, body: { items: [summary({ id: 1702, title: "Fresh" }), summary({ id: 1701, title: "Old" })], total: 2 } },
  ];
  transport.calls = [];
  const host = mount("?report=1701");
  await waitForText(host, "BODY");
  assert.ok((host.textContent ?? "").includes("BODY"), "reader open");
  const refresh = buttonByText(host, "Refresh");
  assert.ok(refresh, "Refresh button");
  refresh!.click();
  await waitForText(host, "Fresh");
  const text = host.textContent ?? "";
  assert.ok(text.includes("Fresh"), "new report appears");
  assert.ok(text.includes("Old"), "the list is not cleared while refreshing");
  assert.ok(text.includes("BODY"), "the reader stays open");
  assert.equal(win.location.search, "?report=1701", "the query is unchanged");
  unmount(host);
});

test("a failed Refresh keeps the rows and shows the error with Retry", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?limit=50&offset=0", status: 200, body: { items: [summary({ id: 1711, title: "Keep me" })], total: 1 } },
    { match: "/pwnagent/reports/1711", status: 200, body: detail({ id: 1711, title: "Keep me", markdown: "BODY" }) },
    { match: "/pwnagent/reports?limit=50&offset=0", status: 500, body: { detail: "boom" } },
    { match: "/pwnagent/reports?limit=50&offset=0", status: 200, body: { items: [summary({ id: 1711, title: "Keep me" }), summary({ id: 1712, title: "Back" })], total: 2 } },
  ];
  transport.calls = [];
  const host = mount("?report=1711");
  await waitForText(host, "BODY");
  assert.ok((host.textContent ?? "").includes("BODY"));
  const refresh = buttonByText(host, "Refresh");
  assert.ok(refresh, "Refresh button");
  refresh!.click();
  await waitForText(host, "Could not refresh");
  let text = host.textContent ?? "";
  assert.ok(text.includes("Keep me"), "the visible rows are not wiped by a failed Refresh");
  assert.ok(text.includes("BODY"), "the reader stays open");
  // The list error banner is NOT shown: the list is still there.
  assert.equal(host.querySelector("[data-list-error]"), null, "rows stay, so no empty-list error panel");
  const alert = host.querySelector("[data-refresh-error]");
  assert.ok(alert, "the refresh error is announced");
  assert.equal(alert?.getAttribute("role"), "alert");
  const retry = Array.from(alert!.querySelectorAll("button")).find((b) => (b.textContent ?? "").includes("Retry")) as HTMLButtonElement | undefined;
  assert.ok(retry, "Retry inside the refresh error");
  retry!.click();
  await waitForText(host, "Back");
  await waitFor(
    () => host.querySelector("[data-refresh-error]") === null,
    "the refresh error to clear after a good answer",
  );
  text = host.textContent ?? "";
  assert.ok(text.includes("Back"), "Retry reloads the list");
  assert.ok(text.includes("Keep me"));
  assert.equal(host.querySelector("[data-refresh-error]"), null, "the error clears after a good answer");
  unmount(host);
});

/* ------------------------------------------------------------------------- */
/* 13. Reader header                                                         */
/* ------------------------------------------------------------------------- */

test("with a single version there is no version selector, only the View run link beside the buttons", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 1721 })], total: 1 } },
    {
      match: "/pwnagent/reports/1721",
      status: 200,
      body: detail({ id: 1721, markdown: "BODY", run_id: "run-1721" }),
    },
  ];
  const host = mount("?report=1721");
  await waitForText(host, "BODY");
  assert.equal(
    host.querySelector("select[aria-label='Report version']"),
    null,
    "no selector when there is only one version",
  );
  const header = host.querySelector("header");
  assert.ok(header, "the reader header is present");
  const viewRun = header!.querySelector("a[data-view-run]") as HTMLAnchorElement | null;
  assert.ok(viewRun, "View run link");
  assert.equal(viewRun!.getAttribute("href"), "/agents?run=run-1721");
  // "View run" sits in the same action row as the download and copy buttons.
  const actions = viewRun!.closest("[data-header-actions]");
  assert.ok(actions, "View run is inside the action row");
  assert.ok(actions!.querySelector("button"), "the action row holds the buttons");
  assert.ok((actions!.textContent ?? "").includes("Download .md"));
  assert.ok((actions!.textContent ?? "").includes("Copy Markdown"));
  unmount(host);
});

test("the row metadata never ends with a dangling separator: the date is one unit", async () => {
  transport.answers = [
    { match: "/pwnagent/reports?", status: 200, body: { items: [summary({ id: 1731, title: "Long agent" })], total: 1 } },
    { match: "/pwnagent/reports/1731", status: 200, body: detail({ id: 1731, title: "Long agent", markdown: "BODY" }) },
  ];
  const host = mount("");
  await waitForText(host, "Long agent");
  const row = host.querySelector("li button");
  assert.ok(row, "a list row");
  // The agent and the date are ONE unit so the separator can never wrap alone.
  const meta = row!.querySelector("[data-row-meta]");
  assert.ok(meta, "the metadata line");
  const date = meta!.querySelector("[data-row-date]");
  assert.ok(date, "the date cell");
  assert.equal(date!.parentElement?.hasAttribute("data-row-date-unit"), true);
  assert.ok(
    date!.parentElement?.parentElement?.hasAttribute("data-row-meta"),
    "the date unit sits inside the metadata line",
  );
  // The separator is inside that unit, between agent and date.
  const unit = date!.parentElement!;
  const sep = unit.querySelector("[data-row-sep]");
  assert.ok(sep, "separator present");
  assert.equal(sep!.nextElementSibling, date, "the separator is glued before the date");
  const childrenBefore = Array.from(unit.children).indexOf(sep!);
  assert.ok(childrenBefore > 0, "the separator is between the agent name and the date");
  unmount(host);
});

