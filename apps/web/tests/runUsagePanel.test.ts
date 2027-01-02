/**
 * DOM behaviour of the run state dialog's usage panel and next-attempt line
 * (Preact + happy-dom, real mount) and of the chip that hosts them.
 * Contract: `docs/api.md` "Pause and resume" (`run.autonomy` of
 * `GET /pwnagent/state`) — the text is `runUsageModel`, the data `runState`.
 *
 * Covers what the pure models cannot see:
 *
 * - each row prints its label and figure ("$1.25 of $5.00", "$1.25" with no
 *   limit, "Not measured · limit $5.00" when only the limit is known), the bar
 *   exists ONLY when the server published both sides, and its `aria-valuetext`
 *   is the row's own text;
 * - "Not measured" prints in grey with no bar, never as a zero;
 * - a zero the server DID measure prints as a zero and gets a bar;
 * - the bar's tone is neutral until 0.8 and the warning token from 0.8 (1.0
 *   included: a reached limit pauses, it does not fail — never red);
 * - the unknown-cost note prints under the cost row;
 * - several hosts collapse into a `<details>` "N hosts" and the exhausted one
 *   says "Exhausted";
 * - with the panel on screen the `<dl>`'s Cost and Requests rows are gone;
 *   without it they stay as they were;
 * - an external run has no panel at all;
 * - the next attempt prints with its countdown and attempt number and the
 *   server's reason verbatim (`<b>` is text, not markup), without `at` the
 *   title alone, and a paused run has none;
 * - the header shows the short "Retrying in 3m 20s" next to the chip while the
 *   dialog is closed;
 * - the dialog scrolls its body and keeps Close in a fixed footer.
 *
 * Invented data only. No network, and nothing waits on the wall clock: see
 * `PINNED_NOW` below. Comparison rule of this file: an `assert.*` NEVER
 * receives a DOM node (a failing `assert.equal(node, x)` prints the whole
 * happy-dom document); the helpers return booleans and strings only.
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

const require = createRequire(import.meta.url);
const PREACT_DIST = pathToFileURL(require.resolve("preact/package.json")).href.replace(/\/package\.json$/, "");
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;
const HOOKS_URL = pathToFileURL(require.resolve("preact/hooks")).href;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "preact/jsx-runtime" || specifier === "preact/jsx-dev-runtime") {
      return next(JSX_RUNTIME_URL, context);
    }
    if (specifier === "preact") return next(`${PREACT_DIST}/dist/preact.mjs`, context);
    if (specifier === "preact/hooks") return next(HOOKS_URL, context);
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

// A mounted component and happy-dom leave timers behind: say when we are done.
process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

// Pin the clock BEFORE anything is imported: `useNow` (the shared one-second
// clock of the page) captures `Date.now()` once when its module loads, and the
// countdown leaves read it through `useNow`. Pinning the wall clock makes the
// expected countdown text exact ("45s", "3m 20s") whatever the real time is.
// The REAL wall clock stays reachable through `realNow` — `waitFor` needs it
// (a frozen `Date.now` would never reach a deadline).
// No `setInterval` from that shared clock ever runs: with the global timer
// stubbed to an opaque handle neither the module's `window.setInterval` nor a
// leftover tick survives to keep the event loop alive.
const PINNED_NOW = Date.parse("2026-12-31T11:00:00.000Z");
const realNow = Date.now;
const noInterval = (() => 0) as unknown as typeof setInterval;
Date.now = () => PINNED_NOW;
globalThis.setInterval = noInterval;

const preact = await import("preact");
const { RunUsagePanel, usageMeterClass, usageRowText, USAGE_WARNING_RATIO } = await import(
  pathToFileURL(ROOT + "/src/components/agents/RunUsagePanel.tsx").href
);
const { RunStateChip } = await import(
  pathToFileURL(ROOT + "/src/components/agents/RunStateChip.tsx").href
);
const { runStateView } = await import(
  pathToFileURL(ROOT + "/src/components/agents/runState.ts").href
);

/* ------------------------------------------------------------------------- */
/* Fixtures and helpers                                                      */
/* ------------------------------------------------------------------------- */

function autonomy(over: Record<string, unknown> = {}) {
  return {
    state: "running",
    state_label: "Running",
    can_pause: true,
    can_resume: false,
    resume_blocked_reason: null,
    pause: null,
    end_reason: null,
    mode: "ask_me",
    next_attempt: null,
    limits: { cost_usd: 5, duration_s: 14400, llm_calls: 1000, requests_per_host: 1000, idle_turns: 5 },
    usage: {
      cost_usd: 1.25,
      cost_unknown_calls: 0,
      duration_s: 8100,
      llm_calls: 120,
      idle_turns: 2,
      requests: [
        { host: "a.test", sent: 40, exhausted: false },
        { host: "b.test", sent: 260, exhausted: true },
      ],
    },
    ...over,
  };
}

function runItem(over: Record<string, unknown> = {}) {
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
  };
}

function view(over: { autonomy?: unknown; pwnagent?: boolean; runStatus?: string; terminal?: boolean } = {}) {
  return runStateView({
    run: runItem(over.pwnagent === false ? { origin: "external" } : {}),
    runStatus: over.runStatus ?? "running",
    tasks: [],
    turns: [],
    loading: false,
    terminal: over.terminal ?? false,
    pwnagent: over.pwnagent ?? true,
    totalRequests: 214,
    pendingApprovals: [],
    waitingForPerson: 0,
    originNote: null,
    formatDate: (ts) => ts,
    autonomy: over.autonomy === undefined ? autonomy() : (over.autonomy as never),
  });
}

/** Every host mounted in a test: afterEach unmounts and removes all of them. */
const hosts: HTMLElement[] = [];

function mountPanel(v = view()): HTMLElement {
  const host = win.document.createElement("div") as unknown as HTMLElement;
  hosts.push(host);
  win.document.body.appendChild(host as never);
  preact.render(
    preact.h(RunUsagePanel as never, {
      usage: v.usage,
      modeLabel: v.modeLabel,
      nextAttempt: v.nextAttempt,
    } as never),
    host as never,
  );
  return host;
}

let chipHost: HTMLElement | null = null;

function chipEl(over: Parameters<typeof view>[0], open: boolean): unknown {
  return preact.h(
    RunStateChip as never,
    {
      state: view(over),
      open,
      onOpenChange: (next: boolean) => {
        if (chipHost !== null) preact.render(chipEl(over, next), chipHost as never);
      },
      onOpenTask: () => {},
    } as never,
  );
}

function mountChip(over: Parameters<typeof view>[0] = {}, open = true): HTMLElement {
  const host = win.document.createElement("div") as unknown as HTMLElement;
  hosts.push(host);
  win.document.body.appendChild(host as never);
  chipHost = host;
  preact.render(chipEl(over, open), host as never);
  return host;
}

afterEach(() => {
  chipHost = null;
  for (const host of hosts) {
    preact.render(null, host as never);
    host.remove();
  }
  hosts.length = 0;
});

/**
 * Wait until `predicate` is true, yielding to the event loop between checks.
 * Never a fixed sleep of its own beyond the 5 ms poll, and bounded with the
 * REAL wall clock (`realNow`): `Date.now` is frozen to `PINNED_NOW` in this
 * file, so the deadline cannot come from it.
 */
async function waitFor(what: string, predicate: () => boolean, timeoutMs = 5000): Promise<void> {
  const deadline = realNow() + timeoutMs;
  while (!predicate()) {
    if (realNow() > deadline) throw new Error(`waitFor timed out after ${timeoutMs} ms waiting for: ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/** The first element matching `selector`, or a failure naming the selector. */
function el(root: HTMLElement, selector: string): HTMLElement {
  const found = root.querySelector(selector);
  assert.equal(found !== null, true, `expected ${selector}`);
  return found as unknown as HTMLElement;
}

function has(root: HTMLElement, selector: string): boolean {
  return root.querySelector(selector) !== null;
}

function count(root: HTMLElement, selector: string): number {
  return root.querySelectorAll(selector).length;
}

function textOf(root: HTMLElement, selector: string): string {
  return (el(root, selector).textContent ?? "").trim();
}

function attr(root: HTMLElement, selector: string, name: string): string | null {
  return el(root, selector).getAttribute(name);
}

function classOf(root: HTMLElement, selector: string): string {
  return el(root, selector).className;
}

/* ------------------------------------------------------------------------- */
/* Pure helpers                                                              */
/* ------------------------------------------------------------------------- */

test("usageRowText: figure and limit on one line, figure alone with no limit, Not measured with a limit only", () => {
  assert.equal(usageRowText({ usedText: "$1.25", limitText: "$5.00" }), "$1.25 of $5.00");
  assert.equal(usageRowText({ usedText: "$1.25", limitText: null }), "$1.25");
  assert.equal(usageRowText({ usedText: "Not measured", limitText: "$5.00" }), "Not measured · limit $5.00");
  assert.equal(usageRowText({ usedText: "Not measured", limitText: null }), "Not measured");
});

test("usageMeterClass: neutral below 0.8, warning from 0.8 (1.0 included), never a failure token", () => {
  assert.equal(USAGE_WARNING_RATIO, 0.8);
  assert.deepEqual(
    [0, 0.25, 0.79, 0.8, 0.9, 1].map((r) => usageMeterClass(r)),
    ["bg-primary-500", "bg-primary-500", "bg-primary-500", "bg-warning-500", "bg-warning-500", "bg-warning-500"],
  );
  for (const r of [0, 0.5, 0.8, 1]) {
    assert.equal(usageMeterClass(r).includes("danger"), false, "a reached limit is a pause, never a failure");
  }
});

/* ------------------------------------------------------------------------- */
/* The panel                                                                 */
/* ------------------------------------------------------------------------- */

test("each row prints its label and figure; the bar exists with a limit and carries the row's text", () => {
  const root = mountPanel();
  assert.equal(textOf(root, "h3"), "Usage and limits");
  assert.equal(textOf(root, "[data-run-usage-mode]"), "Ask me");
  assert.equal(textOf(root, "[data-run-usage-figure='cost_usd']"), "$1.25 of $5.00");
  assert.equal(textOf(root, "[data-run-usage-figure='duration_s']"), "2h 15m of 4h 00m");
  assert.equal(textOf(root, "[data-run-usage-figure='llm_calls']"), "120 of 1000");
  assert.equal(textOf(root, "[data-run-usage-figure='requests_per_host']"), "260 of 1000");
  assert.equal(textOf(root, "[data-run-usage-figure='idle_turns']"), "2 of 5");
  const labels = Array.from(root.querySelectorAll("li[data-run-usage-row]")).map(
    (li) => (li.querySelector("span")?.textContent ?? "").trim(),
  );
  assert.deepEqual(labels, [
    "Cost",
    "Active time",
    "Model calls",
    "Requests per host",
    "Turns without progress",
  ]);
  assert.equal(attr(root, "[data-run-usage-meter='cost_usd']", "role"), "progressbar");
  assert.equal(attr(root, "[data-run-usage-meter='cost_usd']", "aria-label"), "Cost used");
  assert.equal(attr(root, "[data-run-usage-meter='cost_usd']", "aria-valuetext"), "$1.25 of $5.00");
  assert.equal(attr(root, "[data-run-usage-meter='cost_usd']", "aria-valuemin"), "0");
  assert.equal(attr(root, "[data-run-usage-meter='cost_usd']", "aria-valuemax"), "100");
  assert.equal(attr(root, "[data-run-usage-meter='cost_usd']", "aria-valuenow"), "25");
  assert.equal(attr(root, "[data-run-usage-meter='cost_usd']", "data-run-usage-tone"), "neutral");
  assert.equal(count(root, "[data-run-usage-meter]"), 5, "five rows, five bars: every figure had a limit");
});

test("no limit: the figure prints alone and NO bar is rendered", () => {
  const root = mountPanel(view({ autonomy: autonomy({ limits: null }) }));
  assert.equal(textOf(root, "[data-run-usage-figure='cost_usd']"), "$1.25");
  assert.equal(textOf(root, "[data-run-usage-figure='duration_s']"), "2h 15m");
  assert.equal(textOf(root, "[data-run-usage-figure='requests_per_host']"), "260");
  assert.equal(count(root, "[role='progressbar']"), 0, "no bar without a limit");
  assert.equal(has(root, "[data-run-usage-tone]"), false);
});

test("a measured zero prints a zero and gets a bar; a missing figure reads Not measured in grey with no bar", () => {
  const root = mountPanel(
    view({
      autonomy: autonomy({
        usage: {
          cost_usd: 0,
          cost_unknown_calls: 0,
          duration_s: null,
          llm_calls: null,
          idle_turns: null,
          requests: null,
        },
      }),
    }),
  );
  assert.equal(textOf(root, "[data-run-usage-figure='cost_usd']"), "$0.00 of $5.00");
  assert.equal(classOf(root, "[data-run-usage-figure='cost_usd']"), "text-neutral-100");
  assert.equal(attr(root, "[data-run-usage-meter='cost_usd']", "aria-valuetext"), "$0.00 of $5.00");
  assert.equal(attr(root, "[data-run-usage-meter='cost_usd']", "aria-valuenow"), "0");
  const expected: Array<[string, string]> = [
    ["duration_s", "Not measured · limit 4h 00m"],
    ["llm_calls", "Not measured · limit 1000"],
    ["requests_per_host", "Not measured · limit 1000"],
    ["idle_turns", "Not measured · limit 5"],
  ];
  for (const [key, text] of expected) {
    assert.equal(textOf(root, `[data-run-usage-figure='${key}']`), text);
    assert.equal(classOf(root, `[data-run-usage-figure='${key}']`), "text-neutral-400", `${key} is painted grey`);
    assert.equal(has(root, `[data-run-usage-meter='${key}']`), false, `${key} has no bar`);
  }
  assert.equal(count(root, "[role='progressbar']"), 1, "only the measured zero has a bar");
});

test("the bar turns warning at 0.8 and stays neutral at 0.79; 1.0 is warning, never danger", () => {
  const root = mountPanel(
    view({
      autonomy: autonomy({
        limits: { cost_usd: 5, duration_s: 100, llm_calls: 100, requests_per_host: 100, idle_turns: 100 },
        usage: {
          cost_usd: 3.95, // 0.79
          cost_unknown_calls: 0,
          duration_s: 80, // 0.80
          llm_calls: 100, // 1.00
          idle_turns: 0,
          requests: [{ host: "a.test", sent: 50, exhausted: false }],
        },
        mode: null,
      }),
    }),
  );
  assert.equal(attr(root, "[data-run-usage-meter='cost_usd']", "data-run-usage-tone"), "neutral");
  assert.equal(attr(root, "[data-run-usage-meter='duration_s']", "data-run-usage-tone"), "warning");
  assert.equal(attr(root, "[data-run-usage-meter='llm_calls']", "data-run-usage-tone"), "warning");
  assert.equal(attr(root, "[data-run-usage-meter='idle_turns']", "data-run-usage-tone"), "neutral");
  assert.equal(attr(root, "[data-run-usage-meter='llm_calls']", "aria-valuenow"), "100");
  assert.equal(attr(root, "[data-run-usage-meter='llm_calls']", "aria-valuetext"), "100 of 100");
  const llmHtml = el(root, "[data-run-usage-meter='llm_calls']").innerHTML;
  assert.equal(llmHtml.includes("bg-warning-500"), true, "the fill of 1.0 is the warning token");
  assert.equal(llmHtml.includes("danger"), false, "a reached limit is never painted as a failure");
  assert.equal(has(root, "[data-run-usage-mode]"), false, "no mode label when the server sent none");
});

test("the unknown-cost note prints under the cost row, verbatim", () => {
  const root = mountPanel(
    view({ autonomy: autonomy({ usage: { ...autonomy().usage, cost_unknown_calls: 3 } }) }),
  );
  assert.equal(textOf(root, "[data-run-usage-cost-note]"), "3 calls had no price and are not included.");
  const costRow = el(root, "li[data-run-usage-row='cost_usd']");
  assert.equal(costRow.querySelector("[data-run-usage-cost-note]") !== null, true, "the note belongs to the cost row");
  const noNote = mountPanel(view());
  assert.equal(has(noNote, "[data-run-usage-cost-note]"), false);
});

test("several hosts collapse into a details 'N hosts' listing each host and flagging the exhausted one", () => {
  const root = mountPanel();
  const details = el(root, "details[data-run-usage-hosts]");
  assert.equal(details.hasAttribute("open"), false, "closed until the person opens it");
  assert.equal(textOf(root, "details[data-run-usage-hosts] > summary"), "2 hosts");
  const rows = Array.from(root.querySelectorAll("[data-run-usage-host]")).map((li) => {
    const nameSpan = li.firstElementChild as unknown as Element | null;
    const countSpan = nameSpan?.nextElementSibling?.firstElementChild ?? null;
    return {
      host: li.getAttribute("data-run-usage-host"),
      name: (nameSpan?.textContent ?? "").trim(),
      sent: (countSpan?.textContent ?? "").trim(),
      exhausted: li.querySelector("[data-run-usage-host-exhausted]")?.textContent?.trim() ?? null,
    };
  });
  assert.deepEqual(rows, [
    { host: "a.test", name: "a.test", sent: "40", exhausted: null },
    { host: "b.test", name: "b.test", sent: "260", exhausted: "Exhausted" },
  ]);
  const longHost = "very-long-subdomain-that-keeps-going.nested.example.test";
  const oneHost = mountPanel(
    view({
      autonomy: autonomy({
        usage: { ...autonomy().usage, requests: [{ host: longHost, sent: 7, exhausted: false }] },
      }),
    }),
  );
  assert.equal(has(oneHost, "details[data-run-usage-hosts]"), false, "one host: no details");
  const two = mountPanel(
    view({
      autonomy: autonomy({
        usage: {
          ...autonomy().usage,
          requests: [
            { host: longHost, sent: 7, exhausted: false },
            { host: "short.test", sent: 1, exhausted: true },
          ],
        },
      }),
    }),
  );
  assert.equal(textOf(two, "details[data-run-usage-hosts] > summary"), "2 hosts");
  const longClass = classOf(two, `[data-run-usage-host="${longHost}"] > span`);
  assert.equal(longClass.includes("break-words"), true, "a long host wraps instead of overflowing");
  assert.equal(longClass.includes("[overflow-wrap:anywhere]"), true);
});

/* ------------------------------------------------------------------------- */
/* The dialog: rows, panel, next attempt                                     */
/* ------------------------------------------------------------------------- */

test("with the panel on screen the dialog drops its Cost and Requests rows; without it they stay", () => {
  const withPanel = mountChip();
  assert.equal(has(withPanel, "[data-run-usage]"), true, "the panel is in the dialog");
  assert.equal(has(withPanel, "[data-run-dl-cost]"), false);
  assert.equal(has(withPanel, "[data-run-dl-requests]"), false);
  const dts = Array.from(withPanel.querySelectorAll("dl dt")).map((dt) => (dt.textContent ?? "").trim());
  assert.deepEqual(dts, ["Status", "Time"]);
  const dlText = (withPanel.querySelector("dl")?.textContent ?? "").replace(/\s+/g, " ");
  assert.equal(dlText.includes("Cost"), false);
  assert.equal(dlText.includes("Requests"), false);

  // No autonomy at all (an older server): no panel, and the two rows are
  // exactly as they were.
  const noPanel = mountChip({ autonomy: null });
  assert.equal(has(noPanel, "[data-run-usage]"), false);
  assert.equal(textOf(noPanel, "dl dt[data-run-dl-cost]"), "Cost");
  assert.equal(textOf(noPanel, "dl dt[data-run-dl-requests]"), "Requests");
  assert.equal(textOf(noPanel, "[data-run-dl-cost-value]"), "No data");
  assert.equal(textOf(noPanel, "[data-run-dl-requests-value]"), "214");
});

test("a run that sent neither limits nor usage (both null) shows no panel; limits alone still show one", () => {
  const root = mountChip({ autonomy: autonomy({ limits: null, usage: null }) });
  assert.equal(has(root, "[data-run-usage]"), false);
  assert.equal(has(root, "[data-run-dl-cost]"), true, "the rows stay when there is no panel");
  const limitsOnly = mountChip({ autonomy: autonomy({ limits: { cost_usd: 5 }, usage: null }) });
  assert.equal(has(limitsOnly, "[data-run-usage]"), true, "limits alone still have something to show");
  assert.equal(textOf(limitsOnly, "[data-run-usage-figure='cost_usd']"), "Not measured · limit $5.00");
});

test("an external run shows no usage panel", () => {
  const root = mountChip({ pwnagent: false, autonomy: autonomy(), runStatus: "running" });
  assert.equal(has(root, "[data-run-usage]"), false);
  assert.equal(has(root, "[data-run-dl-cost]"), true);
  assert.equal(has(root, "[data-run-next-attempt]"), false);
});

test("next attempt with an instant: countdown, attempt number and the server's reason verbatim (HTML is text)", () => {
  // The clock is pinned at 11:00:00Z: the instant is 45 s later.
  const at = "2026-12-31T11:00:45.000Z";
  const reason = "Hit the cost limit <b>while</b> a turn was in flight & <script>run()</script>";
  const root = mountChip({
    autonomy: autonomy({
      state: "waiting",
      next_attempt: { at, attempt: 2, max_attempts: 5, kind: "retry", reason },
    }),
  });
  const line = el(root, "[data-run-next-attempt]");
  assert.equal((line.querySelector("p")?.textContent ?? "").trim(), "Retrying in 45s · Attempt 2 of 5");
  assert.equal(textOf(root, "[data-run-next-attempt-reason]"), reason);
  assert.equal(has(root, "[data-run-next-attempt-reason] b"), false, "the server's HTML is printed as text, not markup");
  assert.equal(has(root, "[data-run-next-attempt-reason] script"), false);
  // The countdown is not a live region: a screen reader is not told every second.
  assert.equal(attr(root, "[data-run-next-attempt]", "aria-live"), null);
  assert.equal(attr(root, "[data-run-next-attempt-reason]", "aria-live"), null);
});

test("next attempt without an instant: only the title (with its attempt number), no countdown", () => {
  const root = mountChip({
    autonomy: autonomy({
      state: "waiting",
      next_attempt: { at: null, attempt: 3, max_attempts: 5, kind: "continue", reason: "No slot free right now." },
    }),
  });
  const line = el(root, "[data-run-next-attempt]");
  assert.equal((line.querySelector("p")?.textContent ?? "").trim(), "Continuing · Attempt 3 of 5");
  assert.equal(textOf(root, "[data-run-next-attempt-reason]"), "No slot free right now.");
  assert.equal(has(root, "[data-run-next-attempt-short]"), false, "no short text without an instant");
});

test("a paused run has no next attempt, and the usage panel is still there", () => {
  const paused = mountChip({
    autonomy: autonomy({
      state: "paused",
      next_attempt: { at: "2026-12-31T11:00:45.000Z", attempt: 2, max_attempts: 5, kind: "retry", reason: "x" },
    }),
  });
  assert.equal(has(paused, "[data-run-next-attempt]"), false);
  assert.equal(has(paused, "[data-run-next-attempt-short]"), false);
  assert.equal(has(paused, "[data-run-usage]"), true, "the usage panel is still there");
});

test("the header shows the short countdown next to the chip while the dialog is closed", () => {
  // The clock is pinned at 11:00:00Z: the instant is 3m 20s later.
  const at = "2026-12-31T11:03:20.000Z";
  const closed = mountChip(
    {
      autonomy: autonomy({
        state: "waiting",
        next_attempt: { at, attempt: 2, max_attempts: 5, kind: "retry", reason: "Provider error." },
      }),
    },
    false,
  );
  assert.equal(textOf(closed, "[data-run-next-attempt-short]"), "Retrying in 3m 20s");
  assert.equal(attr(closed, "[data-run-next-attempt-short]", "aria-live"), null, "no live region for the tick");
  assert.equal(has(closed, "[data-run-next-attempt]"), false, "the dialog line stays inside the dialog");

  const open = mountChip(
    {
      autonomy: autonomy({
        state: "waiting",
        next_attempt: { at, attempt: 2, max_attempts: 5, kind: "retry", reason: "Provider error." },
      }),
    },
    true,
  );
  assert.equal(has(open, "[data-run-next-attempt-short]"), false, "inside the dialog the full line is printed once");
  assert.equal(has(open, "[data-run-next-attempt]"), true);
});

test("the dialog scrolls its body and keeps Close in a fixed footer outside the scroll", async () => {
  const root = mountChip();
  await waitFor("the dialog to be open", () => root.querySelector("dialog")?.hasAttribute("open") === true);
  assert.equal(el(root, "dialog").className.includes("max-h-"), true, "the dialog is capped to fit the viewport");
  const column = el(root, "dialog > div");
  assert.equal(column.className.includes("max-h-"), true, "the inner column caps the height inside the dialog");
  assert.equal(column.className.includes("overflow-y-auto"), false, "the column itself does not scroll: its body does");
  const body = el(root, "dialog > div > div");
  assert.equal(body.className.includes("overflow-y-auto"), true, "only the body scrolls, so the footer stays put");
  assert.equal(body.className.includes("min-h-0"), true, "the scroll body may shrink inside the column");
  const actions = el(root, "dialog > div > div:last-child");
  assert.equal(actions.className.includes("flex-none"), true, "the actions never scroll away");
  assert.equal(actions.parentElement === column, true, "the footer is a sibling of the scrolling body, not inside it");
  assert.equal(textOf(root, "[data-run-state-close]"), "Close");
  assert.equal(actions.querySelector("[data-run-state-close]") !== null, true, "Close is in the fixed footer");
  assert.equal(body.querySelector("[data-run-state-close]") === null, true, "Close is NOT scrolled with the body");
});
