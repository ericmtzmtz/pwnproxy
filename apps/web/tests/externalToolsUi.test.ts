/**
 * DOM behaviour of the "External tools" section in Settings (Preact +
 * happy-dom, real mount). Contract: `docs/api.md`, "External tools".
 *
 * Covers what the pure model cannot see:
 *
 * - the review-needed tools come first and the header counts them;
 * - Accept sends exactly `{tool, fingerprint}` of the row shown, and a double
 *   click sends ONE request;
 * - a `409` shows the server's text, reads the listing again, and does NOT
 *   repeat the accept on its own;
 * - a `404` shows the text and reads again;
 * - the section is read-only for an `agent` token: no Accept, with a note;
 * - a tool `description` carrying `<img onerror>` renders as TEXT, never HTML;
 * - the 5 s poll while a server is `starting` re-reads and STOPS once no
 *   server is starting, and on unmount.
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

interface Transport {
  calls: Array<{ method: string; path: string; body: unknown }>;
  answers: RoutedAnswer[];
  unexpected: string[];
}

const transport: Transport = { calls: [], answers: [], unexpected: [] };
(globalThis as Record<string, unknown>).__externalToolsTransport = transport;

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
              "  const t = globalThis.__externalToolsTransport;",
              "  const url = new URL(String(input));",
              "  const method = init && init.method ? String(init.method).toUpperCase() : 'GET';",
              "  const rel = url.pathname.replace('/api/v1/pwnagent/', '');",
              "  const bare = url.pathname.replace('/api/v1/', '');",
              "  const body = init && init.body ? JSON.parse(String(init.body)) : null;",
              "  t.calls.push({ method, path: rel, body });",
              "  const hit = t.answers.find((a) => a.method === method && (a.path === rel || a.path === bare || a.path === url.pathname));",
              "  if (!hit) { t.unexpected.push(method + ' ' + url.pathname); throw new Error('unexpected request ' + method + ' ' + url.pathname); }",
              "  if (hit.gate) await hit.gate;",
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

const win = new Window({ url: "http://127.0.0.1:17172/settings" });
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;
(globalThis as Record<string, unknown>).Node = win.Node;
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;

process.on("beforeExit", (code) => {
  process.exitCode = process.exitCode ?? code;
});

/** Relay capture of the 5 s poll: a `window.setInterval` in the section. */
interface TimerCapture {
  fn: () => void;
  ms: number;
  id: unknown;
}
let intervals: TimerCapture[] = [];
{
  const realSetInterval = win.setInterval.bind(win);
  const realClearInterval = win.clearInterval.bind(win);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (win as any).setInterval = (fn: (...a: unknown[]) => void, ms: number, ...rest: unknown[]) => {
    const id = (realSetInterval as (...a: unknown[]) => unknown)(fn, ms, ...rest);
    intervals.push({ fn: fn as () => void, ms, id });
    return id;
  };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (win as any).clearInterval = (id: unknown) => {
    intervals = intervals.filter((c) => c.id !== id);
    return (realClearInterval as (...a: unknown[]) => void)(id);
  };
}
function tickTimers(ms: number): void {
  for (const timer of [...intervals]) if (timer.ms === ms) timer.fn();
}

const preact = await import(`${PREACT_DIST}/dist/preact.mjs`);
const { ExternalToolsSection } = await import(
  pathToFileURL(ROOT + "/src/components/settings/ExternalToolsSection.tsx").href
);

/* ------------------------------------------------------------------------- */
/* Fixtures and helpers                                                      */
/* ------------------------------------------------------------------------- */

function tool(over: Record<string, unknown> = {}) {
  return {
    tool: "mcp.files.read",
    description: "Read a file",
    fingerprint: "fp-read",
    status: "accepted",
    max_mode: "ask",
    ...over,
  };
}

function server(over: Record<string, unknown> = {}) {
  return {
    name: "files",
    available: true,
    reason: null,
    trusted: false,
    tools: [],
    ...over,
  };
}

function listing(over: Record<string, unknown> = {}) {
  return {
    web_search: { configured: true, provider: "searxng", reason: null },
    servers: [],
    max_calls_per_task: 10,
    ...over,
  };
}

function resetTransport(): void {
  transport.calls = [];
  transport.answers = [];
  transport.unexpected = [];
}

function scopeAnswer(scope: "full" | "agent"): void {
  transport.answers.push({ method: "GET", path: "auth/whoami", status: 200, body: { scope }, sticky: true });
}

async function waitFor(what: string, predicate: () => boolean, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error(`waitFor timed out after ${timeoutMs} ms waiting for: ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

const mountedHosts = new Set<HTMLElement>();

function mount(): HTMLElement {
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  mountedHosts.add(host as unknown as HTMLElement);
  preact.render(preact.h(ExternalToolsSection as never, {}), host as never);
  return host as unknown as HTMLElement;
}

/** Safe to call twice: a test's own `unmount` and the `afterEach` sweep. */
function unmount(host: HTMLElement): void {
  mountedHosts.delete(host);
  if (!host.isConnected) return;
  preact.render(null, host as never);
  host.remove();
}

// A failing test skips its `unmount`: the leaked section would keep its 5 s
// poll alive and the process would never exit (`npm test` does not pass
// --test-force-exit). Unmount whatever is left.
afterEach(() => {
  for (const host of [...mountedHosts]) unmount(host);
});

function acceptButtons(host: HTMLElement): HTMLButtonElement[] {
  return Array.from(host.querySelectorAll("button")).filter(
    (b) => (b.textContent ?? "").trim() === "Accept",
  ) as unknown as HTMLButtonElement[];
}

function toolRow(host: HTMLElement, name: string): HTMLElement | null {
  const items = Array.from(host.querySelectorAll("li"));
  return (items.find((li) => (li.textContent ?? "").includes(name)) as HTMLElement | undefined) ?? null;
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

test("review-needed tools come first and the header counts them", async () => {
  resetTransport();
  scopeAnswer("full");
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    sticky: true,
    body: listing({
      servers: [
        server({
          name: "files",
          tools: [
            tool({ tool: "mcp.files.accepted", status: "accepted", fingerprint: "fp-a" }),
            tool({ tool: "mcp.files.new", status: "new", fingerprint: "fp-n" }),
            tool({ tool: "mcp.files.changed", status: "changed", fingerprint: "fp-c" }),
          ],
        }),
      ],
    }),
  });
  const host = mount();
  await waitFor("the list to render", () => (host.textContent ?? "").includes("mcp.files.new"));
  const text = host.textContent ?? "";
  assert.equal(text.includes("2 awaiting review"), true, "the header counts the pending tools");
  // The two pending tools appear before the accepted one.
  const items = Array.from(host.querySelectorAll("li")).map((li) => li.textContent ?? "");
  const idxNew = items.findIndex((t) => t.includes("mcp.files.new"));
  const idxChanged = items.findIndex((t) => t.includes("mcp.files.changed"));
  const idxAccepted = items.findIndex((t) => t.includes("mcp.files.accepted"));
  assert.equal(idxNew >= 0 && idxChanged >= 0 && idxAccepted >= 0, true);
  assert.equal(idxNew < idxAccepted, true, "needs-review before accepted");
  assert.equal(idxChanged < idxAccepted, true, "changed before accepted");
  unmount(host);
});

test("Accept sends exactly {tool, fingerprint} of the row shown, and a double click sends ONE", async () => {
  resetTransport();
  scopeAnswer("full");
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    sticky: true,
    body: listing({
      servers: [
        server({
          name: "files",
          tools: [tool({ tool: "mcp.files.read", status: "new", fingerprint: "fp-xyz" })],
        }),
      ],
    }),
  });
  // Hold the accept so a second click lands while the first is in flight.
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  transport.answers.push({
    method: "POST",
    path: "external-tools/accept",
    status: 200,
    gate,
    body: tool({ tool: "mcp.files.read", status: "accepted", fingerprint: "fp-xyz" }),
  });
  const host = mount();
  await waitFor("the Accept button", () => acceptButtons(host).length === 1);
  const [btn] = acceptButtons(host);
  btn.click();
  btn.click();
  release();
  await waitFor("the notice", () => (host.textContent ?? "").includes("Accepted “mcp.files.read”"));
  const accepts = transport.calls.filter((c) => c.method === "POST" && c.path === "external-tools/accept");
  assert.equal(accepts.length, 1, "a double click sends ONE accept");
  assert.deepEqual(accepts[0].body, { tool: "mcp.files.read", fingerprint: "fp-xyz" });
  assert.deepEqual(Object.keys(accepts[0].body as object).sort(), ["fingerprint", "tool"]);
  unmount(host);
});

test("a 409 shows the server's text, re-reads the list, and does NOT retry the accept", async () => {
  resetTransport();
  scopeAnswer("full");
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    body: listing({
      servers: [
        server({
          name: "files",
          tools: [tool({ tool: "mcp.files.read", status: "new", fingerprint: "fp-old" })],
        }),
      ],
    }),
  });
  // The re-read after the 409 carries a DIFFERENT fingerprint (it moved).
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    sticky: true,
    body: listing({
      servers: [
        server({
          name: "files",
          tools: [tool({ tool: "mcp.files.read", status: "new", fingerprint: "fp-new" })],
        }),
      ],
    }),
  });
  transport.answers.push({
    method: "POST",
    path: "external-tools/accept",
    status: 409,
    body: { detail: "fingerprint is not the current one; read the tool again and review it" },
  });
  const host = mount();
  await waitFor("the Accept button", () => acceptButtons(host).length === 1);
  acceptButtons(host)[0].click();
  await waitFor("the conflict text", () =>
    (host.textContent ?? "").includes("changed while you were looking at it"),
  );
  assert.equal(
    (host.textContent ?? "").includes("fingerprint is not the current one; read the tool again and review it"),
    true,
    "the server's 409 text is shown",
  );
  // Exactly ONE accept POST: the section never retried on its own.
  assert.equal(
    transport.calls.filter((c) => c.method === "POST" && c.path === "external-tools/accept").length,
    1,
  );
  // The list was read again after the 409.
  assert.equal(
    transport.calls.filter((c) => c.method === "GET" && c.path === "external-tools").length >= 2,
    true,
  );
  unmount(host);
});

test("a 404 shows the text and re-reads the list", async () => {
  resetTransport();
  scopeAnswer("full");
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    body: listing({
      servers: [
        server({
          name: "files",
          tools: [tool({ tool: "mcp.files.read", status: "new", fingerprint: "fp-x" })],
        }),
      ],
    }),
  });
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    sticky: true,
    body: listing({ servers: [] }),
  });
  transport.answers.push({
    method: "POST",
    path: "external-tools/accept",
    status: 404,
    body: { detail: "external MCP tool not found" },
  });
  const host = mount();
  await waitFor("the Accept button", () => acceptButtons(host).length === 1);
  acceptButtons(host)[0].click();
  await waitFor("the missing text", () => (host.textContent ?? "").includes("no longer available"));
  assert.equal((host.textContent ?? "").includes("external MCP tool not found"), true);
  assert.equal(
    transport.calls.filter((c) => c.method === "GET" && c.path === "external-tools").length >= 2,
    true,
    "the 404 triggers a re-read",
  );
  unmount(host);
});

test("an agent token shows NO Accept button and a read-only note", async () => {
  resetTransport();
  scopeAnswer("agent");
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    sticky: true,
    body: listing({
      servers: [
        server({
          name: "files",
          tools: [tool({ tool: "mcp.files.read", status: "new", fingerprint: "fp-x" })],
        }),
      ],
    }),
  });
  const host = mount();
  await waitFor("the list to render", () => (host.textContent ?? "").includes("mcp.files.read"));
  // Give the whoAmI answer a beat to land.
  await waitFor("the scope to settle", () => (host.textContent ?? "").includes("only reads this list"));
  assert.equal(acceptButtons(host).length, 0, "no Accept button for an agent token");
  const text = host.textContent ?? "";
  assert.equal(text.includes("Accepting a tool needs a token of scope “full”"), true);
  unmount(host);
});

test("a description with <img onerror> renders as TEXT, never HTML", async () => {
  resetTransport();
  scopeAnswer("full");
  const payload = "<img src=x onerror=alert(1)> Read a file & nothing more";
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    sticky: true,
    body: listing({
      servers: [
        server({
          name: "files",
          tools: [tool({ tool: "mcp.files.read", status: "new", description: payload, fingerprint: "fp-x" })],
        }),
      ],
    }),
  });
  const host = mount();
  await waitFor("the description to render", () =>
    (host.textContent ?? "").includes("<img src=x onerror=alert(1)>"),
  );
  // No <img> element was ever created, and no link either.
  assert.equal(host.querySelectorAll("img").length, 0, "no img element from third-party text");
  assert.equal(host.querySelectorAll("a").length, 0, "no link from third-party text");
  const row = toolRow(host, "mcp.files.read");
  assert.ok(row, "the tool row renders");
  assert.equal((row!.textContent ?? "").includes(payload), true, "the text is shown verbatim");
  unmount(host);
});

test("the 5 s poll re-reads while a server is starting and stops once none is", async () => {
  resetTransport();
  scopeAnswer("full");
  // First read: a server still starting.
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    body: listing({ servers: [server({ name: "files", available: false, reason: "starting" })] }),
  });
  // Second read (the poll's): nothing starting any more.
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    sticky: true,
    body: listing({ servers: [server({ name: "files", available: true, reason: null })] }),
  });
  const host = mount();
  await waitFor("'Starting' to show", () => (host.textContent ?? "").includes("Starting"));
  // A 5 s poll was armed: it is set from a `useEffect` that runs after paint,
  // so it is awaited rather than assumed present the moment the text shows.
  await waitFor("the poll to be armed", () => intervals.filter((t) => t.ms === 5000).length >= 1);
  assert.equal(intervals.filter((t) => t.ms === 5000).length >= 1, true, "poll armed");
  const before = transport.calls.filter((c) => c.method === "GET" && c.path === "external-tools").length;
  tickTimers(5000);
  await waitFor("the poll to re-read", () =>
    transport.calls.filter((c) => c.method === "GET" && c.path === "external-tools").length > before,
  );
  // Nothing starts now: the 5 s poll is gone.
  await waitFor("the poll to stop", () => intervals.filter((t) => t.ms === 5000).length === 0);
  unmount(host);
});

test("unmount stops the 5 s poll", async () => {
  resetTransport();
  scopeAnswer("full");
  transport.answers.push({
    method: "GET",
    path: "external-tools",
    status: 200,
    sticky: true,
    body: listing({ servers: [server({ name: "files", available: false, reason: "starting" })] }),
  });
  const host = mount();
  await waitFor("'Starting' to show", () => (host.textContent ?? "").includes("Starting"));
  await waitFor("the poll to be armed", () => intervals.filter((t) => t.ms === 5000).length >= 1);
  assert.equal(intervals.filter((t) => t.ms === 5000).length >= 1, true);
  unmount(host);
  await waitFor("the poll to be cleared on unmount", () => intervals.filter((t) => t.ms === 5000).length === 0);
});
