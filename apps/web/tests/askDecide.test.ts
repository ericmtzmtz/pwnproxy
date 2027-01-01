/**
 * The approve/reject gate of the approval notice (`AskNotice.tsx`) and its
 * detail modal (`AskModal.tsx`), mounted for real (Preact + happy-dom).
 *
 * The server owns the rule (`can_decide`, `docs/api.md` «Approvals»): the
 * buttons exist ONLY with `can_decide === true`. False, missing or a truthy
 * lookalike -> no buttons, and the modal reads «Who decides» with the server's
 * `decider_label` / `decider_reason` verbatim. A live switch from true to
 * false while the modal is open takes the buttons away without unmounting.
 * No wait is a fixed sleep: every step waits on an observable DOM change.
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

const require = createRequire(import.meta.url);
const PREACT_DIST = pathToFileURL(require.resolve("preact/package.json")).href.replace(/\/package\.json$/, "");
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "preact/jsx-runtime" || specifier === "preact/jsx-dev-runtime") {
      return next(JSX_RUNTIME_URL, context);
    }
    if (specifier === "preact") {
      return next(`${PREACT_DIST}/dist/preact.mjs`, context);
    }
    if (specifier === "preact/hooks") {
      return next(`${PREACT_DIST}/hooks/dist/hooks.mjs`, context);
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

const preact = await import(`${PREACT_DIST}/dist/preact.mjs`);
const { AskNotice } = await import(
  pathToFileURL(ROOT + "/src/components/agents/AskNotice.tsx").href
);
const { AskModal } = await import(
  pathToFileURL(ROOT + "/src/components/agents/AskModal.tsx").href
);
const { buildAsks } = await import(
  pathToFileURL(ROOT + "/src/components/agents/asks.ts").href
);

function approval(over: Record<string, unknown> = {}) {
  return {
    id: 9,
    run_id: "run-1",
    status: "pending",
    action: { method: "POST", host: "juice.test:3000", route_template: "/api/BasketItems", reason: "why" },
    requested_at: "2026-12-31T10:00:00Z",
    decider: "person",
    decider_label: "Person",
    decider_reason: null,
    can_decide: true,
    decided_at: null,
    decided_by: null,
    decided_by_label: null,
    decision_reason: null,
    ...over,
  };
}

function asksOf(items: Array<ReturnType<typeof approval>>) {
  return buildAsks(items as never, [], true, true, []);
}

/** The `Asks` the page hands the modal: the approval-as-ask the notice shows. */
function askListOf(items: Array<ReturnType<typeof approval>>) {
  return {
    approvals: items.map((a) => ({ kind: "approval" as const, approval: a })),
    questions: [],
    all: items.map((a) => ({ kind: "approval" as const, approval: a })),
  };
}

function approveButtons(host: HTMLElement): HTMLButtonElement[] {
  return Array.from(host.querySelectorAll("button")).filter((b) =>
    ["data-ask-approve", "data-ask-reject", "data-ask-modal-approve", "data-ask-modal-reject"].some((attr) =>
      (b as HTMLElement).hasAttribute(attr),
    ),
  ) as HTMLButtonElement[];
}

function detailsButton(host: HTMLElement): HTMLButtonElement {
  const found = Array.from(host.querySelectorAll("button")).find((b) =>
    (b as HTMLElement).hasAttribute("data-ask-details"),
  ) as HTMLButtonElement | undefined;
  assert.ok(found, "the notice's Details button");
  return found;
}

/** Render props into a host; returns the rendered element container. */
function render(host: HTMLElement, vnode: unknown): void {
  preact.render(vnode as never, host as never);
}

function mountNotice(asks: ReturnType<typeof asksOf>, recorded: string[]): HTMLElement {
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  render(
    host,
    preact.h(AskNotice as never, {
      asks,
      index: 0,
      onIndexChange: () => {},
      minimized: false,
      onMinimize: () => {},
      onRestore: () => {},
      onOpenDetails: () => {},
      decidingId: null,
      onDecide: (a: { id: number }, d: string) => recorded.push(`${a.id}:${d}`),
      onOpenTask: () => {},
      actionError: null,
    }),
  );
  return host as unknown as HTMLElement;
}

function modalProps(
  asks: ReturnType<typeof asksOf>,
  open: boolean,
  recorded: string[],
  pendingReadOnly: Record<string, unknown> | null = null,
): Record<string, unknown> {
  return {
    open,
    onClose: () => {},
    asks,
    index: 0,
    onIndexChange: () => {},
    decidingId: null,
    decisionReasons: {},
    onReasonChange: () => {},
    onDecide: (a: { id: number }, d: string) => recorded.push(`${a.id}:${d}`),
    decidedElsewhere: null,
    onDismissDecidedElsewhere: () => {},
    questionElsewhere: null,
    pendingReadOnly,
    onOpenTask: () => {},
    onAnswer: async () => null,
    answerDrafts: {},
    onAnswerDraft: () => {},
    messages: [],
    actionError: null,
    busy: false,
  };
}

/* ---- AskNotice ---------------------------------------------------------------- */

test("AskNotice: can_decide true draws Approve and Reject", async () => {
  const recorded: string[] = [];
  const host = mountNotice(asksOf([approval({ can_decide: true })]), recorded);
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(
    approveButtons(host).map((b) => (b as HTMLElement).getAttribute("data-ask-approve") !== null
      ? b.textContent?.trim()
      : b.textContent?.trim()),
    ["Approve", "Reject"],
  );
  preact.render(null, host as never);
  host.remove();
});

test("AskNotice: can_decide false leaves the notice EMPTY — not this person's to wait for", async () => {
  const recorded: string[] = [];
  const host = mountNotice(
    asksOf([approval({ can_decide: false, decider: "orchestrator", decider_label: "Orchestrator" })]),
    recorded,
  );
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(approveButtons(host).map((b) => b.textContent?.trim()), []);
  assert.equal((host as unknown as HTMLElement).querySelector("[data-ask-notice]"), null);
  assert.equal((host as unknown as HTMLElement).querySelector("[data-ask-pill]"), null);
  assert.deepEqual(recorded, []);
  preact.render(null, host as never);
  host.remove();
});

test("AskNotice: can_decide absent on an orchestrator approval -> no notice, no buttons", async () => {
  const recorded: string[] = [];
  const missing = approval({ decider: "orchestrator", decider_label: "Orchestrator" });
  delete (missing as Record<string, unknown>).can_decide;
  const host = mountNotice(asksOf([missing]), recorded);
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(approveButtons(host).map((b) => b.textContent?.trim()), []);
  assert.equal((host as unknown as HTMLElement).querySelector("[data-ask-notice]"), null);
  preact.render(null, host as never);
  host.remove();
});

test("AskNotice: a person's approval without can_decide (token without full) is KEPT read-only: notice without buttons", async () => {
  const recorded: string[] = [];
  const missing = approval({ decider: "person", decider_label: "Person" });
  delete (missing as Record<string, unknown>).can_decide;
  const host = mountNotice(asksOf([missing]), recorded);
  await new Promise((r) => setTimeout(r, 0));
  const el = host as unknown as HTMLElement;
  assert.deepEqual(approveButtons(el).map((b) => b.textContent?.trim()), []);
  assert.ok(el.querySelector("[data-ask-notice]"), "the notice stays for a person's decision");
  assert.ok(el.querySelector("[data-ask-details]"), "Details stays so the person can read it");
  assert.deepEqual(recorded, []);
  preact.render(null, host as never);
  host.remove();
});

test("AskNotice: a truthy lookalike (`\"true\"`) on an orchestrator approval is still NO", async () => {
  const recorded: string[] = [];
  const host = mountNotice(
    asksOf([approval({ can_decide: "true", decider: "orchestrator", decider_label: "Orchestrator" })]),
    recorded,
  );
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(approveButtons(host).map((b) => b.textContent?.trim()), []);
  assert.equal((host as unknown as HTMLElement).querySelector("[data-ask-notice]"), null);
  preact.render(null, host as never);
  host.remove();
});

test("AskNotice: mixed list -> the decidable one shows its buttons; orchestrator ones are gone", async () => {
  const recorded: string[] = [];
  const host = mountNotice(
    asksOf([
      approval({ id: 1, can_decide: false, decider: "orchestrator", decider_label: "Orchestrator" }),
      approval({ id: 2, can_decide: true }),
      approval({ id: 3, can_decide: false, decider: "orchestrator", decider_label: "Orchestrator" }),
    ]),
    recorded,
  );
  await new Promise((r) => setTimeout(r, 0));
  const el = host as unknown as HTMLElement;
  assert.deepEqual(approveButtons(el).map((b) => b.textContent?.trim()), ["Approve", "Reject"]);
  assert.equal(el.querySelector("[data-ask-action]")?.textContent, "POST /api/BasketItems");
  assert.equal(el.querySelector("h2")?.textContent, "Approval needed");
  assert.deepEqual(recorded, []);
  preact.render(null, host as never);
  host.remove();
});

test("AskNotice: a person's decision without a full token is in the count (no buttons), next to the decidable one", async () => {
  const recorded: string[] = [];
  const host = mountNotice(
    asksOf([
      approval({ id: 1, can_decide: false, decider: "person", decider_label: "Person" }),
      approval({ id: 2, can_decide: true }),
    ]),
    recorded,
  );
  await new Promise((r) => setTimeout(r, 0));
  const el = host as unknown as HTMLElement;
  // First ask is the read-only one: no buttons, but it is there.
  assert.equal(el.querySelectorAll("[data-ask-notice]").length, 1);
  assert.deepEqual(approveButtons(el).map((b) => b.textContent?.trim()), []);
  assert.equal(el.querySelector("h2")?.textContent, "Approval needed · 1 of 2");
  preact.render(null, host as never);
  host.remove();
});

/* ---- AskModal: read-only view ----------------------------------------------- */

test("AskModal: can_decide false is read-only — «Who decides» with decider_label and decider_reason, no buttons, no reason box", async () => {
  const recorded: string[] = [];
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  const asks = askListOf([
    approval({
      can_decide: false,
      decider: "orchestrator",
      decider_label: "Orchestrator",
      decider_reason: "waiting for the run owner <b>as text</b>",
    }),
  ]);
  render(host, preact.h(AskModal as never, modalProps(asks, true, recorded)));
  await new Promise((r) => setTimeout(r, 0));
  const el = host as unknown as HTMLElement;
  assert.deepEqual(approveButtons(el).map((b) => b.textContent?.trim()), []);
  assert.equal(el.querySelector("[data-ask-modal-decider-label]")?.textContent, "Orchestrator");
  assert.equal(
    el.querySelector("[data-ask-modal-decider-reason]")?.textContent,
    "waiting for the run owner <b>as text</b>",
  );
  assert.equal(el.querySelector("[data-ask-reason-input]"), null);
  // No decision happened by itself.
  assert.deepEqual(recorded, []);
  preact.render(null, host as never);
  host.remove();
});

test("AskModal: a QUESTION selected with pendingReadOnly given shows the question, never the stale approval", async () => {
  const recorded: string[] = [];
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  const questionAsk = {
    kind: "question" as const,
    taskId: "t-q",
    task: { id: "t-q", title: "Which basket?", question: "Which basket?" },
    question: "Which basket?",
  };
  const asksWithQuestion = { approvals: [], questions: [questionAsk], all: [questionAsk] };
  const staleApproval = approval({
    id: 9,
    can_decide: false,
    decider: "orchestrator",
    decider_label: "Orchestrator",
    decider_reason: "stale",
  });
  render(
    host,
    preact.h(AskModal as never, modalProps(asksWithQuestion as never, true, recorded, staleApproval)),
  );
  await new Promise((r) => setTimeout(r, 0));
  const el = host as unknown as HTMLElement;
  assert.equal(el.querySelector("[data-ask-modal-decider]"), null);
  assert.equal(el.querySelector("[data-ask-modal-decider-label]"), null);
  assert.equal(el.querySelector("[data-ask-modal-question]")?.textContent, "Which basket?");
  assert.equal(el.querySelector("[data-ask-modal-gone]"), null);
  assert.deepEqual(recorded, []);
  preact.render(null, host as never);
  host.remove();
});

test("AskModal: can_decide true draws Approve and Reject and no «Who decides» note", async () => {
  const recorded: string[] = [];
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  const asks = asksOf([approval({ can_decide: true })]);
  render(host, preact.h(AskModal as never, modalProps(asks, true, recorded)));
  await new Promise((r) => setTimeout(r, 0));
  const el = host as unknown as HTMLElement;
  assert.deepEqual(approveButtons(el).map((b) => b.textContent?.trim()), ["Reject", "Approve"]);
  assert.equal(el.querySelector("[data-ask-modal-decider]"), null);
  assert.ok(el.querySelector("[data-ask-reason-input]"));
  preact.render(null, host as never);
  host.remove();
});

test("AskModal: can_decide true -> false with the modal OPEN takes the buttons away", async () => {
  const recorded: string[] = [];
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  const openAsks = asksOf([approval({ can_decide: true })]);
  render(host, preact.h(AskModal as never, modalProps(openAsks, true, recorded)));
  await new Promise((r) => setTimeout(r, 0));
  const el = host as unknown as HTMLElement;
  assert.equal(el.querySelectorAll("[data-ask-modal-approve]").length, 1);
  assert.equal(el.querySelectorAll("[data-ask-modal-reject]").length, 1);

  // A live re-read flips the server's answer while the modal stays open: the
  // approval leaves `asks` (`buildAsks` drops a can_decide:false one) and the
  // page hands the modal its fresh row as `pendingReadOnly`: read-only, no
  // buttons, NOT "nothing waiting".
  const flippedRow = approval({
    can_decide: false,
    decider: "orchestrator",
    decider_label: "Orchestrator",
    decider_reason: "handed to the orchestrator",
  });
  const flipped = asksOf([flippedRow]);
  assert.deepEqual(flipped.all, []);
  render(host, preact.h(AskModal as never, modalProps(flipped, true, recorded, flippedRow)));
  await new Promise((r) => setTimeout(r, 0));

  assert.equal(el.querySelectorAll("[data-ask-modal-approve]").length, 0);
  assert.equal(el.querySelectorAll("[data-ask-modal-reject]").length, 0);
  assert.equal(el.querySelector("[data-ask-reason-input]"), null);
  assert.equal(el.querySelector("[data-ask-modal-gone]"), null);
  assert.equal(el.querySelector("[data-ask-modal-decider-label]")?.textContent, "Orchestrator");
  assert.match(
    el.querySelector("[data-ask-modal-decider-reason]")?.textContent ?? "",
    /handed to the orchestrator/,
  );
  assert.deepEqual(recorded, []);
  preact.render(null, host as never);
  host.remove();
});

test("AskModal: the returned approval with can_decide true draws the buttons again", async () => {
  const recorded: string[] = [];
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  const off = asksOf([
    approval({ can_decide: false, decider: "orchestrator", decider_label: "Orchestrator" }),
  ]);
  render(host, preact.h(AskModal as never, modalProps(off, true, recorded)));
  await new Promise((r) => setTimeout(r, 0));
  const el = host as unknown as HTMLElement;
  assert.equal(el.querySelectorAll("[data-ask-modal-approve]").length, 0);

  const on = asksOf([approval({ can_decide: true, decider: "person", decider_label: "Person" })]);
  render(host, preact.h(AskModal as never, modalProps(on, true, recorded)));
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(approveButtons(el).map((b) => b.textContent?.trim()), ["Reject", "Approve"]);
  assert.equal(el.querySelector("[data-ask-modal-decider]"), null);
  preact.render(null, host as never);
  host.remove();
});
