/**
 * Mounted behaviour of the lesson review page (`components/pwnagent/LessonsPage.tsx`).
 *
 * The network is stubbed at the `@/api/lessons/calls` + `@/api/auth/calls`
 * module boundary; everything else (model, Preact component) is the real code.
 * Invented data only — no UUIDs in the visible rows (the fixture carries some
 * on purpose to assert they never show).
 *
 * Covered: the default Proposed filter, the per-status buttons, a `422`
 * refusal next to the lesson with the typed draft kept, the read-only token,
 * a late answer dropped after a filter change, and a `<script>` text painted
 * as text.
 *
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

interface Stub {
  /** Current whoAmI scope. */
  scope: "full" | "agent";
  /** When true, `whoAmI()` rejects (the permission check failed). */
  failWhoAmI: boolean;
  /** Every list request URL. */
  listCalls: string[];
  /** Answers for the next `listLessons` calls, in order. */
  listAnswers: Array<{
    data?: unknown[];
    error?: boolean;
    status?: number;
    message?: string;
    after?: Promise<void>;
    gate?: Promise<void>;
  }>;
  /** Result of `editLesson`. */
  editAnswer: { ok: true; lesson: unknown } | { ok: false; status: number; message: string };
  editCalls: Array<{ id: number; body: unknown }>;
  /** When set, the next `editLesson` waits on this promise before answering. */
  editGate: Promise<void> | null;
  /** When set, the next `activateLesson` waits on this promise before answering. */
  activateGate: Promise<void> | null;
  /** Gates `deleteLesson` by requested id: that id holds until its gate opens. */
  deleteGates: Record<number, Promise<void>>;
  /** Result of `activateLesson`; `lesson` may be a function of the requested id. */
  activateAnswer:
    | { ok: true; lesson: unknown | ((id: number) => unknown) }
    | { ok: false; status: number; message: string };
  activateCalls: number[];
  /** Lesson that `archiveLesson` answers with. */
  archiveLesson: unknown;
  archiveCalls: number[];
  deleteCalls: number[];
}

const stub: Stub = {
  scope: "full",
  failWhoAmI: false,
  listCalls: [],
  listAnswers: [],
  editAnswer: { ok: false, status: 422, message: "unset" },
  editCalls: [],
  editGate: null,
  activateGate: null,
  deleteGates: {},
  activateAnswer: { ok: false, status: 422, message: "unset" },
  activateCalls: [],
  archiveLesson: null,
  archiveCalls: [],
  deleteCalls: [],
};
(globalThis as Record<string, unknown>).__lessonsUiStub = stub;

const require = createRequire(import.meta.url);
const PREACT_DIST = pathToFileURL(require.resolve("preact/package.json")).href.replace(/\/package\.json$/, "");
const JSX_RUNTIME_URL = pathToFileURL(require.resolve("preact/jsx-runtime")).href;

const LESSON_CALLS_STUB =
  "data:text/javascript," +
  encodeURIComponent(
    [
      "function err(status, message) { const e = new Error(message); e.status = status; e.name = 'ApiRequestError'; return e; }",
      "export async function listLessons(params) {",
      "  const s = globalThis.__lessonsUiStub;",
      "  const qs = new URLSearchParams(params).toString();",
      "  s.listCalls.push('/pwnagent/lessons?' + qs);",
      "  const answer = s.listAnswers.shift();",
      "  if (!answer) throw new Error('unexpected list request ' + qs);",
      "  if (answer.gate) await answer.gate;",
      "  if (answer.error) throw err(answer.status || 500, answer.message || 'failed');",
      "  return { data: answer.data };",
      "}",
      "export async function editLesson(id, body) {",
      "  const s = globalThis.__lessonsUiStub;",
      "  s.editCalls.push({ id, body });",
      "  if (s.editGate) { const gate = s.editGate; s.editGate = null; await gate; }",
      "  const a = s.editAnswer;",
      "  if (!a.ok) throw err(a.status, a.message);",
      "  return a.lesson;",
      "}",
      "export async function activateLesson(id) {",
      "  const s = globalThis.__lessonsUiStub;",
      "  s.activateCalls.push(id);",
      "  if (s.activateGate) { const gate = s.activateGate; s.activateGate = null; await gate; }",
      "  const a = s.activateAnswer;",
      "  if (!a.ok) throw err(a.status, a.message);",
      // `lesson` may be a function of the requested id (bulk cases).
      "  return typeof a.lesson === 'function' ? a.lesson(id) : a.lesson;",
      "}",
      "export async function archiveLesson(id) {",
      "  const s = globalThis.__lessonsUiStub;",
      "  s.archiveCalls.push(id);",
      "  return s.archiveLesson;",
      "}",
      "export async function deleteLesson(id) {",
      "  const s = globalThis.__lessonsUiStub;",
      "  s.deleteCalls.push(id);",
      "  const gate = s.deleteGates[id];",
      "  if (gate) await gate;",
      "}",
    ].join("\n"),
  );

const AUTH_STUB =
  "data:text/javascript," +
  encodeURIComponent(
    "export async function whoAmI() { const s = globalThis.__lessonsUiStub; if (s.failWhoAmI) throw new Error('The API answered with status 403.'); return { scope: s.scope }; }",
  );

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "preact/jsx-runtime" || specifier === "preact/jsx-dev-runtime") {
      return next(JSX_RUNTIME_URL, context);
    }
    if (specifier === "preact") return next(`${PREACT_DIST}/dist/preact.mjs`, context);
    if (specifier === "preact/hooks") return next(`${PREACT_DIST}/hooks/dist/hooks.mjs`, context);
    if (specifier === "@/api/lessons/calls") {
      return { url: LESSON_CALLS_STUB, shortCircuit: true, format: "module" };
    }
    if (specifier === "@/api/auth/calls") {
      return { url: AUTH_STUB, shortCircuit: true, format: "module" };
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

const win = new Window({ url: "http://127.0.0.1:17172/agents/lessons" });
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;
(globalThis as Record<string, unknown>).Node = win.Node;
(globalThis as Record<string, unknown>).HTMLElement = win.HTMLElement;

const preact = await import(`${PREACT_DIST}/dist/preact.mjs`);
const { LessonsPage } = await import(
  pathToFileURL(ROOT + "/src/components/pwnagent/LessonsPage.tsx").href
);

function lesson(over: Record<string, unknown> = {}) {
  return {
    id: 1,
    kind: "technique",
    text: "Try the id parameter on the basket endpoint.",
    tags: ["basket"],
    session: "shop",
    host: null,
    source_run: "11111111-2222-3333-4444-555555555555",
    source_task: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    status: "proposed",
    author: "api-audit",
    created_at: "2026-12-30T10:00:00Z",
    updated_at: "2026-12-30T10:00:00Z",
    approved_by: null,
    approved_at: null,
    use_count: 2,
    last_used_at: null,
    ...over,
  };
}

function reset(next: Partial<Stub> = {}): void {
  stub.scope = "full";
  stub.failWhoAmI = false;
  stub.listCalls = [];
  stub.listAnswers = [];
  stub.editCalls = [];
  stub.activateCalls = [];
  stub.archiveCalls = [];
  stub.deleteCalls = [];
  stub.archiveLesson = null;
  stub.editAnswer = { ok: false, status: 422, message: "unset" };
  stub.editGate = null;
  stub.activateGate = null;
  stub.deleteGates = {};
  stub.activateAnswer = { ok: false, status: 422, message: "unset" };
  Object.assign(stub, next);
}

async function waitFor(predicate: () => boolean, what: string, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`waitFor timed out waiting for: ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function waitForText(host: HTMLElement, fragment: string, timeoutMs = 5000): Promise<void> {
  return waitFor(
    () => (host.textContent ?? "").includes(fragment),
    `the rendered text to include ${JSON.stringify(fragment)} (got ${JSON.stringify((host.textContent ?? "").slice(0, 300))})`,
    timeoutMs,
  );
}

function mount(): HTMLElement {
  const host = win.document.createElement("div");
  win.document.body.appendChild(host);
  preact.render(preact.h(LessonsPage as never, {}), host as never);
  return host as unknown as HTMLElement;
}

function unmount(host: HTMLElement): void {
  preact.render(null, host as never);
  host.remove();
}

function buttonByText(host: HTMLElement, text: string): HTMLButtonElement | undefined {
  return Array.from(host.querySelectorAll("button")).find((b) =>
    (b.textContent ?? "").trim() === text,
  ) as HTMLButtonElement | undefined;
}

test("the default filter is Proposed and the page asks the server for it", async () => {
  reset({ listAnswers: [{ data: [lesson()] }] });
  const host = mount();
  await waitForText(host, "Try the id parameter on the basket endpoint.");
  assert.equal(stub.listCalls.length, 1);
  assert.ok(stub.listCalls[0].includes("status=proposed"), stub.listCalls[0]);
  assert.ok(stub.listCalls[0].includes("limit=50"), stub.listCalls[0]);
  assert.ok(stub.listCalls[0].includes("offset=0"), stub.listCalls[0]);
  const text = host.textContent ?? "";
  assert.ok(text.includes("only the approved (Active) lessons"), "the one-sentence explanation");
  // Labels in words; ids never visible.
  assert.ok(text.includes("Technique"));
  assert.ok(text.includes("Proposed"));
  assert.ok(text.includes("basket"));
  assert.ok(text.includes("shop"));
  assert.ok(text.includes("api-audit"));
  assert.ok(text.includes("Used 2 times"));
  assert.equal(text.includes("11111111-2222-3333-4444-555555555555"), false, "no run UUID visible");
  assert.equal(text.includes("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"), false, "no task UUID visible");
  // Proposed offers Approve (primary) and Archive.
  assert.ok(buttonByText(host, "Approve"), "Approve button");
  assert.ok(buttonByText(host, "Archive"), "Archive button");
  assert.ok(buttonByText(host, "Edit"), "Edit button");
  assert.ok(buttonByText(host, "Delete"), "Delete button");
  unmount(host);
});

test("active shows Archive only as the status change; archived shows Restore", async () => {
  reset({
    listAnswers: [
      {
        data: [
          lesson({ id: 5, status: "active", approved_by: "human", approved_at: "2026-12-31T09:00:00Z" }),
        ],
      },
    ],
  });
  const host = mount();
  await waitForText(host, "Try the id parameter");
  assert.equal(buttonByText(host, "Approve"), undefined, "no Approve on active");
  assert.ok(buttonByText(host, "Archive"), "Archive on active");
  assert.ok(buttonByText(host, "Edit"));
  unmount(host);

  reset({ listAnswers: [{ data: [lesson({ id: 6, status: "archived" })] }] });
  const host2 = mount();
  await waitForText(host2, "Try the id parameter");
  assert.ok(buttonByText(host2, "Restore"), "Restore on archived");
  assert.equal(buttonByText(host2, "Approve"), undefined, "no Approve on archived");
  unmount(host2);
});

test("a read-only token has no action buttons and shows the note", async () => {
  reset({ scope: "agent", listAnswers: [{ data: [lesson({ id: 9, status: "active" })] }] });
  const host = mount();
  await waitForText(host, "Try the id parameter");
  await waitForText(host, "only read");
  for (const label of ["Approve", "Archive", "Restore", "Edit", "Delete"]) {
    assert.equal(buttonByText(host, label), undefined, `no ${label} button for a read-only token`);
  }
  unmount(host);
});

test("a 422 refusal during edit stays next to the lesson and keeps what was typed", async () => {
  reset({
    listAnswers: [{ data: [lesson({ id: 11, status: "active" })] }],
    editAnswer: { ok: false, status: 422, message: "The text names a host of the scope: shop.example" },
  });
  const host = mount();
  await waitForText(host, "Try the id parameter");
  buttonByText(host, "Edit")!.click();
  await waitFor(() => host.querySelector("textarea") !== null, "the editor textarea");
  const textarea = host.querySelector("textarea") as HTMLTextAreaElement;
  const typed = "Try the id parameter on the basket endpoint; also see shop.example";
  textarea.value = typed;
  textarea.dispatchEvent(new win.Event("input", { bubbles: true }) as never);
  await waitFor(
    () => (host.querySelector("textarea") as HTMLTextAreaElement | null)?.value === typed,
    "the editor to hold the typed text",
  );
  buttonByText(host, "Save")!.click();
  await waitForText(host, "The text names a host of the scope: shop.example");
  // The refusal is beside the lesson (inside the article), as an alert.
  const article = host.querySelector("[data-lesson-row='11']")!;
  const alert = article.querySelector("[role='alert']");
  assert.ok(alert, "the refusal is an alert inside the lesson");
  assert.ok((alert!.textContent ?? "").includes("names a host of the scope: shop.example"));
  // The editor is still open and the typed text survived the refusal.
  const kept = host.querySelector("textarea") as HTMLTextAreaElement | null;
  assert.ok(kept, "the editor stayed open after the refusal");
  assert.equal(kept!.value, typed, "the typed text was not lost");
  assert.equal(stub.editCalls.length, 1, "exactly one PATCH was sent");
  unmount(host);
});

test("a late list answer after a filter change is dropped", async () => {
  let openGate: (() => void) | null = null;
  const gate = new Promise<void>((resolve) => {
    openGate = resolve;
  });
  reset({
    listAnswers: [
      { data: [lesson({ id: 21, text: "OLD LIST ROW", status: "proposed" })], gate },
      { data: [lesson({ id: 22, text: "NEW LIST ROW", status: "active" })] },
    ],
  });
  const host = mount();
  // The first (Proposed) request is still held by its gate. Switch the filter:
  // a fresh request goes out and answers at once; the held one lands later.
  await waitFor(() => stub.listCalls.length === 1, "the first list request");
  buttonByText(host, "Active")!.click();
  await waitForText(host, "NEW LIST ROW");
  assert.ok(stub.listCalls[1].includes("status=active"), stub.listCalls[1]);
  openGate!();
  await new Promise((resolve) => setTimeout(resolve, 20));
  const text = host.textContent ?? "";
  assert.ok(text.includes("NEW LIST ROW"), "the fresh rows are shown");
  assert.equal(text.includes("OLD LIST ROW"), false, "the late answer did not paint stale rows");
  unmount(host);
});

test("a double click on Approve sends one request and the row turns Active", async () => {
  const active = lesson({ id: 41, status: "active", approved_by: "human", approved_at: "2026-12-31T09:00:00Z" });
  reset({
    listAnswers: [{ data: [lesson({ id: 41, status: "proposed" })] }],
    activateAnswer: { ok: true, lesson: active },
  });
  const host = mount();
  await waitForText(host, "Try the id parameter");
  const approve = buttonByText(host, "Approve")!;
  approve.click();
  approve.click();
  await waitFor(() => (host.textContent ?? "").includes("Active"), "the row to turn Active");
  assert.equal(stub.activateCalls.length, 1, "one activate call for both clicks");
  assert.equal(buttonByText(host, "Approve"), undefined, "an active row has no Approve");
  unmount(host);
});

test("an empty answer per status says something different for each filter", async () => {
  reset({ listAnswers: [{ data: [] }] });
  const host = mount();
  await waitForText(host, "No lessons are waiting for review.");
  unmount(host);

  reset({ listAnswers: [{ data: [] }, { data: [] }] });
  const host2 = mount();
  await waitForText(host2, "No lessons are waiting for review.");
  buttonByText(host2, "Archived")!.click();
  await waitFor(
    () => (host2.textContent ?? "").includes("No archived lessons."),
    "the archived empty wording",
  );
  assert.equal((host2.textContent ?? "").includes("No lessons are waiting for review."), false);
  unmount(host2);
});

test("a lesson text containing <script> is painted as text, never as markup", async () => {
  const payload = "<script>window.__pwned = 1</script> and <b>not bold</b>";
  reset({
    listAnswers: [
      { data: [lesson({ id: 31, text: payload, tags: ["<img src=x onerror=alert(1)>"] })] },
    ],
  });
  const host = mount();
  await waitForText(host, "<script>window.__pwned = 1</script>");
  await waitFor(
    () => (host.textContent ?? "").includes("<b>not bold</b>"),
    "the baked tag text is visible",
  );
  // No script element was created and nothing ran.
  assert.equal(host.querySelector("script"), null, "no <script> was created from the lesson text");
  assert.equal(host.querySelector("img"), null, "no <img> was created from the tag text");
  assert.equal((globalThis as Record<string, unknown>).__pwned, undefined, "no script ran");
  unmount(host);
});

test("an archived lesson shows Restore and never a second Archive button", async () => {
  reset({ listAnswers: [{ data: [lesson({ id: 51, status: "archived" })] }] });
  const host = mount();
  await waitForText(host, "Try the id parameter");
  assert.ok(buttonByText(host, "Restore"), "Restore on an archived lesson");
  assert.equal(buttonByText(host, "Archive"), undefined, "an archived lesson has no Archive button");
  assert.equal(buttonByText(host, "Approve"), undefined, "and no Approve either");
  // Exactly the three actions of `actionsFor`: Restore, Edit, Delete.
  const labels = Array.from(host.querySelectorAll("button"))
    .map((b) => (b.textContent ?? "").trim())
    .filter((t) => ["Restore", "Approve", "Archive", "Edit", "Delete"].includes(t));
  assert.deepEqual(labels, ["Restore", "Edit", "Delete"]);
  unmount(host);
});

test("restoring an archived lesson says so (the previous status, not the fresh one)", async () => {
  const active = lesson({ id: 52, status: "active", approved_by: "human", approved_at: "2026-12-31T09:00:00Z" });
  reset({
    listAnswers: [{ data: [lesson({ id: 52, status: "archived" })] }],
    activateAnswer: { ok: true, lesson: active },
  });
  const host = mount();
  await waitForText(host, "Try the id parameter");
  buttonByText(host, "Restore")!.click();
  await waitForText(host, "Lesson restored.");
  assert.equal((host.textContent ?? "").includes("Lesson approved"), false, "not an approval notice");
  unmount(host);
});

test("after approving in the Proposed filter the row leaves the list and focus goes to the neighbour", async () => {
  const first = lesson({ id: 61, text: "FIRST ROW" });
  const second = lesson({ id: 62, text: "SECOND ROW" });
  reset({
    listAnswers: [{ data: [first, second] }],
    activateAnswer: {
      ok: true,
      lesson: lesson({ id: 61, text: "FIRST ROW", status: "active", approved_by: "human" }),
    },
  });
  const host = mount();
  await waitForText(host, "FIRST ROW");
  const row = host.querySelector("[data-lesson-row='61']")!;
  const approve = Array.from(row.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === "Approve",
  ) as HTMLButtonElement;
  approve.click();
  await waitFor(
    () => host.querySelector("[data-lesson-row='61']") === null,
    "the approved row to leave the Proposed list",
  );
  assert.ok(host.querySelector("[data-lesson-row='62']"), "the other row stays");
  // The focus move runs after the commit; wait for it, then check it is not
  // still on the removed row's button.
  const neighbour = host.querySelector("[data-lesson-row='62']");
  const listHead = host.querySelector("[aria-label='Lessons']");
  await waitFor(
    () => {
      const active = win.document.activeElement as HTMLElement | null;
      return active === neighbour || active === listHead;
    },
    "focus to land on the neighbour row or the list head",
  );
  assert.notEqual(win.document.activeElement, approve, "focus left the removed row's button");
  unmount(host);
});

test("when the permissions cannot be checked: no buttons, the note and Retry", async () => {
  reset({ scope: "agent", listAnswers: [{ data: [lesson({ id: 71, status: "active" })] }] });
  stub.scope = "full";
  stub.failWhoAmI = true;
  const host = mount();
  await waitForText(host, "Try the id parameter");
  await waitForText(host, "Could not check your permissions.");
  assert.equal(buttonByText(host, "Archive"), undefined, "no buttons without a known scope");
  assert.equal(buttonByText(host, "Edit"), undefined);
  // Retry succeeds now: the permission note clears and the buttons appear.
  stub.failWhoAmI = false;
  buttonByText(host, "Retry")!.click();
  await waitFor(() => buttonByText(host, "Archive") !== undefined, "the Archive button after Retry");
  assert.equal(
    (host.textContent ?? "").includes("Could not check your permissions."),
    false,
    "the note clears after a good answer",
  );
  unmount(host);
});

test("closing the editor with Cancel puts focus back on that lesson's Edit button", async () => {
  reset({ listAnswers: [{ data: [lesson({ id: 81, status: "proposed" })] }] });
  const host = mount();
  await waitForText(host, "Try the id parameter");
  buttonByText(host, "Edit")!.click();
  await waitFor(() => host.querySelector("textarea") !== null, "the editor textarea");
  buttonByText(host, "Cancel")!.click();
  await waitFor(() => host.querySelector("textarea") === null, "the editor to close");
  const edit = host.querySelector("[data-lesson-row='81'] [data-edit-btn]") as HTMLElement | null;
  assert.ok(edit, "the Edit button of that lesson");
  const row81 = host.querySelector("[data-lesson-row='81']");
  await waitFor(
    () => win.document.activeElement === edit || win.document.activeElement === row81,
    "focus to return to the lesson after Cancel",
  );
  unmount(host);
});

test("a save in flight for lesson A does not close the editor of lesson B; the other Edit is disabled", async () => {
  let openGate: (() => void) | null = null;
  const gate = new Promise<void>((resolve) => {
    openGate = resolve;
  });
  const lessonA = lesson({ id: 91, text: "LESSON A TEXT" });
  const lessonB = lesson({ id: 92, text: "LESSON B TEXT" });
  reset({
    listAnswers: [{ data: [lessonA, lessonB] }],
    editAnswer: { ok: true, lesson: lesson({ id: 91, text: "LESSON A SAVED" }) },
    editGate: gate,
  });
  const host = mount();
  await waitForText(host, "LESSON A TEXT");
  // Open the editor of A and start saving it (the answer is held).
  const rowA = host.querySelector("[data-lesson-row='91']")!;
  (Array.from(rowA.querySelectorAll("button")).find((b) => (b.textContent ?? "").trim() === "Edit") as HTMLButtonElement).click();
  await waitFor(() => host.querySelector("[data-lesson-row='91'] textarea") !== null, "the editor of A");
  const textarea = host.querySelector("[data-lesson-row='91'] textarea") as HTMLTextAreaElement;
  textarea.value = "LESSON A SAVED";
  textarea.dispatchEvent(new win.Event("input", { bubbles: true }) as never);
  await waitFor(
    () => (host.querySelector("[data-lesson-row='91'] textarea") as HTMLTextAreaElement | null)?.value === "LESSON A SAVED",
    "A's editor to hold the typed text",
  );
  buttonByText(host, "Save")!.click();
  await waitFor(() => stub.editCalls.length === 1, "the PATCH of A to be in flight");
  // While A is saving, the Edit button of B is disabled with the hint.
  const editB = Array.from(
    host.querySelectorAll("[data-lesson-row='92'] button"),
  ).find((b) => (b.textContent ?? "").trim() === "Edit") as HTMLButtonElement;
  assert.equal(editB.disabled, true, "B's Edit is disabled while A is saving");
  assert.equal(editB.getAttribute("title"), "Finish the open edit first");
  // Opening B through the handler is refused as well (no draft is lost).
  editB.click();
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(host.querySelector("[data-lesson-row='92'] textarea"), null, "B's editor did not open");
  assert.ok(host.querySelector("[data-lesson-row='91'] textarea"), "A's editor is still open");
  // A's answer lands: A's editor closes and focus returns to A's Edit.
  openGate!();
  await waitFor(
    () => host.querySelector("[data-lesson-row='91'] textarea") === null,
    "A's editor to close after its answer",
  );
  const editA = host.querySelector("[data-lesson-row='91'] [data-edit-btn]") as HTMLButtonElement | null;
  assert.ok(editA, "A's Edit button is back");
  await waitFor(
    () => win.document.activeElement === editA,
    "focus to return to A's Edit button after the save",
  );
  unmount(host);
});

test("when the last loaded row is approved and more pages exist, the first page is loaded again", async () => {
  // A full page of 50 proposed rows: "Load more" is offered because it was full.
  const page = Array.from({ length: 50 }, (_, i) => lesson({ id: 100 + i, text: `ROW ${i}` }));
  const rest = [lesson({ id: 200, text: "ROW FROM THE NEXT PAGE" })];
  reset({
    listAnswers: [{ data: page }, { data: rest }],
    // Every approve lands on an `active` row, so each one leaves the Proposed list.
    activateAnswer: { ok: true, lesson: (id: number) => lesson({ id, status: "active" }) },
  });
  const host = mount();
  await waitForText(host, "ROW 0");
  // Approve each of the 50 loaded rows: the list empties but the page was full.
  for (let i = 0; i < 50; i += 1) {
    const row = host.querySelector(`[data-lesson-row='${100 + i}']`) as HTMLElement | null;
    assert.ok(row, `row ${100 + i} still listed before its approve`);
    const approve = Array.from(row!.querySelectorAll("button")).find(
      (b) => (b.textContent ?? "").trim() === "Approve",
    ) as HTMLButtonElement;
    approve.click();
    await waitFor(
      () => host.querySelector(`[data-lesson-row='${100 + i}']`) === null,
      `row ${100 + i} to leave the Proposed list`,
    );
  }
  // The list is empty and the server said there were more: the page asks again.
  await waitFor(
    () => (host.textContent ?? "").includes("ROW FROM THE NEXT PAGE"),
    "the first page to be reloaded because the list emptied with more pages",
  );
  assert.equal(stub.listCalls.length >= 2, true, "the page asked the server again");
  unmount(host);
});

test("with the list emptied focus falls to the page title, not body", async () => {
  reset({
    listAnswers: [{ data: [lesson({ id: 111, text: "ONLY ROW" })] }],
    activateAnswer: { ok: true, lesson: lesson({ id: 111, text: "ONLY ROW", status: "active" }) },
  });
  const host = mount();
  await waitForText(host, "ONLY ROW");
  const approve = Array.from(
    host.querySelector("[data-lesson-row='111']")!.querySelectorAll("button"),
  ).find((b) => (b.textContent ?? "").trim() === "Approve") as HTMLButtonElement;
  approve.click();
  await waitFor(() => host.querySelector("[data-lesson-row='111']") === null, "the row to leave");
  const heading = host.querySelector("h1") as HTMLElement | null;
  assert.ok(heading, "the page title");
  await waitFor(
    () => win.document.activeElement === heading,
    "focus to land on the page title when the list is empty",
  );
  unmount(host);
});

test("saving an edit that leaves the filter focuses the neighbour row, not the gone Edit button", async () => {
  const first = lesson({ id: 121, kind: "technique", text: "FIRST OF TWO" });
  const second = lesson({ id: 122, kind: "technique", text: "SECOND OF TWO" });
  reset({
    listAnswers: [
      { data: [first, second] },
      // The list reload after the Type filter changes to Technique.
      { data: [first, second] },
    ],
    editAnswer: {
      ok: true,
      // The saved kind no longer matches the Technique filter.
      lesson: lesson({ id: 121, kind: "false_positive", text: "FIRST OF TWO" }),
    },
  });
  const host = mount();
  await waitForText(host, "FIRST OF TWO");
  // Select the Technique type filter: the page asks the server with `kind`.
  const kindSelect = host.querySelector("select") as HTMLSelectElement | null;
  assert.ok(kindSelect, "the Type filter");
  kindSelect!.value = "technique";
  kindSelect!.dispatchEvent(new win.Event("change") as unknown as Event);
  await waitFor(() => stub.listCalls.some((u) => u.includes("kind=technique")), "the kind filter request");
  await waitForText(host, "SECOND OF TWO");

  const editFirst = Array.from(
    host.querySelector("[data-lesson-row='121']")!.querySelectorAll("button"),
  ).find((b) => (b.textContent ?? "").trim() === "Edit") as HTMLButtonElement;
  editFirst.click();
  await waitFor(() => host.querySelector("[data-lesson-row='121'] textarea") !== null, "the editor");
  // Pick the other type inside the editor, then save: the row leaves the filter.
  const draftKind = host.querySelector("[data-lesson-row='121'] select") as HTMLSelectElement | null;
  assert.ok(draftKind, "the kind select inside the editor");
  draftKind!.value = "false_positive";
  draftKind!.dispatchEvent(new win.Event("change") as unknown as Event);
  await waitFor(
    () => (host.querySelector("[data-lesson-row='121'] select") as HTMLSelectElement | null)?.value === "false_positive",
    "the editor to hold the new kind",
  );
  const save = Array.from(
    host.querySelector("[data-lesson-row='121'] form")!.querySelectorAll("button"),
  ).find((b) => (b.textContent ?? "").trim() === "Save") as HTMLButtonElement;
  save.click();
  await waitFor(
    () => host.querySelector("[data-lesson-row='121']") === null,
    "the edited row to leave its type filter",
  );
  const row122 = host.querySelector("[data-lesson-row='122']");
  const listHead = host.querySelector("[aria-label='Lessons']");
  await waitFor(
    () => win.document.activeElement === row122 || win.document.activeElement === listHead,
    "focus to land on the neighbour row (not on a removed Edit button)",
  );
  unmount(host);
});

test("a late approve answer after a filter change leaves the new list, focus and requests alone", async () => {
  let openGate: (() => void) | null = null;
  const gate = new Promise<void>((resolve) => {
    openGate = resolve;
  });
  reset({
    // A full page of 50 proposed rows: "Load more" is offered (the page was full).
    listAnswers: [
      { data: Array.from({ length: 50 }, (_, i) => lesson({ id: i + 1, text: `OLD ROW ${i + 1}` })) },
      // The Active list holds one row and is not a full page: no "Load more".
      { data: [lesson({ id: 901, text: "NEW LIST ROW", status: "active" })] },
    ],
    activateAnswer: { ok: true, lesson: lesson({ id: 1, status: "active", approved_by: "human" }) },
    activateGate: gate,
  });
  const host = mount();
  await waitForText(host, "OLD ROW 1");
  assert.ok(buttonByText(host, "Load more"), "the full page offers Load more");
  // Approve lesson 1 of the Proposed list; its answer is held.
  const row1 = host.querySelector("[data-lesson-row='1']")!;
  (Array.from(row1.querySelectorAll("button")).find(
    (b) => (b.textContent ?? "").trim() === "Approve",
  ) as HTMLButtonElement).click();
  await waitFor(() => stub.activateCalls.length === 1, "the approve request to be in flight");
  // The filter changes to Active before the answer lands: a fresh list answers.
  buttonByText(host, "Active")!.click();
  await waitForText(host, "NEW LIST ROW");
  const listCallsBefore = stub.listCalls.length;
  const newRow = host.querySelector("[data-lesson-row='901']") as HTMLElement;
  newRow.focus();
  assert.equal(win.document.activeElement, newRow, "focus is on the new list's row");
  // The late answer says lesson 1 is now active. It is not in the list on
  // screen (the Active list replaced it), so nothing may change: the new row
  // stays, focus does not move, and no list is asked again.
  openGate!();
  await waitForText(host, "Lesson approved: the agents can now recall it.");
  const rows = Array.from(host.querySelectorAll("[data-lesson-row]")).map((el) =>
    el.getAttribute("data-lesson-row"),
  );
  assert.deepEqual(rows, ["901"], "the new list is untouched by the late answer");
  assert.equal(win.document.activeElement, newRow, "focus did not move");
  assert.equal(stub.listCalls.length, listCallsBefore, "no extra list request");
  assert.equal((host.textContent ?? "").includes("Loading lessons"), false, "the list was not reloaded");
  unmount(host);
});

test("two deletes in flight keep the third row and focus it, without reloading the list", async () => {
  let openFirst: (() => void) | null = null;
  let openSecond: (() => void) | null = null;
  const firstGate = new Promise<void>((resolve) => {
    openFirst = resolve;
  });
  const secondGate = new Promise<void>((resolve) => {
    openSecond = resolve;
  });
  reset({
    listAnswers: [
      {
        data: [
          lesson({ id: 71, text: "FIRST OF THREE" }),
          lesson({ id: 72, text: "SECOND OF THREE" }),
          lesson({ id: 73, text: "THIRD OF THREE" }),
        ],
      },
    ],
    // Delete lesson 1 and, before its answer, lesson 2: both answers are held
    // and land in that order.
    deleteGates: { 71: firstGate, 72: secondGate },
  });
  const host = mount();
  await waitForText(host, "THIRD OF THREE");
  const armAndConfirm = async (id: number): Promise<void> => {
    const row = host.querySelector(`[data-lesson-row='${id}']`)!;
    const del = Array.from(row.querySelectorAll("button")).find(
      (b) => (b.textContent ?? "").trim() === "Delete",
    ) as HTMLButtonElement;
    del.click();
    // The button arms first: "Confirm delete" is the second click.
    await waitFor(
      () =>
        Array.from(host.querySelector(`[data-lesson-row='${id}']`)!.querySelectorAll("button")).some(
          (b) => (b.textContent ?? "").trim() === "Confirm delete",
        ),
      `the delete of ${id} to be armed`,
    );
    const confirm = Array.from(
      host.querySelector(`[data-lesson-row='${id}']`)!.querySelectorAll("button"),
    ).find((b) => (b.textContent ?? "").trim() === "Confirm delete") as HTMLButtonElement;
    confirm.click();
  };
  await armAndConfirm(71);
  await waitFor(() => stub.deleteCalls.length === 1, "the first delete in flight");
  await armAndConfirm(72);
  await waitFor(() => stub.deleteCalls.length === 2, "the second delete in flight");
  // The first answer lands: rows 2 and 3 remain, focus goes to the neighbour (2).
  openFirst!();
  await waitFor(
    () => host.querySelector("[data-lesson-row='71']") === null,
    "the first deleted row to leave",
  );
  assert.ok(host.querySelector("[data-lesson-row='72']"), "the second row is still listed");
  assert.ok(host.querySelector("[data-lesson-row='73']"), "the third row is still listed");
  // The second answer lands: only row 3 remains and focus ends on it.
  openSecond!();
  await waitFor(
    () => host.querySelector("[data-lesson-row='72']") === null,
    "the second deleted row to leave",
  );
  const row73 = host.querySelector("[data-lesson-row='73']");
  await waitFor(
    () => win.document.activeElement === row73,
    "focus to end on the surviving third row",
  );
  const rows = Array.from(host.querySelectorAll("[data-lesson-row]")).map((el) =>
    el.getAttribute("data-lesson-row"),
  );
  assert.deepEqual(rows, ["73"], "the surviving row is the third");
  // One row is left: the visible list never emptied, so the first page is not
  // asked again and nothing paints "Loading lessons".
  assert.equal(stub.listCalls.length, 1, "no extra list request");
  assert.equal((host.textContent ?? "").includes("Loading lessons"), false, "the list was not reloaded");
  unmount(host);
});

test("saving an edit closes the editor and puts focus back on that lesson's Edit button", async () => {
  reset({
    listAnswers: [{ data: [lesson({ id: 82, status: "proposed" })] }],
    editAnswer: {
      ok: true,
      lesson: lesson({ id: 82, status: "proposed", text: "Saved text for the lesson." }),
    },
  });
  const host = mount();
  await waitForText(host, "Try the id parameter");
  buttonByText(host, "Edit")!.click();
  await waitFor(() => host.querySelector("textarea") !== null, "the editor textarea");
  const textarea = host.querySelector("textarea") as HTMLTextAreaElement;
  textarea.value = "Saved text for the lesson.";
  textarea.dispatchEvent(new win.Event("input", { bubbles: true }) as never);
  await waitFor(
    () => (host.querySelector("textarea") as HTMLTextAreaElement | null)?.value === "Saved text for the lesson.",
    "the editor to hold the typed text",
  );
  buttonByText(host, "Save")!.click();
  await waitForText(host, "Saved text for the lesson.");
  const edit = host.querySelector("[data-lesson-row='82'] [data-edit-btn]") as HTMLElement | null;
  assert.ok(edit, "the Edit button of that lesson");
  const row82 = host.querySelector("[data-lesson-row='82']");
  await waitFor(
    () => win.document.activeElement === edit || win.document.activeElement === row82,
    "focus to return to the lesson after Save",
  );
  unmount(host);
});
