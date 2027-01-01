/**
 * Tests for the pure lesson-review model (`lessonsModel.ts`).
 *
 * Expected values come from `docs/api.md` ("Lesson memory (`memory.db`)"):
 * only `active` lessons are recalled; edit changes `text`, `tags`, `kind` and
 * `host`; `host` exists only on a `target_fact`; a text is at most 1000
 * characters; the listing takes `status`, `kind`, `query`, `limit`, `offset`.
 * Invented data only.
 *
 * Run with `npm test` (node --test, type stripping).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_FILTERS,
  INTRO_SENTENCE,
  MAX_TEXT_CHARS,
  READ_ONLY_NOTE,
  actionLabel,
  actionsFor,
  appendLessons,
  authorLabel,
  draftFromLesson,
  editRequest,
  emptyState,
  factsOf,
  hostAllowed,
  kindLabel,
  listParams,
  matchesFilters,
  pageFull,
  primaryActionFor,
  refusalText,
  rowStillListed,
  statusLabel,
} from "../src/components/pwnagent/lessonsModel.ts";
import type { Lesson } from "../src/api/lessons/types.ts";

function lesson(over: Partial<Lesson> = {}): Lesson {
  return {
    id: 1,
    kind: "technique",
    text: "Try the id parameter on the basket endpoint.",
    tags: ["basket", "idor"],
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
    use_count: 0,
    last_used_at: null,
    ...over,
  };
}

test("kind labels use the words of the brief, never the raw value", () => {
  assert.deepEqual(
    ["technique", "false_positive", "target_fact", "preference"].map((k) =>
      kindLabel(k as Lesson["kind"]),
    ),
    ["Technique", "False positive", "Target fact", "Preference"],
  );
});

test("status labels use the words of the filters", () => {
  assert.deepEqual(
    (["proposed", "active", "archived"] as const).map(statusLabel),
    ["Proposed", "Active", "Archived"],
  );
});

test("the page explains that only approved lessons reach the agents", () => {
  assert.equal(
    INTRO_SENTENCE,
    "Agents propose lessons and a person reviews them here; only the approved (Active) lessons are recalled by the agents.",
  );
  assert.match(READ_ONLY_NOTE, /only read/);
});

test("the default filter is Proposed, no type and no query", () => {
  assert.deepEqual(DEFAULT_FILTERS, { status: "proposed", kind: "", query: "" });
  assert.deepEqual(listParams(DEFAULT_FILTERS, 50, 0), {
    limit: "50",
    offset: "0",
    status: "proposed",
  });
});

test("the All filter sends no status parameter, and the query is trimmed", () => {
  assert.deepEqual(
    listParams({ status: "all", kind: "target_fact", query: "  basket  " }, 50, 100),
    { limit: "50", offset: "100", kind: "target_fact", query: "basket" },
  );
  assert.deepEqual(listParams({ status: "all", kind: "", query: "   " }, 25, 0), {
    limit: "25",
    offset: "0",
  });
});

test("a page is full only when it holds every row that was asked for", () => {
  assert.equal(pageFull(50, 50), true);
  assert.equal(pageFull(49, 50), false);
  assert.equal(pageFull(0, 50), false);
});

test("appending a page drops a row already visible and never duplicates", () => {
  const a = lesson({ id: 3 });
  const b = lesson({ id: 2 });
  const c = lesson({ id: 2, text: "Repeated across a page boundary" });
  const d = lesson({ id: 1 });
  assert.deepEqual(
    appendLessons([a, b], [c, d]).map((x) => x.id),
    [3, 2, 1],
  );
  assert.deepEqual(appendLessons([], [a]).map((x) => x.id), [3]);
  const same = appendLessons([a, b], [c]);
  assert.equal(same.length, 2, "a page of only seen rows appends nothing");
});

test("actions per status: proposed approves/archives, active archives, archived restores", () => {
  assert.deepEqual(actionsFor("proposed", true), ["activate", "archive", "edit", "delete"]);
  assert.deepEqual(actionsFor("active", true), ["archive", "edit", "delete"]);
  assert.deepEqual(actionsFor("archived", true), ["activate", "edit", "delete"]);
  assert.deepEqual(actionsFor("proposed", false), [], "read-only: no action at all");
  assert.deepEqual(actionsFor("active", false), []);
  assert.deepEqual(actionsFor("archived", false), []);
});

test("the primary button is Approve for proposed, Archive for active, Restore for archived", () => {
  const labels = (["proposed", "active", "archived"] as const).map((status) => {
    const primary = primaryActionFor(status);
    assert.ok(primary !== null);
    return actionLabel(primary!, status);
  });
  assert.deepEqual(labels, ["Approve", "Archive", "Restore"]);
});

test("host belongs to target_fact only", () => {
  assert.equal(hostAllowed("target_fact"), true);
  for (const kind of ["technique", "false_positive", "preference"] as const) {
    assert.equal(hostAllowed(kind), false, kind);
  }
});

test("the draft starts from the lesson: tags joined by comma, host blank when null", () => {
  assert.deepEqual(draftFromLesson(lesson({ tags: ["one", "two"], host: "shop.example:8443" })), {
    text: "Try the id parameter on the basket endpoint.",
    tags: "one, two",
    kind: "technique",
    host: "shop.example:8443",
  });
  assert.equal(draftFromLesson(lesson({ host: null })).host, "");
});

test("an edit sends only the changed fields, with tags split from the input", () => {
  const original = lesson();
  const decided = editRequest(original, {
    text: "Try id=0 on the basket endpoint.",
    tags: "basket, idor, new",
    kind: "false_positive",
    host: "changed.example",
  });
  assert.deepEqual(decided, {
    problem: null,
    body: {
      text: "Try id=0 on the basket endpoint.",
      tags: ["basket", "idor", "new"],
      kind: "false_positive",
    },
  });
  assert.equal(
    typeof decided.body === "object" && decided.body !== null && "host" in decided.body,
    false,
    "host is not sent for a kind that has none",
  );
});

test("a target_fact edit sends the host, and needs one", () => {
  const original = lesson({ kind: "target_fact", host: "shop.example" });
  assert.deepEqual(
    editRequest(original, {
      text: original.text,
      tags: original.tags.join(" "),
      kind: "target_fact",
      host: "other.example",
    }),
    { problem: null, body: { host: "other.example" } },
  );
  assert.deepEqual(
    editRequest(original, {
      text: original.text,
      tags: original.tags.join(" "),
      kind: "target_fact",
      host: "  ",
    }),
    { problem: "A target fact needs a host.", body: null },
  );
});

test("a 1000-character text is accepted and 1001 is refused with the count", () => {
  const original = lesson({ text: "short" });
  const ok = "a".repeat(MAX_TEXT_CHARS);
  assert.equal(MAX_TEXT_CHARS, 1000);
  assert.deepEqual(editRequest(original, { ...draftFromLesson(original), text: ok }).body, {
    text: ok,
  });
  assert.deepEqual(
    editRequest(original, { ...draftFromLesson(original), text: ok + "a" }),
    {
      body: null,
      problem: "The lesson text is 1001 characters; the limit is 1000.",
    },
  );
});

test("an empty text and an untouched draft are refused before calling the server", () => {
  const original = lesson();
  assert.deepEqual(editRequest(original, { ...draftFromLesson(original), text: "   " }), {
    body: null,
    problem: "The lesson text cannot be empty.",
  });
  assert.deepEqual(editRequest(original, draftFromLesson(original)), {
    body: null,
    problem: "Nothing changed.",
  });
});

test("only a 422 refusal keeps the server's text; other failures do not", () => {
  const refused = Object.assign(new Error("The text names a host of the scope: shop.example"), {
    status: 422,
  });
  assert.equal(refusalText(refused), "The text names a host of the scope: shop.example");
  const notFound = Object.assign(new Error("Lesson not found"), { status: 404 });
  assert.equal(refusalText(notFound), null);
  assert.equal(refusalText(new Error("network down")), null);
  assert.equal(refusalText("not an error"), null);
  const empty = Object.assign(new Error("   "), { status: 422 });
  assert.equal(refusalText(empty), "The server refused the lesson.");
});

test("facts omit what the server said is absent and say No data for an unknown use count", () => {
  assert.deepEqual(
    factsOf(
      lesson({
        host: "shop.example",
        session: "shop",
        author: "api-audit",
        tags: ["a", "", "b"],
        use_count: 3,
      }),
    ),
    { host: "shop.example", session: "shop", author: "api-audit", tags: ["a", "b"], uses: "Used 3 times" },
  );
  assert.deepEqual(
    factsOf(lesson({ host: null, session: null, author: "  ", tags: [], use_count: 1 })),
    { host: null, session: null, author: null, tags: [], uses: "Used once" },
  );
  assert.deepEqual(factsOf(lesson({ use_count: 0 })).uses, "Used 0 times");
  assert.deepEqual(factsOf(lesson({ use_count: null })).uses, "No data");
});

test("the author is painted in words: a person, the role, or the system; never a UUID", () => {
  assert.equal(authorLabel("human"), "A person");
  assert.equal(authorLabel("HUMAN"), "A person");
  assert.equal(authorLabel("api-audit"), "api-audit");
  assert.equal(authorLabel("orchestrator"), "The orchestrator");
  assert.equal(authorLabel("system"), "The system");
  assert.equal(authorLabel(""), null);
  assert.equal(authorLabel(null), null);
  assert.equal(
    authorLabel("11111111-2222-3333-4444-555555555555"),
    null,
    "a UUID is never painted",
  );
  assert.equal(
    factsOf(lesson({ author: "11111111-2222-3333-4444-555555555555" })).author,
    null,
  );
});

test("a row stays in the list only while it matches the status and kind filters", () => {
  const proposed = lesson({ status: "proposed", kind: "technique" });
  const proposedFilters = { status: "proposed", kind: "", query: "" } as const;
  assert.equal(matchesFilters(proposed, proposedFilters), true);
  const active = lesson({ status: "active", kind: "technique" });
  assert.equal(matchesFilters(active, proposedFilters), false, "active leaves the Proposed filter");
  assert.equal(
    matchesFilters(proposed, { status: "all", kind: "", query: "" }),
    true,
    "All keeps every status",
  );
  assert.equal(
    matchesFilters(active, { status: "all", kind: "technique", query: "" }),
    true,
  );
  assert.equal(
    matchesFilters(lesson({ kind: "false_positive" }), {
      status: "proposed",
      kind: "technique",
      query: "",
    }),
    false,
    "a kind edit that no longer matches the kind filter leaves the list",
  );
  assert.equal(
    matchesFilters(proposed, { status: "proposed", kind: "", query: "anything" }),
    true,
    "the query filter is not re-checked here",
  );
});

test("rowStillListed tells a late answer whether its row is on screen", () => {
  const rows = [lesson({ id: 1 }), lesson({ id: 2 })];
  assert.equal(rowStillListed(rows, 2), true);
  assert.equal(rowStillListed(rows, 3), false);
  assert.equal(rowStillListed([], 1), false);
});

test("the empty state differs per filter and per read-only token", () => {
  const proposed = emptyState({ status: "proposed", kind: "", query: "" }, false);
  const active = emptyState({ status: "active", kind: "", query: "" }, false);
  const archived = emptyState({ status: "archived", kind: "", query: "" }, false);
  const all = emptyState({ status: "all", kind: "", query: "" }, false);
  const titles = [proposed.title, active.title, archived.title, all.title];
  assert.equal(new Set(titles).size, 4, "every status filter has its own wording");
  assert.deepEqual(emptyState({ status: "proposed", kind: "", query: "" }, true).title, "No proposed lessons to show.");
  assert.deepEqual(
    emptyState({ status: "active", kind: "technique", query: "" }, false),
    { title: "No lessons match these filters.", hint: "Try another type or clear the search." },
  );
  assert.equal(
    emptyState({ status: "active", kind: "", query: "idor" }, false).title,
    "No lessons match these filters.",
  );
});
