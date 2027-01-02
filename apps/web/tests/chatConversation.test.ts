/**
 * Tests for the conversation the person reads (`chatConversation.ts`).
 *
 * Measured on a real run: 317 messages, 296 of them `kind: "progress"`
 * ("step 1: get_app_map…"), 12 specialist reports carrying a `task_id` and 5
 * system notices with a task uuid; only 4 were the person's. The chat paints
 * only what a person has to read, names a speaker once per group, quotes a
 * reply, separates days, cuts a very long message and says in one line what
 * the board is doing.
 *
 * Expected values come from those rules, never from the implementation.
 * Invented data only; no DOM nodes in any assertion.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  LONG_MESSAGE_THRESHOLD,
  QUOTE_MAX_LENGTH,
  clipText,
  conversationAuthorLabel,
  conversationClock,
  conversationDay,
  conversationDayLabel,
  conversationItems,
  conversationMessages,
  conversationRows,
  conversationStatusLine,
  cutMessageText,
  isConversationMessage,
  isLongMessage,
  keepSamePainted,
  replyTargetQuote,
  turnNotice,
} from "../src/components/agents/chatConversation.ts";
import type { PwnAgentMessage, PwnAgentTask } from "../src/api/pwnagent/types.ts";

function message(overrides: Partial<PwnAgentMessage> = {}): PwnAgentMessage {
  return {
    id: 1,
    run_id: "run-1",
    ts: "2027-01-01T10:05:00+00:00",
    author_kind: "human",
    author: "human",
    kind: "text",
    body: "hola",
    payload: null,
    in_reply_to: null,
    task_id: null,
    ...overrides,
  };
}

function task(overrides: Partial<PwnAgentTask> = {}): PwnAgentTask {
  return {
    id: "t-1",
    run_id: "run-1",
    title: "Check the login form",
    role: "api-audit",
    role_version: null,
    host: null,
    question: null,
    hypothesis: null,
    request: null,
    expected: null,
    budget: null,
    status: "proposed",
    priority: 0,
    parent_id: null,
    created_by: "orchestrator",
    created_at: "2027-01-01T10:00:00+00:00",
    updated_at: "2027-01-01T10:00:00+00:00",
    closed_at: null,
    summary: null,
    agent_state: null,
    ...overrides,
  };
}

/* ------------------------------------------------------------------------- */
/* 1. The filter: only what a person has to read                             */
/* ------------------------------------------------------------------------- */

test("the conversation keeps the person, questions, cards, brakes and the orchestrator; it drops steps and task results", () => {
  const person = message({ id: 1, author_kind: "human", author: "human", body: "do this next" });
  const step = message({
    id: 2,
    author_kind: "agent",
    author: "orchestrator",
    kind: "progress",
    body: "step 1: get_app_map…",
  });
  const specialistResult = message({
    id: 3,
    author_kind: "agent",
    author: "api-audit",
    kind: "text",
    body: "a specialist report body of a few hundred words",
    task_id: "11111111-2222-3333-4444-555555555555",
  });
  const verdict = message({
    id: 4,
    author_kind: "agent",
    author: "verification",
    kind: "text",
    body: "Approved: tool call for task 1111…",
    task_id: "11111111-2222-3333-4444-555555555555",
  });
  const reviewNotice = message({
    id: 5,
    author_kind: "system",
    author: "system",
    kind: "text",
    body: "Review requested for task 11111111-2222-3333-4444-555555555555",
    task_id: "11111111-2222-3333-4444-555555555555",
  });
  const question = message({
    id: 6,
    author_kind: "agent",
    author: "orchestrator",
    kind: "question",
    body: "Which account should I use?",
    task_id: "11111111-2222-3333-4444-555555555555",
  });
  const card = message({
    id: 7,
    author_kind: "agent",
    author: "orchestrator",
    kind: "card",
    body: "",
    payload: { type: "finding", title: "IDOR in invoices", body: "detail" },
    task_id: "11111111-2222-3333-4444-555555555555",
  });
  const brake = message({
    id: 8,
    author_kind: "system",
    author: "system",
    kind: "text",
    body: "The run stopped at the cost limit.",
    payload: { brake: "cost" },
  });
  const orchestrator = message({
    id: 9,
    author_kind: "agent",
    author: "orchestrator",
    kind: "text",
    body: "Two tasks are running.",
  });
  const runNotice = message({
    id: 10,
    author_kind: "system",
    author: "system",
    kind: "text",
    body: "The run started.",
  });
  const external = message({
    id: 11,
    author_kind: "agent",
    author: "another-client",
    kind: "text",
    body: "message from another run",
  });

  assert.deepEqual(conversationMessages([person, step, specialistResult, verdict, reviewNotice, question, card, brake, orchestrator, runNotice, external]), [
    person,
    question,
    card,
    brake,
    orchestrator,
    runNotice,
    external,
  ]);
});

/* ------------------------------------------------------------------------- */
/* 2. Grouping: the speaker is named once                                     */
/* ------------------------------------------------------------------------- */

test("a speaker is named once per group; the person is You or the participant's name", () => {
  const first = message({ id: 1, author_kind: "agent", author: "orchestrator", body: "one" });
  const second = message({ id: 2, author_kind: "agent", author: "orchestrator", body: "two" });
  const answer = message({ id: 3, author_kind: "human", author: "human", body: "ok" });
  const asParticipant = message({ id: 4, author_kind: "human", author: "p-1", body: "thanks" });
  const other = message({ id: 5, author_kind: "agent", author: "api-audit", body: "done" });

  const items = conversationItems([first, second, answer, asParticipant, other], { "p-1": "Eric" });
  assert.deepEqual(
    items.map((item) => [item.message.id, item.authorLabel, item.groupStart]),
    [
      [1, "Orchestrator", true],
      [2, null, false],
      [3, "You", true],
      [4, "Eric", true],
      [5, "Api audit", true],
    ],
  );
});

test("conversationAuthorLabel names roles in words and people by their own name", () => {
  assert.equal(conversationAuthorLabel(message({ author_kind: "agent", author: "orchestrator" })), "Orchestrator");
  assert.equal(conversationAuthorLabel(message({ author_kind: "agent", author: "chain_builder" })), "Chain builder");
  assert.equal(conversationAuthorLabel(message({ author_kind: "human", author: "human" })), "You");
  assert.equal(conversationAuthorLabel(message({ author_kind: "human", author: "" })), "You");
  assert.equal(conversationAuthorLabel(message({ author_kind: "human", author: "mary ann" })), "mary ann");
  assert.equal(
    conversationAuthorLabel(message({ author_kind: "human", author: "p-1" }), { "p-1": "Eric" }),
    "Eric",
  );
  assert.equal(conversationAuthorLabel(message({ author_kind: "system", author: "system" })), "System");
});

/* ------------------------------------------------------------------------- */
/* 3. Reply quote: one line, author and text, no id                           */
/* ------------------------------------------------------------------------- */

test("a reply quote is one line of the replied-to text, cut at 120 characters", () => {
  assert.equal(clipText("short text"), "short text");
  assert.equal(clipText("line one\n\nline two"), "line one line two");

  const long = "x".repeat(QUOTE_MAX_LENGTH + 20);
  const clipped = clipText(long);
  assert.equal(clipped.length, QUOTE_MAX_LENGTH);
  assert.equal(clipped.endsWith("…"), true);
  assert.equal(clipped.startsWith("x".repeat(QUOTE_MAX_LENGTH - 1)), true);

  const target = message({ id: 9, body: "which account should I use?" });
  assert.equal(replyTargetQuote(target), "which account should I use?");
  assert.equal(replyTargetQuote(null), "");
});

/* ------------------------------------------------------------------------- */
/* 4. A very long message is cut, with Show more / Show less                  */
/* ------------------------------------------------------------------------- */

test("a message over 1200 characters is painted cut and can be expanded whole", () => {
  assert.equal(LONG_MESSAGE_THRESHOLD, 1200);
  const short = "a".repeat(LONG_MESSAGE_THRESHOLD);
  assert.equal(isLongMessage(short), false);
  assert.equal(cutMessageText(short), short);

  const long = "b".repeat(LONG_MESSAGE_THRESHOLD + 50);
  assert.equal(isLongMessage(long), true);
  const cut = cutMessageText(long);
  assert.equal(cut.length, LONG_MESSAGE_THRESHOLD + 1);
  assert.equal(cut.endsWith("…"), true);
  assert.equal(cut.slice(0, -1), "b".repeat(LONG_MESSAGE_THRESHOLD));

  // A block written in lines is cut at the last line break before the limit,
  // never in the middle of a table row or a code fence.
  const blocks: string[] = [];
  let total = 0;
  let n = 0;
  while (total <= LONG_MESSAGE_THRESHOLD + 200) {
    const line = `| row ${n} | value ${n} |`;
    blocks.push(line);
    total += line.length + 1;
    n += 1;
  }
  const tableText = blocks.join("\n");
  assert.equal(isLongMessage(tableText), true);
  const tableCut = cutMessageText(tableText);
  assert.equal(tableCut.endsWith("…"), true);
  assert.equal(tableCut.slice(0, -1), blocks.slice(0, tableCut.slice(0, -1).split("\n").length).join("\n"));
  assert.equal(tableCut.length <= LONG_MESSAGE_THRESHOLD + 1, true);
  assert.equal(
    tableCut.slice(0, -1).length > LONG_MESSAGE_THRESHOLD / 2,
    true,
  );

  // A break in the first half is too costly to honour: cut at the limit.
  const earlyBreak = `short\n${"c".repeat(2000)}`;
  const earlyCut = cutMessageText(earlyBreak);
  assert.equal(earlyCut.length, LONG_MESSAGE_THRESHOLD + 1);
  assert.equal(earlyCut.slice(0, -1), earlyBreak.slice(0, LONG_MESSAGE_THRESHOLD));
});

/* ------------------------------------------------------------------------- */
/* 5. The short clock and the day separator                                   */
/* ------------------------------------------------------------------------- */

test("the clock is HH:MM in the reader's own timezone and the day opens a separator", () => {
  const ts = "2027-01-01T10:05:00+00:00";
  const local = new Date(ts);
  const expectedClock = `${String(local.getHours()).padStart(2, "0")}:${String(
    local.getMinutes(),
  ).padStart(2, "0")}`;
  assert.equal(conversationClock(ts), expectedClock);
  assert.equal(conversationClock("not a date"), "");
  assert.equal(conversationClock(null), "");

  const expectedDay = `${local.getFullYear()}-${String(local.getMonth() + 1).padStart(2, "0")}-${String(
    local.getDate(),
  ).padStart(2, "0")}`;
  assert.equal(conversationDay(ts), expectedDay);

  // Two messages of the same day share it; a new day says its label.
  const sameDay = message({ id: 2, ts: "2027-01-01T10:06:00+00:00" });
  const nextDay = message({ id: 3, ts: "2027-01-02T10:06:00+00:00" });
  assert.equal(conversationDay(sameDay.ts), expectedDay);
  assert.notEqual(conversationDay(nextDay.ts), expectedDay);
  assert.equal(conversationDayLabel(expectedDay, new Date(ts)), "Today");
  assert.equal(conversationDayLabel("2026-12-31", new Date("2027-01-01T12:00:00Z")), "Yesterday");
  assert.equal(conversationDayLabel("", new Date(ts)), "");
});

/* ------------------------------------------------------------------------- */
/* 6. The one status line: 0, 1, many                                         */
/* ------------------------------------------------------------------------- */

test("the status line counts tasks in progress and done, with no specialist names", () => {
  // No task: no line.
  assert.equal(conversationStatusLine([], "running"), "");

  // One in progress, one done: singular/plural exact.
  assert.equal(
    conversationStatusLine([task({ status: "in_progress" }), task({ status: "done" })], "running"),
    "1 task in progress · 1 done",
  );
  // Several in progress: plural.
  assert.equal(
    conversationStatusLine(
      [
        task({ status: "in_progress" }),
        task({ status: "in_progress" }),
        task({ status: "in_progress" }),
        task({ status: "done" }),
        task({ status: "done" }),
      ],
      "running",
    ),
    "3 tasks in progress · 2 done",
  );
  // Only done tasks: only the done count.
  assert.equal(conversationStatusLine([task({ status: "done" })], "running"), "1 done");
  // A run that ended paints no line, even with tasks left.
  assert.equal(
    conversationStatusLine([task({ status: "in_progress" })], "completed"),
    "",
  );
  // No names of specialists in the line.
  assert.equal(
    conversationStatusLine([task({ status: "in_progress", role: "api-audit" })], "running"),
    "1 task in progress",
  );
  // Paused: the tasks are on hold, never "in progress".
  assert.equal(
    conversationStatusLine(
      [
        task({ status: "in_progress" }),
        task({ status: "in_progress" }),
        task({ status: "in_progress" }),
        task({ status: "done" }),
        task({ status: "done" }),
        task({ status: "done" }),
        task({ status: "done" }),
        task({ status: "done" }),
      ],
      "running",
      true,
    ),
    "Paused · 3 tasks on hold · 5 done",
  );
  assert.equal(
    conversationStatusLine([task({ status: "in_progress" })], "running", true),
    "Paused · 1 task on hold",
  );
  // Paused with nothing on hold: only the done count after "Paused".
  assert.equal(
    conversationStatusLine(
      [
        task({ status: "done" }),
        task({ status: "done" }),
        task({ status: "done" }),
        task({ status: "done" }),
        task({ status: "done" }),
      ],
      "running",
      true,
    ),
    "Paused · 5 done",
  );
});

/* ------------------------------------------------------------------------- */
/* 7. The painted list is the only list the window, scroll and offer count    */
/* ------------------------------------------------------------------------- */

test("a hidden progress step never reaches the painted list, so it can never offer New messages", () => {
  const person = message({ id: 1, author_kind: "human", author: "human", body: "go" });
  const step = message({ id: 2, author_kind: "agent", author: "orchestrator", kind: "progress", body: "step 1" });
  const report = message({
    id: 3,
    author_kind: "agent",
    author: "api-audit",
    body: "report",
    task_id: "11111111-2222-3333-4444-555555555555",
  });
  const fresh = message({ id: 4, author_kind: "agent", author: "orchestrator", body: "I need you." });

  const before = conversationMessages([person, step]);
  const after = conversationMessages([person, step, report, fresh]);
  assert.deepEqual(before.map((m) => m.id), [1]);
  assert.deepEqual(after.map((m) => m.id), [1, 4]);
  // The hidden step and the specialist report added nothing to the growth: the
  // painted list grew by one (the orchestrator's message), not by three.
  assert.equal(after.length - before.length, 1);

  // A hidden step landing keeps the painted list the SAME array (the row memo
  // and the scroll effect must not see a change), and a visible one does not.
  const paintedRef = conversationMessages([person]);
  assert.equal(keepSamePainted(paintedRef, conversationMessages([person, step, report])) === paintedRef, true);
  assert.equal(keepSamePainted(paintedRef, conversationMessages([person, fresh])) === paintedRef, false);
});

/* ------------------------------------------------------------------------- */
/* 8. Rows: the quote, the clock window and the day separator               */
/* ------------------------------------------------------------------------- */

test("rows: a quote names the cited author even mid-group, skips the row right above, and quotes nothing hidden or missing", () => {
  const names = { "p-1": "Eric" };
  const first = message({ id: 1, author_kind: "agent", author: "orchestrator", body: "one", ts: "2027-01-01T10:00:00+00:00" });
  const second = message({ id: 2, author_kind: "agent", author: "orchestrator", body: "two", ts: "2027-01-01T10:01:00+00:00" });
  const fromPerson = message({ id: 3, author_kind: "human", author: "p-1", body: "use the staging account", ts: "2027-01-01T10:02:00+00:00" });
  // Replies to the FIRST message of the orchestrator's group (mid-group: it has no
  // own name in the list) -> the quote still says "Orchestrator".
  const replyingMidGroup = message({
    id: 4,
    author_kind: "agent",
    author: "orchestrator",
    body: "answering one",
    in_reply_to: 1,
    ts: "2027-01-01T10:03:00+00:00",
  });
  // Replies to the row RIGHT ABOVE -> the quote would repeat it; not painted.
  const replyingPrevious = message({
    id: 5,
    author_kind: "agent",
    author: "orchestrator",
    body: "same as above",
    in_reply_to: 4,
    ts: "2027-01-01T10:04:00+00:00",
  });
  // Replies to a hidden progress step -> nothing to quote.
  const replyingHidden = message({
    id: 6,
    author_kind: "agent",
    author: "orchestrator",
    body: "about the last step",
    in_reply_to: 99,
    ts: "2027-01-01T10:05:00+00:00",
  });
  // Replies to an id that does not exist -> nothing to quote.
  const replyingMissing = message({
    id: 7,
    author_kind: "agent",
    author: "orchestrator",
    body: "about nothing",
    in_reply_to: 777,
    ts: "2027-01-01T10:06:00+00:00",
  });
  const hiddenStep = message({
    id: 99,
    author_kind: "agent",
    author: "orchestrator",
    kind: "progress",
    body: "step 1",
    ts: "2027-01-01T10:01:30+00:00",
  });

  const rows = conversationRows(
    conversationMessages([first, hiddenStep, second, fromPerson, replyingMidGroup, replyingPrevious, replyingHidden, replyingMissing]),
    names,
    new Date("2027-01-01T12:00:00+00:00"),
  );
  assert.deepEqual(
    rows.map((row) => [row.message.id, row.quoteAuthor, row.quoteText]),
    [
      [1, "", ""],
      [2, "", ""],
      [3, "", ""],
      // Replying mid-group quotes the cited author by name, not a blank label.
      [4, "Orchestrator", "one"],
      // The row right above is not quoted again.
      [5, "", ""],
      // A hidden or missing target paints no quote.
      [6, "", ""],
      [7, "", ""],
    ],
  );
  // Replies to the person's message are quoted with the participant's name.
  const toPerson = message({
    id: 8,
    author_kind: "agent",
    author: "orchestrator",
    body: "ok",
    in_reply_to: 3,
    ts: "2027-01-01T10:07:00+00:00",
  });
  const rows2 = conversationRows(
    conversationMessages([fromPerson, replyingPrevious, hiddenStep, toPerson]),
    names,
    new Date("2027-01-01T12:00:00+00:00"),
  );
  assert.deepEqual(
    rows2.map((row) => [row.message.id, row.quoteAuthor, row.quoteText]),
    [
      [3, "", ""],
      [5, "", ""],
      [8, "Eric", "use the staging account"],
    ],
  );
});

test("rows: a group names its speaker once; the clock returns after 5 minutes; the day opens a separator", () => {
  const a = message({ id: 1, author_kind: "agent", author: "orchestrator", body: "one", ts: "2027-01-01T10:00:00+00:00" });
  const b = message({ id: 2, author_kind: "agent", author: "orchestrator", body: "two", ts: "2027-01-01T10:01:00+00:00" });
  const c = message({ id: 3, author_kind: "agent", author: "orchestrator", body: "three", ts: "2027-01-01T10:06:00+00:00" });
  const d = message({ id: 4, author_kind: "agent", author: "orchestrator", body: "four", ts: "2027-01-02T09:00:00+00:00" });

  const rows = conversationRows([a, b, c, d], {}, new Date("2027-01-01T12:00:00+00:00"));
  const clock = (ts: string) => conversationClock(ts);
  assert.deepEqual(
    rows.map((row) => [row.message.id, row.authorLabel, row.clockLabel, row.dayLabel]),
    [
      [1, "Orchestrator", clock(a.ts), "Today"],
      // Inside the group, under 5 minutes: no name and no clock.
      [2, null, "", ""],
      // Inside the group, 5 minutes after the previous row: the clock returns.
      [3, null, clock(c.ts), ""],
      // A new day opens a separator and stamps the clock. The same author is
      // still one run of rows, so the name is not repeated above the separator.
      [4, null, clock(d.ts), conversationDayLabel(conversationDay(d.ts), new Date("2027-01-01T12:00:00+00:00"))],
    ],
  );
  // Another author after the day change opens its own group with its name.
  const e = message({ id: 5, author_kind: "human", author: "human", body: "hi", ts: "2027-01-02T09:01:00+00:00" });
  const rows2 = conversationRows([a, b, c, d, e], {}, new Date("2027-01-01T12:00:00+00:00"));
  assert.deepEqual(
    rows2.map((row) => [row.message.id, row.authorLabel, row.clockLabel, row.dayLabel]),
    [
      [1, "Orchestrator", clock(a.ts), "Today"],
      [2, null, "", ""],
      [3, null, clock(c.ts), ""],
      [4, null, clock(d.ts), conversationDayLabel(conversationDay(d.ts), new Date("2027-01-01T12:00:00+00:00"))],
      [5, "You", clock(e.ts), ""],
    ],
  );
});

/* ------------------------------------------------------------------------- */
/* 9. Turn notices: a failed turn and an unanswered message                   */
/* ------------------------------------------------------------------------- */

function turnNoticeMessage(notice: string | undefined, extra: Record<string, unknown> = {}): PwnAgentMessage {
  const payload: Record<string, unknown> = extra;
  if (notice !== undefined) payload.notice = notice;
  return message({
    author_kind: "system",
    author: "pwnagent-worker",
    kind: "system",
    body: "The orchestrator could not finish its turn: timeout.",
    payload,
    task_id: null,
  });
}

test("turnNotice: only the two server notices, only from the system, with exact tone and title", () => {
  assert.deepEqual(
    turnNotice(turnNoticeMessage("turn_failed", { turn_id: 7 })),
    { tone: "danger", title: "Turn failed", quotedMessageId: null },
  );
  assert.deepEqual(
    turnNotice(
      turnNoticeMessage("person_not_answered", { turn_id: 7, message_id: 42 }),
    ),
    { tone: "warning", title: "No answer to your message", quotedMessageId: 42 },
  );

  // Any other notice, or no payload at all, stays a plain system notice.
  assert.equal(turnNotice(turnNoticeMessage("something_else", { turn_id: 7 })), null);
  assert.equal(turnNotice(turnNoticeMessage("")), null);
  assert.equal(turnNotice(turnNoticeMessage(undefined)), null);
  assert.equal(turnNotice(message({ author_kind: "system", author: "system", payload: null })), null);

  // The same payload written by an agent is NOT a turn notice.
  assert.equal(
    turnNotice(
      message({
        author_kind: "agent",
        author: "orchestrator",
        kind: "system",
        payload: { notice: "turn_failed", turn_id: 7 },
      }),
    ),
    null,
  );
  assert.equal(
    turnNotice(
      message({
        author_kind: "agent",
        author: "orchestrator",
        kind: "system",
        payload: { notice: "person_not_answered", turn_id: 7, message_id: 42 },
      }),
    ),
    null,
  );

  // message_id is quoted only when it is an integer.
  for (const bad of ["42", 42.5, null, undefined, true, {}]) {
    assert.deepEqual(
      turnNotice(turnNoticeMessage("person_not_answered", { turn_id: 7, message_id: bad })),
      { tone: "warning", title: "No answer to your message", quotedMessageId: null },
    );
  }
});

test("the conversation paints both turn notices; the filter lets them through", () => {
  const failed = turnNoticeMessage("turn_failed", { turn_id: 7 });
  const unanswered = turnNoticeMessage("person_not_answered", { turn_id: 7, message_id: 42 });
  assert.equal(conversationMessages([failed]).length, 1);
  assert.equal(conversationMessages([unanswered]).length, 1);
  assert.equal(isConversationMessage(failed), true);
  assert.equal(isConversationMessage(unanswered), true);
});

test("rows: a turn notice carries its box and quotes the cited message only when it is painted", () => {
  const person = message({ id: 42, author_kind: "human", author: "p-1", body: "check the login form" });
  const unanswered = turnNoticeMessage("person_not_answered", { turn_id: 7, message_id: 42 });
  const unansweredMessage = { ...unanswered, id: 50 };
  const failed = turnNoticeMessage("turn_failed", { turn_id: 7 });
  const failedMessage = { ...failed, id: 51 };
  const plain = message({ id: 52, author_kind: "system", author: "system", kind: "text", body: "The run started." });

  const present = conversationRows(
    conversationMessages([person, unansweredMessage, failedMessage, plain]),
    { "p-1": "Eric" },
    new Date("2027-01-01T12:00:00+00:00"),
  );
  assert.deepEqual(
    present.map((row) => [
      row.message.id,
      row.noticeTone,
      row.noticeTitle,
      row.noticeQuoteAuthor,
      row.noticeQuoteText,
    ]),
    [
      [42, "", "", "", ""],
      [50, "warning", "No answer to your message", "Eric", "check the login form"],
      [51, "danger", "Turn failed", "", ""],
      [52, "", "", "", ""],
    ],
  );

  // The cited message is not in the painted list (hidden step, old page): no quote.
  const absent = conversationRows(
    conversationMessages([unansweredMessage, failedMessage]),
    { "p-1": "Eric" },
    new Date("2027-01-01T12:00:00+00:00"),
  );
  assert.deepEqual(
    absent.map((row) => [
      row.message.id,
      row.noticeTone,
      row.noticeTitle,
      row.noticeQuoteAuthor,
      row.noticeQuoteText,
    ]),
    [
      [50, "warning", "No answer to your message", "", ""],
      [51, "danger", "Turn failed", "", ""],
    ],
  );
});

test("every system author is named System, never the internal id", () => {
  assert.equal(
    conversationAuthorLabel(message({ author_kind: "system", author: "pwnagent-worker" })),
    "System",
  );
  assert.equal(
    conversationAuthorLabel(message({ author_kind: "system", author: "system" })),
    "System",
  );
  assert.equal(
    conversationAuthorLabel(message({ author_kind: "system", author: "orchestrator-worker" })),
    "System",
  );
  // Agents keep their role in words.
  assert.equal(
    conversationAuthorLabel(message({ author_kind: "agent", author: "pwnagent-worker" })),
    "Pwnagent worker",
  );
});

/* ------------------------------------------------------------------------- */
/* 10. The day label moves with the reader's clock                            */
/* ------------------------------------------------------------------------- */

test("the same rows read Today before midnight and Yesterday after it, and the new day's first message reads Today", () => {
  // Instants are built in LOCAL time, so the case holds in any timezone.
  const local = (year: number, month: number, day: number, hours: number, minutes: number) =>
    new Date(year, month - 1, day, hours, minutes, 0, 0).toISOString();
  const beforeMidnight = new Date(2027, 0, 1, 23, 50, 0, 0);
  const afterMidnight = new Date(2027, 0, 2, 0, 5, 0, 0);

  const late = message({ id: 1, author_kind: "agent", author: "orchestrator", body: "one", ts: local(2027, 1, 1, 23, 45) });
  const lateToo = message({ id: 2, author_kind: "human", author: "human", body: "two", ts: local(2027, 1, 1, 23, 46) });
  const fresh = message({ id: 3, author_kind: "agent", author: "orchestrator", body: "three", ts: local(2027, 1, 2, 0, 3) });

  const dayLabels = (messages: PwnAgentMessage[], now: Date) =>
    conversationRows(conversationMessages(messages), {}, now).map((row) => [row.message.id, row.dayLabel]);

  // Before midnight: the day of the two late messages is today.
  assert.deepEqual(dayLabels([late, lateToo], beforeMidnight), [
    [1, "Today"],
    [2, ""],
  ]);

  // The page stayed open past midnight: the same two rows now open yesterday.
  assert.deepEqual(dayLabels([late, lateToo], afterMidnight), [
    [1, "Yesterday"],
    [2, ""],
  ]);

  // A message that arrives after midnight opens its own day as today.
  assert.deepEqual(dayLabels([late, lateToo, fresh], afterMidnight), [
    [1, "Yesterday"],
    [2, ""],
    [3, "Today"],
  ]);
});
