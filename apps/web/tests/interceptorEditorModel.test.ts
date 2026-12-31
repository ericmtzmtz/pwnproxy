/**
 * Tests for the pure Interceptor editor model (`editorModel.ts`): header
 * lines keep duplicates, a change is a real comparison against the loaded
 * detail, a poll never overwrites an edit in progress and never moves the
 * selection.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
  buildEditBody,
  draftFromDetail,
  formatHeaders,
  formatBodySize,
  isChanged,
  parseHeaders,
  phaseLabel,
  rawRequestFromDraft,
  reconcilePoll,
  splitUrl,
} from "../src/components/interceptor/editorModel.ts";
import type { PendingFlowDetail } from "../src/api/interceptor/types.ts";

function requestDetail(over: Partial<PendingFlowDetail> = {}): PendingFlowDetail {
  return {
    id: "f1",
    phase: "request",
    method: "POST",
    url: "https://in-scope.test/api/orders",
    status_code: null,
    request_headers: [
      ["Host", "in-scope.test"],
      ["X-Dup", "1"],
      ["x-dup", "2"],
      ["Set-Cookie", "a=1"],
      ["set-cookie", "b=2"],
    ],
    request_body: "amount=10",
    response_headers: null,
    response_body: null,
    body_editable: true,
    body_size: 9,
    body_truncated: false,
    ...over,
  };
}

function responseDetail(over: Partial<PendingFlowDetail> = {}): PendingFlowDetail {
  return {
    id: "f2",
    phase: "response",
    method: "POST",
    url: "https://in-scope.test/api/orders",
    status_code: 201,
    request_headers: [["Host", "in-scope.test"]],
    request_body: "amount=10",
    response_headers: [["Content-Type", "application/json"]],
    response_body: "{\"ok\":true}",
    body_editable: true,
    body_size: 11,
    body_truncated: false,
    ...over,
  };
}

test("header lines round-trip with duplicates, order and case", () => {
  const pairs: [string, string][] = [
    ["Host", "in-scope.test"],
    ["X-Dup", "1"],
    ["x-dup", "2"],
    ["Set-Cookie", "a=1"],
    ["set-cookie", "b=2"],
  ];
  const text = formatHeaders(pairs);
  assert.equal(text, "Host: in-scope.test\nX-Dup: 1\nx-dup: 2\nSet-Cookie: a=1\nset-cookie: b=2");
  const parsed = parseHeaders(text);
  assert.deepEqual(parsed, { pairs, error: null });
});

test("a header line without a colon is an error naming the line", () => {
  assert.deepEqual(parseHeaders("Host: a\nnot-a-header\nX: 1"), {
    pairs: [["Host", "a"]],
    error: { line: 2, message: "Write each header as Name: value" },
  });
});

test("a header name with a space or empty is refused", () => {
  assert.equal(parseHeaders("X Ok: 1").error?.line, 1);
  assert.deepEqual(parseHeaders("X Ok: 1").error, { line: 1, message: '"X Ok" is not a valid header name' });
  assert.equal(parseHeaders(": value").error?.line, 1);
});

test("blank lines between headers are ignored", () => {
  assert.deepEqual(parseHeaders("Host: a\n\nX: 1\n"), {
    pairs: [["Host", "a"], ["X", "1"]],
    error: null,
  });
});

test("draft is the current phase's fields and no change on load", () => {
  const detail = requestDetail();
  const draft = draftFromDetail(detail);
  assert.equal(draft.method, "POST");
  assert.equal(draft.url, "https://in-scope.test/api/orders");
  assert.equal(draft.headers, formatHeaders(detail.request_headers));
  assert.equal(draft.body, "amount=10");
  assert.equal(isChanged(draft, detail), false);
});

test("response phase draft uses response headers and body, status as text", () => {
  const detail = responseDetail();
  const draft = draftFromDetail(detail);
  assert.equal(draft.statusCode, "201");
  assert.equal(draft.headers, "Content-Type: application/json");
  assert.equal(draft.body, '{"ok":true}');
  assert.equal(isChanged(draft, detail), false);
});

test("typing a method, URL, header line or body is a change", () => {
  const detail = requestDetail();
  for (const change of [
    { method: "PUT" },
    { url: "https://in-scope.test/x" },
    { headers: "Host: in-scope.test\nX-New: 1" },
    { body: "amount=99" },
  ]) {
    const draft = { ...draftFromDetail(detail), ...change };
    assert.equal(isChanged(draft, detail), true, JSON.stringify(change));
  }
});

test("an uneditable body's textarea text is not a change", () => {
  const detail = requestDetail({ body_editable: false, request_body: null });
  const draft = { ...draftFromDetail(detail), body: "typed anyway" };
  assert.equal(isChanged(draft, detail), false);
});

test("buildEditBody sends only changed fields and keeps duplicate headers", () => {
  const detail = requestDetail();
  const draft = { ...draftFromDetail(detail), headers: "Host: in-scope.test\nX-Dup: 1\nx-dup: 2\nX-New: 3" };
  assert.deepEqual(buildEditBody(detail, draft), {
    body: {
      phase: "request",
      request_headers: [["Host", "in-scope.test"], ["X-Dup", "1"], ["x-dup", "2"], ["X-New", "3"]],
    },
    error: null,
  });
});

test("buildEditBody with nothing changed is just the phase", () => {
  const detail = requestDetail();
  assert.deepEqual(buildEditBody(detail, draftFromDetail(detail)), {
    body: { phase: "request" },
    error: null,
  });
});

test("buildEditBody refuses a malformed header line naming the line", () => {
  const detail = requestDetail();
  const draft = { ...draftFromDetail(detail), headers: "Host: a\nbroken" };
  assert.deepEqual(buildEditBody(detail, draft), {
    body: null,
    error: "Header line 2: Write each header as Name: value",
  });
});

test("buildEditBody refuses a non-numeric status and accepts one that is", () => {
  const detail = responseDetail();
  assert.deepEqual(
    buildEditBody(detail, { ...draftFromDetail(detail), statusCode: "abc" }),
    { body: null, error: "Status code must be a whole number" },
  );
  assert.deepEqual(
    buildEditBody(detail, { ...draftFromDetail(detail), statusCode: "404" }),
    { body: { phase: "response", status_code: 404 }, error: null },
  );
});

test("buildEditBody sends an empty string when the body is cleared", () => {
  const detail = requestDetail();
  assert.deepEqual(buildEditBody(detail, { ...draftFromDetail(detail), body: "" }), {
    body: { phase: "request", request_body: "" },
    error: null,
  });
});

test("reconcilePoll picks the first row when nothing is selected", () => {
  const rows = [{ id: "a" }, { id: "b" }];
  const detail = requestDetail({ id: "a" });
  assert.deepEqual(reconcilePoll(rows, { selectedId: null, detail: null, dirty: false }, detail), {
    selectedId: "a",
    detail,
    keepDraft: false,
    gone: false,
  });
});

test("reconcilePoll keeps the selection when the queue grows", () => {
  const rows = [{ id: "b" }, { id: "a" }];
  const detail = requestDetail({ id: "b" });
  assert.deepEqual(reconcilePoll(rows, { selectedId: "b", detail, dirty: false }, detail), {
    selectedId: "b",
    detail,
    keepDraft: false,
    gone: false,
  });
});

test("reconcilePoll never overwrites an edit in progress", () => {
  const detail = requestDetail({ id: "a" });
  const fresh = requestDetail({ id: "a", phase: "response", status_code: 200, response_headers: [], response_body: "ok" });
  assert.deepEqual(reconcilePoll([{ id: "a" }], { selectedId: "a", detail, dirty: true }, fresh), {
    selectedId: "a",
    detail,
    keepDraft: true,
    gone: false,
  });
});

test("reconcilePoll takes the fresh detail when the draft is clean", () => {
  const detail = requestDetail({ id: "a" });
  const fresh = responseDetail({ id: "a" });
  assert.deepEqual(reconcilePoll([{ id: "a" }], { selectedId: "a", detail, dirty: false }, fresh), {
    selectedId: "a",
    detail: fresh,
    keepDraft: false,
    gone: false,
  });
});

test("reconcilePoll reports a vanished selection and keeps the old detail", () => {
  const detail = requestDetail({ id: "a" });
  assert.deepEqual(reconcilePoll([{ id: "b" }], { selectedId: "a", detail, dirty: true }, null), {
    selectedId: "a",
    detail,
    keepDraft: true,
    gone: true,
  });
});

test("reconcilePoll with an empty queue clears the selection", () => {
  assert.deepEqual(reconcilePoll([], { selectedId: null, detail: null, dirty: false }, null), {
    selectedId: null,
    detail: null,
    keepDraft: false,
    gone: false,
  });
});

test("phase label says Request or Response with the status", () => {
  assert.equal(phaseLabel("request", null), "Request");
  assert.equal(phaseLabel("response", 404), "Response 404");
  assert.equal(phaseLabel("response", null), "Response");
});

test("splitUrl returns host and path, and never throws", () => {
  assert.deepEqual(splitUrl("https://in-scope.test/api/orders?x=1"), {
    host: "in-scope.test",
    path: "/api/orders?x=1",
  });
  assert.deepEqual(splitUrl("not a url"), { host: "not a url", path: "" });
});

test("formatBodySize shows bytes then KiB then MiB", () => {
  assert.equal(formatBodySize(0), "0 bytes");
  assert.equal(formatBodySize(512), "512 bytes");
  assert.equal(formatBodySize(2048), "2.0 KiB");
  assert.equal(formatBodySize(3 * 1024 * 1024), "3.0 MiB");
});

test("raw request for Repeater uses the edited fields and headers", () => {
  const detail = requestDetail();
  const draft = { ...draftFromDetail(detail), method: "PUT", body: "amount=99" };
  assert.equal(
    rawRequestFromDraft(detail, draft),
    "PUT https://in-scope.test/api/orders HTTP/1.1\n" +
      "Host: in-scope.test\nX-Dup: 1\nx-dup: 2\nSet-Cookie: a=1\nset-cookie: b=2\n\namount=99",
  );
});
