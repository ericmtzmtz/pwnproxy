/**
 * Cartographer "Capture flow": the pure helpers of the dialog
 * (`components/cartographer/captureFlow.ts`).
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  captureVerdict,
  encodePathSegment,
  fillPathTemplate,
  fillUrlTemplate,
  formatHeaderLines,
  hasUnfilledMarkers,
  methodWarning,
  needsFullToken,
  originOf,
  parseHeaderLines,
  pathHasUnfilledMarkers,
  pathMarkers,
  sessionBoxChecked,
  shouldQuerySession,
  splitUrlTemplate,
  templateFromHandEdit,
  urlHasUnfilledMarkers,
  urlTemplateHasMarkers,
} from "../src/components/cartographer/captureFlow.ts";

test("pathMarkers finds {name} (whole or partial, encoded too), :name and *", () => {
  assert.deepEqual(pathMarkers("/api/users/{id}/posts/{slug}"), [
    { token: "{id}", key: "{id}", label: "id" },
    { token: "{slug}", key: "{slug}", label: "slug" },
  ]);
  assert.deepEqual(pathMarkers("/orders/:orderId"), [
    { token: ":orderId", key: ":orderId", label: "orderId" },
  ]);
  assert.deepEqual(pathMarkers("/files/*"), [{ token: "*", key: "*", label: "segment" }]);
  // A brace marker ANYWHERE in a segment counts: partial (/{id}.json), and
  // after decoding the percent-encoded form (/%7Bid%7D).
  assert.deepEqual(pathMarkers("/api/users/{id}.json"), [
    { token: "{id}", key: "{id}", label: "id" },
  ]);
  assert.deepEqual(pathMarkers("/api/users/%7Bid%7D"), [
    { token: "{id}", key: "{id}", label: "id" },
  ]);
  assert.deepEqual(pathMarkers("/api/users/{a}-{b}.html"), [
    { token: "{a}", key: "{a}", label: "a" },
    { token: "{b}", key: "{b}", label: "b" },
  ]);
  assert.deepEqual(pathMarkers("/api/users"), []);
  // Duplicated markers appear once.
  assert.deepEqual(pathMarkers("/a/{id}/b/{id}"), [{ token: "{id}", key: "{id}", label: "id" }]);
});

test("hasUnfilledMarkers requires every marker to have a value", () => {
  assert.equal(hasUnfilledMarkers("/api/users/{id}", {}), true);
  assert.equal(hasUnfilledMarkers("/api/users/{id}", { "{id}": "   " }), true);
  assert.equal(hasUnfilledMarkers("/api/users/{id}", { "{id}": "7" }), false);
  assert.equal(hasUnfilledMarkers("/api/users", {}), false);
  // Partial and encoded markers are checked too.
  assert.equal(hasUnfilledMarkers("/api/users/{id}.json", {}), true);
  assert.equal(hasUnfilledMarkers("/api/users/%7Bid%7D", {}), true);
  assert.equal(hasUnfilledMarkers("/api/users/{id}.json", { "{id}": "7" }), false);
});

test("pathHasUnfilledMarkers reads the path TEXT (a hand-corrected URL unblocks Send)", () => {
  // A URL whose path is already filled is not blocked, even with no fill map.
  assert.equal(pathHasUnfilledMarkers("/api/users/7"), false);
  // A marker the person typed by hand blocks Send (the server answers 422).
  assert.equal(pathHasUnfilledMarkers("/api/users/{id}"), true);
  assert.equal(pathHasUnfilledMarkers("/api/users/%7Bid%7D"), true);
  assert.equal(pathHasUnfilledMarkers("/api/users/7.json"), false);
  assert.equal(pathHasUnfilledMarkers("/api/users/{id}.json"), true);
  // A whole-URL check: an unparseable URL stays blocked until it is a URL.
  assert.equal(urlHasUnfilledMarkers("http://a.test/api/users/7"), false);
  assert.equal(urlHasUnfilledMarkers("http://a.test/api/users/{id}"), true);
  assert.equal(urlHasUnfilledMarkers("http://a.test/api/users/%7Bid%7D"), true);
  assert.equal(urlHasUnfilledMarkers("not a url"), true);
});

test("fillPathTemplate swaps filled markers and leaves empty ones visible", () => {
  assert.equal(fillPathTemplate("/api/users/{id}/posts/{slug}", { "{id}": "7", "{slug}": "a" }), "/api/users/7/posts/a");
  assert.equal(fillPathTemplate("/api/users/{id}", {}), "/api/users/{id}");
  assert.equal(fillPathTemplate("/api/users/{id}", { "{id}": " 7 " }), "/api/users/7");
  assert.equal(fillPathTemplate("/orders/:orderId", { ":orderId": "abc" }), "/orders/abc");
  // A partial marker inside a segment is replaced in place.
  assert.equal(fillPathTemplate("/api/users/{id}.json", { "{id}": "7" }), "/api/users/7.json");
  assert.equal(fillPathTemplate("/api/users/{a}-{b}.html", { "{a}": "1", "{b}": "2" }), "/api/users/1-2.html");
  // The encoded spelling of a marker decodes and fills too.
  assert.equal(fillPathTemplate("/api/users/%7Bid%7D", { "{id}": "7" }), "/api/users/7");
});

test("fillPathTemplate encodes the value as ONE path segment", () => {
  // A slash, a question mark, a hash, a space or a percent typed in a
  // parameter must not change the shape of the route.
  assert.equal(fillPathTemplate("/api/users/{id}", { "{id}": "a/b" }), "/api/users/a%2Fb");
  assert.equal(fillPathTemplate("/api/users/{id}", { "{id}": "a?c" }), "/api/users/a%3Fc");
  assert.equal(fillPathTemplate("/api/users/{id}", { "{id}": "a#c" }), "/api/users/a%23c");
  assert.equal(fillPathTemplate("/api/users/{id}", { "{id}": "a b" }), "/api/users/a%20b");
  assert.equal(fillPathTemplate("/api/users/{id}", { "{id}": "100%" }), "/api/users/100%25");
  // An ordinary value is left untouched.
  assert.equal(fillPathTemplate("/api/users/{id}", { "{id}": "421" }), "/api/users/421");
  assert.equal(fillPathTemplate("/api/users/{id}", { "{id}": "ada-lovelace" }), "/api/users/ada-lovelace");
  assert.equal(encodePathSegment("421"), "421");
  assert.equal(encodePathSegment("a/b?c"), "a%2Fb%3Fc");
});

test("fillUrlTemplate fills ONLY the path and keeps origin, query and fragment byte for byte", () => {
  // The query is never decoded: `%2F`/`%26` and a `{q}` inside it stay as
  // typed (the old code ran fillPathTemplate over the WHOLE URL and turned
  // this into ?next=/a&b{q}).
  assert.equal(
    fillUrlTemplate("https://shop.example.test/api/users/{id}?next=%2Fa%26b{q}#frag{id}", { "{id}": "421" }),
    "https://shop.example.test/api/users/421?next=%2Fa%26b{q}#frag{id}",
  );
  // An origin with a port and uppercase host is copied as typed (new URL()
  // would lowercase it and drop :443).
  assert.equal(
    fillUrlTemplate("https://Shop.Example.test:443/api/users/{id}?x=1", { "{id}": "7" }),
    "https://Shop.Example.test:443/api/users/7?x=1",
  );
  // A marker spelled encoded by a pathname (%7Bid%7D) is filled too.
  assert.equal(
    fillUrlTemplate("https://shop.example.test/api/users/%7Bid%7D?x=%7By%7D", { "{id}": "7" }),
    "https://shop.example.test/api/users/7?x=%7By%7D",
  );
  // Empty field: the marker stays visible and Send stays off.
  assert.equal(
    fillUrlTemplate("https://shop.example.test/api/users/{id}", {}),
    "https://shop.example.test/api/users/{id}",
  );
  // No marker in the path: the template is returned untouched (the query is
  // not a parameter).
  assert.equal(
    fillUrlTemplate("https://shop.example.test/api/users?next={id}", { "{id}": "7" }),
    "https://shop.example.test/api/users?next={id}",
  );
  assert.deepEqual(splitUrlTemplate("https://a.test:8443/x/y?q=1#f"), {
    prefix: "https://a.test:8443",
    path: "/x/y",
    suffix: "?q=1#f",
  });
  assert.deepEqual(splitUrlTemplate("http://a.test?q=1"), {
    prefix: "http://a.test",
    path: "",
    suffix: "?q=1",
  });
  assert.equal(urlTemplateHasMarkers("https://a.test/x/{id}?q={q}"), true);
  assert.equal(urlTemplateHasMarkers("https://a.test/x/7?q={q}"), false);
});

test("typing 4, 42, 421 key by key recomputes the URL from the template", () => {
  // The dialog keeps the TEMPLATE (base URL with markers) and recomputes the
  // URL from it on every keystroke — the old code filled the URL text that
  // was already filled, so after the first key the marker was gone: the
  // second key replaced nothing and the third neither: "/api/users/4?x=1".
  const template = "https://shop.example.test/api/users/{id}?x=1";
  const type = (keys: string) => {
    let text = template;
    for (let i = 1; i <= keys.length; i++) text = fillUrlTemplate(template, { "{id}": keys.slice(0, i) });
    return text;
  };
  assert.equal(type("4"), "https://shop.example.test/api/users/4?x=1");
  assert.equal(type("42"), "https://shop.example.test/api/users/42?x=1");
  assert.equal(type("421"), "https://shop.example.test/api/users/421?x=1");
  // Backspacing to empty puts the marker back and the URL unfilled.
  assert.equal(fillUrlTemplate(template, { "{id}": "" }), template);
  assert.equal(urlTemplateHasMarkers(fillUrlTemplate(template, { "{id}": "" })), true);
  // Typing over an existing value starts from the template again.
  assert.equal(fillUrlTemplate(template, { "{id}": "9" }), "https://shop.example.test/api/users/9?x=1");
});

test("two parameters fill from the template, each key by key", () => {
  const template = "https://shop.example.test/api/users/{id}/posts/{slug}";
  // {id} typed completely, then {slug} typed key by key from the template.
  let url = fillUrlTemplate(template, { "{id}": "4" });
  assert.equal(url, "https://shop.example.test/api/users/4/posts/{slug}");
  for (const value of ["h", "ho", "hom", "home"]) {
    url = fillUrlTemplate(template, { "{id}": "4", "{slug}": value });
  }
  assert.equal(url, "https://shop.example.test/api/users/4/posts/home");
  // Clearing {id} keeps {slug} filled and brings {id}'s marker back.
  assert.equal(
    fillUrlTemplate(template, { "{id}": "", "{slug}": "home" }),
    "https://shop.example.test/api/users/{id}/posts/home",
  );
  assert.equal(urlTemplateHasMarkers(fillUrlTemplate(template, { "{id}": "", "{slug}": "home" })), true);
});

test("a partial marker ({id}.json) fills in place, and the query stays intact", () => {
  assert.equal(
    fillUrlTemplate("https://shop.example.test/api/users/{id}.json?v=2%20", { "{id}": "421" }),
    "https://shop.example.test/api/users/421.json?v=2%20",
  );
  assert.equal(
    fillUrlTemplate("https://shop.example.test/api/users/{id}.json", { "{id}": "a/b?c" }),
    "https://shop.example.test/api/users/a%2Fb%3Fc.json",
  );
  // Clearing it returns the partial marker.
  assert.equal(
    fillUrlTemplate("https://shop.example.test/api/users/{id}.json", { "{id}": "" }),
    "https://shop.example.test/api/users/{id}.json",
  );
});

test("a value with / ? # space % is encoded as a path segment in the URL too", () => {
  assert.equal(
    fillUrlTemplate("https://shop.example.test/api/users/{id}?x=1", { "{id}": "a/b?c" }),
    "https://shop.example.test/api/users/a%2Fb%3Fc?x=1",
  );
  assert.equal(
    fillUrlTemplate("https://shop.example.test/search/{q}#top", { "{q}": "a b#c" }),
    "https://shop.example.test/search/a%20b%23c#top",
  );
});

test("a hand edit with no marker left becomes a URL the parameter fields never overwrite", () => {
  // Still a marker: the edited text is the new template (the fill is based on
  // it, not on the row's original URL).
  const edited = "https://shop.example.test/api/users/{id}/edit";
  assert.equal(templateFromHandEdit(edited), edited);
  assert.equal(
    fillUrlTemplate(templateFromHandEdit(edited) as string, { "{id}": "5" }),
    "https://shop.example.test/api/users/5/edit",
  );
  assert.equal(templateFromHandEdit("https://shop.example.test/api/users/%7Bid%7D/x"), "https://shop.example.test/api/users/%7Bid%7D/x");
  // No marker: null template — the fields stop applying and the URL typed by
  // hand is never rewritten.
  assert.equal(templateFromHandEdit("https://shop.example.test/api/users/421"), null);
  assert.equal(templateFromHandEdit("https://shop.example.test/anything"), null);
  assert.equal(templateFromHandEdit(""), null);
  assert.equal(templateFromHandEdit("not a url"), null);
});

test("sessionBoxChecked is derived: available for THIS origin and not unchecked", () => {
  const available = { kind: "available", flowId: 7, capturedAt: null, headerNames: ["Cookie"] } as const;
  const none = { kind: "none" } as const;
  const loading = { kind: "loading" } as const;
  const error = { kind: "error", status: 500 } as const;
  // No session: unchecked, whatever was chosen before.
  assert.equal(sessionBoxChecked(none, null), false);
  assert.equal(sessionBoxChecked(none, "checked"), false);
  // Session available: checked unless the person unchecked it.
  assert.equal(sessionBoxChecked(available, null), true);
  assert.equal(sessionBoxChecked(available, "checked"), true);
  assert.equal(sessionBoxChecked(available, "unchecked"), false);
  // Loading another origin or a failed check: unchecked.
  assert.equal(sessionBoxChecked(loading, null), false);
  assert.equal(sessionBoxChecked(error, null), false);
  assert.equal(sessionBoxChecked({ kind: "available", flowId: null, capturedAt: null, headerNames: [] }, null), false);
});

test("a failed session check is not cached for good", () => {
  const error = { kind: "error", status: 500 } as const;
  // Loading, answered or unavailable: do not ask again.
  assert.equal(shouldQuerySession({}, "https://a.test"), true);
  assert.equal(shouldQuerySession({ "https://a.test": error }, "https://a.test"), true);
  assert.equal(shouldQuerySession({ "https://a.test": { kind: "loading" } }, "https://a.test"), false);
  assert.equal(shouldQuerySession({ "https://a.test": { kind: "none" } }, "https://a.test"), false);
  assert.equal(
    shouldQuerySession(
      { "https://a.test": { kind: "available", flowId: 1, capturedAt: null, headerNames: ["Cookie"] } },
      "https://a.test",
    ),
    false,
  );
});

test("originOf keeps scheme, host and port; null for anything not absolute http(s)", () => {
  assert.equal(originOf("https://shop.example.test/api/x"), "https://shop.example.test");
  assert.equal(originOf("https://shop.example.test:8443/api/x"), "https://shop.example.test:8443");
  assert.equal(originOf("http://127.0.0.1:9443/x"), "http://127.0.0.1:9443");
  // Default ports are normalized away by URL.
  assert.equal(originOf("https://shop.example.test:443/x"), "https://shop.example.test");
  assert.equal(originOf("ftp://shop.example.test/x"), null);
  assert.equal(originOf("not a url"), null);
});

test("header lines round-trip and malformed lines are an error with a line number", () => {
  assert.deepEqual(parseHeaderLines("Accept: */*\nX-A: 1"), {
    headers: { Accept: "*/*", "X-A": "1" },
    error: null,
  });
  assert.deepEqual(parseHeaderLines(""), { headers: {}, error: null });
  assert.deepEqual(parseHeaderLines("   \n  \n"), { headers: {}, error: null });
  assert.equal(formatHeaderLines({ Accept: "*/*", "X-A": "1" }), "Accept: */*\nX-A: 1");
  const bad = parseHeaderLines("Accept: */*\nnot-a-header\nX: 1");
  assert.equal(bad.error, 'Header line 2 needs a "Name: value" shape');
  assert.equal(parseHeaderLines(": value").error, 'Header line 1 needs a "Name: value" shape');
});

test("methodWarning is null for safe methods and warns for the rest", () => {
  assert.equal(methodWarning("GET"), null);
  assert.equal(methodWarning("head"), null);
  assert.equal(methodWarning("OPTIONS"), null);
  assert.equal(methodWarning("POST"), "This request may change data on the target.");
  assert.equal(methodWarning("delete"), "This request may change data on the target.");
  assert.equal(methodWarning("PATCH"), "This request may change data on the target.");
});

test("captureVerdict explains the kind and the status in words", () => {
  assert.equal(
    captureVerdict("observed", "confirmed", 200),
    "The route answered and is now observed — confirmed by traffic",
  );
  assert.equal(
    captureVerdict("shadow", "not_found", 404),
    "The route stays in the JavaScript, unconfirmed — it answered not found",
  );
  assert.equal(
    captureVerdict("blocked", "confirmed", 401),
    "The route exists but denied access — it denied access",
  );
  assert.equal(
    captureVerdict("observed", "confirmed", 302),
    "The route answered and is now observed — it redirected (not followed) — confirmed by traffic",
  );
  assert.equal(
    captureVerdict("observed", "confirmed", 500),
    "The route answered and is now observed — the target failed — confirmed by traffic",
  );
});

test("captureVerdict says the answer is from another URL and the route did not change", () => {
  // When the person edited the host/path, the 200 belongs to ANOTHER URL:
  // the verdict must not read as "the route answered".
  assert.equal(
    captureVerdict("shadow", "none", 200, false),
    "The response is from another URL — the route did not change",
  );
  assert.equal(
    captureVerdict("observed", "confirmed", 404, false),
    "The response is from another URL — the route did not change — it answered not found",
  );
  // The default (true) keeps the previous wording.
  assert.equal(
    captureVerdict("observed", "confirmed", 200, true),
    "The route answered and is now observed — confirmed by traffic",
  );
});

test("needsFullToken is true only for 401 and 403", () => {
  assert.equal(needsFullToken(401), true);
  assert.equal(needsFullToken(403), true);
  assert.equal(needsFullToken(409), false);
  assert.equal(needsFullToken(422), false);
  assert.equal(needsFullToken(502), false);
});
