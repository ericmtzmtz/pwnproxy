/**
 * Pure policy of the rendered-response view: content-type detection, the
 * modes offered, the CSP per resource state, URL resolution against the flow
 * URL, the huge-HTML cap and the request-URL helper.
 *
 * Expected values come from the contract (see the brief), never from the
 * implementation. The DOM rewriter (`safeHtmlDom.ts`) needs a real browser
 * and is verified there, not here with a fake DOM.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  RENDER_MAX_CHARS,
  capForRender,
  cspFor,
  headerValue,
  isHtmlContentType,
  renderBlockReason,
  renderModes,
  resolveResourceUrl,
  urlFromRawRequest,
} from "../src/components/shared/safeHtml.ts";

test("isHtmlContentType accepts text/html and application/xhtml+xml, case-insensitive, with parameters", () => {
  assert.equal(isHtmlContentType("text/html"), true);
  assert.equal(isHtmlContentType("TEXT/HTML"), true);
  assert.equal(isHtmlContentType("Text/Html; charset=UTF-8"), true);
  assert.equal(isHtmlContentType("application/xhtml+xml"), true);
  assert.equal(isHtmlContentType("Application/XHTML+XML; charset=utf-8"), true);
});

test("isHtmlContentType rejects everything else", () => {
  assert.equal(isHtmlContentType("application/json"), false);
  assert.equal(isHtmlContentType("text/plain"), false);
  assert.equal(isHtmlContentType("text/htmlx"), false);
  assert.equal(isHtmlContentType("text/html-ish"), false);
  assert.equal(isHtmlContentType(""), false);
  assert.equal(isHtmlContentType(null), false);
  assert.equal(isHtmlContentType(undefined), false);
  assert.equal(isHtmlContentType("html"), false);
});

test("renderModes offers Render only for HTML", () => {
  assert.deepEqual(renderModes("text/html"), ["pretty", "raw", "render"]);
  assert.deepEqual(renderModes("application/xhtml+xml"), ["pretty", "raw", "render"]);
  assert.deepEqual(renderModes("application/json"), ["pretty", "raw"]);
  assert.deepEqual(renderModes("text/plain"), ["pretty", "raw"]);
  assert.deepEqual(renderModes(""), ["pretty", "raw"]);
});

test("renderBlockReason is null for HTML and explains otherwise", () => {
  assert.equal(renderBlockReason("text/html"), null);
  assert.equal(renderBlockReason("application/json"), "Render is only available for HTML responses.");
});

test("headerValue finds a header regardless of the key casing the server sent", () => {
  assert.equal(headerValue({ "Content-Type": "text/html" }, "content-type"), "text/html");
  assert.equal(headerValue({ "content-type": "text/html" }, "Content-Type"), "text/html");
  assert.equal(headerValue({ "CONTENT-TYPE": "text/html" }, "content-type"), "text/html");
  assert.equal(headerValue({ "X-Other": "1" }, "content-type"), "");
  assert.equal(headerValue(null, "content-type"), "");
  assert.equal(headerValue(undefined, "content-type"), "");
});

test("cspFor blocked forbids every fetch but allows inline CSS and data: payloads", () => {
  const csp = cspFor("blocked");
  assert.equal(
    csp,
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:; script-src 'none'; object-src 'none'; frame-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'; worker-src 'none'",
  );
  assert.equal(csp.includes("http:"), false);
  assert.equal(csp.includes("https:"), false);
});

test("cspFor external allows http(s) images, styles, fonts and media but keeps scripts, frames, forms and connections forbidden", () => {
  const csp = cspFor("external");
  assert.equal(
    csp,
    "default-src 'none'; style-src 'unsafe-inline' http: https:; img-src data: http: https:; font-src data: http: https:; media-src data: http: https:; script-src 'none'; object-src 'none'; frame-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'; worker-src 'none'",
  );
});

test("resolveResourceUrl keeps absolute http(s) URLs", () => {
  assert.equal(resolveResourceUrl("http://example-shop.test/a.png", "https://example-shop.test/x"), "http://example-shop.test/a.png");
  assert.equal(resolveResourceUrl("https://cdn.example-shop.test/a.css", null), "https://cdn.example-shop.test/a.css");
  assert.equal(resolveResourceUrl("  https://cdn.example-shop.test/a.css  ", null), "https://cdn.example-shop.test/a.css");
});

test("resolveResourceUrl drops non-http schemes", () => {
  assert.equal(resolveResourceUrl("javascript:alert(1)", "https://example-shop.test/"), null);
  assert.equal(resolveResourceUrl("ftp://example-shop.test/a", "https://example-shop.test/"), null);
  assert.equal(resolveResourceUrl("blob:https://example-shop.test/x", "https://example-shop.test/"), null);
  assert.equal(resolveResourceUrl("", "https://example-shop.test/"), null);
});

test("resolveResourceUrl resolves relative URLs against the flow URL when there is one", () => {
  assert.equal(resolveResourceUrl("img/a.png", "https://example-shop.test/shop/page"), "https://example-shop.test/shop/img/a.png");
  assert.equal(resolveResourceUrl("/static/a.css", "https://example-shop.test/shop/page"), "https://example-shop.test/static/a.css");
  assert.equal(resolveResourceUrl("//cdn.example-shop.test/a.png", "https://example-shop.test/"), "https://cdn.example-shop.test/a.png");
});

test("resolveResourceUrl drops relative URLs when no base URL is known", () => {
  assert.equal(resolveResourceUrl("img/a.png", null), null);
  assert.equal(resolveResourceUrl("/static/a.css", null), null);
  assert.equal(resolveResourceUrl("//cdn.example-shop.test/a.png", undefined), null);
});

test("capForRender leaves a body within the limit untouched", () => {
  const body = "<p>hello</p>".repeat(10);
  assert.deepEqual(capForRender(body), { html: body, truncated: false, originalLength: body.length });
});

test("capForRender cuts a body over the limit and says so", () => {
  const body = "x".repeat(RENDER_MAX_CHARS + 50);
  const capped = capForRender(body);
  assert.equal(capped.truncated, true);
  assert.equal(capped.html.length, RENDER_MAX_CHARS);
  assert.equal(capped.originalLength, RENDER_MAX_CHARS + 50);
  assert.equal(capped.html, body.slice(0, RENDER_MAX_CHARS));
});

test("urlFromRawRequest reads an absolute request target", () => {
  assert.equal(
    urlFromRawRequest("GET https://example-shop.test/relbase/page HTTP/1.1\r\nHost: example-shop.test\r\n\r\n"),
    "https://example-shop.test/relbase/page",
  );
});

test("urlFromRawRequest builds origin + path from the Host header", () => {
  assert.equal(
    urlFromRawRequest("GET /shop/page?x=1 HTTP/1.1\nHost: example-shop.test\n\n"),
    "http://example-shop.test/shop/page?x=1",
  );
  assert.equal(
    urlFromRawRequest("GET /shop/page HTTP/1.1\nHost: example-shop.test:443\n\n"),
    "https://example-shop.test:443/shop/page",
  );
  assert.equal(
    urlFromRawRequest("GET /shop/page HTTP/1.1\nHost: example-shop.test:8443\n\n"),
    "http://example-shop.test:8443/shop/page",
  );
});

test("urlFromRawRequest returns null when neither target nor Host is usable", () => {
  assert.equal(urlFromRawRequest(""), null);
  assert.equal(urlFromRawRequest(null), null);
  assert.equal(urlFromRawRequest(undefined), null);
  assert.equal(urlFromRawRequest("GET /only/path HTTP/1.1\r\n\r\n"), null);
  assert.equal(urlFromRawRequest("not a request line"), null);
});
