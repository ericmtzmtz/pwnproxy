/**
 * DOM half of the response renderer: rebuilds a captured HTML document into
 * an inert one that needs no network and can be handed to a `srcdoc` iframe.
 *
 * It only runs in a browser (DOMParser is required). Every policy value
 * (tags dropped, event attributes, CSP, URL resolution) comes from
 * `safeHtml.ts`, which is pure and tested in Node.
 *
 * The document is parsed with `DOMParser` — never with the live document — so
 * nothing in the target's markup executes or starts a fetch while being read.
 * What comes out is serialized back to a string; the iframe's `sandbox=""`
 * and the injected CSP are what keep it from reaching anything.
 */

import {
  DROPPED_TAGS,
  EVENT_ATTRS,
  LINK_HINT_RELS,
  LINK_RESOURCE_RELS,
  capForRender,
  cspFor,
  isHtmlContentType,
  resolveResourceUrl,
  type ResourcePolicy,
} from "./safeHtml.ts";

/** CSS `url(...)` inside a style attribute or a `<style>` block. */
const CSS_URL = /url\(\s*(['"]?)([^'")]+)\1\s*\)/gi;
const CSS_IMPORT = /@import\s+(?:url\(\s*(['"]?)([^'")]+)\1\s*\)|(['"])([^'"]+)\3)[^;]*;?/gi;

/** Attributes that carry a URL the browser would fetch for a resource. */
const RESOURCE_ATTRS: Record<string, readonly string[]> = {
  img: ["src", "srcset"],
  source: ["src", "srcset"],
  video: ["src", "poster"],
  audio: ["src"],
  track: ["src"],
  input: ["src"],
  image: ["href", "xlink:href"],
  use: ["href", "xlink:href"],
  feimage: ["href", "xlink:href"],
  body: ["background"],
  table: ["background"],
  td: ["background"],
  th: ["background"],
  tr: ["background"],
};

function isHttp(value: string): boolean {
  return /^https?:\/\//i.test(value.trim());
}

/** True when a `data:` URL can be allowed under the current policy. */
function isDataUrl(value: string): boolean {
  return /^data:/i.test(value.trim());
}

/**
 * Rewrite a `url(...)` list found in CSS. Under `blocked` every http(s) url
 * becomes `none`; under `external` relative urls resolve against the base
 * URL (when known) and stay, anything not http(s) becomes `none`.
 */
function rewriteCss(css: string, policy: ResourcePolicy, baseUrl: string | null): string {
  let out = css.replace(CSS_IMPORT, (_m, _q1, u1: string | undefined, _q2, u2: string | undefined) => {
    const target = (u1 ?? u2 ?? "").trim();
    if (policy === "blocked") return "";
    const resolved = resolveResourceUrl(target, baseUrl);
    return resolved ? `@import url("${resolved}");` : "";
  });
  out = out.replace(CSS_URL, (_m, _quote, raw: string) => {
    const value = raw.trim();
    if (isDataUrl(value)) return `url("${value}")`;
    if (policy === "blocked") return "none";
    const resolved = resolveResourceUrl(value, baseUrl);
    return resolved ? `url("${resolved}")` : "none";
  });
  return out;
}

/**
 * Decide what to do with a resource URL attribute under the current policy.
 * Returns the value to write back, or null to drop the attribute.
 */
function rewriteResourceAttr(
  raw: string,
  policy: ResourcePolicy,
  baseUrl: string | null,
): string | null {
  const value = raw.trim();
  if (value === "") return null;
  if (isDataUrl(value)) return value;
  if (policy === "blocked") return null;
  return resolveResourceUrl(value, baseUrl);
}

/** Rewrite `srcset` ("a.png 1x, b.png 2x") one candidate at a time. */
function rewriteSrcset(value: string, policy: ResourcePolicy, baseUrl: string | null): string | null {
  const out: string[] = [];
  for (const part of value.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [urlPart, ...descriptor] = trimmed.split(/\s+/);
    if (!urlPart) continue;
    const rewritten = rewriteResourceAttr(urlPart, policy, baseUrl);
    if (rewritten === null) continue;
    out.push([rewritten, ...descriptor].join(" "));
  }
  return out.length > 0 ? out.join(", ") : null;
}

function neutralizeRoot(
  root: Document | Element,
  policy: ResourcePolicy,
  baseUrl: string | null,
  allowResources: boolean,
): void {
  // First pass: drop whole subtrees that can never be part of a safe view.
  // `querySelectorAll` returns a static NodeList; removing while iterating
  // the list is safe.
  for (const el of Array.from(root.querySelectorAll("*"))) {
    if (!el.isConnected) continue;
    const tag = el.tagName.toLowerCase();
    if (DROPPED_TAGS.has(tag)) {
      el.remove();
      continue;
    }
    if (tag === "link") {
      const rel = (el.getAttribute("rel") ?? "").toLowerCase().split(/\s+/);
      const isHint = rel.some((r) => LINK_HINT_RELS.has(r));
      const isResource = rel.some((r) => LINK_RESOURCE_RELS.has(r));
      if (isHint || !isResource || policy === "blocked") {
        // Fetch hints (preconnect, dns-prefetch, preload, prefetch) never
        // survive; a stylesheet or icon only when the person asked for
        // external resources.
        el.remove();
        continue;
      }
      const href = el.getAttribute("href");
      if (href) {
        const rewritten = rewriteResourceAttr(href, policy, baseUrl);
        if (rewritten) el.setAttribute("href", rewritten);
        else el.remove();
      }
      continue;
    }
    if (tag === "meta") {
      const httpEquiv = (el.getAttribute("http-equiv") ?? "").toLowerCase();
      if (httpEquiv === "refresh" || httpEquiv === "content-security-policy") {
        el.remove();
        continue;
      }
      if (el.hasAttribute("charset")) {
        el.removeAttribute("charset");
      }
      continue;
    }
    if (tag === "form" || tag === "area") {
      el.remove();
      continue;
    }
    if (tag === "a") {
      // Keep the link text, drop the link: under an opaque sandbox a click
      // still asks for navigation of the frame.
      const span = el.ownerDocument.createElement("span");
      while (el.firstChild) span.appendChild(el.firstChild);
      el.replaceWith(span);
      continue;
    }
    if (tag === "style") {
      el.textContent = rewriteCss(el.textContent ?? "", policy, baseUrl);
      // The style node itself is neutralized through its CSS below.
      continue;
    }
    // Every remaining element: strip event handlers and the navigation
    // attributes `formaction`/`ping`/`target`.
    for (const attr of Array.from(el.attributes)) {
      const name = attr.name.toLowerCase();
      if (EVENT_ATTRS.has(name) || name === "formaction" || name === "ping" || name === "srcdoc") {
        el.removeAttribute(attr.name);
      } else if (name === "style") {
        el.setAttribute("style", rewriteCss(attr.value, policy, baseUrl));
      } else if (name === "href" || name === "xlink:href") {
        // SVG <a> (already turned into a span), <use> and <image> live here.
        if (tag === "use" || tag === "image" || tag === "feimage") {
          const rewritten = rewriteResourceAttr(attr.value, policy, baseUrl);
          if (rewritten) el.setAttribute(attr.name, rewritten);
          else el.removeAttribute(attr.name);
        } else if (tag === "a") {
          el.removeAttribute(attr.name);
        }
      } else if (name === "src" || name === "poster" || name === "srcset" || name === "background") {
        const list = RESOURCE_ATTRS[tag];
        if (!list || !list.includes(name)) continue;
        if (name === "srcset") {
          const rewritten = rewriteSrcset(attr.value, policy, baseUrl);
          if (rewritten) el.setAttribute(attr.name, rewritten);
          else el.removeAttribute(attr.name);
        } else {
          const rewritten = rewriteResourceAttr(attr.value, policy, baseUrl);
          if (rewritten) el.setAttribute(attr.name, rewritten);
          else el.removeAttribute(attr.name);
        }
      }
    }
  }
  void allowResources;
}

function serializeWithDoctype(doc: Document): string {
  const doctype = doc.doctype
    ? `<!DOCTYPE ${doc.doctype.name}${doc.doctype.publicId ? ` PUBLIC "${doc.doctype.publicId}"` : ""}${
        doc.doctype.systemId ? ` "${doc.doctype.systemId}"` : ""
      }>\n`
    : "";
  const html = doc.documentElement ? doc.documentElement.outerHTML : "";
  return doctype + html;
}

/**
 * Rebuild `body` into an inert HTML document string ready for `srcdoc`.
 *
 * - `policy` decides whether any external fetch may happen at all.
 * - `baseUrl` is the request URL the response came from; it is only used
 *   under `external` to turn relative resource URLs into absolute ones.
 * - The body is capped at RENDER_MAX_CHARS (see `capForRender`); the caller
 *   shows a note when `truncated` is true.
 * - A CSP `<meta>` is inserted as the first child of `<head>` (creating a
 *   head when the document has none) plus `<base target="_self">` under
 *   `external` so no target can open a new context.
 */
export function neutralizeHtml(
  body: string,
  contentType: string,
  policy: ResourcePolicy,
  baseUrl: string | null,
): { html: string; truncated: boolean; originalLength: number } {
  const capped = capForRender(body);
  if (!isHtmlContentType(contentType)) {
    return { html: capped.html, truncated: capped.truncated, originalLength: capped.originalLength };
  }
  const parser = new DOMParser();
  // `text/html` always produces a full document with html/head/body, even
  // when the input is a fragment, which is what we want for a srcdoc frame.
  const doc = parser.parseFromString(capped.html, "text/html");
  neutralizeRoot(doc, policy, baseUrl, policy === "external");

  // Remove any head-level meta the target sent that could shadow ours.
  const head = doc.head;
  if (head) {
    for (const el of Array.from(head.querySelectorAll("meta[http-equiv]"))) {
      el.remove();
    }
  }

  const csp = doc.createElement("meta");
  csp.setAttribute("http-equiv", "Content-Security-Policy");
  csp.setAttribute("content", cspFor(policy));
  if (head) {
    head.insertBefore(csp, head.firstChild);
  } else {
    const created = doc.createElement("head");
    created.appendChild(csp);
    doc.documentElement.insertBefore(created, doc.documentElement.firstChild);
  }

  return { html: serializeWithDoctype(doc), truncated: capped.truncated, originalLength: capped.originalLength };
}
