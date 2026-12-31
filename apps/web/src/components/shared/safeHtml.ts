/**
 * Pure policy for showing a captured response body as a rendered document.
 *
 * Nothing here touches the DOM: every function is a plain string / value
 * transform so the rules can be tested in Node (see `tests/safeHtml.test.ts`).
 * The DOM half (`neutralizeHtml`) lives in `safeHtmlDom.ts` and consumes these
 * constants; a browser is the only environment where `DOMParser` exists.
 *
 * The threat: a captured response is attacker-controlled markup shown inside
 * an iframe whose `srcdoc` inherits this page's origin. The iframe is always
 * `sandbox=""` (opaque origin, no scripts, no forms, no navigation), and on
 * top of that the document is rebuilt inert before it is ever parsed with a
 * CSP that forbids every fetch: the target cannot make the browser reach the
 * network just because a person opened the Render view.
 */

/** Content types that can be rendered as a document. */
const HTML_TYPES = new Set(["text/html", "application/xhtml+xml"]);

/**
 * True when a `Content-Type` header value is an HTML document that the Render
 * view may show. The media type is compared case-insensitively and without
 * parameters; anything ambiguous (empty, no slash) is false.
 */
export function isHtmlContentType(contentType: string | null | undefined): boolean {
  if (!contentType) return false;
  const mediaType = contentType.split(";")[0]!.trim().toLowerCase();
  return HTML_TYPES.has(mediaType);
}

/**
 * The value of a header from a `Record<string, string>` whose key casing is
 * whatever the server sent (the API lowercases nothing). Returns "" when the
 * header is absent.
 */
export function headerValue(headers: Record<string, string> | null | undefined, name: string): string {
  if (!headers) return "";
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === wanted) return value;
  }
  return "";
}

export type ResourcePolicy = "blocked" | "external";

/**
 * The Content-Security-Policy that goes into the document's `<head>` before
 * any target content. It is the last line of defence for resource fetches;
 * navigation vectors (links, forms, `<meta refresh>`, `<base>`) and
 * prefetch hints (`preconnect`, `dns-prefetch`) are removed from the tree by
 * the rewriter because CSP does not cover them all.
 *
 * - `blocked`: no network at all. Inline CSS is still allowed (the `url()`
 *   inside is neutralized by the rewriter) and `data:` images/fonts so a
 *   page that embeds its own bytes still looks right.
 * - `external`: the person pressed "Load external resources". http/https
 *   images, styles, fonts and media are allowed; scripts, frames, objects,
 *   connections and form targets stay forbidden.
 */
export function cspFor(policy: ResourcePolicy): string {
  const style =
    policy === "blocked"
      ? "style-src 'unsafe-inline'"
      : "style-src 'unsafe-inline' http: https:";
  const resources =
    policy === "blocked"
      ? ["img-src data:", "font-src data:", "media-src data:"]
      : ["img-src data: http: https:", "font-src data: http: https:", "media-src data: http: https:"];
  return [
    "default-src 'none'",
    style,
    ...resources,
    "script-src 'none'",
    "object-src 'none'",
    "frame-src 'none'",
    "connect-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
    "worker-src 'none'",
  ].join("; ");
}

/** True when the URL is http(s), the only schemes Load external resources may reach. */
export function isHttpUrl(url: string): boolean {
  return /^https?:\/\//i.test(url.trim());
}

/**
 * Resolve a possibly relative URL against the flow URL that produced the
 * response. `baseUrl` may be null (no request URL known, e.g. an Intruder or
 * Repeater preview without one): then only an absolute http(s) URL resolves
 * and everything relative returns null, so the vector is dropped.
 */
export function resolveResourceUrl(url: string, baseUrl: string | null | undefined): string | null {
  const raw = url.trim();
  if (raw === "") return null;
  // Non-http schemes (javascript:, data: handled by the caller, blob:, ...)
  // never resolve through here.
  const isAbsoluteScheme = /^[a-z][a-z0-9+.-]*:/i.test(raw);
  if (isAbsoluteScheme) return isHttpUrl(raw) ? raw : null;
  if (!baseUrl) return null;
  try {
    const resolved = new URL(raw, baseUrl);
    return resolved.protocol === "http:" || resolved.protocol === "https:" ? resolved.href : null;
  } catch {
    return null;
  }
}

export type RenderMode = "pretty" | "raw" | "render";

/**
 * The modes available for a body. Render only exists when the content type
 * is HTML; otherwise the selector is Pretty / Raw.
 */
export function renderModes(contentType: string | null | undefined): RenderMode[] {
  return isHtmlContentType(contentType) ? ["pretty", "raw", "render"] : ["pretty", "raw"];
}

/** Largest body the Render view will parse; bigger bodies are cut and the UI says so. */
export const RENDER_MAX_CHARS = 2_000_000;

export interface RenderCap {
  /** The body the view will render (possibly truncated). */
  html: string;
  /** True when the original body was longer than RENDER_MAX_CHARS. */
  truncated: boolean;
  /** Size of the original body. */
  originalLength: number;
}

/** Cap huge HTML instead of handing a multi-megabyte string to the DOM parser. */
export function capForRender(body: string): RenderCap {
  if (body.length <= RENDER_MAX_CHARS) {
    return { html: body, truncated: false, originalLength: body.length };
  }
  return { html: body.slice(0, RENDER_MAX_CHARS), truncated: true, originalLength: body.length };
}

/**
 * Every attribute that lets a page act on its own: scripts, event handlers
 * and the form/iframe/navigation attributes the CSP does not fully cover.
 */
export const EVENT_ATTRS = new Set([
  "onabort", "onafterprint", "onbeforeprint", "onbeforeunload", "onblur", "oncanplay",
  "oncanplaythrough", "onchange", "onclick", "oncontextmenu", "oncopy", "oncuechange",
  "oncut", "ondblclick", "ondrag", "ondragend", "ondragenter", "ondragleave", "ondragover",
  "ondragstart", "ondrop", "ondurationchange", "onemptied", "onended", "onerror",
  "onfocus", "onhashchange", "oninput", "oninvalid", "onkeydown", "onkeypress", "onkeyup",
  "onload", "onloadeddata", "onloadedmetadata", "onloadstart", "onmessage", "onmousedown",
  "onmouseenter", "onmouseleave", "onmousemove", "onmouseout", "onmouseover", "onmouseup",
  "onmousewheel", "onoffline", "ononline", "onpagehide", "onpageshow", "onpaste", "onpause",
  "onplay", "onplaying", "onpopstate", "onprogress", "onratechange", "onreset", "onresize",
  "onscroll", "onsearch", "onseeked", "onseeking", "onselect", "onstalled", "onstorage",
  "onsubmit", "onsuspend", "ontimeupdate", "ontoggle", "onunload", "onvolumechange",
  "onwaiting", "onwheel", "onauxclick", "onpointerdown", "onpointerup", "onpointermove",
  "onanimationstart", "onanimationend", "ontransitionend",
]);

/** `<link rel>` values that fetch a visible resource; they survive only under `external`. */
export const LINK_RESOURCE_RELS = new Set(["stylesheet", "icon", "apple-touch-icon", "preload-stylesheet"]);

/**
 * `<link rel>` values that are pure fetch hints or speculative loads. They are
 * always removed, in both policies: the brief allows images/CSS/fonts/media
 * when external resources are loaded, never prefetching or connections.
 */
export const LINK_HINT_RELS = new Set([
  "preload", "prefetch", "preconnect", "dns-prefetch", "modulepreload", "manifest", "prerender", "preflight",
]);

/** Tags removed entirely under both policies: never part of a safe document view. */
export const DROPPED_TAGS = new Set([
  "script", "noscript", "iframe", "frame", "frameset", "object", "embed", "applet",
  "portal", "fencedframe", "base", "template",
]);

/** Attribution for the on-screen warning next to the Load external resources button. */
export const EXTERNAL_RESOURCES_WARNING =
  "Loading external resources makes this browser request them directly — not through the proxy.";

/** Why the Render tab is unavailable for a body, or null when it is available. */
export function renderBlockReason(contentType: string | null | undefined): string | null {
  if (isHtmlContentType(contentType)) return null;
  return "Render is only available for HTML responses.";
}

/**
 * Best-effort request URL from a raw HTTP/1.1 request (Repeater / Intruder):
 * the request target when it is absolute-form, otherwise scheme + Host header
 * + path. Returns null when neither the target nor the Host is present, so
 * relative resource URLs are dropped instead of guessed.
 */
export function urlFromRawRequest(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const firstLine = raw.split(/\r?\n/, 1)[0] ?? "";
  const m = /^[A-Za-z]+\s+(\S+)/.exec(firstLine.trim());
  if (!m) return null;
  const target = m[1]!;
  if (/^https?:\/\//i.test(target)) return target;
  const hostMatch = /^host:\s*(\S+)/im.exec(raw);
  const host = hostMatch ? hostMatch[1]!.trim() : "";
  if (!host) return null;
  const scheme = host.endsWith(":443") ? "https" : "http";
  return `${scheme}://${host}${target.startsWith("/") ? "" : "/"}${target}`;
}
