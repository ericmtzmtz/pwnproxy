/**
 * Pure helpers of the cartographer "Capture flow" action.
 *
 * The dialog (`CaptureFlowDialog.tsx`) edits the request a map row proposes
 * (method, URL with its path parameters filled in, headers, body), then POSTs
 * `/api/v1/cartographer/capture`. Everything here is plain text / plain
 * object handling that the component and the tests share: no DOM, no fetch.
 */

/** Methods that never change data on the target (no warning is shown). */
export const SAFE_CAPTURE_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);

/** Methods the server accepts for a capture (same list as the service). */
export const CAPTURE_METHODS: readonly string[] = [
  "GET",
  "HEAD",
  "OPTIONS",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
];

/** One path parameter marker inside a route template. */
export interface PathMarker {
  /** The marker as it appears in the template, e.g. `{id}`, `:id`, `*`. */
  token: string;
  /** Stable key used in the fill-in map (the marker text itself). */
  key: string;
  /** Human label for the input ("id" for `{id}` / `:id`, "segment" for `*`). */
  label: string;
}

const BRACE_RE = /\{([^{}]*)\}/g;

/** Decode `%XX` escapes up to `times` times (`%257Bid%257D` → `{id}`). */
function percentDecode(segment: string, times = 2): string {
  let value = segment;
  for (let i = 0; i < times; i++) {
    try {
      const next = decodeURIComponent(value);
      if (next === value) break;
      value = next;
    } catch {
      break;
    }
  }
  return value;
}

/**
 * Markers inside ONE segment, whole or partial: `{id}`, `{id}.json` and
 * `{a}-{b}` each carry one or more `{name}` markers; a `%7Bid%7D` segment is
 * decoded first, so the encoded brace is found too. `:id` and `*` are markers
 * only as a WHOLE segment (they are Express-style, never a partial spelling).
 */
function markersOfSegment(segment: string): PathMarker[] {
  const found: PathMarker[] = [];
  const decoded = percentDecode(segment);
  for (const match of decoded.matchAll(BRACE_RE)) {
    const token = match[0];
    const label = (match[1] || "").trim() || "param";
    found.push({ token, key: token, label });
  }
  if (found.length === 0 && decoded.startsWith(":") && decoded.length > 1) {
    found.push({ token: decoded, key: decoded, label: decoded.slice(1) });
  } else if (found.length === 0 && decoded === "*") {
    found.push({ token: decoded, key: decoded, label: "segment" });
  }
  return found;
}

/**
 * The path parameter markers of a route template, in path order: `{name}`
 * anywhere in a segment (whole or partial), plus whole-segment `:name` and
 * `*` — the shapes the server refuses as "unfilled" when they survive into
 * the sent URL.
 */
export function pathMarkers(pathTemplate: string): PathMarker[] {
  const markers: PathMarker[] = [];
  const seen = new Set<string>();
  for (const segment of (pathTemplate || "").split("/")) {
    for (const marker of markersOfSegment(segment)) {
      if (!seen.has(marker.key)) {
        seen.add(marker.key);
        markers.push(marker);
      }
    }
  }
  return markers;
}

/**
 * Whether a PATH TEXT still carries a marker. This is the check of a URL the
 * person sees (the Send button): a path text with `{id}` is unfilled whatever
 * the fill fields hold — the fill fields only write the path text when they
 * are typed, and a hand-corrected URL has no marker at all.
 */
export function pathHasUnfilledMarkers(path: string): boolean {
  return pathMarkers(path).length > 0;
}

/** Whether the TEMPLATE still carries a marker the user has not filled. */
export function hasUnfilledMarkers(pathTemplate: string, values: Record<string, string>): boolean {
  return pathMarkers(pathTemplate).some((marker) => !(values[marker.key] ?? "").trim());
}

/**
 * Encode a value the person typed as ONE path segment: `a/b`, `?`, `#`, a
 * space or `%` must not change the shape of the route (`/users/a/b` is
 * another path, `?` would start a query). An ordinary value (`421`, `a-b`,
 * `a.b`) comes back unchanged.
 */
export function encodePathSegment(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (char) =>
    `%${char.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Replace the markers of one PATH with the values the user typed. An empty
 * value leaves the marker in place (the component disables Send while any is
 * empty; the server would answer 422 too). The value is encoded as a path
 * segment. A `{name}` marker inside a longer segment (`{id}.json`) is
 * replaced too.
 */
export function fillPathTemplate(pathTemplate: string, values: Record<string, string>): string {
  const template = pathTemplate || "/";
  return template
    .split("/")
    .map((segment) => {
      const decoded = percentDecode(segment);
      let replaced = false;
      const next = decoded.replace(BRACE_RE, (whole) => {
        replaced = true;
        const value = (values[whole] ?? "").trim();
        return value ? encodePathSegment(value) : whole;
      });
      if (replaced) return next;
      const marker = markersOfSegment(decoded)[0];
      if (!marker) return segment;
      const value = (values[marker.key] ?? "").trim();
      return value ? encodePathSegment(value) : segment;
    })
    .join("/");
}

/**
 * Split an absolute URL (or a path) into the part before the path and the
 * path itself, plus the query/fragment tail. Machine text is left BYTE FOR
 * BYTE: `new URL()` lowercases the host, drops `:443` and re-encodes the
 * query, so it is never used to rebuild the URL.
 */
export function splitUrlTemplate(url: string): { prefix: string; path: string; suffix: string } {
  const text = url || "";
  const schemeEnd = text.indexOf("://");
  let searchFrom = 0;
  if (schemeEnd >= 0) {
    // Skip the authority (`host[:port]`); the path starts at the next `/`.
    const authorityEnd = text.indexOf("/", schemeEnd + 3);
    if (authorityEnd < 0) {
      // No path and no query: the query (if any) belongs to the origin part.
      const queryStart = text.slice(schemeEnd + 3).search(/[?#]/);
      const cut = queryStart < 0 ? text.length : schemeEnd + 3 + queryStart;
      return { prefix: text.slice(0, cut), path: "", suffix: text.slice(cut) };
    }
    searchFrom = authorityEnd;
  }
  const tail = text.slice(searchFrom).search(/[?#]/);
  const pathEnd = tail < 0 ? text.length : searchFrom + tail;
  return {
    prefix: text.slice(0, searchFrom),
    path: text.slice(searchFrom, pathEnd),
    suffix: text.slice(pathEnd),
  };
}

/**
 * The URL the person sends, rebuilt from the TEMPLATE the dialog keeps (the
 * base URL with its markers) and the values typed in the parameter fields.
 *
 * Only the path is filled. Origin, query and fragment are copied verbatim,
 * so a query segment (`?next=%2Fa%26b{q}`) is never decoded and a marker in
 * the query is never a parameter. The value is encoded as a path segment;
 * an empty value leaves the marker visible (Send stays off). A template with
 * no path (origin only) gains `/<value>`.
 */
export function fillUrlTemplate(urlTemplate: string, values: Record<string, string>): string {
  const { prefix, path, suffix } = splitUrlTemplate(urlTemplate);
  if (pathMarkers(path).length === 0) return urlTemplate;
  if (path === "") {
    // A marker cannot live in the authority without a path; nothing to fill.
    return urlTemplate;
  }
  // The path may spell its marker encoded (`%7Bid%7D`, as a pathname does):
  // fillPathTemplate decodes each segment to find it and leaves every other
  // segment's bytes alone.
  const filled = fillPathTemplate(path, values);
  return `${prefix}${filled}${suffix}`;
}

/** Whether a URL template still carries a path parameter marker. */
export function urlTemplateHasMarkers(urlTemplate: string): boolean {
  const { path } = splitUrlTemplate(urlTemplate);
  return pathMarkers(path).length > 0;
}

/**
 * The template after the person edits the URL field by hand.
 *
 * Text that still holds a marker becomes the new template (the parameter
 * fields keep filling it, from that base). Text with no marker at all means
 * the person took over: the template is null and the parameter fields stop
 * applying — they never overwrite what was typed.
 */
export function templateFromHandEdit(text: string): string | null {
  return pathHasUnfilledMarkers(pathOfUrl(text)) ? text : null;
}

/** `scheme://host[:port]` of an absolute URL, or null when it is not one. */
export function originOf(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

/** `Name: value` lines of a header map (stable order, as typed). */
export function formatHeaderLines(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([name, value]) => `${name}: ${value}`)
    .join("\n");
}

export interface HeaderParseResult {
  headers: Record<string, string>;
  /** The first malformed line, in words; null when every line parsed. */
  error: string | null;
}

/**
 * Parse the headers textarea: one `Name: value` per line, blank lines
 * ignored. A line without a colon (or with an empty name) is an error the
 * dialog shows; the rest is still parsed.
 */
export function parseHeaderLines(text: string): HeaderParseResult {
  const headers: Record<string, string> = {};
  for (const [index, raw] of (text || "").split(/\r?\n/).entries()) {
    const line = raw.trim();
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon <= 0) {
      return { headers, error: `Header line ${index + 1} needs a "Name: value" shape` };
    }
    headers[line.slice(0, colon).trim()] = line.slice(colon + 1).trim();
  }
  return { headers, error: null };
}

/** Warning for a method that may change data on the target, or null. */
export function methodWarning(method: string): string | null {
  const upper = (method || "").trim().toUpperCase();
  if (SAFE_CAPTURE_METHODS.has(upper)) return null;
  return "This request may change data on the target.";
}

/**
 * Plain-words verdict of a capture, from the recomputed row values the
 * server answered. Never echoes a raw enum alone: the words explain it.
 *
 * When `routeUpdated` is false the answer describes ANOTHER URL's response
 * (the person edited the host or path): the sentence says so and that the
 * route did not change — it must never read as "the route answered".
 */
export function captureVerdict(
  kind: string,
  evidence: string,
  statusCode: number,
  routeUpdated = true,
): string {
  const statusWords =
    statusCode === 404 || statusCode === 410
      ? "it answered not found"
      : statusCode === 401 || statusCode === 403
        ? "it denied access"
        : statusCode >= 300 && statusCode < 400
          ? "it redirected (not followed)"
          : statusCode >= 500
            ? "the target failed"
            : null;
  if (!routeUpdated) {
    const parts = ["The response is from another URL — the route did not change"];
    if (statusWords) parts.push(statusWords);
    return parts.join(" — ");
  }
  const parts: string[] = [];
  if (kind === "observed") parts.push("The route answered and is now observed");
  else if (kind === "blocked") parts.push("The route exists but denied access");
  else if (kind === "shadow") parts.push("The route stays in the JavaScript, unconfirmed");
  else parts.push(`Route kind: ${kind}`);
  if (statusWords) parts.push(statusWords);
  if (evidence === "confirmed" && kind === "observed") parts.push("confirmed by traffic");
  return parts.join(" — ");
}

/**
 * What the captured-session checkbox explains:
 * - `available`: a usable session exists (checked, with names + date);
 * - `none`: the server answered "no captured flow of this origin";
 * - `error`: the question FAILED (a network or server error is not "no
 *   session"): the dialog says the check failed, with the token hint on
 *   401/403 — the box stays off and disabled.
 */
export type CaptureSessionState =
  | { kind: "loading" }
  | { kind: "available"; flowId: number | null; capturedAt: string | null; headerNames: string[] }
  | { kind: "none" }
  | { kind: "error"; status: number | null };

/** The person's own choice over the captured-session box, per origin. */
export type SessionChoice = "checked" | "unchecked";

/** Origins whose check FAILED are not cached for good: editing the origin
 *  again may retry (a request at a time — the dialog keeps the pending one). */
export function shouldQuerySession(
  cache: Record<string, CaptureSessionState>,
  origin: string,
): boolean {
  const known = cache[origin];
  return !known || known.kind === "error";
}

/**
 * Whether the captured-session box is checked, DERIVED (never stored): a
 * session is available for THIS origin AND the person did not uncheck it.
 * Switching to another origin answers from that origin's own state — no
 * stale checked box while the new origin is loading, and returning to an
 * origin with a session checks it again unless the person unchecked it
 * there.
 */
export function sessionBoxChecked(
  session: CaptureSessionState,
  choice: SessionChoice | null,
): boolean {
  return session.kind === "available" && session.flowId !== null && choice !== "unchecked";
}

/**
 * Whether a capture error is a permission refusal (the server needs the
 * `full` token). The dialog then says so instead of a generic failure.
 */
export function needsFullToken(status: number): boolean {
  return status === 401 || status === 403;
}

/** Path part of an absolute URL ("" when it is not a parseable URL). */
export function pathOfUrl(url: string): string {
  try {
    return new URL(url).pathname || "/";
  } catch {
    return "";
  }
}

/**
 * Whether the URL text as typed still carries an unfilled path marker:
 * `{id}.json` and `%7Bid%7D` are markers too, so a hand-edited URL cannot
 * smuggle one past the Send button (the server answers 422 for those).
 */
export function urlHasUnfilledMarkers(urlText: string): boolean {
  const path = pathOfUrl(urlText);
  if (!path) return true; // unparseable: leave Send off until it is a URL
  return pathHasUnfilledMarkers(path);
}
