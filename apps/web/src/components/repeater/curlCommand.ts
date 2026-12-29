/**
 * Builds a bash `curl` command from a raw HTTP request (the Repeater editor
 * text). The request usually comes from captured hostile traffic, so every
 * interpolated value is shell-quoted and the result is safe to paste into
 * bash: see `apps/web/tests/curlCommand.test.ts`.
 *
 * Parsing mirrors the server (`pwnproxy/services/repeater/parser.py`):
 * head/body split on the first blank line, headers in order, body lines
 * rejoined with `\n` (CRLF for multipart), and the URL resolved from the
 * absolute target or `<scheme>://<host><target>`.
 */

interface Header {
  name: string;
  value: string;
}

const CONTROL_RE = /[\x00-\x1f\x7f-\x9f]/;
const BLANK_LINE_RE = /(?:\r?\n){2}/;
const ABSOLUTE_HTTP_RE = /^https?:\/\//i;

/**
 * Quotes one value for bash.
 * - Plain values use single quotes, with `'` written as `'\''`.
 * - A value holding any control character uses ANSI-C `$'...'` (so the
 *   generated text itself stays free of raw control bytes), escaping `\`,
 *   `'`, `\n`, `\r`, `\t`, `!` as `\x21`, the other C0 controls and DEL as
 *   `\xHH`, and C1 controls as `\xC2\xHH` (their 2 UTF-8 bytes).
 */
function shellQuote(value: string): string {
  if (!CONTROL_RE.test(value)) {
    return `'${value.replace(/'/g, "'\\''")}'`;
  }
  let quoted = "$'";
  for (const ch of value) {
    const code = ch.codePointAt(0) ?? 0;
    if (ch === "\\") quoted += "\\\\";
    else if (ch === "'") quoted += "\\'";
    else if (ch === "\n") quoted += "\\n";
    else if (ch === "\r") quoted += "\\r";
    else if (ch === "\t") quoted += "\\t";
    else if (ch === "!") quoted += "\\x21";
    else if (code <= 0x1f || code === 0x7f) {
      quoted += `\\x${code.toString(16).toUpperCase().padStart(2, "0")}`;
    } else if (code >= 0x80 && code <= 0x9f) {
      quoted += `\\xC2\\x${code.toString(16).toUpperCase().padStart(2, "0")}`;
    } else {
      quoted += ch;
    }
  }
  return `${quoted}'`;
}

function headerValue(headers: Header[], name: string): string {
  const found = headers.find((h) => h.name.toLowerCase() === name);
  return found ? found.value : "";
}

export function toCurlCommand(raw: string): string | null {
  if (!raw || !raw.trim()) return null;

  const blank = BLANK_LINE_RE.exec(raw);
  const head = blank ? raw.slice(0, blank.index) : raw;
  const rawBody = blank ? raw.slice(blank.index + blank[0].length) : "";

  const lines = head.split(/\r?\n/);
  const requestLine = (lines[0] ?? "").trim();
  // Like the server: split on single spaces; method and target are the
  // first two fields, and fewer than two fields means unreadable.
  const parts = requestLine.split(" ", 2);
  if (parts.length < 2) return null;
  const method = parts[0] ?? "";
  const target = parts[1] ?? "";

  const headers: Header[] = [];
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    headers.push({
      name: line.slice(0, colon).trim(),
      value: line.slice(colon + 1).trim(),
    });
  }

  const isMultipart = headerValue(headers, "content-type")
    .toLowerCase()
    .startsWith("multipart/");
  const bodyLines = rawBody.split(/\r?\n/);
  if (bodyLines[bodyLines.length - 1] === "") bodyLines.pop();
  const body = bodyLines.join(isMultipart ? "\r\n" : "\n");
  const hasBody = body.length > 0;

  // X-Forwarded-Proto is hostile content (a target's JS can set it to
  // anything): only an exact case-insensitive "https" earns https, every
  // other value falls back to http, so curl never speaks gopher/file/dict.
  const scheme =
    headerValue(headers, "x-forwarded-proto").toLowerCase() === "https" ? "https" : "http";
  const url = ABSOLUTE_HTTP_RE.test(target)
    ? target
    : `${scheme}://${headerValue(headers, "host") || "localhost"}${target}`;

  // A copied Accept-Encoding makes the server compress the response, but
  // curl would print the compressed bytes unreadable. --compressed makes
  // curl advertise the encodings it can decode and decompress the reply,
  // so the copied lines are dropped and the flag goes on exactly once.
  // Exception: when every Accept-Encoding value is only `identity` the
  // server cannot do more than send the body as-is, so the lines are kept
  // verbatim and there is no --compressed.
  const acceptEncodingHeaders = headers.filter(
    (h) => h.name.toLowerCase() === "accept-encoding",
  );
  const useCompressed =
    acceptEncodingHeaders.length > 0 &&
    !acceptEncodingHeaders.every((h) =>
      h.value
        .split(",")
        .every((token) => token.trim().toLowerCase() === "identity"),
    );

  let omittedAtHeaders = 0;
  const compressedFlag = useCompressed ? "--compressed " : "";
  const commandLines: string[] = [
    method === "HEAD"
      ? `curl --globoff --path-as-is ${compressedFlag}--head ${shellQuote(url)}`
      : `curl --globoff --path-as-is ${compressedFlag}-X ${shellQuote(method)} ${shellQuote(url)}`,
  ];
  for (const header of headers) {
    const text = header.value === "" ? `${header.name};` : `${header.name}: ${header.value}`;
    // `curl -H @file` reads a local file: never emit a header whose text
    // starts with "@"; report the omission in a trailing comment instead.
    if (text.startsWith("@")) {
      omittedAtHeaders += 1;
      continue;
    }
    // With a body, curl computes Content-Length itself (--data-raw), so a
    // copied stale value would corrupt the replay; the Repeater sending
    // path recalculates it the same way.
    if (hasBody && header.name.toLowerCase() === "content-length") continue;
    if (useCompressed && header.name.toLowerCase() === "accept-encoding") continue;
    commandLines.push(`  -H ${shellQuote(text)}`);
  }
  if (hasBody) commandLines.push(`  --data-raw ${shellQuote(body)}`);

  let command = commandLines.join(" \\\n");
  if (omittedAtHeaders > 0) {
    command += `\n# omitted ${omittedAtHeaders} header line(s) starting with "@"`;
  }
  return command;
}
