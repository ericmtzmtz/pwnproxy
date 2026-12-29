/**
 * Tests for `components/repeater/curlCommand.ts` (`toCurlCommand`): turning a
 * raw Repeater request into a bash curl command that is SAFE to paste and run
 * even when the request came from hostile captured traffic.
 *
 * Every expected value below is written from the contract, never copied from
 * the implementation's output. The security cases execute the generated
 * command in a real bash with `curl` stubbed to print its argv NUL-separated,
 * and compare the exact argument list; hostile text must survive as literal
 * arguments and never run. Only harmless markers (`echo PWNED*`, `id` as a
 * would-be command) are used, the stub shadows the real curl, and bash runs
 * with cwd/HOME in a fresh temp dir. The script goes in on stdin, never as an
 * argument.
 *
 * Run with `npm test` (node --test, type stripping; imports carry `.ts`).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { toCurlCommand } from "../src/components/repeater/curlCommand.ts";

const WIN_BASH = "C:\\Program Files\\Git\\bin\\bash.exe";
const NUL = String.fromCharCode(0);

function findBash(): string | null {
  if (process.platform === "win32") {
    return existsSync(WIN_BASH) ? WIN_BASH : null;
  }
  const probe = spawnSync("bash", ["--version"], { encoding: "utf8" });
  return !probe.error && probe.status === 0 ? "bash" : null;
}

const BASH = findBash();

interface BashRun {
  status: number | null;
  argv: string[];
  stdout: string;
  stderr: string;
}

/** Runs `command` in bash with curl stubbed to dump "$@" NUL-separated. */
function runInBash(command: string, extraEnv: Record<string, string> = {}): BashRun {
  const dir = mkdtempSync(join(tmpdir(), "curl-command-test-"));
  try {
    const script = `curl() { printf '%s\\0' "$@"; }\n${command}\n`;
    const res = spawnSync(BASH as string, [], {
      input: script,
      cwd: dir,
      encoding: "utf8",
      timeout: 15000,
      env: { ...process.env, HOME: dir, ...extraEnv },
    });
    const stdout = res.stdout ?? "";
    const parts = stdout === "" ? [] : stdout.split(NUL);
    if (parts.length > 0 && parts[parts.length - 1] === "") parts.pop();
    return { status: res.status, argv: parts, stdout, stderr: res.stderr ?? "" };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Generates the command for `raw`, runs it in bash (curl stubbed), returns both. */
function bashArgvFor(
  raw: string,
  extraEnv: Record<string, string> = {},
): { command: string; run: BashRun } {
  const command = toCurlCommand(raw);
  assert.notEqual(command, null);
  const run = runInBash(command as string, extraEnv);
  assert.equal(run.status, 0, `bash exited ${run.status}: ${run.stderr}`);
  assert.equal(run.stderr, "");
  return { command: command as string, run };
}

test("formats a plain GET exactly (globoff, path-as-is, -X, one -H per header)", () => {
  const raw = "GET /path?q=1 HTTP/1.1\nHost: example.com\nX-Test: hello";
  const expected = [
    "curl --globoff --path-as-is -X 'GET' 'http://example.com/path?q=1' \\",
    "  -H 'Host: example.com' \\",
    "  -H 'X-Test: hello'",
  ].join("\n");
  assert.equal(toCurlCommand(raw), expected);
});

test("keeps every header in order (duplicates included) and drops colon-less lines", () => {
  const raw =
    "GET /dup HTTP/1.1\nHost: example.com\nX-Dup: one\ngarbage-without-colon\nX-Dup: two";
  const expected = [
    "curl --globoff --path-as-is -X 'GET' 'http://example.com/dup' \\",
    "  -H 'Host: example.com' \\",
    "  -H 'X-Dup: one' \\",
    "  -H 'X-Dup: two'",
  ].join("\n");
  assert.equal(toCurlCommand(raw), expected);
});

test("bash: single quotes in header and path stay literal and never execute", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "GET /x';echo${IFS}PWNED2 HTTP/1.1\n" +
    "Host: example.com\n" +
    "X-W: a'; echo PWNED1 #\n" +
    "X-Quote: it's";
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "GET",
    "http://example.com/x';echo${IFS}PWNED2",
    "-H",
    "Host: example.com",
    "-H",
    "X-W: a'; echo PWNED1 #",
    "-H",
    "X-Quote: it's",
  ]);
  // Had either marker executed, `echo` would have printed it on its own line.
  assert.equal(run.stdout.includes("PWNED1\n"), false);
  assert.equal(run.stdout.includes("PWNED2\n"), false);
});

test("bash: $(id) as the method is one literal -X argument and id never runs", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw = "$(id) /submit HTTP/1.1\nHost: example.com\nX-A: b";
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "$(id)",
    "http://example.com/submit",
    "-H",
    "Host: example.com",
    "-H",
    "X-A: b",
  ]);
  assert.equal(/uid=\d+\(/.test(run.stdout), false);
});

test("bash: a multi-line body with quotes and a tab arrives byte-exact via --data-raw", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "POST /submit HTTP/1.1\nHost: api.example\nContent-Type: text/plain\n\n" +
    "it's \"quoted\"\nsecond\t'line'";
  const { command, run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "POST",
    "http://api.example/submit",
    "-H",
    "Host: api.example",
    "-H",
    "Content-Type: text/plain",
    "--data-raw",
    "it's \"quoted\"\nsecond\t'line'",
  ]);
  // The tab forces ANSI-C quoting for the body value.
  assert.equal(command.includes("--data-raw $'"), true);
  assert.equal(/(^|\s)-d(\s|$)/.test(command), false);
});

test("bash: CRLF line endings in the body become LF bytes", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "POST /s HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\n\r\na\r\nb";
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "POST",
    "http://example.com/s",
    "-H",
    "Host: example.com",
    "-H",
    "Content-Type: text/plain",
    "--data-raw",
    "a\nb",
  ]);
});

test("bash: a body starting with @ is sent literally (--data-raw, never -d @file)", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "POST /up HTTP/1.1\nHost: example.com\nContent-Type: text/plain\n\n@/etc/passwd\nsecond";
  const { command, run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "POST",
    "http://example.com/up",
    "-H",
    "Host: example.com",
    "-H",
    "Content-Type: text/plain",
    "--data-raw",
    "@/etc/passwd\nsecond",
  ]);
  assert.equal(/(^|\s)-d(\s|$)/.test(command), false);
});

test("a header line starting with @ is omitted and reported in a trailing comment", (t) => {
  const raw = "GET /x HTTP/1.1\nHost: example.com\n@/tmp/evil: injected\nX-Ok: fine";
  const command = toCurlCommand(raw);
  assert.notEqual(command, null);
  assert.equal(
    (command as string).endsWith('\n# omitted 1 header line(s) starting with "@"'),
    true,
  );
  assert.equal((command as string).includes("@/tmp/evil"), false);
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const run = runInBash(command as string);
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "GET",
    "http://example.com/x",
    "-H",
    "Host: example.com",
    "-H",
    "X-Ok: fine",
  ]);
});

test("ESC, CR and tab are escaped in $'...' and arrive byte-exact", (t) => {
  const raw =
    "GET /p\x1b[201~x HTTP/1.1\r\nHost: example.com\r\nX-Ctrl: a\x1bb\rc\td";
  const command = toCurlCommand(raw);
  assert.notEqual(command, null);
  assert.equal((command as string).includes("$'http://example.com/p\\x1B[201~x'"), true);
  assert.equal((command as string).includes("$'X-Ctrl: a\\x1Bb\\rc\\td'"), true);
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const run = runInBash(command as string);
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "GET",
    "http://example.com/p\x1b[201~x",
    "-H",
    "Host: example.com",
    "-H",
    "X-Ctrl: a\x1bb\rc\td",
  ]);
});

test("generated text never carries raw control characters (only the line breaks)", () => {
  const raws = [
    "GET /x';echo${IFS}PWNED2 HTTP/1.1\nHost: example.com\nX-W: a'; echo PWNED1 #",
    "POST /submit HTTP/1.1\nHost: api.example\nContent-Type: text/plain\n\nit's \"quoted\"\nsecond\t'line'",
    "GET /p\x1b[201~x HTTP/1.1\r\nHost: example.com\r\nX-Ctrl: a\x1bb\rc\td",
    "POST /up HTTP/1.1\nHost: example.com\nContent-Type: multipart/form-data; boundary=X\n\nline1\nline2",
  ];
  for (const raw of raws) {
    const command = toCurlCommand(raw);
    assert.notEqual(command, null);
    assert.equal(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/.test(command as string), false);
  }
});

test("URL resolution: X-Forwarded-Proto, absolute target as-is, localhost without Host", () => {
  assert.equal(
    toCurlCommand("GET /a HTTP/1.1\nHost: example.com\nX-Forwarded-Proto: https"),
    [
      "curl --globoff --path-as-is -X 'GET' 'https://example.com/a' \\",
      "  -H 'Host: example.com' \\",
      "  -H 'X-Forwarded-Proto: https'",
    ].join("\n"),
  );
  assert.equal(
    toCurlCommand("GET https://other.example/abs?x=1 HTTP/1.1\nHost: ignored.example"),
    [
      "curl --globoff --path-as-is -X 'GET' 'https://other.example/abs?x=1' \\",
      "  -H 'Host: ignored.example'",
    ].join("\n"),
  );
  assert.equal(
    toCurlCommand("GET /only HTTP/1.1\nX-A: b"),
    [
      "curl --globoff --path-as-is -X 'GET' 'http://localhost/only' \\",
      "  -H 'X-A: b'",
    ].join("\n"),
  );
});

test("scheme is https only for an exact case-insensitive https, anything else is http", () => {
  // X-Forwarded-Proto is hostile content (a target's JS can set it): curl
  // would happily speak gopher/file/dict if the scheme passed through.
  assert.equal(
    toCurlCommand("GET /a HTTP/1.1\nHost: example.com\nX-Forwarded-Proto: gopher"),
    [
      "curl --globoff --path-as-is -X 'GET' 'http://example.com/a' \\",
      "  -H 'Host: example.com' \\",
      "  -H 'X-Forwarded-Proto: gopher'",
    ].join("\n"),
  );
  assert.equal(
    toCurlCommand("GET /a HTTP/1.1\nHost: example.com\nX-Forwarded-Proto: file"),
    [
      "curl --globoff --path-as-is -X 'GET' 'http://example.com/a' \\",
      "  -H 'Host: example.com' \\",
      "  -H 'X-Forwarded-Proto: file'",
    ].join("\n"),
  );
  assert.equal(
    toCurlCommand("GET /a HTTP/1.1\nHost: example.com\nX-Forwarded-Proto: HTTPS"),
    [
      "curl --globoff --path-as-is -X 'GET' 'https://example.com/a' \\",
      "  -H 'Host: example.com' \\",
      "  -H 'X-Forwarded-Proto: HTTPS'",
    ].join("\n"),
  );
});

test("an empty header value is written as `Name;`", () => {
  const raw = "GET /e HTTP/1.1\nHost: example.com\nX-Empty:\nX-Space:   ";
  assert.equal(toCurlCommand(raw), [
    "curl --globoff --path-as-is -X 'GET' 'http://example.com/e' \\",
    "  -H 'Host: example.com' \\",
    "  -H 'X-Empty;' \\",
    "  -H 'X-Space;'",
  ].join("\n"));
});

test("Content-Length is omitted when a body is present, kept when there is none", () => {
  assert.equal(
    toCurlCommand(
      "POST /s HTTP/1.1\nHost: example.com\nContent-Length: 999\nContent-Type: text/plain\n\nabc",
    ),
    [
      "curl --globoff --path-as-is -X 'POST' 'http://example.com/s' \\",
      "  -H 'Host: example.com' \\",
      "  -H 'Content-Type: text/plain' \\",
      "  --data-raw 'abc'",
    ].join("\n"),
  );
  assert.equal(
    toCurlCommand("GET /s HTTP/1.1\nHost: example.com\nContent-Length: 5"),
    [
      "curl --globoff --path-as-is -X 'GET' 'http://example.com/s' \\",
      "  -H 'Host: example.com' \\",
      "  -H 'Content-Length: 5'",
    ].join("\n"),
  );
});

test("bash: lowercase accept-encoding is omitted and replaced by one --compressed", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "GET /compressed HTTP/1.1\nHost: example.com\naccept-encoding: gzip, deflate, br\nX-Test: hello";
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "--compressed",
    "-X",
    "GET",
    "http://example.com/compressed",
    "-H",
    "Host: example.com",
    "-H",
    "X-Test: hello",
  ]);
});

test("bash: Accept-Encoding (capitalized name) is omitted and replaced by one --compressed", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "GET /compressed HTTP/1.1\nHost: example.com\nAccept-Encoding: gzip\nX-Test: hello";
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "--compressed",
    "-X",
    "GET",
    "http://example.com/compressed",
    "-H",
    "Host: example.com",
    "-H",
    "X-Test: hello",
  ]);
});

test("bash: two Accept-Encoding lines are both omitted and --compressed appears once", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "POST /compressed HTTP/1.1\nHost: example.com\naccept-encoding: gzip\n" +
    "Accept-Encoding: br\nContent-Type: text/plain\n\nabc";
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "--compressed",
    "-X",
    "POST",
    "http://example.com/compressed",
    "-H",
    "Host: example.com",
    "-H",
    "Content-Type: text/plain",
    "--data-raw",
    "abc",
  ]);
});

test("bash: Accept-Encoding: identity is kept as-is and adds no --compressed", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "GET /plain HTTP/1.1\nHost: example.com\nAccept-Encoding: identity\nX-Test: hello";
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "GET",
    "http://example.com/plain",
    "-H",
    "Host: example.com",
    "-H",
    "Accept-Encoding: identity",
    "-H",
    "X-Test: hello",
  ]);
});

test("bash: two identity Accept-Encoding lines are both kept and add no --compressed", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "GET /plain HTTP/1.1\nHost: example.com\naccept-encoding: identity\nAccept-Encoding: identity";
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "GET",
    "http://example.com/plain",
    "-H",
    "Host: example.com",
    "-H",
    "accept-encoding: identity",
    "-H",
    "Accept-Encoding: identity",
  ]);
});

test("bash: identity plus another encoding is not all identity, so --compressed replaces both lines", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "GET /compressed HTTP/1.1\nHost: example.com\nAccept-Encoding: identity\naccept-encoding: gzip";
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "--compressed",
    "-X",
    "GET",
    "http://example.com/compressed",
    "-H",
    "Host: example.com",
  ]);
});

test("bash: without Accept-Encoding the command is unchanged (no --compressed)", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw = "GET /plain HTTP/1.1\nHost: example.com\nX-Test: hello";
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "GET",
    "http://example.com/plain",
    "-H",
    "Host: example.com",
    "-H",
    "X-Test: hello",
  ]);
});

test("an explicitly empty body emits no --data-raw", () => {
  const command = toCurlCommand("POST /s HTTP/1.1\nHost: example.com\nContent-Length: 0\n\n");
  assert.notEqual(command, null);
  assert.equal((command as string).includes("--data-raw"), false);
  assert.equal((command as string).includes("-H 'Content-Length: 0'"), true);
});

test("HEAD uses --head instead of -X", (t) => {
  const raw = "HEAD /h HTTP/1.1\nHost: example.com";
  assert.equal(toCurlCommand(raw), [
    "curl --globoff --path-as-is --head 'http://example.com/h' \\",
    "  -H 'Host: example.com'",
  ].join("\n"));
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const { run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "--head",
    "http://example.com/h",
    "-H",
    "Host: example.com",
  ]);
});

test("bash: a multipart body joins its lines with CRLF", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  const raw =
    "POST /up HTTP/1.1\nHost: example.com\nContent-Type: multipart/form-data; boundary=X\n\nline1\nline2";
  const { command, run } = bashArgvFor(raw);
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "POST",
    "http://example.com/up",
    "-H",
    "Host: example.com",
    "-H",
    "Content-Type: multipart/form-data; boundary=X",
    "--data-raw",
    "line1\r\nline2",
  ]);
  assert.equal(command.includes("$'line1\\r\\nline2'"), true);
});

test("an unreadable request yields null", () => {
  assert.deepEqual(
    [
      toCurlCommand(""),
      toCurlCommand("   "),
      toCurlCommand("GET"),
      toCurlCommand("one-token-only"),
      toCurlCommand("\n\nbody"),
    ],
    [null, null, null, null, null],
  );
});

test("a bare two-token request line still converts (localhost, no headers)", () => {
  assert.equal(
    toCurlCommand("GET /mini"),
    "curl --globoff --path-as-is -X 'GET' 'http://localhost/mini'",
  );
});

test("bash (LC_ALL=C): C1 controls in header and body arrive as their 2-byte UTF-8", (t) => {
  if (!BASH) { t.skip("bash is not available on this host"); return; }
  // Without a UTF-8 locale bash translates \uHHHH to the single byte HH, so
  // C1 controls must be written as their UTF-8 bytes (\xC2\xHH) instead.
  const raw =
    "POST /c1 HTTP/1.1\nHost: example.com\nContent-Type: text/plain\n" +
    "X-C1: a\x85b\x9fc\n\n" +
    "body\x85x\x9fy";
  const { command, run } = bashArgvFor(raw, { LC_ALL: "C" });
  assert.deepEqual(run.argv, [
    "--globoff",
    "--path-as-is",
    "-X",
    "POST",
    "http://example.com/c1",
    "-H",
    "Host: example.com",
    "-H",
    "Content-Type: text/plain",
    "-H",
    "X-C1: a\x85b\x9fc",
    "--data-raw",
    "body\x85x\x9fy",
  ]);
  assert.equal(command.includes("$'X-C1: a\\xC2\\x85b\\xC2\\x9Fc'"), true);
  assert.equal(command.includes("$'body\\xC2\\x85x\\xC2\\x9Fy'"), true);
});
