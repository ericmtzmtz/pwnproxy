"""Multipart bodies sent through the Repeater use CRLF structure line breaks.

RFC 2046 multipart framing is CRLF-delimited: delimiters, per-part headers,
the blank line after them and the CRLF before each delimiter must be CRLF.
Editors and textareas often hand us LF, and servers reject that body. Part
content is never rewritten — a LF file stays LF, a CRLF file stays CRLF — and
any non-multipart body must stay byte-for-byte what the parser produced before.
"""

from __future__ import annotations

import asyncio
import random
import re
import time
from urllib.parse import unquote

import pytest

from pwnproxy.services.repeater.engine import RepeaterEngine
from pwnproxy.services.repeater.parser import parse_raw_request
from pwnproxy.shared.multipart import normalize_multipart_body

BOUNDARY = "----WebKitFormBoundaryTEST0001"


def _boundary_of(content_type: str) -> str:
    for part in content_type.split(";")[1:]:
        name, _, value = part.partition("=")
        if name.strip().lower() == "boundary":
            return value.strip().strip('"')
    raise AssertionError(f"no boundary in {content_type!r}")


def parse_multipart_strict(content_type: str, body: bytes) -> list[tuple[dict[str, str], bytes]]:
    """Parse multipart rejecting LF-only structure, like a strict server does."""
    boundary = _boundary_of(content_type).encode()
    pattern = re.compile(
        rb"(?:\A|\r\n)--" + re.escape(boundary) + rb"(?P<close>--)?(?=\r\n|\Z)"
    )
    matches = list(pattern.finditer(body))
    assert matches, f"no valid delimiter in {body!r}"
    assert matches[0].start() == 0, f"multipart must start with the opening delimiter: {body!r}"
    parts: list[tuple[dict[str, str], bytes]] = []
    for index, match in enumerate(matches):
        if match.group("close"):
            assert index == len(matches) - 1
            tail = body[match.end() :]
            assert tail in (b"", b"\r\n"), f"unexpected bytes after closing delimiter: {tail!r}"
            break
        assert body[match.end() : match.end() + 2] == b"\r\n", (
            f"delimiter line must end with CRLF: {match.group(0)!r}"
        )
        start = match.end() + 2
        next_start = matches[index + 1].start() if index + 1 < len(matches) else len(body)
        segment = body[start:next_start]
        block, sep, content = segment.partition(b"\r\n\r\n")
        assert sep == b"\r\n\r\n", f"part header block must end with CRLF CRLF: {block!r}"
        headers: dict[str, str] = {}
        for line in block.split(b"\r\n"):
            assert b"\r" not in line and b"\n" not in line
            name, colon, value = line.partition(b":")
            assert colon == b":", f"bad part header line: {line!r}"
            headers[name.decode().strip().lower()] = value.decode().strip()
        parts.append((headers, content))
    return parts


class _Recorder:
    def __init__(self) -> None:
        self.requests: list[tuple[str, dict[str, str], bytes]] = []


async def _start_server(recorder: _Recorder):
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            writer.close()
            return
        request_line, _, header_blob = head[:-4].partition(b"\r\n")
        headers: dict[str, str] = {}
        for line in header_blob.split(b"\r\n"):
            name, _, value = line.partition(b":")
            headers[name.decode().strip().lower()] = value.decode().strip()
        length = int(headers.get("content-length", "0"))
        body = await reader.readexactly(length) if length else b""
        recorder.requests.append((request_line.decode(), headers, body))
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


def _raw(port: int, content_type: str, body: str) -> str:
    return (
        f"POST /upload HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"X-Forwarded-Proto: http\r\n"
        f"Content-Type: {content_type}\r\n\r\n"
        f"{body}"
    )


def _lf_file_body() -> str:
    return (
        f"--{BOUNDARY}\n"
        f'Content-Disposition: form-data; name="file"; filename="a.txt"\n'
        f"Content-Type: text/plain\n"
        f"\n"
        f"line1\nline2\n"
        f"--{BOUNDARY}--\n"
    )


class TestRepeaterMultipart:
    @pytest.mark.asyncio
    async def test_lf_multipart_upload_arrives_crlf_framed_with_lf_content_kept(self):
        recorder = _Recorder()
        server, port = await _start_server(recorder)
        engine = RepeaterEngine()
        try:
            raw = _raw(port, f"multipart/form-data; boundary={BOUNDARY}", _lf_file_body())
            parsed = parse_raw_request(raw)
            await engine.send(parsed)
        finally:
            await engine.close()
            server.close()
            await server.wait_closed()

        assert len(recorder.requests) == 1
        _, headers, body = recorder.requests[0]
        parts = parse_multipart_strict(headers["content-type"], body)
        assert parts == [
            (
                {
                    "content-disposition": 'form-data; name="file"; filename="a.txt"',
                    "content-type": "text/plain",
                },
                b"line1\nline2",
            )
        ]
        assert parsed["body"] == (
            f"--{BOUNDARY}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="a.txt"\r\n'
            f"Content-Type: text/plain\r\n"
            f"\r\n"
            f"line1\nline2\r\n"
            f"--{BOUNDARY}--\r\n"
        )

    @pytest.mark.asyncio
    async def test_crlf_file_content_stays_crlf(self):
        recorder = _Recorder()
        server, port = await _start_server(recorder)
        engine = RepeaterEngine()
        try:
            body = (
                f"--{BOUNDARY}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="b.txt"\r\n'
                f"Content-Type: text/plain\r\n"
                f"\r\n"
                f"a\r\nb\r\n"
                f"--{BOUNDARY}--\r\n"
            )
            raw = _raw(port, f"multipart/form-data; boundary={BOUNDARY}", body)
            await engine.send(parse_raw_request(raw))
        finally:
            await engine.close()
            server.close()
            await server.wait_closed()

        _, headers, sent = recorder.requests[0]
        parts = parse_multipart_strict(headers["content-type"], sent)
        assert parts == [
            (
                {
                    "content-disposition": 'form-data; name="file"; filename="b.txt"',
                    "content-type": "text/plain",
                },
                b"a\r\nb",
            )
        ]
        assert sent.decode() == body

    @pytest.mark.asyncio
    async def test_content_with_a_boundary_like_line_is_not_split(self):
        recorder = _Recorder()
        server, port = await _start_server(recorder)
        engine = RepeaterEngine()
        try:
            body = (
                f"--{BOUNDARY}\n"
                f'Content-Disposition: form-data; name="note"\n'
                f"\n"
                f"--{BOUNDARY}-not-the-end\n"
                f"still content\n"
                f"--{BOUNDARY}--\n"
            )
            raw = _raw(port, f"multipart/form-data; boundary={BOUNDARY}", body)
            await engine.send(parse_raw_request(raw))
        finally:
            await engine.close()
            server.close()
            await server.wait_closed()

        _, headers, sent = recorder.requests[0]
        parts = parse_multipart_strict(headers["content-type"], sent)
        assert parts == [
            (
                {"content-disposition": 'form-data; name="note"'},
                b"--" + BOUNDARY.encode() + b"-not-the-end\nstill content",
            )
        ]

    @pytest.mark.asyncio
    async def test_multiple_parts_with_multiline_file(self):
        recorder = _Recorder()
        server, port = await _start_server(recorder)
        engine = RepeaterEngine()
        try:
            body = (
                f"--{BOUNDARY}\n"
                f'Content-Disposition: form-data; name="field"\n'
                f"\n"
                f"value\n"
                f"--{BOUNDARY}\n"
                f'Content-Disposition: form-data; name="file"; filename="a.txt"\n'
                f"Content-Type: text/plain\n"
                f"\n"
                f"one\ntwo\nthree\n"
                f"--{BOUNDARY}--\n"
            )
            raw = _raw(port, f"multipart/form-data; boundary={BOUNDARY}", body)
            await engine.send(parse_raw_request(raw))
        finally:
            await engine.close()
            server.close()
            await server.wait_closed()

        _, headers, sent = recorder.requests[0]
        parts = parse_multipart_strict(headers["content-type"], sent)
        assert parts == [
            ({"content-disposition": 'form-data; name="field"'}, b"value"),
            (
                {
                    "content-disposition": 'form-data; name="file"; filename="a.txt"',
                    "content-type": "text/plain",
                },
                b"one\ntwo\nthree",
            ),
        ]

    @pytest.mark.asyncio
    async def test_quoted_boundary_is_accepted_and_existing_crlf_not_duplicated(self):
        recorder = _Recorder()
        server, port = await _start_server(recorder)
        engine = RepeaterEngine()
        try:
            body = (
                f"--{BOUNDARY}\r\n"
                f'Content-Disposition: form-data; name="field"\r\n'
                f"\r\n"
                f"value\r\n"
                f"--{BOUNDARY}--\r\n"
            )
            raw = _raw(port, f'multipart/form-data; boundary="{BOUNDARY}"', body)
            await engine.send(parse_raw_request(raw))
        finally:
            await engine.close()
            server.close()
            await server.wait_closed()

        _, headers, sent = recorder.requests[0]
        assert sent.decode() == body
        assert b"\r\r" not in sent
        parts = parse_multipart_strict(headers["content-type"], sent)
        assert parts == [({"content-disposition": 'form-data; name="field"'}, b"value")]

    @pytest.mark.asyncio
    async def test_non_multipart_body_is_byte_for_byte_what_it_was_before(self):
        recorder = _Recorder()
        server, port = await _start_server(recorder)
        engine = RepeaterEngine()
        try:
            raw = _raw(port, "application/x-www-form-urlencoded", "a=1\nb=2")
            parsed = parse_raw_request(raw)
            await engine.send(parsed)
        finally:
            await engine.close()
            server.close()
            await server.wait_closed()

        _, headers, sent = recorder.requests[0]
        assert parsed["body"] == "a=1\nb=2"
        assert sent == b"a=1\nb=2"
        assert headers["content-type"] == "application/x-www-form-urlencoded"

    def test_boundary_absent_or_not_in_body_leaves_the_body_untouched(self):
        no_boundary = _raw(0, "multipart/form-data", "--x\nContent-Disposition: form-data\n\na\n")
        missing = _raw(
            0, f"multipart/form-data; boundary={BOUNDARY}", "--other\nContent-Disposition: x\n\na\n"
        )
        assert parse_raw_request(no_boundary)["body"] == (
            "--x\nContent-Disposition: form-data\n\na"
        )
        assert parse_raw_request(missing)["body"] == "--other\nContent-Disposition: x\n\na"


@pytest.mark.asyncio
async def test_engine_send_normalizes_multipart_parsed_dict_directly():
    """The replay-flow path hands ``send`` a parsed dict (headers + body)."""
    recorder = _Recorder()
    server, port = await _start_server(recorder)
    engine = RepeaterEngine()
    try:
        parsed = {
            "method": "POST",
            "url": f"http://127.0.0.1:{port}/upload",
            "path": "/upload",
            "headers": {
                "Host": f"127.0.0.1:{port}",
                "Content-Type": f"multipart/form-data; boundary={BOUNDARY}",
            },
            "body": _lf_file_body(),
        }
        await engine.send(parsed)
    finally:
        await engine.close()
        server.close()
        await server.wait_closed()

    _, headers, sent = recorder.requests[0]
    parts = parse_multipart_strict(headers["content-type"], sent)
    assert parts[0][1] == b"line1\nline2"
    assert unquote(parts[0][0]["content-disposition"]).endswith('filename="a.txt"')


@pytest.mark.asyncio
async def test_parse_then_send_normalizes_the_request_once(monkeypatch):
    """The parser normalizes and marks the parsed dict; the engine skips it."""
    import pwnproxy.shared.multipart as multipart

    original = multipart._normalize_body
    calls = {"count": 0}

    def counting(boundary: str, body: str) -> str:
        calls["count"] += 1
        return original(boundary, body)

    monkeypatch.setattr(multipart, "_normalize_body", counting)
    recorder = _Recorder()
    server, port = await _start_server(recorder)
    engine = RepeaterEngine()
    try:
        raw = _raw(port, f"multipart/form-data; boundary={BOUNDARY}", _lf_file_body())
        parsed = parse_raw_request(raw)
        await engine.send(parsed)
    finally:
        await engine.close()
        server.close()
        await server.wait_closed()

    assert calls["count"] == 1
    _, headers, sent = recorder.requests[0]
    assert parse_multipart_strict(headers["content-type"], sent)[0][1] == b"line1\nline2"


def _reference_normalize(boundary: str, body: str) -> str:
    """The simple line-splitting rule the fast implementation must match byte for byte.

    Kept deliberately naive (split every line, mark lines, rebuild) so it is
    obviously the same rule; the fast implementation never splits content lines.
    """

    def is_delimiter(line: str) -> bool:
        if not line.startswith(f"--{boundary}"):
            return False
        rest = line[2 + len(boundary) :]
        if rest.startswith("--"):
            rest = rest[2:]
        return rest.strip(" \t") == ""

    if "\n" in boundary or "\r" in boundary or boundary not in body:
        return body
    lines: list[tuple[str, str]] = []
    start = 0
    index = 0
    while index < len(body):
        if body[index] == "\r" and index + 1 < len(body) and body[index + 1] == "\n":
            lines.append((body[start:index], "\r\n"))
            index += 2
            start = index
        elif body[index] == "\n":
            lines.append((body[start:index], "\n"))
            index += 1
            start = index
        else:
            index += 1
    if start < len(body):
        lines.append((body[start:], ""))
    if not lines:
        return body
    marked = [False] * len(lines)
    first = next((i for i, (content, _) in enumerate(lines) if is_delimiter(content)), None)
    if first is None:
        return body
    if first > 0:
        marked[first - 1] = True
    in_headers = False
    for idx, (content, _ending) in enumerate(lines):
        if is_delimiter(content):
            marked[idx] = True
            if idx > 0:
                marked[idx - 1] = True
            if content.rstrip().endswith("--"):
                break
            in_headers = True
            continue
        if in_headers:
            marked[idx] = True
            if content == "":
                in_headers = False
    out: list[str] = []
    for idx, (content, ending) in enumerate(lines):
        if marked[idx] and ending:
            ending = "\r\n"
        out.append(content + ending)
    return "".join(out)


def _generated_multipart_bodies(seed: int = 20261227, count: int = 500) -> list[tuple[str, str]]:
    """Random multipart bodies covering every structure shape the rule cares about."""
    rng = random.Random(seed)
    boundary = "----GenBoundary"
    endings = ["\n", "\n", "\r\n", "\r\n", "", "\r"]
    pieces_pool = [
        f"--{boundary}",
        f"--{boundary}--",
        f"--{boundary}  ",
        f"--{boundary}-- ",
        f"--{boundary}-not-the-end",
        f"--{boundary}extra",
        "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"",
        "Content-Type: text/plain",
        "",
        "line one",
        "x = --" + boundary + " mid-line",
    ]
    cases: list[tuple[str, str]] = []
    for _ in range(count):
        body = ""
        if rng.random() < 0.2:
            body += rng.choice(["preamble", "--preamble"]) + rng.choice(endings)
        for _ in range(rng.randint(1, 14)):
            body += rng.choice(pieces_pool) + rng.choice(endings)
        if rng.random() < 0.5:
            body += f"--{boundary}--" + rng.choice(["\n", "\r\n", ""])
        cases.append((boundary, body))
    return cases


class TestNormalizeEquivalence:
    def test_fast_normalization_matches_the_line_splitting_reference_on_generated_cases(self):
        cases = _generated_multipart_bodies()
        for boundary, body in cases:
            headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
            assert normalize_multipart_body(headers, body) == _reference_normalize(boundary, body), (
                f"case differs for body {body!r}"
            )

    def test_quoted_boundary_and_non_multipart_match_the_reference_too(self):
        boundary = BOUNDARY
        body = _lf_file_body()
        assert normalize_multipart_body(
            {"content-type": f'Multipart/Form-Data; boundary="{boundary}"'}, body
        ) == _reference_normalize(boundary, body)
        assert normalize_multipart_body(
            {"content-type": "application/json"}, body
        ) == body


def test_large_multipart_body_normalization_skips_content_lines():
    """A 1 MB multipart body is normalized by searching delimiters, not lines.

    Threshold is deliberately generous (measured ~4 ms for normalize + parse on
    the dev machine): this guards against reintroducing a per-line walk over
    the body, not micro-benchmark stability.
    """
    content = "".join(f"line-{i:06d}-{'x' * 60}\n" for i in range(12500))
    body = (
        f"--{BOUNDARY}\n"
        f'Content-Disposition: form-data; name="file"; filename="a.txt"\n'
        f"Content-Type: text/plain\n"
        f"\n"
        f"{content}"
        f"--{BOUNDARY}--\n"
    )
    assert len(body) > 900_000
    raw = (
        "POST /upload HTTP/1.1\r\n"
        "Host: 127.0.0.1:1\r\n"
        f"Content-Type: multipart/form-data; boundary={BOUNDARY}\r\n\r\n{body}"
    )
    started = time.perf_counter()
    parsed = parse_raw_request(raw)
    elapsed = time.perf_counter() - started
    # The CRLF right before the closing delimiter is structure; content lines
    # before it keep their LF.
    assert parsed["body"].startswith(f"--{BOUNDARY}\r\nContent-Disposition:")
    assert "\r\n\r\nline-000000-" in parsed["body"]
    assert "line-000001-" in parsed["body"] and "\r\nline-000001-" not in parsed["body"]
    assert parsed["body"].endswith(f"line-012499-{'x' * 60}\r\n--{BOUNDARY}--\r\n")
    assert elapsed < 0.5, f"multipart parse+normalize took {elapsed:.3f}s"
