"""Intruder sends multipart bodies with CRLF structure, markers included.

Same contract as the Repeater: multipart framing (delimiters, per-part headers,
blank line, CRLF before a delimiter) is CRLF; part content is untouched, so a
LF file or a multiline payload arrives exactly as written. A non-multipart
body stays what the template rendered.
"""

from __future__ import annotations

import asyncio
import re

import pytest

from pwnproxy.services.intruder.engine import IntruderEngine
from pwnproxy.services.intruder.generator import SniperGenerator
from pwnproxy.services.intruder.parser import parse_markers

BOUNDARY = "----IntruderBoundaryTEST0001"


def _boundary_of(content_type: str) -> str:
    for part in content_type.split(";")[1:]:
        name, _, value = part.partition("=")
        if name.strip().lower() == "boundary":
            return value.strip().strip('"')
    raise AssertionError(f"no boundary in {content_type!r}")


def parse_multipart_strict(content_type: str, body: bytes) -> list[tuple[dict[str, str], bytes]]:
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
        self.requests: list[tuple[dict[str, str], bytes]] = []


async def _start_server(recorder: _Recorder):
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            writer.close()
            return
        _, _, header_blob = head[:-4].partition(b"\r\n")
        headers: dict[str, str] = {}
        for line in header_blob.split(b"\r\n"):
            name, _, value = line.partition(b":")
            headers[name.decode().strip().lower()] = value.decode().strip()
        length = int(headers.get("content-length", "0"))
        body = await reader.readexactly(length) if length else b""
        recorder.requests.append((headers, body))
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


def _template(port: int, content_type: str, body: str) -> str:
    return (
        f"POST /upload HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"X-Forwarded-Proto: http\r\n"
        f"Content-Type: {content_type}\r\n\r\n"
        f"{body}"
    )


def _lf_multipart_template(port: int, filename: str = "a.txt") -> str:
    body = (
        f"--{BOUNDARY}\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\n'
        f"Content-Type: text/plain\n"
        f"\n"
        f"§base§\n"
        f"--{BOUNDARY}--\n"
    )
    return _template(port, f"multipart/form-data; boundary={BOUNDARY}", body)


async def _run(template: str, wordlist: list[str]) -> tuple[list, _Recorder]:
    parsed_template, markers = parse_markers(template)
    generator = SniperGenerator(parsed_template, markers, wordlist)
    recorder = _Recorder()
    server, _ = await _start_server(recorder)
    engine = IntruderEngine(concurrency=1)
    try:
        results = [r async for r in engine.execute(generator, len(markers) * len(wordlist))]
    finally:
        await engine.close()
        server.close()
        await server.wait_closed()
    return results, recorder


class TestIntruderMultipart:
    @pytest.mark.asyncio
    async def test_markers_inside_part_content_and_filename_work_with_crlf_framing(self):
        recorder = _Recorder()
        server, port = await _start_server(recorder)
        body = (
            f"--{BOUNDARY}\n"
            f'Content-Disposition: form-data; name="file"; filename="§f.txt§"\n'
            f"Content-Type: text/plain\n"
            f"\n"
            f"§base§\n"
            f"--{BOUNDARY}--\n"
        )
        template = _template(port, f"multipart/form-data; boundary={BOUNDARY}", body)
        parsed_template, markers = parse_markers(template)
        generator = SniperGenerator(parsed_template, markers, ["p"])
        engine = IntruderEngine(concurrency=1)
        try:
            results = [r async for r in engine.execute(generator, 2)]
        finally:
            await engine.close()
            server.close()
            await server.wait_closed()

        parsed_bodies = []
        for headers, sent in recorder.requests:
            parts = parse_multipart_strict(headers["content-type"], sent)
            assert len(parts) == 1
            parsed_bodies.append(parts[0])
        assert parsed_bodies == [
            (
                {
                    "content-disposition": 'form-data; name="file"; filename="p"',
                    "content-type": "text/plain",
                },
                b"base",
            ),
            (
                {
                    "content-disposition": 'form-data; name="file"; filename="f.txt"',
                    "content-type": "text/plain",
                },
                b"p",
            ),
        ]
        assert all(r.status_code == 200 and r.error is None for r in results)
        # The request reported as sent is the normalized one, not the LF template.
        assert f"--{BOUNDARY}\r\n" in results[0].raw_request

    @pytest.mark.asyncio
    async def test_multiline_payload_arrives_verbatim_in_part_content(self):
        recorder = _Recorder()
        server, port = await _start_server(recorder)
        template = _lf_multipart_template(port, filename="m.txt")
        parsed_template, markers = parse_markers(template)
        generator = SniperGenerator(parsed_template, markers, ["first\nsecond"])
        engine = IntruderEngine(concurrency=1)
        try:
            results = [r async for r in engine.execute(generator, 1)]
        finally:
            await engine.close()
            server.close()
            await server.wait_closed()

        assert [(r.status_code, r.error) for r in results] == [(200, None)]
        headers, sent = recorder.requests[0]
        parts = parse_multipart_strict(headers["content-type"], sent)
        assert parts == [
            (
                {
                    "content-disposition": 'form-data; name="file"; filename="m.txt"',
                    "content-type": "text/plain",
                },
                b"first\nsecond",
            )
        ]

    @pytest.mark.asyncio
    async def test_non_multipart_template_body_is_unchanged(self):
        recorder = _Recorder()
        server, port = await _start_server(recorder)
        template = _template(port, "application/x-www-form-urlencoded", "a=§v§\nb=1")
        parsed_template, markers = parse_markers(template)
        generator = SniperGenerator(parsed_template, markers, ["1"])
        engine = IntruderEngine(concurrency=1)
        try:
            results = [r async for r in engine.execute(generator, 1)]
        finally:
            await engine.close()
            server.close()
            await server.wait_closed()

        assert [(r.status_code, r.error) for r in results] == [(200, None)]
        headers, sent = recorder.requests[0]
        assert headers["content-type"] == "application/x-www-form-urlencoded"
        assert sent == b"a=1\nb=1"
        assert results[0].raw_request.endswith("\r\n\r\na=1\nb=1")


@pytest.mark.asyncio
async def test_one_request_is_normalized_once_per_payload(monkeypatch):
    """Engine normalizes the rendered request; the parser does not repeat it."""
    import pwnproxy.shared.multipart as multipart

    original = multipart._normalize_body
    calls = {"count": 0}

    def counting(boundary: str, body: str) -> str:
        calls["count"] += 1
        return original(boundary, body)

    monkeypatch.setattr(multipart, "_normalize_body", counting)
    recorder = _Recorder()
    server, port = await _start_server(recorder)
    template = _lf_multipart_template(port)
    parsed_template, markers = parse_markers(template)
    generator = SniperGenerator(parsed_template, markers, ["one", "two"])
    engine = IntruderEngine(concurrency=1)
    try:
        results = [r async for r in engine.execute(generator, 2)]
    finally:
        await engine.close()
        server.close()
        await server.wait_closed()

    assert [(r.status_code, r.error) for r in results] == [(200, None), (200, None)]
    assert calls["count"] == 2


@pytest.mark.asyncio
async def test_large_multipart_template_is_parsed_without_walking_content_lines():
    """Normalize + parse of a 1 MB multipart body must not split content lines.

    Generous threshold (measured ~4 ms on the dev machine): it catches a
    regression to a per-line walk over the body, not benchmark noise.
    """
    import time

    from pwnproxy.services.intruder.engine import _parse_raw_from_template
    from pwnproxy.shared.multipart import normalize_multipart_request

    content = "".join(f"line-{i:06d}-{'x' * 60}\n" for i in range(12500))
    body = (
        f"--{BOUNDARY}\n"
        f'Content-Disposition: form-data; name="file"; filename="a.txt"\n'
        f"Content-Type: text/plain\n"
        f"\n"
        f"{content}"
        f"--{BOUNDARY}--\n"
    )
    raw = (
        "POST /upload HTTP/1.1\r\n"
        "Host: 127.0.0.1:1\r\n"
        f"Content-Type: multipart/form-data; boundary={BOUNDARY}\r\n\r\n{body}"
    )
    started = time.perf_counter()
    normalized = normalize_multipart_request(raw)
    parsed = _parse_raw_from_template(normalized)
    elapsed = time.perf_counter() - started
    assert parsed["body"] is not None
    assert parsed["body"].startswith(f"--{BOUNDARY}\r\n".encode())
    # Content lines keep LF; the newline right before the closing delimiter is
    # structure and becomes CRLF.
    assert b"\r\n\r\nline-000000-" in parsed["body"]
    assert b"\r\nline-000001-" not in parsed["body"]
    assert parsed["body"].endswith(f"line-012499-{'x' * 60}\r\n--{BOUNDARY}--\r\n".encode())
    assert elapsed < 0.5, f"normalize+parse took {elapsed:.3f}s"
