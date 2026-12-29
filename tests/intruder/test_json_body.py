"""Intruder attacks on requests with bodies must actually arrive.

Regression for the JSON-body failures confirmed 2026-12-27: ``§marker§``
inside a JSON/GraphQL body used to crash every generator with ``KeyError``
(``str.format`` read the body's own braces as fields), and the captured
``Content-Length`` was forwarded verbatim, so httpx refused any payload of a
different size (``Too much/little data for declared Content-Length``).

Everything here runs against a real loopback server (``127.0.0.1``, port 0)
that records what arrived — not a mocked client: both bugs lived in the
bytes on the wire.
"""

import http.server
import threading
import urllib.parse

import pytest

from pwnproxy.services.intruder.engine import IntruderEngine
from pwnproxy.services.intruder.generator import ClusterBombGenerator, SniperGenerator
from pwnproxy.services.intruder.parser import parse_markers


def _read_chunked(rfile) -> bytes:
    """Decode a chunked transfer body from *rfile* (test-server side)."""
    chunks = []
    while True:
        size_line = rfile.readline().strip()
        try:
            size = int(size_line.split(b";")[0], 16)
        except ValueError:
            break
        if size == 0:
            rfile.readline()  # trailing CRLF after the last chunk
            break
        chunks.append(rfile.read(size))
        rfile.read(2)  # CRLF after each chunk's data
    return b"".join(chunks)


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    """Answers ``200 ok`` and records method, path, headers and decoded body."""

    protocol_version = "HTTP/1.1"

    def _record(self):
        headers = {k.lower(): v for k, v in self.headers.items()}
        if "chunked" in headers.get("transfer-encoding", "").lower():
            body = _read_chunked(self.rfile)
        else:
            length = int(headers.get("content-length", "0") or 0)
            body = self.rfile.read(length) if length else b""
        self.server.received.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": headers,
                # Every header occurrence in wire order (duplicates included).
                "header_items": list(self.headers.items()),
                "body": body,
            }
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _record

    def log_message(self, *args):
        """Keep the attack's per-request log out of the test output."""


@pytest.fixture
def echo_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
    server.received = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _build_raw(
    port: int,
    *,
    method: str = "POST",
    target: str = "/",
    headers: tuple[tuple[str, str], ...] = (),
    body: str | None = None,
    auto_cl: bool = True,
) -> str:
    """Captured-style raw request pointing at the loopback server.

    ``auto_cl`` adds the ``Content-Length`` of the *original* body (what a
    captured request carries); pass ``False`` when the caller declares it by
    hand (marker inside the header, or chunked framing).
    """
    lines = [f"{method} {target} HTTP/1.1", f"Host: 127.0.0.1:{port}", "X-Forwarded-Proto: http"]
    lines += [f"{k}: {v}" for k, v in headers]
    if body is not None and auto_cl:
        lines.append(f"Content-Length: {len(body.encode('utf-8'))}")
    if body is None:
        return "\r\n".join(lines) + "\r\n\r\n"
    return "\r\n".join(lines) + f"\r\n\r\n{body}"


async def _attack(
    engine: IntruderEngine,
    raw_request: str,
    *,
    mode: str = "sniper",
    wordlist: list[str] | None = None,
    wordlists: list[list[str]] | None = None,
):
    template, markers = parse_markers(raw_request)
    gen = (
        ClusterBombGenerator(template, markers, wordlists)
        if mode == "cluster_bomb"
        else SniperGenerator(template, markers, wordlist)
    )
    results = [r async for r in engine.execute(gen, gen.total_requests)]
    return sorted(results, key=lambda r: r.request_id)


class TestJsonBodyReachesTheServer:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("mode", ["sniper", "cluster_bomb"])
    async def test_single_marker_json_body(self, echo_server, mode):
        port = echo_server.server_address[1]
        raw = _build_raw(port, body='{"user":"§bob§","ts":"2026"}')
        engine = IntruderEngine(concurrency=1)
        try:
            if mode == "sniper":
                results = await _attack(engine, raw, wordlist=["alice"])
            else:
                results = await _attack(engine, raw, mode=mode, wordlists=[["alice"]])
        finally:
            await engine.close()

        expected_body = b'{"user":"alice","ts":"2026"}'
        assert [(r.payload, r.status_code, r.error) for r in results] == [("alice", 200, None)]
        assert [(m["method"], m["path"], m["body"]) for m in echo_server.received] == [
            ("POST", "/", expected_body)
        ]
        # The wire Content-Length is recomputed from the final body...
        assert echo_server.received[0]["headers"]["content-length"] == str(len(expected_body))
        # ...and reported back in raw_request (the operator replays it).
        assert f"Content-Length: {len(expected_body)}" in results[0].raw_request

    @pytest.mark.asyncio
    @pytest.mark.parametrize("mode", ["sniper", "cluster_bomb"])
    async def test_two_markers_json_body(self, echo_server, mode):
        port = echo_server.server_address[1]
        raw = _build_raw(port, body='{"user":"§u§","pass":"§p§"}')
        engine = IntruderEngine(concurrency=1)
        try:
            if mode == "sniper":
                # Sniper cycles the one wordlist across both markers: 2 x 2.
                results = await _attack(engine, raw, wordlist=["a1", "a2"])
                allowed = {
                    b'{"user":"a1","pass":"p"}',
                    b'{"user":"a2","pass":"p"}',
                    b'{"user":"u","pass":"a1"}',
                    b'{"user":"u","pass":"a2"}',
                }
            else:
                results = await _attack(engine, raw, mode=mode, wordlists=[["a1"], ["b1"]])
                allowed = {b'{"user":"a1","pass":"b1"}'}
        finally:
            await engine.close()

        assert [(r.status_code, r.error) for r in results] == [(200, None)] * len(allowed)
        assert sorted(m["body"] for m in echo_server.received) == sorted(allowed)
        # Every reported request is internally consistent: its declared
        # Content-Length equals the size of the body carried inside it.
        for result in results:
            body = result.raw_request.split("\r\n\r\n", 1)[1].encode("utf-8")
            assert body in allowed
            assert f"Content-Length: {len(body)}" in result.raw_request
        # And the wire lengths were recomputed from the final bodies.
        assert sorted(m["headers"]["content-length"] for m in echo_server.received) == sorted(
            str(len(body)) for body in allowed
        )

    @pytest.mark.asyncio
    async def test_graphql_nested_braces(self, echo_server):
        port = echo_server.server_address[1]
        raw = _build_raw(
            port,
            body='{"query":"{ user(id: §id§) { name email } }","vars":{"filter":{"active":true}}}',
        )
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["42"])
        finally:
            await engine.close()

        expected_body = b'{"query":"{ user(id: 42) { name email } }","vars":{"filter":{"active":true}}}'
        assert [(r.payload, r.status_code, r.error) for r in results] == [("42", 200, None)]
        assert [m["body"] for m in echo_server.received] == [expected_body]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("payload", "expected_body"),
        [
            ("x" * 30, b"name=" + b"x" * 30 + b"&lang=es"),  # longer than captured
            ("z", b"name=z&lang=es"),  # shorter than captured
            ("ñáéíúó", "name=ñáéíúó&lang=es".encode()),  # accented: bytes != letters
        ],
    )
    async def test_form_body_content_length_recomputed(self, echo_server, payload, expected_body):
        port = echo_server.server_address[1]
        raw = _build_raw(port, body="name=§v§&lang=es")
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=[payload])
        finally:
            await engine.close()

        assert [(r.payload, r.status_code, r.error) for r in results] == [(payload, 200, None)]
        assert [m["body"] for m in echo_server.received] == [expected_body]
        assert echo_server.received[0]["headers"]["content-length"] == str(len(expected_body))
        assert f"Content-Length: {len(expected_body)}" in results[0].raw_request

    @pytest.mark.asyncio
    async def test_payload_with_braces_arrives_verbatim(self, echo_server):
        port = echo_server.server_address[1]
        raw = _build_raw(port, body='{"code":"§c§"}')
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["{0}", "{}", "%s"])
        finally:
            await engine.close()

        assert [(r.payload, r.status_code, r.error) for r in results] == [
            ("{0}", 200, None),
            ("{}", 200, None),
            ("%s", 200, None),
        ]
        assert sorted(m["body"] for m in echo_server.received) == sorted(
            [b'{"code":"{0}"}', b'{"code":"{}"}', b'{"code":"%s"}']
        )

    @pytest.mark.asyncio
    async def test_get_without_body_is_untouched(self, echo_server):
        port = echo_server.server_address[1]
        raw = _build_raw(port, method="GET", target="/?user=§admin§", body=None)
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["root"])
        finally:
            await engine.close()

        assert [(r.status_code, r.error) for r in results] == [(200, None)]
        assert [(m["method"], m["path"], m["body"]) for m in echo_server.received] == [
            ("GET", "/?user=root", b"")
        ]
        # No Content-Length came in the request: nothing changes, none added
        # to the reported request.
        assert "Content-Length" not in results[0].raw_request

    @pytest.mark.asyncio
    async def test_braces_in_path_and_header_survive(self, echo_server):
        port = echo_server.server_address[1]
        raw = _build_raw(
            port,
            method="GET",
            target="/api/{tenant}/users?x=§v§",
            headers=(("X-Trace", "{abc-123}"),),
            body=None,
        )
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["7"])
        finally:
            await engine.close()

        assert [(r.status_code, r.error) for r in results] == [(200, None)]
        # httpx percent-encodes the literal braces on the wire (RFC 3986);
        # decoded, the path is the one the user wrote.
        assert urllib.parse.unquote(echo_server.received[0]["path"]) == "/api/{tenant}/users?x=7"
        assert echo_server.received[0]["headers"]["x-trace"] == "{abc-123}"
        # The reported request keeps the literal path for the Repeater replay.
        assert "/api/{tenant}/users?x=7 HTTP/1.1" in results[0].raw_request


class TestContentLengthEdgeCases:
    @pytest.mark.asyncio
    async def test_marker_in_content_length_travels_as_written(self, echo_server):
        """Fuzzing the header itself: the declared value goes as the user asked.

        A mismatched declared length must surface as *this request's* error
        (httpx/h11 enforce coherence), never be silently rewritten; a payload
        that coincides with the real body length succeeds normally.
        """
        port = echo_server.server_address[1]
        raw = _build_raw(
            port,
            body='{"a":1}',
            headers=(("Content-Length", "§len§"),),
            auto_cl=False,
        )
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["5", "7"])
        finally:
            await engine.close()

        by_payload = {r.payload: r for r in results}
        assert by_payload["5"].status_code == 0
        assert "content-length" in by_payload["5"].error.lower()
        assert (by_payload["7"].status_code, by_payload["7"].error) == (200, None)
        # Both report the length the user wrote, not a recomputation.
        assert "Content-Length: 5" in by_payload["5"].raw_request
        assert "Content-Length: 7" in by_payload["7"].raw_request
        # The coherent request reached the server intact; the mismatched one
        # dies at httpx/h11 before a body is ever complete (never silently
        # rewritten).
        assert [(m["body"], m["headers"]["content-length"]) for m in echo_server.received
                if m["body"]] == [(b'{"a":1}', "7")]

    @pytest.mark.asyncio
    async def test_chunked_request_sends_no_content_length(self, echo_server):
        port = echo_server.server_address[1]
        raw = _build_raw(
            port,
            body='{"n":§n§}',
            headers=(("Transfer-Encoding", "chunked"),),
            auto_cl=False,
        )
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["1", "22"])
        finally:
            await engine.close()

        assert [(r.payload, r.status_code, r.error) for r in results] == [
            ("1", 200, None),
            ("22", 200, None),
        ]
        assert sorted(m["body"] for m in echo_server.received) == sorted(
            [b'{"n":1}', b'{"n":22}']
        )
        for received in echo_server.received:
            assert "chunked" in received["headers"]["transfer-encoding"]
            assert "content-length" not in received["headers"]

    @pytest.mark.asyncio
    async def test_chunked_request_drops_a_coexisting_content_length(self, echo_server):
        """h11 refuses CL+TE together: the stale header is dropped, TE wins."""
        port = echo_server.server_address[1]
        raw = _build_raw(
            port,
            body='{"n":§n§}',
            headers=(("Transfer-Encoding", "chunked"), ("Content-Length", "9")),
        )
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["1"])
        finally:
            await engine.close()

        assert [(r.status_code, r.error) for r in results] == [(200, None)]
        assert [m["body"] for m in echo_server.received] == [b'{"n":1}']
        assert "content-length" not in echo_server.received[0]["headers"]


class TestContentLengthFuzzedByTemplate:
    """The fuzzed Content-Length is recognized from the TEMPLATE, not by
    matching the payload against the declared value.

    A numeric wordlist over a body id always contains a payload equal to the
    captured Content-Length; under the old equality rule that request kept
    the stale length, httpx rejected it and the id went untested unnoticed.
    Cluster bomb never worked there either: its ``payload`` is the joined
    label ("a, b"), never a single header value.
    """

    @pytest.mark.asyncio
    async def test_numeric_wordlist_over_body_id_all_arrive(self, echo_server):
        port = echo_server.server_address[1]
        # Captured Content-Length reflects the original body {"id":12} (9 bytes);
        # the payload "9" matches that number but renders a DIFFERENT size.
        raw = _build_raw(
            port,
            body='{"id":§12§}',
            headers=(("Content-Length", "9"),),
            auto_cl=False,
        )
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["9", "10", "11", "12"])
        finally:
            await engine.close()

        assert [(r.payload, r.status_code, r.error) for r in results] == [
            ("9", 200, None),
            ("10", 200, None),
            ("11", 200, None),
            ("12", 200, None),
        ]
        expected_bodies = [b'{"id":9}', b'{"id":10}', b'{"id":11}', b'{"id":12}']
        assert sorted(m["body"] for m in echo_server.received) == sorted(expected_bodies)
        assert sorted(
            m["headers"]["content-length"] for m in echo_server.received
        ) == sorted(str(len(b)) for b in expected_bodies)

    @pytest.mark.asyncio
    async def test_cluster_bomb_marker_in_header_travels_as_written(self, echo_server):
        port = echo_server.server_address[1]
        # marker 0 = the Content-Length header, marker 1 = the body.
        raw = _build_raw(
            port,
            body='{"id":§a§}',
            headers=(("Content-Length", "§len§"),),
            auto_cl=False,
        )
        engine = IntruderEngine(concurrency=1)
        try:
            # combos: (8, "9") -> declared 8 == len(b'{"id":9}') -> coherent;
            #         (5, "9") -> declared 5 < 8 bytes -> httpx refuses this
            #         one locally (too much data), nothing coherent arrives.
            results = await _attack(engine, raw, mode="cluster_bomb", wordlists=[["8", "5"], ["9"]])
        finally:
            await engine.close()

        by_label = {r.payload: r for r in results}
        ok, bad = by_label["8, 9"], by_label["5, 9"]
        assert (ok.status_code, ok.error) == (200, None)
        assert [m["body"] for m in echo_server.received if m["body"]] == [b'{"id":9}']
        assert ok.raw_request.count("Content-Length") == 1
        assert "Content-Length: 8" in ok.raw_request
        # The mismatched one is the user's own doing: reported as written,
        # never silently recomputed to the real length.
        assert bad.status_code == 0
        assert "content-length" in bad.error.lower()
        assert "Content-Length: 5" in bad.raw_request
        assert "Content-Length: 8" not in bad.raw_request


class TestContentLengthScopingAndFailures:
    @pytest.mark.asyncio
    async def test_multipart_body_content_length_lines_stay_intact(self, echo_server):
        port = echo_server.server_address[1]
        body = "\n".join(
            [
                "--bnd",
                'Content-Disposition: form-data; name="q"',
                "Content-Length: 3",
                "",
                "§v§",
                "--bnd--",
            ]
        )
        raw = _build_raw(port, body=body)
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["longer-value!!"])
        finally:
            await engine.close()

        rendered = body.replace("§v§", "longer-value!!").encode("utf-8")
        assert [(r.status_code, r.error) for r in results] == [(200, None)]
        # The body arrives with its embedded part headers untouched...
        assert [m["body"] for m in echo_server.received] == [rendered]
        # ...and the reported request rewrites only the HEADER occurrence.
        reported = results[0].raw_request
        headers_part, _, body_part = reported.partition("\r\n\r\n")
        assert f"Content-Length: {len(rendered)}" in headers_part
        assert "Content-Length: 3" in body_part

    @pytest.mark.asyncio
    async def test_failed_request_reports_the_attempted_request(self):
        import socket

        reserved = socket.socket()
        reserved.bind(("127.0.0.1", 0))
        dead_port = reserved.getsockname()[1]
        reserved.close()

        raw = _build_raw(
            dead_port,
            body='{"id":§1§}',
            headers=(("Content-Length", "9"),),
            auto_cl=False,
        )
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["1234567890"])
        finally:
            await engine.close()

        assert len(results) == 1
        assert results[0].status_code == 0
        assert results[0].error
        # The failure branch must report what was ATTEMPTED: the recomputed
        # length of the rendered body ({"id":1234567890} = 17 bytes), not the
        # captured one.
        assert "Content-Length: 17" in results[0].raw_request
        assert "Content-Length: 9" not in results[0].raw_request

    @pytest.mark.asyncio
    async def test_duplicate_content_length_headers_are_all_dropped(self, echo_server):
        port = echo_server.server_address[1]
        # Both spellings declare the CAPTURED length (9 = len('{"id":12}'));
        # the payload renders 11 bytes, so any surviving stale header breaks
        # the send and the wire must carry exactly one recomputed length.
        raw = _build_raw(
            port,
            body='{"id":§1§}',
            headers=(("Content-Length", "9"), ("content-length", "9")),
            auto_cl=False,
        )
        engine = IntruderEngine(concurrency=1)
        try:
            results = await _attack(engine, raw, wordlist=["1234"])
        finally:
            await engine.close()

        assert [(r.status_code, r.error) for r in results] == [(200, None)]
        assert [m["body"] for m in echo_server.received] == [b'{"id":1234}']
        sent_lengths = [
            (k, v)
            for k, v in echo_server.received[0]["header_items"]
            if k.lower() == "content-length"
        ]
        assert len(sent_lengths) == 1
        assert sent_lengths[0][1] == "11"
