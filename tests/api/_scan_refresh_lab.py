"""A counting loopback lab for the scan-refresh scope tests.

A tiny take on :mod:`tests.scanners.authorization_matrix._matrix_lab`: the scan
suite cannot import that helper (``tests/`` is not a package and the architecture
guard bans absolute ``tests.*`` imports), so this module carries the little this
suite needs — an ephemeral ``127.0.0.1`` HTTP server with per-``(method, path)``
handlers, every request recorded with its lower-cased headers.

Nothing leaves the loopback.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any


@dataclass(frozen=True)
class Reply:
    """What the lab answers with: status, text body, content type."""

    status: int = 200
    body: str = ""
    content_type: str = "application/json"


#: A route decides its reply from the request headers (lower-cased names).
Handler = Callable[[dict[str, str]], Reply]


class Lab:
    """Fake target: routes per ``(method, path)``, every request recorded."""

    def __init__(self) -> None:
        self._routes: dict[tuple[str, str], Handler] = {}
        #: ``(method, path, headers)`` of every request received.
        self.seen: list[tuple[str, str, dict[str, str]]] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_for(self))
        self._server.daemon_threads = True
        self._thread = Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        """Port the kernel assigned to this lab."""
        return int(self._server.server_address[1])

    @property
    def host(self) -> str:
        """``host:port`` of this lab: what an identity has to declare to reach it."""
        return f"127.0.0.1:{self.port}"

    def url(self, path: str) -> str:
        """Absolute URL of ``path`` on this lab."""
        return f"http://127.0.0.1:{self.port}{path}"

    def route(self, method: str, path: str, handler: Reply | Handler) -> None:
        """Register ``handler`` (a :class:`Reply` or a callable) for one route."""
        if isinstance(handler, Reply):
            reply = handler
            self._routes[(method.upper(), path)] = lambda _headers, reply=reply: reply
        else:
            self._routes[(method.upper(), path)] = handler

    def reply_for(self, method: str, path: str, headers: dict[str, str]) -> Reply:
        """Answer one request: the registered handler, or a plain 404."""
        handler = self._routes.get((method.upper(), path))
        if handler is not None:
            return handler(headers)
        return Reply(status=404, body='{"detail":"not found"}')

    def count(self, method: str, path: str) -> int:
        """How many requests hit ``(method, path)``."""
        return sum(
            1
            for seen_method, seen_path, _ in self.seen
            if (seen_method, seen_path) == (method.upper(), path)
        )

    def close(self) -> None:
        """Stop the server and free the port."""
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def _handler_for(lab: Lab) -> type[BaseHTTPRequestHandler]:
    """Build the handler class bound to ``lab``."""

    class _LabHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args: Any) -> None:  # noqa: D102 - keep the test output clean
            return

        def _respond(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            if length:
                self.rfile.read(length)
            path, _, _query = self.path.partition("?")
            headers = {name.lower(): value for name, value in self.headers.items()}
            lab.seen.append((self.command, path, headers))
            reply = lab.reply_for(self.command, path, headers)
            payload = reply.body.encode("utf-8")
            self.send_response(reply.status)
            self.send_header("content-type", reply.content_type)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _respond
        do_HEAD = _respond
        do_OPTIONS = _respond
        do_POST = _respond
        do_PUT = _respond
        do_PATCH = _respond
        do_DELETE = _respond

    return _LabHandler
