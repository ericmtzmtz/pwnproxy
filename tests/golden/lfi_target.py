"""Deterministic in-process LFI target fixture.

Endpoints
---------
- ``/lfi/file`` — injectable: a traversal value (``../`` or ``..\\``) returns
  an ``/etc/passwd`` excerpt; anything else returns a static page. The clean
  baseline has no passwd content, so the leak is attributable → finding.
- ``/lfi/docs`` — negative control: a documentation page that *already*
  prints a passwd-format example and mentions ``/bin/bash`` / ``/bin/sh``
  whatever the payload is (the live false positive: signature == page text).
- ``/lfi/pdf``  — negative control: answers a PDF document whatever the
  payload is (binary must never be compared as text).
- ``/lfi/php``  — injectable via PHP wrappers: a ``php://filter`` value
  returns base64-encoded PHP source; anything else returns a static page.

Run standalone::

    poetry run python tests/golden/lfi_target.py --port 18101
"""

from __future__ import annotations

import argparse
import base64
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

NORMAL_PAGE = "<html><body><h1>Welcome</h1><p>Nothing dynamic here.</p></body></html>"
PASSWD_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\n"
)
# Documentation page: full passwd-format example + shell prose. Under the old
# signatures this counted >=2 unix matches on every payload → high/confirmed.
DOCS_BODY = (
    "<html><body><h1>/etc/passwd explained</h1>"
    "<p>The account database lives in /etc/passwd. Example lines:</p>"
    "<pre>\n"
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "</pre>"
    "<p>Scripts should prefer /bin/bash over /bin/sh.</p>"
    "</body></html>"
)
PHP_SOURCE = '<?php\n$config = ["db" => "localhost"];\necho "ok";\n?>'
PHP_B64 = base64.b64encode(PHP_SOURCE.encode()).decode()
# Minimal PDF: ASCII only (same idea as the command-injection fixture).
PDF_BODY = (
    b"%PDF-1.4\n"
    b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    b"stream\nendstream\ntrailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n"
)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.hits += 1  # type: ignore[attr-defined]
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        value = (params.get("page") or [""])[0]

        if parsed.path == "/lfi/pdf":
            data, content_type = PDF_BODY, "application/pdf"
        elif parsed.path == "/lfi/docs":
            data, content_type = DOCS_BODY.encode("utf-8"), "text/html"
        elif parsed.path == "/lfi/php" and value.startswith("php://"):
            data, content_type = PHP_B64.encode("utf-8"), "text/html"
        elif parsed.path == "/lfi/file" and ("../" in value or "..\\" in value):
            data, content_type = PASSWD_BODY.encode("utf-8"), "text/plain"
        else:
            data, content_type = NORMAL_PAGE.encode("utf-8"), "text/html"

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):  # silence
        pass


class LfiTargetServer:
    """Threaded LFI fixture bound to 127.0.0.1 on an ephemeral port."""

    def __init__(self):
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.hits = 0
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._httpd.server_address[1]}"

    @property
    def request_count(self) -> int:
        """Number of HTTP requests the fixture has answered so far."""
        return self._httpd.hits

    @property
    def pdf_body(self) -> bytes:
        """The PDF document served by ``/lfi/pdf``."""
        return PDF_BODY

    def start(self):
        self._thread.start()

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()


def main():
    parser = argparse.ArgumentParser(description="Local LFI golden target")
    parser.add_argument("--port", type=int, default=18101)
    args = parser.parse_args()
    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), _Handler)
    httpd.hits = 0
    print(f"LFI fixture on http://127.0.0.1:{args.port}/lfi/file?page=<payload>", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()


if __name__ == "__main__":
    main()
