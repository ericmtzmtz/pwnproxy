"""Local XXE target servers for the scanner tests.

Each responder is a pure function of the recorded request and never touches a
real file: the "vulnerable" parser is simulated with ``xml.parsers.expat`` and
an ``ExternalEntityRefHandler`` that only records the attempted URI. That way a
test proves the scanner detects the *attempt* to open an external entity
without reading ``/etc/passwd`` or any other real server file.
"""

from __future__ import annotations

import contextlib
import html
import json
import threading
import urllib.request
import xml.parsers.expat as expat
from urllib.parse import parse_qs

from ._recording_http_server import RecordedRequest


def well_formed(data: bytes | str) -> bool:
    """Safe well-formedness check: no external entity is ever fetched."""
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.ExternalEntityRefHandler = lambda *_args: 1
    try:
        parser.Parse(data, True)
        return True
    except expat.ExpatError:
        return False


def _attempted_external_refs(data: bytes) -> list[str]:
    """Parse *data* and return the external system ids the parser tried to load.

    The handler never reads or opens anything: it just records ``system_id``
    and fails the parse so the caller can surface an error mentioning it.
    """
    attempted: list[str] = []
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_ALWAYS)

    def _external(_context, _base, system_id, _public_id):
        if system_id:
            attempted.append(system_id)
        return 0

    parser.ExternalEntityRefHandler = _external
    with contextlib.suppress(expat.ExpatError):
        parser.Parse(data, True)
    return attempted


def _document_candidates(request: RecordedRequest) -> list[bytes]:
    """Body bytes when present, else the form-decoded query parameter values."""
    if request.body:
        return [request.body]
    if "?" not in request.target:
        return []
    parsed = parse_qs(request.target.split("?", 1)[1], keep_blank_values=True)
    return [value.encode() for values in parsed.values() for value in values]


def vulnerable_external_entity_error(request: RecordedRequest):
    """Vulnerable parser: tries to load external entities and reports the failure."""
    attempted: list[str] = []
    for candidate in _document_candidates(request):
        attempted.extend(_attempted_external_refs(candidate))
    if attempted:
        return (
            400,
            {"Content-Type": "text/plain; charset=utf-8"},
            (
                "parser error: failed to load external entity "
                f'"{attempted[0]}"'
            ).encode(),
        )
    return 200, {"Content-Type": "text/plain"}, b"ok"


def _trigger_parameter_entity_callback(request: RecordedRequest) -> None:
    """Fetch the external parameter entity URI, if the request has one.

    Only ``http://127.0.0.1`` URLs are fetched, on a thread so the async server
    keeps answering while the callback server processes the request.
    """
    candidates = [c.decode("utf-8", "replace") for c in _document_candidates(request)]
    body = "\n".join(candidates)
    if "<!DOCTYPE" in body and "%" in body and "SYSTEM" in body:
        start = body.find('SYSTEM "')
        if start != -1:
            end = body.find('"', start + len('SYSTEM "'))
            uri = body[start + len('SYSTEM "') : end]
            if uri.startswith("http://127.0.0.1"):

                def _fetch(url: str = uri) -> None:
                    with contextlib.suppress(Exception):
                        urllib.request.urlopen(url, timeout=3).read()

                threading.Thread(target=_fetch, daemon=True).start()


def vulnerable_callback(request: RecordedRequest):
    """Vulnerable parser: fetches external entity URIs (simulated callback)."""
    _trigger_parameter_entity_callback(request)
    return 200, {"Content-Type": "text/plain"}, b"ok"


def vulnerable_callback_then_drop(request: RecordedRequest):
    """Fetches the external parameter entity, then drops the connection.

    The client gets no HTTP response at all: that blind case is exactly when
    the out-of-band callback is the only evidence of the parser's request.
    """
    _trigger_parameter_entity_callback(request)
    raise ConnectionError("simulated dropped connection after the entity fetch")


def vulnerable_callback_json_and_xml(request: RecordedRequest):
    """Accepts JSON (benign) and XML (vulnerable to the callback fetch)."""
    content_type = (request.header("content-type") or "").lower()
    if "json" in content_type:
        return 200, {"Content-Type": "application/json"}, b'{"ok": true}'
    if "xml" in content_type:
        return vulnerable_callback(request)
    return 200, {"Content-Type": "text/plain"}, b"ok"


def _echoed_document(request: RecordedRequest) -> str | None:
    """The request body text when it carries a DOCTYPE, else None."""
    body = request.body.decode("utf-8", "replace")
    return body if "<!DOCTYPE" in body else None


def echo_document_html_escaped(request: RecordedRequest):
    """Healthy server that shows the received body escaped inside HTML."""
    document = _echoed_document(request)
    if document is None:
        return 200, {"Content-Type": "text/plain"}, b"ok"
    escaped = html.escape(document)
    page = f"<html><body><pre>{escaped}</pre></body></html>"
    return 200, {"Content-Type": "text/html; charset=utf-8"}, page.encode()


def echo_document_in_json(request: RecordedRequest):
    """Healthy server that returns the received body inside a JSON string."""
    document = _echoed_document(request)
    if document is None:
        return 200, {"Content-Type": "application/json"}, b'{"ok": true}'
    return (
        200,
        {"Content-Type": "application/json"},
        json.dumps({"received": document}).encode(),
    )


def echo_doctype_line_only(request: RecordedRequest):
    """Healthy server whose error message shows only the DOCTYPE line."""
    document = _echoed_document(request)
    if document is None:
        return 200, {"Content-Type": "text/plain"}, b"ok"
    start = document.find("<!DOCTYPE")
    end = document.find("]>", start)
    line = document[start : end + 2] if end != -1 else document[start:].splitlines()[0]
    message = f"Rejected: unexpected declaration {line}"
    return 400, {"Content-Type": "text/plain; charset=utf-8"}, message.encode()


def vulnerable_external_entity_error_echoing_document(request: RecordedRequest):
    """Vulnerable parser that also repeats the received document in its error.

    The load-failure signature and URI appear only in the first response (the
    control document declares the entity without using it), so the finding is
    kept: a signature is proof, an echo is not.
    """
    status, headers, body = vulnerable_external_entity_error(request)
    if status < 400:
        return status, headers, body
    document = request.body.decode("utf-8", "replace")
    escaped = html.escape(document)
    return status, headers, body + f"\nin document: {escaped}".encode()


def safe_dtd_blocked(request: RecordedRequest):
    """Protected parser: rejects any DOCTYPE."""
    if b"<!doctype" in request.body.lower():
        return 400, {"Content-Type": "text/plain"}, b"DOCTYPE is not allowed"
    return 200, {"Content-Type": "text/plain"}, b"ok"


def generic_xml_error(request: RecordedRequest):
    """Always fails with a generic XML parse error (old false-positive bait)."""
    return 400, {"Content-Type": "text/plain"}, b"XML parsing error: unexpected token at line 1"


def echo_body(request: RecordedRequest):
    """Echoes the request body verbatim (a literal echo is not proof)."""
    return 200, {"Content-Type": "text/plain; charset=utf-8"}, request.body


def always_external_entity_error_on_doctype(request: RecordedRequest):
    """Reports an external-entity error for *any* document with a DOCTYPE.

    The control document (internal entity) also carries a DOCTYPE, so the
    differential check must discard the finding.
    """
    if b"<!doctype" in request.body.lower():
        return (
            400,
            {"Content-Type": "text/plain"},
            b"failed to load external entity",
        )
    return 200, {"Content-Type": "text/plain"}, b"ok"


def vulnerable_json_and_xml(request: RecordedRequest):
    """Accepts JSON and XML; the XML branch is the vulnerable parser."""
    content_type = (request.header("content-type") or "").lower()
    if "json" in content_type:
        return 200, {"Content-Type": "application/json"}, b'{"ok": true}'
    if "xml" in content_type:
        return vulnerable_external_entity_error(request)
    return 200, {"Content-Type": "text/plain"}, b"ok"


def benign_json_and_xml(request: RecordedRequest):
    """Accepts JSON and XML, answers 200 XML for both (old false-positive bait)."""
    return 200, {"Content-Type": "application/xml"}, b"<ok/>"
