"""Formatting a captured flow as a raw HTTP request for the Repeater editor.

The text form has to be honest about binary bodies: a body that is not valid
UTF-8 cannot be shown as text without losing bytes, so it is published
base64-encoded behind the :data:`BINARY_BODY_BASE64_HEADER` marker header
(:func:`raw_request_body_text`). Decoding that value recovers the captured
bytes exactly; sending the tab as-is sends the marker and the base64 text —
visible on the wire, never a silent lossy decode.
"""

import base64

from pwnproxy.shared.models import Flow

#: Header that marks a raw request whose body is the base64 of the captured
#: bytes (see the module docstring). Removing the header without decoding the
#: body sends the base64 text instead of the original payload.
BINARY_BODY_BASE64_HEADER = "X-Pwnproxy-Body-Base64"


def raw_request_body_text(body: bytes) -> tuple[str, bool]:
    """Return the text form of a captured body and whether it is base64.

    Args:
        body: The captured request body bytes.

    Returns:
        ``(text, False)`` when ``body`` is valid UTF-8 (the text is the body,
        byte for byte once re-encoded); ``(base64, True)`` otherwise — the
        caller publishes the :data:`BINARY_BODY_BASE64_HEADER` marker so the
        encoding is explicit instead of a lossy ``errors="replace"`` decode.
    """
    try:
        return body.decode("utf-8"), False
    except UnicodeDecodeError:
        return base64.b64encode(body).decode("ascii"), True


def format_flow_as_raw_request(flow: Flow) -> str:
    """Format a Flow into a raw HTTP request string for the Repeater editor.

    The request line keeps the absolute-form target (``GET https://host/p``)
    so the Repeater sends the same scheme the flow was captured on. An
    origin-form target would lose it and the engine would fall back to http
    (CloudFront then answers 301 to the https URL).

    A body that is not valid UTF-8 is published base64-encoded behind the
    :data:`BINARY_BODY_BASE64_HEADER` marker header (see
    :func:`raw_request_body_text`): the bytes are recoverable by decoding,
    never silently replaced.
    """
    target = flow.url or "/"

    lines: list[str] = []
    lines.append(f"{flow.method} {target} HTTP/1.1")

    has_host = False
    for key, value in flow.request_headers.items():
        lines.append(f"{key}: {value}")
        if key.lower() == "host":
            has_host = True

    if not has_host and flow.url:
        from urllib.parse import urlparse
        parsed = urlparse(flow.url)
        if parsed.hostname:
            host_str = parsed.hostname
            if parsed.port:
                host_str = f"{parsed.hostname}:{parsed.port}"
            lines.append(f"Host: {host_str}")

    body = ""
    if flow.request_body:
        body, is_base64 = raw_request_body_text(flow.request_body)
        if is_base64:
            lines.append(f"{BINARY_BODY_BASE64_HEADER}: true")

    lines.append("")
    lines.append(body)

    return "\r\n".join(lines)


__all__ = [
    "BINARY_BODY_BASE64_HEADER",
    "format_flow_as_raw_request",
    "raw_request_body_text",
]
