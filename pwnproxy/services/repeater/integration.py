from pwnproxy.shared.models import Flow


def format_flow_as_raw_request(flow: Flow) -> str:
    """Format a Flow into a raw HTTP request string for the Repeater editor.

    The request line keeps the absolute-form target (``GET https://host/p``)
    so the Repeater sends the same scheme the flow was captured on. An
    origin-form target would lose it and the engine would fall back to http
    (CloudFront then answers 301 to the https URL).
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

    lines.append("")

    if flow.request_body:
        body = flow.request_body.decode("utf-8", "replace")
        lines.append(body)
    else:
        lines.append("")

    return "\r\n".join(lines)
