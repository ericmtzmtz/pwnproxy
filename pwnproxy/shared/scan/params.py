import json
import logging
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse

from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.content_types import mime_type

logger = logging.getLogger(__name__)

SKIP_CONTENT_TYPES = {
    "application/octet-stream",
    "image/png", "image/jpeg", "image/gif", "image/webp",
    "image/svg+xml", "image/*",
}

INJECTABLE_HEADERS = {"referer", "x-forwarded-for", "user-agent"}

# Parameter names that look like they accept a URL/path — SSRF scanner targets
# only these to avoid noise on generic params (name, id, default, ...).
URL_LIKE_PARAM_KEYWORDS = {
    "url", "uri", "path", "dest", "destination", "redirect", "redirect_uri",
    "redirect_url", "next", "next_url", "callback", "callback_url", "webhook",
    "return", "return_url", "continue", "file", "load", "target", "page",
    "host", "image", "img", "src", "domain", "endpoint", "api", "link",
}


def is_url_like_param(name: str) -> bool:
    """True if a parameter name looks like it carries a URL/path value."""
    lowered = (name or "").lower()
    return any(kw in lowered for kw in URL_LIKE_PARAM_KEYWORDS)



@dataclass
class InjectionPoint:
    name: str
    value: str
    location: str
    flow_id: str
    method: str
    url: str
    host: str
    path: str
    original_headers: dict[str, str]
    original_body: str | None
    #: Exact keys and indices for JSON body points (e.g. ``("items", 0, "sku")``
    #: or ``("user.name",)``). ``name`` is only the display label; points built
    #: by external plugins without it fall back to splitting ``name`` on dots.
    json_path: tuple[str | int, ...] | None = None

    @property
    def key(self) -> tuple:
        return (self.method, self.host + self.path, self.name, self.location)


def extract(flow: Flow) -> list[InjectionPoint]:
    points: list[InjectionPoint] = []
    parsed = urlparse(flow.url)
    host = parsed.netloc
    path = parsed.path
    body_text = _get_body_text(flow)

    points.extend(_extract_query(flow, host, path, body_text))
    points.extend(_extract_body(flow, host, path, body_text))
    points.extend(_extract_cookies(flow, host, path, body_text))
    points.extend(_extract_headers(flow, host, path, body_text))
    return points


def _get_body_text(flow: Flow) -> str | None:
    if flow.request_body is None:
        return None
    ct = mime_type(_header(flow.request_headers, "content-type"))
    for skip in SKIP_CONTENT_TYPES:
        if ct.startswith(skip.rstrip("*")):
            return None
    return flow.request_body.decode("utf-8", "replace")


def _header(headers: dict[str, str], name: str) -> str:
    """Case-insensitive header lookup (HTTP header names are case-insensitive)."""
    for key, val in headers.items():
        if key.lower() == name.lower():
            return val or ""
    return ""


def _delete_header(headers: dict[str, str], name: str) -> None:
    """Delete every header matching *name* case-insensitively."""
    for key in [key for key in headers if key.lower() == name.lower()]:
        del headers[key]


def _set_header(headers: dict[str, str], name: str, value: str) -> None:
    """Replace *name* case-insensitively, keeping the existing spelling.

    The captured header spelling is preserved when the header exists; any
    duplicate case variants are removed so only one header goes out. When the
    header is absent it is added as *name*.
    """
    wanted = name.lower()
    matches = [key for key in headers if key.lower() == wanted]
    if not matches:
        headers[name] = value
        return
    keep = matches[0]
    headers[keep] = value
    for duplicate in matches[1:]:
        del headers[duplicate]


def _is_form_content_type(content_type: str) -> bool:
    """True when the Content-Type value (case-insensitive) is urlencoded form."""
    return mime_type(content_type) == "application/x-www-form-urlencoded"


def _is_json_content_type(content_type: str) -> bool:
    """True for ``application/json`` and ``application/*+json`` (any casing)."""
    mime = mime_type(content_type)
    return mime == "application/json" or (
        mime.startswith("application/") and mime.endswith("+json")
    )


def _extract_query(
    flow: Flow, host: str, path: str, body_text: str | None
) -> list[InjectionPoint]:
    points = []
    parsed = urlparse(flow.url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    for name, values in params.items():
        for val in values:
            points.append(InjectionPoint(
                name=name, value=val, location="query",
                flow_id=flow.id, method=flow.method, url=flow.url,
                host=host, path=path,
                original_headers=flow.request_headers,
                original_body=body_text,
            ))
    return points


def _extract_body(
    flow: Flow, host: str, path: str, body_text: str | None
) -> list[InjectionPoint]:
    points = []
    if body_text is None:
        return points
    ct = _header(flow.request_headers, "content-type")

    if _is_form_content_type(ct):
        params = parse_qs(body_text, keep_blank_values=True)
        for name, values in params.items():
            for val in values:
                points.append(InjectionPoint(
                    name=name, value=val, location="body",
                    flow_id=flow.id, method=flow.method, url=flow.url,
                    host=host, path=path,
                    original_headers=flow.request_headers,
                    original_body=body_text,
                ))
    elif _is_json_content_type(ct):
        try:
            data = json.loads(body_text)
            _extract_json_keys("", data, points, flow, host, path, body_text)
        except json.JSONDecodeError:
            pass
    elif "xml" in ct.lower() or _looks_like_xml(body_text):
        # XML body: single placeholder point; XXE replayer mutates the
        # whole document body rather than individual parameters.
        points.append(InjectionPoint(
            name="xml_body", value=body_text, location="body",
            flow_id=flow.id, method=flow.method, url=flow.url,
            host=host, path=path,
            original_headers=flow.request_headers,
            original_body=body_text,
        ))
    return points


def _looks_like_xml(body_text: str) -> bool:
    stripped = body_text.strip()
    return stripped.startswith("<") and stripped.endswith(">")


def _extract_json_keys(
    prefix: str, data, points: list[InjectionPoint],
    flow: Flow, host: str, path: str, body_text: str | None,
    json_path: tuple[str | int, ...] = (),
) -> None:
    if isinstance(data, dict):
        for k, v in data.items():
            key = f"{prefix}.{k}" if prefix else k
            child_path = (*json_path, k)
            if isinstance(v, (dict, list)):
                _extract_json_keys(key, v, points, flow, host, path, body_text, child_path)
            else:
                points.append(InjectionPoint(
                    name=key, value=str(v), location="body",
                    flow_id=flow.id, method=flow.method, url=flow.url,
                    host=host, path=path,
                    original_headers=flow.request_headers,
                    original_body=body_text,
                    json_path=child_path,
                ))
    elif isinstance(data, list):
        for i, item in enumerate(data):
            key = f"{prefix}[{i}]"
            _extract_json_keys(
                key, item, points, flow, host, path, body_text, (*json_path, i)
            )


def _extract_cookies(
    flow: Flow, host: str, path: str, body_text: str | None
) -> list[InjectionPoint]:
    points = []
    raw = _header(flow.request_headers, "cookie")
    if not raw:
        return points
    for pair in raw.split(";"):
        pair = pair.strip()
        if "=" in pair:
            name, _, val = pair.partition("=")
            points.append(InjectionPoint(
                name=name.strip(), value=val.strip(), location="cookie",
                flow_id=flow.id, method=flow.method, url=flow.url,
                host=host, path=path,
                original_headers=flow.request_headers,
                original_body=body_text,
            ))
    return points


def _extract_headers(
    flow: Flow, host: str, path: str, body_text: str | None
) -> list[InjectionPoint]:
    points = []
    for key, val in flow.request_headers.items():
        if key.lower() in INJECTABLE_HEADERS:
            points.append(InjectionPoint(
                name=key, value=val, location="header",
                flow_id=flow.id, method=flow.method, url=flow.url,
                host=host, path=path,
                original_headers=flow.request_headers,
                original_body=body_text,
            ))
    return points
