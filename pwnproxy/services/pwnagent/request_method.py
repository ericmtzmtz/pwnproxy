"""The HTTP method a ``request`` tool call will really send (design D8).

A method policy (``method`` / ``except_methods``) is only worth anything if the
method it is judged against is the one that goes out. Two things can hide it
from the arguments:

1. **A stored template.** ``replay_flow`` names a ``flow_id`` and the server
   re-sends the captured request; without an explicit ``method``/``url``
   argument the method, the URL and the headers of the request only exist in
   the flow row. Those are read **before** deciding (the flow reader is a
   parameter: the caller owns the ONE path to the traffic database), so a GET
   flow is judged as GET and a host filter sees the real host.
2. **A request that changes the method or is not what it says.** A
   ``X-HTTP-Method-Override`` / ``X-HTTP-Method`` / ``X-Method-Override``
   header, a ``_method`` parameter (query string, form or JSON body) or a
   GET/HEAD that carries a body: the framework or server behind the target may
   act on another method (or on a body the method says nothing about). Those
   calls count as **unknown method**, so both an ``except_methods`` and a
   ``method`` policy apply to them (the safe reading hardens).

What is inspected is the **merged final request** (the template's request plus
the call's own overrides), not only the arguments.

Unknown method is also the answer when the template cannot be read (no reader,
missing flow, reader error): the safe reading hardens, it never skips.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlparse

logger = logging.getLogger(__name__)

#: Header names that ask the target to treat the request as another method.
#: Compared lowercased; the value is never sent anywhere, only noticed.
OVERRIDE_HEADERS: frozenset[str] = frozenset(
    {"x-http-method-override", "x-http-method", "x-method-override"}
)

#: The parameter that overrides the method in some frameworks (Symfony, Rails).
METHOD_PARAM = "_method"

#: Methods whose body the method does not imply: a GET or HEAD with a body
#: could be acted on by the server as something else.
_BODYLESS_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})

#: Shape of the flow reader: ``(flow_id) -> mapping with method, url,
#: request_headers, request_body | None``. May be sync or async.
FlowReader = Callable[[Any], Any]

#: Multipart part header naming the field (``Content-Disposition: form-data;
#: name="_method"``).
_MULTIPART_NAME_RE = re.compile(r'name="([^"]+)"', re.IGNORECASE)


@dataclass(frozen=True)
class RequestMethod:
    """What a call will send, or why its method cannot be proven.

    ``method`` is the uppercased HTTP method, or ``None`` when it could not be
    determined. ``ambiguous`` is ``True`` when the request is ambiguous (an
    override header/parameter or a GET/HEAD with a body): the call says one
    method and the target could act on another. The policy fold treats both
    ``None`` cases the same (unknown method).

    ``url`` is the final absolute URL when the merged request names one (the
    template's URL, or the call's ``url``/``path`` override); ``hosts`` are the
    host names the request can reach (the URL's host plus any literal ``Host``
    header, normalized). Both feed the policy's ``host_glob`` filter.
    """

    method: str | None = None
    url: str | None = None
    hosts: tuple[str, ...] = ()
    ambiguous: bool = False


# ── Small readers ────────────────────────────────────────────────────────────


def is_absolute_url(value: Any) -> bool:
    """True for an absolute ``http(s)://host...`` URL."""
    if not isinstance(value, str) or not value.strip():
        return False
    parsed = urlparse(value.strip())
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def normalize_host(host: str) -> str:
    """Lowercase a host and drop its trailing dot (``pay.test.`` == ``pay.test``)."""
    return host.strip().rstrip(".").lower()


def _strip_port(value: str) -> str:
    raw = value.strip()
    if raw.startswith("["):  # IPv6 literal: keep the address, drop the brackets
        return raw[1:].split("]", 1)[0]
    if raw.count(":") == 1:
        return raw.rsplit(":", 1)[0]
    return raw


def _hosts_of(url: str | None, headers: Mapping[str, str] | None) -> tuple[str, ...]:
    """URL host first, then each ``Host`` header value (deduplicated)."""
    hosts: list[str] = []
    if is_absolute_url(url):
        assert isinstance(url, str)
        url_host = (urlparse(url.strip()).hostname or "").strip()
        if url_host:
            hosts.append(normalize_host(url_host))
    for key, value in (headers or {}).items():
        if not isinstance(key, str) or key.lower() != "host":
            continue
        if not isinstance(value, str) or not value.strip():
            continue
        normalized = normalize_host(_strip_port(value))
        if normalized and normalized not in hosts:
            hosts.append(normalized)
    return tuple(host for host in hosts if host)


def _headers_lower(mapping: Mapping[str, Any] | None) -> dict[str, str]:
    """Header names lowercased; ``None`` becomes ``""`` (header was wiped)."""
    out: dict[str, str] = {}
    for key, value in (mapping or {}).items():
        if isinstance(key, str):
            out[key.lower()] = "" if value is None else str(value)
    return out


def _merge_headers(
    flow_headers: Mapping[str, Any] | None, overrides: Mapping[str, Any] | None
) -> dict[str, str]:
    """Headers of the merged request, lowercased.

    Mirrors the replay's own merge: a ``None`` override removes the header, a
    string adds or replaces it case-insensitively.
    """
    merged = _headers_lower(flow_headers)
    for name, value in (overrides or {}).items():
        if not isinstance(name, str):
            continue
        lowered = name.lower()
        if value is None:
            merged.pop(lowered, None)
        else:
            merged[lowered] = str(value)
    return merged


def _query_names(url: str | None) -> tuple[str, ...]:
    if not isinstance(url, str) or not url:
        return ()
    try:
        query = urlparse(url).query
    except ValueError:
        return ()
    if not query:
        return ()
    return tuple(key.lower() for key, _value in parse_qsl(query, keep_blank_values=True))


def _multipart_names(text_value: str) -> tuple[str, ...]:
    names: list[str] = []
    for line in text_value.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("content-disposition:"):
            match = _MULTIPART_NAME_RE.search(stripped)
            if match:
                names.append(match.group(1).lower())
    return tuple(names)


def _input_names(body: Any, content_type: str) -> tuple[str, ...]:
    """Parameter names a body carries (JSON keys, form names, multipart parts)."""
    text_value = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body
    if not isinstance(text_value, str) or not text_value.strip():
        return ()
    names: list[str] = []
    lowered_ct = (content_type or "").lower()
    if "json" in lowered_ct:
        try:
            data = json.loads(text_value)
        except (ValueError, TypeError):
            data = None
        if isinstance(data, dict):
            names.extend(str(key).lower() for key in data)
            for value in data.values():
                if isinstance(value, dict):
                    names.extend(str(key).lower() for key in value)
    if "multipart/" in lowered_ct:
        names.extend(_multipart_names(text_value))
    if not names:
        # Form-encoded (``a=1&_method=PUT``): no Content-Type needed to read it.
        pairs = parse_qsl(text_value, keep_blank_values=True)
        if pairs and "=" in text_value:
            names.extend(key.lower() for key, _value in pairs)
    return tuple(names)


def _has_override(headers: Mapping[str, str], names: tuple[str, ...]) -> bool:
    if any(header in headers for header in OVERRIDE_HEADERS):
        return True
    return any(name == METHOD_PARAM for name in names)


def _declares_body(headers: Mapping[str, str]) -> bool:
    """A header says the request has a body (even if the body was trimmed away)."""
    length = headers.get("content-length", "").strip()
    if length.isdigit() and int(length) > 0:
        return True
    return bool(headers.get("transfer-encoding", "").strip())


def _has_body(body: Any, headers: Mapping[str, str]) -> bool:
    if isinstance(body, (str, bytes)):
        return bool(body)
    if body is not None:
        return True
    return _declares_body(headers)


def _explicit_method(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip().upper()
    return None


# ── The flow reader ──────────────────────────────────────────────────────────


async def read_flow(flow_id: Any, flow_reader: FlowReader | None) -> dict[str, Any] | None:
    """Read one stored flow through *flow_reader*; ``None`` when unreadable.

    Any failure (no reader, no flow, a reader that raises, a body that is not a
    mapping) is the same answer: the flow is unknown.
    """
    if flow_reader is None:
        return None
    try:
        data = flow_reader(flow_id)
        if hasattr(data, "__await__"):
            data = await data
    except Exception:
        logger.debug("could not read flow %r while judging a method policy", flow_id, exc_info=True)
        return None
    if not isinstance(data, Mapping):
        return None
    return {
        "method": data.get("method"),
        "url": data.get("url"),
        "request_headers": data.get("request_headers"),
        "request_body": data.get("request_body"),
    }


# ── replay_flow ──────────────────────────────────────────────────────────────


def _final_url(flow_url: Any, override_url: Any, override_path: Any) -> str | None:
    """Final URL of a replay: full override, path-only override, or the template's."""
    if isinstance(override_url, str) and override_url.strip():
        return override_url.strip()
    if isinstance(override_path, str) and override_path.strip() and is_absolute_url(flow_url):
        assert isinstance(flow_url, str)
        base = urlparse(flow_url.strip())
        override = urlparse(override_path if override_path.startswith("/") else f"/{override_path}")
        return f"{base.scheme}://{base.netloc}{override.path}" + (
            f"?{override.query}" if override.query else ""
        )
    if isinstance(flow_url, str) and flow_url.strip():
        return flow_url.strip()
    return None


def replay_flow_url_from_flow(flow_url: Any, override_path: Any) -> str | None:
    """Destination URL of a replay without a full ``url`` override.

    The full override is the caller's business (it names the host directly);
    without it the destination is the ``path`` override over the stored flow's
    origin, or the stored flow's own URL. ``None`` when neither names a URL.
    """
    return _final_url(flow_url, None, override_path)


def _patched_body(original: Any, patch: Mapping[str, Any]) -> Any:
    """Best-effort ``json_patch`` application (only to see the resulting keys)."""
    text_value = original.decode("utf-8", errors="replace") if isinstance(original, bytes) else original
    if not isinstance(text_value, str) or not text_value.strip():
        return original
    try:
        data = json.loads(text_value)
    except (ValueError, TypeError):
        return original
    if not isinstance(data, dict):
        return original
    for key, value in patch.items():
        if "." in key:
            node = data
            parts = key.split(".")
            for part in parts[:-1]:
                if not isinstance(node.get(part), dict):
                    return original
                node = node[part]
            node[parts[-1]] = value
        else:
            data[key] = value
    return json.dumps(data)


async def replay_flow_method(args: Any, *, flow_reader: FlowReader | None) -> RequestMethod:
    """The method ``replay_flow`` will send: the flow's, plus the call's overrides.

    The stored flow is read ONCE here. The decision is repeated when an approved
    call resumes, and both paths go through this function, so the method judged
    is always the one sent (the replay route derives it the same way: explicit
    ``method``, else the template's, and the final URL from ``url``/``path``).
    """
    flow = await read_flow(getattr(args, "flow_id", None), flow_reader)
    if flow is None:
        # The template is unreadable: the method that goes out cannot be proven.
        return RequestMethod(method=None, url=None, hosts=(), ambiguous=False)

    flow_headers = flow.get("request_headers")
    headers = _merge_headers(
        flow_headers if isinstance(flow_headers, Mapping) else None,
        getattr(args, "header_overrides", None),
    )
    final_url = _final_url(flow.get("url"), getattr(args, "url", None), getattr(args, "path", None))
    hosts = _hosts_of(final_url, headers)

    named_method = _explicit_method(getattr(args, "method", None)) or _explicit_method(flow.get("method"))
    if named_method is None:
        # No explicit method and the template names none: the route falls back
        # to GET, but that is not a method the call can be judged on.
        return RequestMethod(method=None, url=final_url, hosts=hosts, ambiguous=False)

    body: Any = flow.get("request_body")
    override_body = getattr(args, "body", None)
    override_patch = getattr(args, "json_patch", None)
    if override_body is not None:
        body = override_body
    elif override_patch is not None:
        body = _patched_body(body, override_patch)

    names = (*_query_names(final_url), *_input_names(body, headers.get("content-type", "")))
    ambiguous = _has_override(headers, names) or (
        named_method in _BODYLESS_METHODS and _has_body(body, headers)
    )
    return RequestMethod(
        method=None if ambiguous else named_method,
        url=final_url,
        hosts=hosts,
        ambiguous=ambiguous,
    )


# ── repeater_send ────────────────────────────────────────────────────────────


async def repeater_send_method(args: Any) -> RequestMethod:
    """The method a raw HTTP request will send.

    The Repeater's own parser splits the raw text exactly as the sender does
    (the merged final request IS the raw text: there are no overrides). An
    unparseable request is an unknown method; the loop's scope gate already
    refuses it before anything else.
    """
    raw = getattr(args, "raw_request", None)
    if not isinstance(raw, str) or not raw:
        return RequestMethod(method=None, url=None, hosts=(), ambiguous=False)
    try:
        from pwnproxy.services.repeater.parser import parse_raw_request, resolve_request_url

        parsed = parse_raw_request(raw)
        url = resolve_request_url(parsed)
    except Exception:
        logger.debug("could not parse a raw request while judging a method policy", exc_info=True)
        return RequestMethod(method=None, url=None, hosts=(), ambiguous=False)
    if not isinstance(parsed, Mapping):
        return RequestMethod(method=None, url=None, hosts=(), ambiguous=False)

    named_method = _explicit_method(parsed.get("method"))
    headers_raw = parsed.get("headers")
    headers = _headers_lower(headers_raw if isinstance(headers_raw, Mapping) else None)
    hosts = _hosts_of(url if isinstance(url, str) else None, headers)
    names = (*_query_names(url if isinstance(url, str) else None), *_input_names(
        parsed.get("body"), headers.get("content-type", "")
    ))
    ambiguous = _has_override(headers, names) or (
        named_method is not None
        and named_method in _BODYLESS_METHODS
        and _has_body(parsed.get("body"), headers)
    )
    return RequestMethod(
        method=None if ambiguous else named_method,
        url=url if isinstance(url, str) else None,
        hosts=hosts,
        ambiguous=ambiguous,
    )


__all__ = [
    "METHOD_PARAM",
    "OVERRIDE_HEADERS",
    "FlowReader",
    "RequestMethod",
    "is_absolute_url",
    "normalize_host",
    "read_flow",
    "repeater_send_method",
    "replay_flow_method",
]
