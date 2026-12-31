"""Route type of one JS route literal: ``api`` / ``page`` / ``link`` / ``unknown``.

The map shows the router screens and the links of the client next to the real
API calls; telling them apart is deterministic, so it belongs to the
extraction. This module keeps the DECISION pure (a function over lexical facts,
no database, no I/O) and the fact gathering next to it:

- ``api``: a call demonstrated an HTTP request for this literal, or the path
  itself is an API route shape (``/api/…``, ``/graphql``, ``/v2/…`` …);
- ``page``: the literal is the ``path`` of a router object (an object literal
  that also carries ``component``/``routes``/``redirect``/``element``), or a
  key of a Next ``_buildManifest`` style route table;
- ``link``: the literal is the value of ``href``/``to``/``link``, or it is an
  anchor fragment (``#…`` / ``/page/#section``);
- ``unknown``: everything else (configuration maps, bare strings, …).

The type is computed here and NOT persisted nor exposed by the API yet: the
field, the filter and the view are another task.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from pwnproxy.services.cartographer.js_call_context import RouteContext, parse_object_literal

RouteType = Literal["api", "page", "link", "unknown"]

#: Path shapes that are API routes even without a demonstrated call.
_API_PATH_RE = re.compile(
    r"^/(?:api|api-[\w-]+|rest|graphql|gql|rpc|oauth2?|auth|v\d+|_next/data|\.well-known)(?:/|$)",
    re.IGNORECASE,
)

#: Object keys of a router screen definition.
_ROUTER_KEYS = frozenset({"component", "routes", "redirect", "element"})
#: Object keys whose value is a navigation link.
_LINK_KEYS = frozenset({"href", "to", "link"})
#: Names the Next route manifest tables are assigned to.
_MANIFEST_NAMES_RE = re.compile(
    r"(?:__BUILD_MANIFEST|sortedPages|buildManifest|routesManifest)\s*[:=]\s*$"
)

_IDENT_TAIL_RE = re.compile(r"[A-Za-z_$][\w$]*$")
_WS = " \t\r\n\f\v"


@dataclass(frozen=True)
class RouteTypeFacts:
    """Lexical facts of one route literal the type decision reads."""

    path_template: str = ""
    #: Method the call context demonstrated (``UNKNOWN`` when none).
    method: str = "UNKNOWN"
    #: True when the literal's own call IS an HTTP call (even method UNKNOWN).
    http_call: bool = False
    #: Object key the literal is the value of (``""`` when it is not one).
    property_key: str = ""
    #: Keys of the object literal the value sits in.
    container_keys: frozenset[str] = frozenset()
    #: True when the literal is a key of a ``_buildManifest`` route table.
    in_route_manifest: bool = False


def classify_route_type(facts: RouteTypeFacts) -> RouteType:
    """Pure decision: the type of one route literal from its lexical facts."""
    if facts.http_call or facts.method != "UNKNOWN":
        return "api"
    if facts.in_route_manifest:
        return "page"
    if facts.property_key == "path" and facts.container_keys & _ROUTER_KEYS:
        return "page"
    if facts.property_key in _LINK_KEYS or "#" in facts.path_template:
        return "link"
    if _API_PATH_RE.match(facts.path_template):
        return "api"
    return "unknown"


def route_type_facts(
    source: str,
    context: RouteContext,
    anchor_offset: int,
    anchor_end: int,
    *,
    path_template: str,
    method: str,
    http_call: bool,
) -> RouteTypeFacts:
    """Gather the lexical facts of the literal ``source[anchor_offset:anchor_end]``."""
    property_key = _property_key_before(source, anchor_offset)
    container_keys: frozenset[str] = frozenset()
    span = context.enclosing_object(anchor_offset)
    in_route_manifest = False
    if span is not None:
        container = parse_object_literal(source[span[0] : span[1] + 1])
        if container is not None:
            container_keys = frozenset(container.keys())
        if _is_property_key_position(source, anchor_end, span[1] + 1):
            before = source[max(0, span[0] - 80) : span[0]]
            if _MANIFEST_NAMES_RE.search(before):
                in_route_manifest = True
    return RouteTypeFacts(
        path_template=path_template,
        method=method,
        http_call=http_call,
        property_key=property_key,
        container_keys=container_keys,
        in_route_manifest=in_route_manifest,
    )


def _property_key_before(source: str, offset: int) -> str:
    """Key whose ``:`` precedes the literal at *offset* (``""`` when none)."""
    pos = offset - 1
    while pos >= 0 and source[pos] in _WS:
        pos -= 1
    if pos < 0 or source[pos] != ":":
        return ""
    pos -= 1
    while pos >= 0 and source[pos] in _WS:
        pos -= 1
    if pos < 0:
        return ""
    if source[pos] in "\"'":
        quote = source[pos]
        end = pos
        pos -= 1
        while pos >= 0 and source[pos] != quote:
            pos -= 1
        if pos < 0:
            return ""
        return source[pos + 1 : end]
    match = _IDENT_TAIL_RE.search(source, 0, pos + 1)
    return match.group(0) if match else ""


def _is_property_key_position(source: str, literal_end: int, container_end: int) -> bool:
    """True when the literal at *literal_end* is a key of its object literal."""
    pos = literal_end
    limit = min(len(source), container_end)
    while pos < limit and source[pos] in _WS:
        pos += 1
    return pos < limit and source[pos] == ":"
