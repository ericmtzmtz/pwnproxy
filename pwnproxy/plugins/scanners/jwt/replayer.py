"""The JWT replayer: one captured request, one token value, every copy substituted.

Subclassing ``RequestReplayer`` is the contract: the core keeps the client, the
timeouts and the rate limit, and this module overrides **only** the documented hook
``_build_request``. Before every replay the detector leaves a
:class:`~pwnproxy.plugins.scanners.jwt.forge.ForgePlan` on the replayer
(:meth:`JwtReplayer.forge`) and the hook rebuilds the captured request with that
slot substituted - **baseline** (as captured), **drop** (the header removed, the cookie
pair removed, the JSON field or query value set to ``""``) or **replace** (the slot
carries the forged token; the header keeps its scheme, e.g. ``Bearer``).

The same captured value may ride in several places at once while being tested
once (see ``tokens``: one value, one slot). Substituting only the tested slot
would leave the other copies carrying the valid token, so a server that
accepts any of them would answer the without-token control with the leftover
copy - and the slot would be skipped as if the endpoint needed no token at
all. Drop and replace therefore transform **every** remaining copy of the
slot's token (other headers, cookie pairs, query parameters, body fields) the
same way; a request where nothing of the token remains is returned untouched.

**The token travels in the plan, not in the payload**: the payload of a token holds
the operator's claims and ``replay``'s payload string is registered by the core, so
the only thing that string carries is the name of the technique
(:func:`probe_payload`). The JWKS search rides the same rate-limited path: a
synthetic ``GET`` point (:func:`discovery_point`) sent with :func:`jwks_payload` -
never ``send_clean``, which would bypass the core's semaphores. Percent-encoding is
spelled by hand (the network guard forbids ``urllib``); forged tokens are base64url.

``content-length`` is dropped - in any capitalisation - only when the body changed,
so the client recomputes it and the request never goes out with a false length.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from pwnproxy.plugins.scanners.jwt.forge import BASELINE, DROP, REPLACE, ForgePlan
from pwnproxy.plugins.scanners.jwt.tokens import TOKEN_HEADERS, TokenSlot, _percent_decode
from pwnproxy.shared.scan.params import InjectionPoint, _delete_header
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.scan.urls import netloc_of, path_of

#: Kinds of the replay payload string (techniques only, never tokens).
ROUND_KIND = "jwt-round"
JWKS_KIND = "jwks"


class JwtReplayError(ValueError):
    """A plan or a point cannot be turned into a request (a bug, never target data)."""


def probe_payload(technique: str) -> str:
    """The payload string of one control or probe: the technique name and nothing else."""
    return json.dumps({"kind": ROUND_KIND, "technique": technique})


def jwks_payload(route: str) -> str:
    """The payload string of one discovery GET: the closed route list's entry."""
    return json.dumps({"kind": JWKS_KIND, "route": route})


def discovery_point(url: str) -> InjectionPoint:
    """A synthetic ``GET`` of one discovery URL for the JWKS search.

    It exists so the search passes through the core's rate limit like any other
    replay and counts in the flow's budget.
    """
    return InjectionPoint(
        name="jwks",
        value="",
        location="query",
        flow_id="",
        method="GET",
        url=url,
        host=netloc_of(url),
        path=path_of(url),
        original_headers={"accept": "application/json"},
        original_body=None,
    )


class JwtReplayer(RequestReplayer):
    """The core replayer, told which slot of the captured request to substitute."""

    def __init__(self) -> None:
        super().__init__()
        self._plan: ForgePlan | None = None

    def forge(self, plan: ForgePlan) -> None:
        """Leave ``plan`` for the next ``_build_request`` call."""
        self._plan = plan

    def _build_request(
        self,
        point: InjectionPoint,
        payload: str = "",
        evasion_level: str = "none",
    ) -> httpx.Request:
        """Rebuild the captured request with the planned slot substitution.

        ``payload`` comes from :func:`probe_payload` or :func:`jwks_payload`;
        ``evasion_level`` is unused and kept for signature compatibility.

        Raises:
            JwtReplayError: the payload or the plan is missing or malformed.
        """
        del evasion_level  # kept for signature compatibility with the core hook
        declared = _parse_payload(payload)
        if declared.get("kind") == JWKS_KIND:
            return httpx.Request(
                point.method.upper(),
                point.url,
                headers=list(point.original_headers.items()),
                content=None,
            )
        plan = self._plan
        if plan is None:
            raise JwtReplayError("a jwt replay arrived without a plan; forge one first")
        return _apply_plan(point, plan)


def _parse_payload(payload: str) -> dict[str, Any]:
    """Parse the replay payload string; it is always the JSON this module writes."""
    try:
        parsed = json.loads(payload)
    except ValueError as exc:
        raise JwtReplayError(f"the replay payload is not JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise JwtReplayError("the replay payload must be a JSON object")
    return parsed


def _apply_plan(point: InjectionPoint, plan: ForgePlan) -> httpx.Request:
    """Turn one plan into the request that goes on the wire."""
    if plan.action == BASELINE:
        return httpx.Request(
            point.method.upper(),
            point.url,
            headers=list(point.original_headers.items()),
            content=_captured_body(point),
        )
    if plan.action == DROP:
        return _transform_all_token_copies(
            _dropped_request(point, plan.slot), plan.slot.token, None
        )
    if plan.action == REPLACE:
        if not plan.token:
            raise JwtReplayError("a replace plan arrived without a token")
        return _transform_all_token_copies(
            _replaced_request(point, plan.slot, plan.token), plan.slot.token, plan.token
        )
    raise JwtReplayError(f"unknown plan action '{plan.action}'")


def _captured_body(point: InjectionPoint) -> bytes | None:
    """The captured body as bytes (``None`` when the flow had none)."""
    return point.original_body.encode("utf-8") if point.original_body else None


def _transform_all_token_copies(
    request: httpx.Request, token: str, replacement: str | None
) -> httpx.Request:
    """Drop or replace every remaining copy of ``token`` in ``request``.

    The plan's slot is already transformed by the caller; this pass sweeps the
    rest of the request (other headers, cookie pairs, query parameters, body
    fields) for the same captured value, so no leftover copy can authenticate
    a control or a probe. ``replacement is None`` is the without-token control
    (copies are emptied or removed); otherwise every copy carries the forged
    ``replacement``. When nothing of the token remains, the request is
    returned untouched.
    """
    if not token:
        return request
    headers = dict(request.headers)
    url = str(request.url)
    new_headers = _headers_with_token_copies(headers, token, replacement)
    new_url = _url_with_token_copies(url, token, replacement)
    new_body, body_changed = _body_with_token_copies(request.content, token, replacement)
    if new_headers == headers and new_url == url and not body_changed:
        return request
    if body_changed:
        _delete_header(new_headers, "content-length")
    return httpx.Request(request.method, new_url, headers=new_headers, content=new_body or None)


def _headers_with_token_copies(
    headers: dict[str, str], token: str, replacement: str | None
) -> dict[str, str]:
    """Every header with the token copies dropped or replaced."""
    transformed: dict[str, str] = {}
    for name, value in headers.items():
        if name.lower() == "cookie":
            cookie = _cookie_with_token_copies(value, token, replacement)
            if cookie is not None:
                transformed[name] = cookie
        elif token not in value:
            transformed[name] = value
        elif replacement is not None:
            transformed[name] = value.replace(token, replacement)
        elif name.lower() in TOKEN_HEADERS or value.strip() == token:
            continue  # a credential header with no token left is dropped whole
        else:
            cleaned = " ".join(value.replace(token, "").split())
            if cleaned and cleaned.lower() not in ("bearer", "basic", "token"):
                transformed[name] = cleaned
    return transformed


def _cookie_with_token_copies(
    value: str, token: str, replacement: str | None
) -> str | None:
    """The cookie header with the token copies dropped or replaced (``None`` when empty)."""
    kept: list[str] = []
    for pair_name, pair_value in _cookie_pairs(value):
        if pair_value == token:
            if replacement is not None:
                kept.append(f"{pair_name}={replacement}")
        elif token in pair_value:
            new_value = pair_value.replace(token, replacement or "")
            if replacement is not None or new_value:
                kept.append(f"{pair_name}={new_value}")
        else:
            kept.append(f"{pair_name}={pair_value}")
    return "; ".join(kept) if kept else None


def _url_with_token_copies(url: str, token: str, replacement: str | None) -> str:
    """The URL with every query copy of the token dropped or replaced."""
    head, separator, rest = url.partition("?")
    if not separator:
        return url
    query, fragment_separator, fragment = rest.partition("#")
    chunks: list[str] = []
    for chunk in query.split("&"):
        name, equals, value = chunk.partition("=")
        decoded = _percent_decode(value) if equals else ""
        if decoded == token:
            chunks.append(f"{name}={replacement or ''}")
        elif token in decoded:
            chunks.append(f"{name}={decoded.replace(token, replacement or '')}")
        else:
            chunks.append(chunk)
    rebuilt = f"{head}?{'&'.join(chunks)}"
    if fragment_separator:
        rebuilt = f"{rebuilt}#{fragment}"
    return rebuilt


def _body_with_token_copies(
    body: bytes, token: str, replacement: str | None
) -> tuple[bytes, bool]:
    """The body with the token copies dropped or replaced, and whether it changed."""
    if not body or token.encode("utf-8") not in body:
        return body, False
    try:
        document = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        replaced = body.replace(token.encode("utf-8"), (replacement or "").encode("utf-8"))
        return replaced, replaced != body
    transformed = _json_with_token_copies(document, token, replacement)
    if transformed == document:
        return body, False
    return json.dumps(transformed, separators=(",", ":"), ensure_ascii=False).encode("utf-8"), True


def _json_with_token_copies(node: Any, token: str, replacement: str | None) -> Any:
    """A JSON value with every string copy of the token dropped or replaced."""
    if isinstance(node, str):
        if node == token:
            return replacement or ""
        if token in node:
            return node.replace(token, replacement or "")
        return node
    if isinstance(node, list):
        return [_json_with_token_copies(item, token, replacement) for item in node]
    if isinstance(node, dict):
        return {
            key: _json_with_token_copies(value, token, replacement)
            for key, value in node.items()
        }
    return node


def _dropped_request(point: InjectionPoint, slot: TokenSlot) -> httpx.Request:
    """The request with the slot emptied out (the without-token control)."""
    headers = dict(point.original_headers)
    body = _captured_body(point)
    if slot.location == "header":
        _remove_header(headers, slot.name)
        return httpx.Request(point.method.upper(), point.url, headers=headers, content=body)
    if slot.location == "cookie":
        cookie = _without_cookie(point.original_headers, slot.name)
        if cookie is None:
            _remove_header(headers, "cookie")
        else:
            _set_header(headers, "cookie", cookie)
        return httpx.Request(point.method.upper(), point.url, headers=headers, content=body)
    if slot.location == "body":
        changed = _json_with_slot(point.original_body or "{}", slot, "").encode("utf-8")
        _delete_header(headers, "content-length")
        return httpx.Request(point.method.upper(), point.url, headers=headers, content=changed)
    if slot.location == "query":
        url = _with_query_value(point.url, slot.wire_name or slot.name, "")
        return httpx.Request(point.method.upper(), url, headers=list(headers.items()), content=body)
    raise JwtReplayError(f"cannot drop a '{slot.location}' slot")


def _replaced_request(point: InjectionPoint, slot: TokenSlot, token: str) -> httpx.Request:
    """The request whose slot carries the forged ``token`` (the control and the probes)."""
    headers = dict(point.original_headers)
    body = _captured_body(point)
    if slot.location == "header":
        key = _find_header_key(point.original_headers, slot.name)
        if key is None:
            raise JwtReplayError(f"the '{slot.name}' header disappeared before the replay")
        headers[key] = headers[key].replace(slot.token, token)
        return httpx.Request(point.method.upper(), point.url, headers=headers, content=body)
    if slot.location == "cookie":
        cookie = _with_cookie_value(point.original_headers, slot.name, token)
        if cookie is None:
            raise JwtReplayError(f"the '{slot.name}' cookie disappeared before the replay")
        _set_header(headers, "cookie", cookie)
        return httpx.Request(point.method.upper(), point.url, headers=headers, content=body)
    if slot.location == "body":
        body = _json_with_slot(point.original_body or "{}", slot, token).encode("utf-8")
        _delete_header(headers, "content-length")
        return httpx.Request(point.method.upper(), point.url, headers=headers, content=body)
    if slot.location == "query":
        url = _with_query_value(point.url, slot.wire_name or slot.name, token)
        return httpx.Request(
            point.method.upper(), url, headers=list(headers.items()), content=_captured_body(point)
        )
    raise JwtReplayError(f"cannot replace a '{slot.location}' slot")


def _find_header_key(headers: dict[str, str], name: str) -> str | None:
    """The captured spelling of a header, case-insensitively (``None`` when absent)."""
    return next((key for key in headers if key.lower() == name.lower()), None)


def _remove_header(headers: dict[str, str], name: str) -> None:
    """Remove one header whatever its captured casing."""
    _delete_header(headers, name)


def _set_header(headers: dict[str, str], name: str, value: str) -> None:
    """Set one header keeping the captured casing when the header already exists."""
    key = _find_header_key(headers, name)
    headers[key if key is not None else name] = value


def _cookie_pairs(header_value: str | None) -> list[tuple[str, str]]:
    """Split a cookie header into ``(name, value)`` pairs, trimmed."""
    pairs: list[tuple[str, str]] = []
    for pair in (header_value or "").split(";"):
        name, _, value = pair.partition("=")
        if name.strip():
            pairs.append((name.strip(), value.strip()))
    return pairs


def _without_cookie(headers: dict[str, str], name: str) -> str | None:
    """The cookie header without the named pair (``None`` when nothing is left)."""
    key = _find_header_key(headers, "cookie")
    if key is None:
        return None
    kept = [f"{pname}={pvalue}" for pname, pvalue in _cookie_pairs(headers[key]) if pname != name]
    return "; ".join(kept) if kept else None


def _with_cookie_value(headers: dict[str, str], name: str, value: str) -> str | None:
    """The cookie header with the named pair carrying ``value`` (``None`` when absent)."""
    key = _find_header_key(headers, "cookie")
    if key is None:
        return None
    pairs = _cookie_pairs(headers[key])
    if not any(pname == name for pname, _ in pairs):
        return None
    rebuilt = [f"{pname}={value if pname == name else pvalue}" for pname, pvalue in pairs]
    return "; ".join(rebuilt)


def _json_with_slot(body: str, slot: TokenSlot, value: str) -> str:
    """The JSON body with the slot's field carrying ``value`` (paths are the slot's)."""
    try:
        document = json.loads(body)
    except ValueError as exc:
        raise JwtReplayError(f"the captured body is not JSON anymore: {exc}") from exc
    node: Any = document
    for segment in slot.json_path[:-1]:
        node = node[segment]
    node[slot.json_path[-1]] = value
    return json.dumps(document, separators=(",", ":"), ensure_ascii=False)


def _with_query_value(url: str, wire_name: str, value: str) -> str:
    """The URL with one query parameter carrying ``value``, others byte-identical."""
    head, separator, query = url.partition("?")
    if not separator:
        raise JwtReplayError("a query slot arrived on a URL without a query")
    chunks: list[str] = []
    replaced = False
    for chunk in query.split("&"):
        name, _eq, _old = chunk.partition("=")
        if not replaced and name == wire_name:
            chunks.append(f"{name}={value}")
            replaced = True
        else:
            chunks.append(chunk)
    if not replaced:
        chunks.append(f"{wire_name}={value}")
    return f"{head}?{'&'.join(chunks)}"
