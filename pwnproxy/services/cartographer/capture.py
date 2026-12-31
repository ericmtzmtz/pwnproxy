"""Capture-flow of a cartographer route: one probe, stored in Flows, row updated.

The route a person picks in the cartographer map may already be a shadow or
blocked row (nothing in the traffic answered it). This module builds the ONE
request that tests it, sends it through the Repeater engine, stores the pair
(request + response) as a normal :class:`~pwnproxy.shared.db.FlowRecord`, and
recomputes the persisted endpoint row from the statuses the route has now.

Rules the rest of the code depends on (contract):

- **Same-origin credentials only.** ``GET /cartographer/capture-session?url=``
  answers the header NAMES (never values) of the most recent captured flow of
  the exact same origin (scheme, host and port) that carries ``Cookie`` or
  ``Authorization``. The POST reads those values server-side, adds them to the
  outgoing request, and never echoes them (answer, task result, logs). A
  ``Cookie``/``Authorization`` written by hand wins over the captured one.
- **One row at a time**, recomputed with the ONE evidence table of
  :mod:`pwnproxy.services.cartographer.route_evidence` — never new rules, never
  in the client.
- **No redirects.** A ``3xx`` is stored as it came back.
- **Never auto-scan.** ``flow_stored`` is published; ``flow``/``done`` never.
- **Route identity.** When the sent URL still fits the row (same host,
  method and path shape compatible with the row's ``path_template``) the row
  is updated; when the person changed it to another route, the flow is stored
  and the row is left alone (``route_updated = False``).

Error vocabulary (the REST layer maps them 1:1):

- :class:`CaptureBadRequest`: malformed URL, CR/LF in a header, a
  ``{placeholder}`` left unfilled, unsupported method -> ``422``.
- :class:`CaptureNotFound`: the endpoint row (or its cartographer run) does
  not exist -> ``404``.
- :class:`CaptureSendError`: the send failed without an answer (network
  error) -> ``502``; nothing is stored.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast
from urllib.parse import unquote, urlsplit

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from pwnproxy.services.cartographer.route_evidence import (
    base_risk,
    evidence_from_statuses,
    route_kind,
)
from pwnproxy.services.cartographer.route_match import (
    ConcreteRoute,
    RoutePattern,
    match_routes,
)
from pwnproxy.services.cartographer.schemas import EndpointEvidence, EndpointKind
from pwnproxy.services.cartographer.storage import CartographerStorage, EndpointORM
from pwnproxy.services.cartographer.traffic_diff import (
    _normalized_authority,
    extract_operation_key,
    normalize_path_template,
    normalize_stored_path_template,
)
from pwnproxy.services.cartographer.view_cache import bump_generation
from pwnproxy.services.repeater.engine import RepeaterEngine
from pwnproxy.shared.db import FlowRecord, truncate_body

logger = logging.getLogger(__name__)

#: Methods the capture accepts (a probe of an unknown route is never
#: CONNECT/TRACE).
ALLOWED_METHODS: frozenset[str] = frozenset(
    {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
)

#: Methods that never change data on the target (no warning is shown for them).
SAFE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})

#: Header names whose VALUE is a credential: read server-side and never
#: echoed (their NAMES may travel; values never do).
CREDENTIAL_HEADERS: tuple[str, ...] = ("Cookie", "Authorization")

#: Headers httpx must derive itself from the URL and the body.
_RECOMPUTED_HEADERS = ("host", "content-length")

#: Default port per scheme: the comparison of origins drops only the default.
_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}

#: A header name or value never carries a CR or LF.
_CRLF_RE = re.compile(r"[\r\n]")

#: A whole-segment route parameter marker (``{param}``) and its long form
#: carrying more than one marker (``{a}-{b}``); a segment with a brace ANYWHERE
#: counts (``{id}.json``, ``%7Bid%7D`` once decoded): the server never sends
#: a URL whose path still holds a template placeholder.
_BRACE_MARKER_RE = re.compile(r"\{[^{}]*\}")

#: Pages read per batch when looking for the origin's captured session.
_SESSION_BATCH = 200

#: Fixed messages of the send errors, one per failure kind (never the raw
#: exception text, which may quote an outgoing header value).
_SEND_ERROR_MESSAGES: dict[str, str] = {
    "timeout": "Send failed: the target did not answer in time",
    "connect": "Send failed: could not connect to the target",
    "tls": "Send failed: the TLS handshake with the target failed",
    "invalid": "Send failed: the request could not be sent as written",
    "other": "Send failed: the request did not get an answer",
}


# ── Errors ──────────────────────────────────────────────────────────────────


class CaptureError(Exception):
    """Base of the capture refusals (mapped to HTTP codes by the REST layer)."""

    status_code = 500


class CaptureBadRequest(CaptureError):
    """``422``: the request the person filled in cannot be sent as given."""

    status_code = 422


class CaptureNotFound(CaptureError):
    """``404``: the endpoint row (or its run) does not exist."""

    status_code = 404


class CaptureSendError(CaptureError):
    """``502``: the send failed without an answer (network error)."""

    status_code = 502


# ── Origin and credentials ──────────────────────────────────────────────────


def _origin_parts(url: str) -> tuple[str, str, int] | None:
    """``(scheme, host, port)`` of *url*, or ``None`` when it is not absolute.

    Host is lowercased; the port is explicit (the scheme's default when the
    URL does not name one), so ``https://x`` and ``https://x:443`` share one
    origin while another port differs. A malformed URL (bad IPv6 brackets, a
    port outside 0-65535) is not an origin: ``None``, never a raised
    ``ValueError``.
    """
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    return scheme, host, port if port is not None else _DEFAULT_PORTS[scheme]


def _origin_sql_prefix(scheme: str, host: str, port: int) -> str:
    """A SQL prefix matching URLs of the origin ``(scheme, host, port)``.

    The exact test is still :func:`_origin_parts` over each candidate (case,
    default port, userinfo, IPv6); this prefix merely lets SQLite skip the
    thousands of flows of other origins. A host whose port is the scheme's
    default may be stored either way (``https://h`` and ``https://h:443``),
    so the prefix stops at the host and the exact check decides.
    """
    porttext = ""
    default = _DEFAULT_PORTS[scheme]
    if port != default:
        porttext = f":{port}"
    return f"{scheme.lower()}://{host}{porttext}"


def _like_prefix(prefix: str) -> str:
    """*prefix* escaped for a SQL ``LIKE … ESCAPE '\\\\'`` pattern.

    A host can legally carry ``_`` (underscore is a single-character
    wildcard in ``LIKE``): escaping it and ``%`` keeps the prefix a literal
    prefix (a host ``a_b.test`` must not match ``axb.test``).
    """
    escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"{escaped}%"


def same_origin(a: str, b: str) -> bool:
    """Whether *a* and *b* share scheme, host and port (exactly)."""
    parts_a = _origin_parts(a)
    return parts_a is not None and parts_a == _origin_parts(b)


def _is_credential_header(name: str) -> bool:
    return name.lower() in {"cookie", "authorization"}


def _credential_header_names(headers: Mapping[str, Any]) -> list[str]:
    """The credential header names present (non-empty) in *headers*."""
    names: list[str] = []
    for name, value in headers.items():
        if _is_credential_header(str(name)) and str(value).strip():
            canonical = next(
                (c for c in CREDENTIAL_HEADERS if c.lower() == str(name).lower()),
                str(name),
            )
            if canonical not in names:
                names.append(canonical)
    return names


@dataclass(frozen=True)
class CapturedSession:
    """The captured credentials of one origin (values live only server-side)."""

    flow_id: int
    captured_at: str | None
    header_names: tuple[str, ...]
    values: Mapping[str, str]

    def public(self) -> dict[str, Any]:
        """What ``GET /capture-session`` may answer: names, id, date — no values."""
        return {
            "available": True,
            "flow_id": self.flow_id,
            "captured_at": self.captured_at,
            "header_names": list(self.header_names),
        }


def _iso_timestamp(value: Any) -> str | None:
    """ISO text of a stored timestamp (naive or aware), or ``None``."""
    if value is None:
        return None
    try:
        return value.isoformat()
    except AttributeError:
        return str(value)


async def find_captured_session(
    traffic_engine: AsyncEngine, url: str
) -> CapturedSession | None:
    """Most recent captured flow of the EXACT same origin with credentials.

    Same origin means scheme, host and port all equal — never a subdomain, a
    parent domain or another port/host. Returns ``None`` when there is none.

    Reads ONLY the columns needed (id, url, timestamp, request_headers) and
    pages newest-first through a SQL prefix that drops the other origins
    before decoding a single row: a real session holds thousands of flows with
    their bodies, and restarting a capture must not load them into memory.
    The exact origin comparison (default port, host case, userinfo) runs in
    Python over each candidate page; the newest hit wins.
    """
    target = _origin_parts(url)
    if target is None:
        return None
    scheme, host, port = target
    prefix = _origin_sql_prefix(scheme, host, port)
    # A hostname is case-insensitive in the URL; SQLite's LIKE is too only for
    # ASCII. `COLLATE NOCASE` over the two spellings the origin can take.
    factory = async_sessionmaker(traffic_engine, expire_on_commit=False)
    async with factory() as session:
        offset = 0
        while True:
            result = await session.execute(
                select(
                    FlowRecord.id,
                    FlowRecord.url,
                    FlowRecord.timestamp,
                    FlowRecord.request_headers,
                )
                .where(
                    FlowRecord.request_headers.isnot(None),
                    FlowRecord.url.like(_like_prefix(prefix), escape="\\"),
                )
                .order_by(FlowRecord.id.desc())
                .limit(_SESSION_BATCH)
                .offset(offset)
            )
            rows = result.all()
            for row_id, row_url, timestamp, headers in rows:
                if _origin_parts(row_url or "") != target:
                    continue
                names = _credential_header_names(headers or {})
                if not names:
                    continue
                values: dict[str, str] = {}
                for name in names:
                    for key, value in (headers or {}).items():
                        if str(key).lower() == name.lower():
                            values[name] = str(value)
                            break
                return CapturedSession(
                    flow_id=int(row_id),
                    captured_at=_iso_timestamp(timestamp),
                    header_names=tuple(names),
                    values=values,
                )
            if len(rows) < _SESSION_BATCH:
                return None
            offset += _SESSION_BATCH


def apply_captured_credentials(
    headers: Mapping[str, str], captured: CapturedSession | None
) -> dict[str, str]:
    """Copy of *headers* with the captured credentials added.

    A ``Cookie``/``Authorization`` written by hand wins: the captured value
    is added only when no header of that name (case-insensitive) is present.
    """
    merged = dict(headers)
    if captured is None:
        return merged
    present = {str(name).lower() for name in merged}
    for name in captured.header_names:
        if name.lower() in present:
            continue
        merged[name] = captured.values[name]
        present.add(name.lower())
    return merged


# ── Path matching (route identity) ──────────────────────────────────────────


def _template_has_brace_marker(template_segment: str) -> bool:
    """Whether a template segment carries a ``{...}`` marker (anywhere)."""
    return _BRACE_MARKER_RE.search(template_segment) is not None


def _segment_matches(template_segment: str, actual: str) -> bool:
    """One path segment: a whole-segment marker matches any segment; a
    segment carrying partial markers (``{id}.json``, ``{a}-{b}.html``) is
    matched by replacing the markers with a pattern (any run of characters)
    and anchoring it to the whole segment."""
    if _template_has_brace_marker(template_segment):
        pieces = _BRACE_MARKER_RE.split(template_segment)
        pattern = "^" + "(.*)".join(re.escape(piece) for piece in pieces) + "$"
        return re.match(pattern, actual) is not None
    return template_segment == actual


def _percent_decode(segment: str, *, times: int = 2) -> str:
    """Decode ``%XX`` escapes up to *times* (``%257Bid%257D`` → ``{id}``)."""
    for _ in range(times):
        decoded = unquote(segment)
        if decoded == segment:
            break
        segment = decoded
    return segment


def _decoded_segments(path: str) -> list[str]:
    """Path segments with URL escapes decoded (so ``%7Bid%7D`` → ``{id}``)."""
    return [_percent_decode(segment) for segment in (path or "/").split("/")]


def path_matches_template(actual_path: str, path_template: str) -> bool:
    """Whether *actual_path* still fits the row's *path_template*.

    Both sides are normalised through :func:`normalize_path_template` (whole
    dynamic segments become ``{id}``/``{url}``), decoded (``%7Bid%7D`` →
    ``{id}``), then compared segment by segment: a template segment with a
    ``{...}`` marker — whole or partial — matches the actual segment (a
    marker matches any run of characters, anchored to the segment).
    """
    normalized_actual = normalize_path_template(actual_path or "/")
    normalized_template = normalize_path_template(path_template or "/")
    actual_segments = _decoded_segments(normalized_actual)
    template_segments = _decoded_segments(normalized_template)
    if len(actual_segments) != len(template_segments):
        return False
    return all(
        _segment_matches(template_segment, actual)
        for template_segment, actual in zip(template_segments, actual_segments, strict=True)
    )


def url_fits_row(url: str, row_host: str, row_path_template: str) -> bool:
    """Whether the URL sent still names the row: host, port and path shape.

    The row's ``host`` is stored in the cartographer's authority form
    (``_normalized_authority``: lowercase ``host[:port]`` with only the
    scheme default port dropped), so the comparison uses the SAME form on the
    URL: a row ``a.test`` accepts ``https://a.test/x`` and ``http://a.test/x``
    (the scheme default of each) but never ``https://a.test:8443/x``, whose
    authority is ``a.test:8443``.
    """
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    authority = _normalized_authority(url)
    if not authority:
        return False
    if authority != (row_host or "").strip().lower():
        return False
    return path_matches_template(parsed.path or "/", row_path_template)


# ── Request validation ──────────────────────────────────────────────────────


def validate_headers(headers: Mapping[str, Any]) -> dict[str, str]:
    """Copy of *headers* with CR/LF refused and empty names refused (422)."""
    cleaned: dict[str, str] = {}
    for name, value in headers.items():
        key = str(name)
        if not key.strip():
            raise CaptureBadRequest("Invalid header: the name is empty")
        if _CRLF_RE.search(key):
            raise CaptureBadRequest(
                "Invalid header: a header name cannot contain line breaks"
            )
        text = str(value)
        if _CRLF_RE.search(text):
            raise CaptureBadRequest(
                f"Invalid header value for '{key}': a header value cannot contain line breaks"
            )
        cleaned[key] = text
    return cleaned


def validate_method(method: Any) -> str:
    """Uppercase method, or ``CaptureBadRequest`` when unknown/not allowed."""
    value = str(method or "").strip().upper()
    if value not in ALLOWED_METHODS:
        raise CaptureBadRequest(
            f"Unsupported method: {method!r}; use one of {', '.join(sorted(ALLOWED_METHODS))}"
        )
    return value


def _has_unfilled_placeholder(path: str) -> bool:
    """Whether the path still carries a template placeholder, encoded or not.

    ``{x}`` anywhere in a segment (``/x/{id}``, ``/x/{id}.json``,
    ``/x/%7Bid%7D``) is refused — decoded first, so a percent-encoded brace
    cannot slip through. Express-style ``:id`` and ``*`` whole-segment
    markers count too.
    """
    for segment in _decoded_segments(path):
        if _template_has_brace_marker(segment):
            return True
        # Express-style ``:id`` and ``*`` markers: a whole segment starting
        # with a colon (never a real path segment in a route template).
        if segment.startswith(":") and len(segment) > 1:
            return True
        if segment == "*":
            return True
    return False


def validate_url(url: Any) -> str:
    """Absolute http(s) URL with no template placeholders left in the path.

    A URL that cannot even be parsed (``http://[::1/x``, a port outside
    0-65535, a host with stray characters) is a ``422`` as any other bad
    URL — never a ``500``. A host inside userinfo (``http://allowed@other/``)
    is judged by its real host: ``urlsplit`` returns ``other`` and the scope
    gate later sees that host, not the userinfo.
    """
    text = str(url or "").strip()
    try:
        parsed = urlsplit(text)
    except ValueError:
        raise CaptureBadRequest("url must be an absolute http(s) URL") from None
    try:
        _ = parsed.port
    except ValueError:
        raise CaptureBadRequest("url has an invalid port") from None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise CaptureBadRequest("url must be an absolute http(s) URL")
    if _has_unfilled_placeholder(parsed.path or ""):
        raise CaptureBadRequest(
            "The route still has an unfilled path parameter — fill it in before sending"
        )
    return text


def recompute_row_values(
    statuses: Sequence[int], in_js: bool
) -> tuple[EndpointEvidence, EndpointKind, str]:
    """The ONE evidence table applied to a row's statuses (kind, evidence, risk)."""
    evidence = evidence_from_statuses(statuses)
    kind = route_kind(evidence, statuses, in_js)
    risk = base_risk(kind, statuses)
    return evidence, kind, risk


# ── Persistence helpers ─────────────────────────────────────────────────────


def _load_statuses(raw: Any) -> list[int]:
    """The integer statuses of a stored ``observed_statuses`` JSON column."""
    if isinstance(raw, str):
        try:
            loaded = json.loads(raw or "[]")
        except ValueError:
            return []
    else:
        loaded = raw
    if not isinstance(loaded, list):
        return []
    return [
        value for value in loaded if isinstance(value, int) and not isinstance(value, bool)
    ]


@dataclass(frozen=True)
class EndpointRowSnapshot:
    """What the capture needs to know about one persisted endpoint row."""

    endpoint_id: int
    run_id: str
    kind: str
    method: str
    host: str
    path_template: str
    operation_key: str
    observed_statuses: list[int]
    in_js: bool
    evidence: str | None


def _row_in_js(row: EndpointORM, statuses: Sequence[int]) -> bool:
    """The row's JS mark as the map view derives it.

    The map view (``route_evidence.apply_view_evidence``) derives both
    ``evidence`` and ``in_js`` from the row's own data — statuses, kind and
    source — for the old-format path, and the fused path reads the stored
    values. Here the stored value is used when the row is new-format (the
    column is not NULL) and the derivation mirrors the view otherwise, so the
    capture judges the row exactly as the person sees it in the map.
    """
    if row.in_js is not None:
        return bool(row.in_js)
    if str(row.kind or "") == "shadow":
        return True
    asset = row.source_asset
    return isinstance(asset, str) and bool(asset)


def _row_evidence(row: EndpointORM, statuses: Sequence[int]) -> str:
    """The row's evidence as the map view derives it (stored if present)."""
    if row.evidence is not None:
        return str(row.evidence)
    return str(evidence_from_statuses(statuses))


def _snapshot_of(row: EndpointORM) -> EndpointRowSnapshot:
    statuses = _load_statuses(row.observed_statuses)
    return EndpointRowSnapshot(
        endpoint_id=int(row.id),
        run_id=str(row.run_id or ""),
        kind=str(row.kind or ""),
        method=str(row.method or ""),
        host=str(row.host or ""),
        path_template=str(row.path_template or ""),
        operation_key=str(row.operation_key or ""),
        observed_statuses=statuses,
        in_js=_row_in_js(row, statuses),
        evidence=_row_evidence(row, statuses),
    )


def _match_snapshots_by_key(
    rows: Sequence[EndpointORM],
    *,
    method: str,
    host: str,
    path_template: str,
    operation_key: str,
) -> list[EndpointRowSnapshot]:
    """Rows of one persisted page that carry the posted route identity."""
    target = _collapsed_key(method, host, path_template, operation_key)
    matched = [
        row
        for row in rows
        if _collapsed_key(
            str(row.method or ""),
            str(row.host or ""),
            str(row.path_template or ""),
            str(row.operation_key or ""),
        )
        == target
    ]
    return [_snapshot_of(row) for row in matched]


async def load_endpoint_rows_by_key(
    storage: CartographerStorage,
    *,
    method: str,
    host: str,
    path_template: str,
    operation_key: str,
) -> list[EndpointRowSnapshot]:
    """Every persisted row of one endpoint key (all runs), oldest run first.

    The published map row carries no database id, so the client names a route
    by its identity: ``(method, host, path_template, operation_key)`` — the
    same key the coalesced view folds by (the read-side collapse of the
    encoded-URL path applies, so the comparison happens through
    :func:`_collapsed_key`). Empty when no run holds the route (``404``).
    """
    factory = async_sessionmaker(storage.engine, expire_on_commit=False)
    async with factory() as session:
        result = await session.execute(
            select(EndpointORM)
            .where(EndpointORM.host == host, EndpointORM.method == method)
            .order_by(EndpointORM.run_id, EndpointORM.id)
        )
        candidates = result.scalars().all()
    return _match_snapshots_by_key(
        candidates,
        method=method,
        host=host,
        path_template=path_template,
        operation_key=operation_key,
    )


def _collapsed_key(
    method: str, host: str, path_template: str, operation_key: str
) -> tuple[str, str, str, str]:
    """Endpoint identity with the encoded-URL path collapsed (same as storage).

    Mirrors ``_collapse_endpoint_path`` in
    :mod:`pwnproxy.services.cartographer.storage`: a stored path that carries
    an encoded URL scheme collapses its derived ``operation_key`` to ``""``
    when the template changes on read; every other row keeps its stored
    values. The values the client sends (taken from the map response) are
    already the read-collapsed ones, so normalising both sides through this
    same function makes the comparison exact.
    """
    path = path_template or ""
    normalized_path = normalize_stored_path_template(path)
    collapsed_operation = (operation_key or "") if normalized_path == path else ""
    return (
        (method or ""),
        (host or ""),
        collapsed_operation,
        normalized_path,
    )


def _sent_flow_route(method: str, url: str, body: str | None = None) -> ConcreteRoute:
    """The traffic route the capture's flow becomes in the next run.

    A real run groups the stored flow by ``(authority, normalized path,
    operation_key, method)`` — the same shape :mod:`traffic_routes` builds
    from the catalog (:func:`extract_operation_key` derives the RPC/GraphQL
    key from the URL and body). Reproducing it here lets the capture ask the
    ONE matcher (:func:`match_routes`) whether the row's mention would join
    that group in the next run, instead of comparing methods by hand.
    """
    parsed = urlsplit(url)
    path = parsed.path or "/"
    body_json: Any | None = None
    if body:
        try:
            body_json = json.loads(body)
        except ValueError:
            body_json = None
    return ConcreteRoute(
        host=_normalized_authority(url),
        path_template=normalize_path_template(path),
        method=method,
        operation_key=extract_operation_key(path, body_json, method=method),
        confirmed=True,
    )


def _row_mention_pattern(snapshot: EndpointRowSnapshot) -> RoutePattern:
    """The route mention of a row, exactly as the next run would build it."""
    host = snapshot.host or ""
    return RoutePattern(
        path_template=snapshot.path_template,
        method=(snapshot.method or "").strip().upper() or "UNKNOWN",
        operation_key=snapshot.operation_key,
        hosts=(host,),
    )


def _row_would_join_flow(snapshot: EndpointRowSnapshot, route: ConcreteRoute) -> bool:
    """Whether the next cartographer run would put the captured flow in this row.

    Reuses :func:`match_routes` exactly like a run (``traffic_routes``) and
    the cross-run fusion (``run_merge``): a row whose method is ``UNKNOWN``
    — or ``GET``, the other fallback — joins the concrete flow's route when
    no same-method route exists, so the merged row takes the flow's method.
    Any other pairing is the row's own method only. That is why a UNKNOWN row
    captured with GET becomes an observed GET row (the next run would show
    it that way) while a GET row captured with POST stays apart.
    """
    result = match_routes([_row_mention_pattern(snapshot)], [route])
    return bool(result[0])


def _row_is_mention(snapshot: EndpointRowSnapshot) -> bool:
    """Whether the row is a JS mention only (no traffic evidence at all).

    A mention row's method is a guess (often ``UNKNOWN``, or a fallback
    ``GET``): the next run lets it join a concrete flow and take that flow's
    method when the matcher pairs them. A row with traffic evidence
    (``evidence`` other than ``none``: observed, blocked, a 404-only hit)
    keeps ITS method forever: a flow of another method makes a NEW row.
    """
    return not snapshot.evidence or snapshot.evidence == "none"


async def _update_matching_rows(
    storage: CartographerStorage,
    *,
    row_method: str,
    row_host: str,
    row_path_template: str,
    row_operation_key: str,
    status_code: int,
    sent_method: str,
    sent_url: str,
    sent_body: str | None = None,
) -> tuple[bool, EndpointEvidence | None, EndpointKind | None, list[int] | None, str | None]:
    """Re-read the rows INSIDE the write transaction and update every match.

    Reading the rows before the send and writing them back afterwards loses
    a concurrent capture's status (both read the same old list, both write
    their own). Here the rows are re-read within the SAME transaction that
    writes them, so the second capture sees the first one's status. The
    answer values come from the newest run's row as it stands AFTER the
    update; when no row joins the flow they are the row's stored values
    untouched (``None`` tells the caller to read them unchanged).

    Whether the flow belongs to the row is decided exactly as the next run
    would: the matcher pairs the row's mention with the flow's concrete
    route (so a UNKNOWN/GET mention joins and takes the flow's method), and
    a row whose template still fits the URL by shape (a partial marker such
    as ``{id}.json`` the matcher does not know) is updated when the method
    is the row's own or the row is a mention row. A traffic row keeps ITS
    method: another method makes a new row, never renames one. The rename
    reaches EVERY matched mention row of EVERY run — when several runs carry
    the same mention, all of them are renamed so the map shows one row for
    the route; each matched row is judged on its OWN evidence, so a
    traffic-evidence row keeps its method even when a newer run's mention
    row next to it is renamed.

    Returns ``(route_updated, evidence, kind, statuses, new_method)``.
    """
    factory = async_sessionmaker(storage.engine, expire_on_commit=False)
    sent_route = _sent_flow_route(sent_method, sent_url, sent_body)
    async with factory() as session, session.begin():
        result = await session.execute(
            select(EndpointORM)
            .where(EndpointORM.host == row_host, EndpointORM.method == row_method)
            .order_by(EndpointORM.run_id, EndpointORM.id)
        )
        candidates = result.scalars().all()
        snapshots = _match_snapshots_by_key(
            candidates,
            method=row_method,
            host=row_host,
            path_template=row_path_template,
            operation_key=row_operation_key,
        )
        if not snapshots:
            raise CaptureNotFound("Endpoint route not found")

        newest = snapshots[-1]
        same_method = (newest.method or "").strip().upper() == sent_method
        joined = _row_would_join_flow(newest, sent_route) or (
            same_method and url_fits_row(sent_url, newest.host, newest.path_template)
        )
        route_updated = joined and (same_method or _row_is_mention(newest))
        if not route_updated:
            return False, None, None, None, None

        rename_to = sent_method if not same_method and _row_is_mention(newest) else None
        answer_evidence: EndpointEvidence | None = None
        answer_kind: EndpointKind | None = None
        answer_statuses: list[int] | None = None
        for snapshot in snapshots:
            row_statuses = list(snapshot.observed_statuses)
            if status_code not in row_statuses:
                row_statuses.append(status_code)
            row_statuses = sorted(set(row_statuses))
            row_evidence, row_kind, row_risk = recompute_row_values(
                row_statuses, snapshot.in_js
            )
            values: dict[str, Any] = {
                "observed_statuses": json.dumps(row_statuses),
                "evidence": row_evidence,
                "kind": row_kind,
                "risk": row_risk,
                # The JS mark is persisted too: an old-format row kept it only
                # in `kind == shadow`, and the recomputed kind (observed)
                # would otherwise erase the mention from the map view.
                "in_js": snapshot.in_js,
            }
            if rename_to is not None and _row_is_mention(snapshot):
                values["method"] = rename_to
            await session.execute(
                update(EndpointORM)
                .where(EndpointORM.id == snapshot.endpoint_id)
                .values(**values)
            )
            if snapshot.endpoint_id == newest.endpoint_id:
                answer_evidence = row_evidence
                answer_kind = row_kind
                answer_statuses = row_statuses
        return True, answer_evidence, answer_kind, answer_statuses, rename_to


@dataclass(frozen=True)
class CaptureResult:
    """What the POST answers after the send and the row update."""

    flow_id: int
    status_code: int
    elapsed_ms: float
    kind: EndpointKind
    evidence: EndpointEvidence
    observed_statuses: list[int]
    used_session: bool
    route_updated: bool

    def public(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "status_code": self.status_code,
            "elapsed_ms": self.elapsed_ms,
            "kind": self.kind,
            "evidence": self.evidence,
            "observed_statuses": self.observed_statuses,
            "used_session": self.used_session,
            "route_updated": self.route_updated,
        }


@dataclass(frozen=True)
class CaptureOutcome:
    """The response of the single send (status + headers + body)."""

    status_code: int
    headers: dict[str, str]
    body: bytes
    body_truncated: bool


def _send_error_kind(exc: BaseException) -> str:
    """Coarse failure kind of a send error, from its type only (never its text).

    The exception text of httpx/h11 can quote the offending header VALUE
    ("Illegal header value b'Cookie: session=…'"), so the answer told to the
    person is a fixed sentence per kind — a captured cookie never leaks
    through an error message.
    """
    import ssl

    import httpx

    if isinstance(exc, httpx.TimeoutException):
        return "timeout"
    if isinstance(exc, httpx.ConnectError):
        return "connect"
    if isinstance(exc, ssl.SSLError):
        return "tls"
    if isinstance(exc, (httpx.InvalidURL, httpx.LocalProtocolError, ValueError)):
        return "invalid"
    return "other"


async def send_capture(
    *,
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: str | None,
) -> CaptureOutcome:
    """Send ONE request through the Repeater engine and capture its answer.

    No redirects: the engine's client never follows them, so a ``3xx`` is
    returned as-is. A transport error (no answer) becomes
    :class:`CaptureSendError` (``502``) with a FIXED message per failure kind
    — the raw exception text is never echoed (it may quote a header value) —
    and nothing is stored by the caller when this raises.
    """
    engine = RepeaterEngine()
    try:
        parsed = {
            "method": method,
            "url": url,
            "path": urlsplit(url).path or "/",
            "headers": dict(headers),
            "body": body or "",
        }
        response = await engine.send(parsed)
        raw_body = response.content or b""
        stored_body, truncated = truncate_body(raw_body)
        return CaptureOutcome(
            status_code=int(response.status_code),
            headers=dict(response.headers),
            body=stored_body or b"",
            body_truncated=truncated,
        )
    except Exception as exc:  # no answer = the route is NOT observed
        kind = _send_error_kind(exc)
        logger.debug("capture send failed (kind=%s)", kind)
        raise CaptureSendError(_SEND_ERROR_MESSAGES[kind]) from None
    finally:
        await engine.close()


class FlowStore:
    """Persist one captured request/response pair into ``traffic.db``.

    Same shape as :func:`~pwnproxy.services.crawler.republish.
    persist_crawl_flow` writes (a plain :class:`FlowRecord`), and publishes
    ONLY ``flow_stored``: the auto-scan delivery (``flow``/``done``) is never
    triggered by a capture.
    """

    def __init__(self, traffic_engine: AsyncEngine, hook_bus: Any) -> None:
        self._engine = traffic_engine
        self._hook_bus = hook_bus

    async def store(
        self,
        *,
        method: str,
        url: str,
        request_headers: Mapping[str, str],
        request_body: bytes | None,
        request_body_truncated: bool,
        status_code: int,
        response_headers: Mapping[str, str],
        response_body: bytes | None,
        response_body_truncated: bool,
        duration_ms: float,
        session_id: str | None,
    ) -> int:
        factory = async_sessionmaker(self._engine, expire_on_commit=False)
        record = FlowRecord(
            method=method,
            url=url,
            request_headers=dict(request_headers),
            request_body=request_body,
            request_body_truncated=request_body_truncated,
            status_code=status_code,
            response_headers=dict(response_headers),
            response_body=response_body,
            response_body_truncated=response_body_truncated,
            duration_ms=duration_ms,
            error=None,
            tls=url.lower().startswith("https://"),
        )
        async with factory() as session:
            session.add(record)
            await session.commit()
            flow_id = int(record.id)
        if self._hook_bus is not None:
            payload: dict[str, Any] = {
                "id": flow_id,
                "method": method,
                "url": url,
                "status_code": status_code,
            }
            if session_id:
                payload["session_id"] = session_id
            try:
                self._hook_bus.publish("flow_stored", payload)
            except Exception:  # a failing bus never loses the stored flow
                logger.debug("could not publish flow_stored for capture", exc_info=True)
        return flow_id


@dataclass(frozen=True)
class CaptureRequest:
    """What the REST layer hands the service after the gates have passed.

    ``row_method``/``row_host``/``row_path_template``/``row_operation_key``
    name the persisted route (the row identity a map row publishes).
    ``method`` is the method of the request actually sent; it may differ from
    the row's (edited by the person) — when it does the route is not updated.
    """

    row_method: str
    row_host: str
    row_path_template: str
    row_operation_key: str
    method: str
    url: str
    headers: dict[str, str]
    body: str | None
    use_captured_session: bool


async def run_capture(
    *,
    request: CaptureRequest,
    storage: CartographerStorage,
    traffic_engine: AsyncEngine,
    hook_bus: Any,
    session_id: str | None,
) -> CaptureResult:
    """Execute one capture: validate, send, store the flow, update the row.

    The gates (token scope, target policy, Host verdict) are the REST
    layer's duty and have already passed before this runs. Here:

    1. The row exists (``404`` otherwise) and the request is well formed
       (``422`` for CR/LF, a method outside the list, an unfilled placeholder).
    2. The captured credentials of the row's URL origin (if any and asked for)
       are added UNLESS the person wrote that header by hand.
    3. ONE request is sent with redirects disabled; a transport error is
       ``502`` and stores nothing.
    4. The flow is stored (``flow_stored`` only) and the row recomputed with
       the ONE evidence table — only when the URL still fits the row.
    """
    method = validate_method(request.method)
    url = validate_url(request.url)
    headers = validate_headers(request.headers)

    snapshots = await load_endpoint_rows_by_key(
        storage,
        method=request.row_method,
        host=request.row_host,
        path_template=request.row_path_template,
        operation_key=request.row_operation_key,
    )
    if not snapshots:
        raise CaptureNotFound("Endpoint route not found")

    manual_names = {str(name).lower() for name in headers}
    captured: CapturedSession | None = None
    if request.use_captured_session:
        captured = await find_captured_session(traffic_engine, url)
    headers = apply_captured_credentials(headers, captured)
    used_session = captured is not None and any(
        name.lower() not in manual_names for name in captured.header_names
    )
    # Never let a stale Content-Length ride: the body may have been edited.
    headers = {
        key: value
        for key, value in headers.items()
        if key.lower() not in _RECOMPUTED_HEADERS
    }

    started = time.monotonic()
    outcome = await send_capture(method=method, url=url, headers=headers, body=request.body)
    elapsed_ms = round((time.monotonic() - started) * 1000, 1)

    raw_request_body = request.body.encode("utf-8") if request.body else None
    request_body, request_truncated = truncate_body(raw_request_body)
    flow_store = FlowStore(traffic_engine, hook_bus)
    flow_id = await flow_store.store(
        method=method,
        url=url,
        request_headers=headers,
        request_body=request_body,
        request_body_truncated=request_truncated,
        status_code=outcome.status_code,
        response_headers=outcome.headers,
        response_body=outcome.body,
        response_body_truncated=outcome.body_truncated,
        duration_ms=elapsed_ms,
        session_id=session_id,
    )
    # The rows are re-read and written in ONE transaction (two simultaneous
    # captures must not lose each other's status) and the answer is the
    # newest run's row as it stands AFTER the update — or, when the sent URL
    # no longer names the row, its stored values UNTOUCHED (never the status
    # of another route's capture disguised as an update).
    (
        route_updated,
        answer_evidence,
        answer_kind,
        answer_statuses,
        _renamed,
    ) = await _update_matching_rows(
        storage,
        row_method=request.row_method,
        row_host=request.row_host,
        row_path_template=request.row_path_template,
        row_operation_key=request.row_operation_key,
        status_code=outcome.status_code,
        sent_method=method,
        sent_url=url,
        sent_body=request.body,
    )
    if route_updated:
        bump_generation(storage.engine)
        assert answer_evidence is not None and answer_kind is not None
        assert answer_statuses is not None
        return CaptureResult(
            flow_id=flow_id,
            status_code=outcome.status_code,
            elapsed_ms=elapsed_ms,
            kind=answer_kind,
            evidence=answer_evidence,
            observed_statuses=answer_statuses,
            used_session=used_session,
            route_updated=True,
        )

    newest = snapshots[-1]
    return CaptureResult(
        flow_id=flow_id,
        status_code=outcome.status_code,
        elapsed_ms=elapsed_ms,
        kind=cast(EndpointKind, newest.kind or "shadow"),
        evidence=cast(EndpointEvidence, newest.evidence or "none"),
        observed_statuses=list(newest.observed_statuses),
        used_session=used_session,
        route_updated=False,
    )
