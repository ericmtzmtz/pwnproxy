"""Traffic-vs-JS diff engine: shadow endpoints, blocked endpoints, ghost fields.

Reads the proxy traffic catalog (``traffic.db`` via SQLAlchemy async engine or
a read-only ``sqlite3`` connection), extracts ONLY field keys and inferred
value types from request/response bodies, and compares them against the JS
endpoint candidates produced by the slicers.

PII-safe by construction (rule D8): scalar values are never extracted or
returned, request/response headers (including ``Authorization``) are never
read except for ``Content-Type`` sniffing, the ``Origin``/``Referer`` host
(the only header data kept is ``host[:port]`` lowercase), ``Sec-Fetch-Site``
(a page-requested flag) and the response ``Content-Type`` of a 401/403 HTML
error page (whose body is reduced to a sha256 fingerprint, never the body
itself), cookies are never parsed, and any key that looks dynamic or PII-shaped
is discarded before it can be persisted.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import hashlib
import html as html_lib
import io
import json
import re
import sqlite3
import string
import zlib
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from pwnproxy.services.cartographer.schemas import (
    NON_RPC_SUFFIXES,
    EndpointEntry,
    GhostFieldEntry,
    InferredValueType,
    RiskLevel,
)
from pwnproxy.shared.db import FlowRecord

#: Maximum length of a persisted field key.
MAX_KEY_LENGTH = 64

#: Hard cap on a single decompressed body (zip-bomb guard).
MAX_DECOMPRESSED_BYTES = 10_000_000

#: Default recursion depth for :func:`extract_json_schema_keys`.
MAX_SCHEMA_DEPTH = 6

#: Schemes whose URLs may carry a page origin (``Origin``/``Referer`` evidence).
_WEB_SCHEMES = frozenset({"http", "https", "ws", "wss"})

#: Default port per web scheme: only this port is dropped from a header host.
_DEFAULT_PORTS: dict[str, int] = {"https": 443, "wss": 443, "http": 80, "ws": 80}

_GZIP_MAGIC = b"\x1f\x8b"
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_GRAPHQL_NAME_RE = re.compile(r"\b(?:mutation|query)\s+([A-Za-z_][A-Za-z0-9_]*)")
#: Percent-encoded ``http(s)://`` scheme inside a path segment, 1x
#: (``%3A%2F%2F``) or 2x (``%253A%252F%252F``), case-insensitive.
_ENCODED_URL_SCHEME_RE = re.compile(r"https?%(?:25)?3a%(?:25)?2f%(?:25)?2f", re.IGNORECASE)

#: Keys whose (lowercased) form contains one of these markers are high risk.
_HIGH_RISK_MARKERS = (
    "privilege",
    "role",
    "admin",
    "permission",
    "trusted",
    "groups",
    "free",
    "plan",
    "billing",
    "scopes",
    "verified",
    "institutionadmin",
    "frontend_role",
)

#: Exact (lowercased) keys considered low risk.
_LOW_RISK_KEYS = frozenset({"id", "createdat", "updatedat", "timestamp", "etag"})

#: Entity-noun aliases used to pair sibling read/write routes on one host.
_ENTITY_ALIASES = ({"user", "userinfo"},)

_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})

#: Bytes of a 401/403 HTML body read for the block-page fingerprint (cap).
MAX_BLOCK_PAGE_BYTES = 262_144

#: Occurrences of ONE URL variant rejected before its search stops (D20): a
#: rejected occurrence advances the scan ONE character — quadratic on hostile
#: pages (an 8,000-char route against 256 KB of "/a" costed 3.6 s). Accepted
#: removals are NOT capped; each variant gets its own budget (the remover is
#: called once per variant).
_MAX_URL_REMOVAL_REJECTIONS = 1_000

#: ``Sec-Fetch-Site`` values meaning a page asked for the request (D20).
_PAGE_REQUESTED_VALUES = frozenset({"same-origin", "same-site", "cross-site"})

#: The ONE marker substituted into block-page text before hashing: every
#: maximal identifier-shaped strip carrying ANY digit collapses into it whole.
#: Measured: Cloudflare's base64 hour token (16 chars) escaped grouping and
#: gave one fingerprint per second (105 routes, 31 fingerprints). Private-use
#: character: can never collide with page content.
_SCRUB_VOLATILE = "\ue000"

#: Identifier-shaped characters — letters, digits and the URL/base64
#: punctuation ``+/=_.-`` (dots make IPs and Akamai references one strip).
#: Each MAXIMAL run between other characters is one strip; replaced by
#: FUNCTION (never a lookahead): a hostile 256 KB strip must stay linear, the
#: HTML is written by the site being probed.
_VOLATILE_STRIP_RE = re.compile(r"[A-Za-z0-9+/=_.\-]+")

#: A strip collapses only when it carries a digit: text WITHOUT digits is
#: stable page content and must stay distinguishable.
_HAS_DIGIT_RE = re.compile(r"[0-9]")
#: Characters that may not FOLLOW a removed URL/path occurrence (whole token
#: only: ``/api`` inside ``/apiary`` or ``/api/v1`` is left alone).
_NOT_FOLLOWING = frozenset(string.ascii_letters + string.digits + "_-/")


# ── PII sanitizer ────────────────────────────────────────────────────────────


def sanitize_field_key(key: str) -> str | None:
    """Return ``key`` when it is safe to persist, else ``None``.

    Discards: empty keys, keys longer than :data:`MAX_KEY_LENGTH`, keys
    containing ``@`` / whitespace / control characters, pure integers
    (``"12345"``), raw UUIDs, hex hashes of 16+ hex characters and
    base64url-looking dynamic hashes (16+ chars of ``[A-Za-z0-9_-]`` that
    contain at least one digit — a heuristic for opaque dynamic identifiers).
    """
    if not isinstance(key, str) or not key:
        return None
    if len(key) > MAX_KEY_LENGTH:
        return None
    if "@" in key:
        return None
    if any(ch.isspace() for ch in key):
        return None
    if _CONTROL_RE.search(key):
        return None
    if key.isdigit():
        return None
    if _UUID_RE.match(key):
        return None
    if len(key) >= 16 and _HEX_RE.match(key):
        return None
    if len(key) >= 16 and _BASE64URL_RE.match(key) and any(ch.isdigit() for ch in key):
        return None
    return key


def sanitize_key_path(path: str) -> str | None:
    """Validate a dotted key path segment by segment (conservative D8).

    Any segment that fails :func:`sanitize_field_key` — including an empty
    segment from ``a..b`` — discards the WHOLE path: a suspicious intermediate
    segment taints its fixed children just as much as the other way around.
    """
    if not isinstance(path, str) or not path:
        return None
    segments = path.split(".")
    if any(not segment for segment in segments):
        return None
    for segment in segments:
        if sanitize_field_key(segment) is None:
            return None
    return path


def _value_type(value: Any) -> InferredValueType:
    """Map a JSON value to its inferred type name.

    ``bool`` is checked BEFORE the numeric branch because ``bool`` is a
    subclass of ``int`` in Python — ``True`` is ``"boolean"``, not ``"number"``.
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "unknown"


def extract_json_schema_keys(payload: Any, max_depth: int = MAX_SCHEMA_DEPTH) -> dict[str, InferredValueType]:
    """Walk a JSON payload and return ``{sanitized_dot_path: inferred_type}``.

    Only keys and type names are ever produced — scalar values are never
    stored. Dict keys are sanitized through :func:`sanitize_field_key`; list
    items are merged under the same dotted path (conflicting types collapse to
    ``"unknown"``). Recursion stops past ``max_depth``.
    """
    result: dict[str, InferredValueType] = {}

    def _record(path: str, value_type: InferredValueType) -> None:
        existing = result.get(path)
        if existing is not None and existing != value_type:
            result[path] = "unknown"
        else:
            result[path] = value_type

    def _walk(value: Any, prefix: str, depth: int) -> None:
        if depth > max_depth:
            return
        if isinstance(value, dict):
            for raw_key, child in value.items():
                key = sanitize_field_key(str(raw_key))
                if key is None:
                    continue
                path = f"{prefix}.{key}" if prefix else key
                # D8: the CONCATENATED path is what gets persisted, so it must
                # pass the length cap too — per-segment sanitising alone let
                # 70-113-char dot paths through on real sessions. An over-long
                # path is dropped AND its subtree is never descended.
                if len(path) > MAX_KEY_LENGTH:
                    continue
                if isinstance(child, dict):
                    _record(path, "object")
                    _walk(child, path, depth + 1)
                elif isinstance(child, list):
                    _record(path, "array")
                    _walk_list(child, path, depth + 1)
                else:
                    _record(path, _value_type(child))
        elif isinstance(value, list):
            _walk_list(value, prefix, depth)

    def _walk_list(value: list[Any], prefix: str, depth: int) -> None:
        if depth > max_depth or not prefix:
            return
        for item in value:
            if isinstance(item, dict):
                _walk(item, prefix, depth + 1)

    _walk(payload, "", 1)
    return result


# ── path normalization and operation keys ────────────────────────────────────


def normalize_path_template(path: str) -> str:
    """Replace whole dynamic path segments with ``{id}`` / ``{url}``.

    A segment is dynamic when it is a pure integer, a raw UUID or a hex hash
    of 12+ hex characters; a segment carrying a percent-encoded ``http(s)://``
    URL scheme (1x or 2x encoded, case-insensitive) becomes ``{url}``. Only
    WHOLE segments are replaced, so filenames like ``app.abc123.js`` survive
    untouched, and an unencoded URL (``https://example.com/``) is unchanged.
    """
    segments = path.split("/")
    normalized: list[str] = []
    for segment in segments:
        if not segment:
            normalized.append(segment)
            continue
        if _ENCODED_URL_SCHEME_RE.search(segment):
            normalized.append("{url}")
        elif segment.isdigit() or _UUID_RE.match(segment) or (len(segment) >= 12 and _HEX_RE.match(segment)):
            normalized.append("{id}")
        else:
            normalized.append(segment)
    return "/".join(normalized)


def normalize_stored_path_template(path: str) -> str:
    """Re-normalise a persisted ``path_template`` on read (cheap prefilter).

    Only paths that may carry an encoded URL scheme are normalised, so reading
    thousands of stored rows stays as cheap as before.
    """
    if "%" not in path:
        return path
    lowered = path.lower()
    if "%3a" not in lowered and "%253a" not in lowered:
        return path
    return normalize_path_template(path)


def extract_operation_key(path: str, body_json: Any | None) -> str:
    """Derive the GraphQL/RPC operation key for one request, else ``""``.

    GraphQL (route ends in ``/graphql`` OR body carries ``query`` +
    ``operationName``): the sanitized ``operationName`` (max 64 chars) or the
    name found in ``mutation Name`` / ``query Name``. RPC routes with a dot in
    the last segment (``/~backend/v3/sessions.signInWithAuthCode``) yield the
    identifier after the last dot, unless that suffix is a file suffix that
    can never be a method name (:data:`schemas.NON_RPC_SUFFIXES`).
    Plain REST paths yield ``""``.
    """
    body = body_json if isinstance(body_json, dict) else None
    lowered = path.lower().rstrip("/")
    is_graphql_route = lowered == "/graphql" or lowered.endswith("/graphql")
    has_graphql_body = (
        body is not None and isinstance(body.get("query"), str) and "operationName" in body
    )

    if is_graphql_route or has_graphql_body:
        if body is not None:
            operation_name = body.get("operationName")
            if isinstance(operation_name, str):
                cleaned = sanitize_field_key(operation_name)
                if cleaned is not None and len(cleaned) <= MAX_KEY_LENGTH:
                    return cleaned
            query_text = body.get("query")
            if isinstance(query_text, str):
                match = _GRAPHQL_NAME_RE.search(query_text)
                if match:
                    cleaned = sanitize_field_key(match.group(1))
                    if cleaned is not None and len(cleaned) <= MAX_KEY_LENGTH:
                        return cleaned
        return ""

    last_segment = path.rsplit("/", 1)[-1]
    if _ENCODED_URL_SCHEME_RE.search(last_segment):
        return ""
    if "." in last_segment:
        suffix = last_segment.rsplit(".", 1)[-1].lower()
        if suffix in NON_RPC_SUFFIXES:
            return ""
        method_name = last_segment.rsplit(".", 1)[-1]
        cleaned = sanitize_field_key(method_name)
        return cleaned if cleaned is not None else ""
    return ""


# ── body decoding ────────────────────────────────────────────────────────────


def _decompress(raw: bytes | None) -> bytes | None:
    """Gunzip ``raw`` when it carries the gzip magic, enforcing the cap.

    A corrupt gzip stream or a body that decompresses past
    :data:`MAX_DECOMPRESSED_BYTES` (zip bomb) is discarded as empty instead
    of raising.
    """
    if raw is None:
        return None
    if not raw.startswith(_GZIP_MAGIC):
        return raw
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gzip_file:
            data = gzip_file.read(MAX_DECOMPRESSED_BYTES + 1)
    except (OSError, EOFError, zlib.error):
        return b""
    if len(data) > MAX_DECOMPRESSED_BYTES:
        return b""
    return data


def _content_type(headers: Any) -> str | None:
    """Read ONLY the ``Content-Type`` header; never Authorization/cookies."""
    if not isinstance(headers, dict):
        return None
    for name, value in headers.items():
        if isinstance(name, str) and name.lower() == "content-type":
            return str(value)
    return None


def _named_header(headers: Any, wanted: str) -> str:
    """Read ONE named header (case-insensitive); every other header is untouched."""
    if not isinstance(headers, dict):
        return ""
    lowered = wanted.lower()
    for name, value in headers.items():
        if isinstance(name, str) and name.lower() == lowered:
            return "" if value is None else str(value)
    return ""


def _header_host(headers: Any, name: str) -> str:
    """``host[:port]`` lowercase of the ``Origin``/``Referer`` URL, else ``""``.

    Only the host is kept: credentials, path/query/fragment are dropped and so
    is any non-web scheme (``chrome-extension://``) or the literal ``null``
    origin. Only the default port of the scheme is removed (``:443`` https/wss,
    ``:80`` http/ws); any other port stays. Cookies and ``Authorization`` are
    never read.
    """
    raw = _named_header(headers, name).strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return ""
    scheme = (parts.scheme or "").lower()
    if scheme and scheme not in _WEB_SCHEMES:
        return ""
    if not parts.netloc:
        return ""
    host = (parts.hostname or "").lower()
    if not host:
        return ""
    if port is not None and _DEFAULT_PORTS.get(scheme) == port:
        port = None
    return f"{host}:{port}" if port is not None else host


def _normalized_authority(url: str) -> str:
    """``host[:port]`` lowercase of ``url``, in the persisted-host form.

    Same shape as ``classification.normalize_host(url)`` (which this module
    must NOT import at load time: ``classification`` imports THIS module, a
    cycle), computed here with ``urlsplit``: credentials/scheme/path are
    dropped, ONLY the default port of the scheme is removed, IPv6 comes back
    without brackets. Contracted divergence: a port that CANNOT BE READ
    (``https://a.test:abc/x``, ``:99999`` out of range) leaves the HOST ALONE
    — a weird URL never takes the run down. No cache on purpose: the key would
    be whole URLs (with their tokens) held in memory long after the session
    closed, and almost every URL is distinct anyway.
    """
    parts = urlsplit(url or "")
    try:
        host = parts.hostname or ""
    except ValueError:
        return ""  # malformed authority (bad IPv6 brackets): nothing usable
    try:
        port: int | None = parts.port
    except ValueError:
        port = None  # unreadable port: host alone, never crash the run
    if not host:
        return ""
    if port is not None and _DEFAULT_PORTS.get((parts.scheme or "").lower()) == port:
        return host
    return f"{host}:{port}" if port is not None else host


def _page_requested(headers: Any) -> bool:
    """Whether ``Sec-Fetch-Site`` says a page asked for the request (D20).

    Case-insensitive, surrounding whitespace ignored; the values
    ``same-origin``, ``same-site`` and ``cross-site`` count as page-requested.
    A person typing or a script send ``none`` (or no header): those are False.
    """
    value = _named_header(headers, "Sec-Fetch-Site").strip().lower()
    return value in _PAGE_REQUESTED_VALUES


def _remove_url_occurrences(text: str, needle: str) -> str:
    """Drop every occurrence of ``needle`` that stands alone as a token.

    An occurrence is removed unless it sits directly behind a ``<`` (with the
    route ``/h1``, ``</h1>`` is markup, not the requested path) or is directly
    followed by a letter, digit, ``_``, ``-`` or ``/`` (whole tokens only, so
    ``/api`` inside ``/apiary`` or ``/api/v1`` survives). After
    :data:`_MAX_URL_REMOVAL_REJECTIONS` occurrences of ONE variant cannot be
    removed, that variant stops being searched: rejected candidates advance
    the scan one character at a time, which is quadratic on hostile pages
    (D20). What was already removed stays removed, and every call (one
    per variant) gets its own budget. Linear scan otherwise.
    """
    if not needle:
        return text
    pieces: list[str] = []
    cursor = 0
    search_from = 0
    rejections = 0
    while True:
        index = text.find(needle, search_from)
        if index == -1:
            break
        end = index + len(needle)
        preceded_by_tag = index > 0 and text[index - 1] == "<"
        next_char = text[end] if end < len(text) else ""
        whole_token = not next_char or next_char not in _NOT_FOLLOWING
        if not preceded_by_tag and whole_token:
            pieces.append(text[cursor:index])
            cursor = end
            search_from = end
        else:
            rejections += 1
            if rejections >= _MAX_URL_REMOVAL_REJECTIONS:
                break  # give up on this variant; the rest of the page stays
            search_from = index + 1
    pieces.append(text[cursor:])
    return "".join(pieces)


def _scrub_volatile_strip(match: re.Match[str]) -> str:
    """Replace a maximal identifier-shaped strip WHOLE when it has a digit."""
    run = match.group(0)
    return _SCRUB_VOLATILE if _HAS_DIGIT_RE.search(run) else run


def _scrub_block_page_text(text: str, url: str) -> str:
    """Reduce a 401/403 HTML body to its stable skeleton (D20 fingerprints).

    Order (contract): HTML-entity unescape and ``\\/`` -> ``/`` (Akamai writes
    the URL with entities, Cloudflare with ``\\/``); then the requested URL,
    its path+query (ONLY when there is a query) and its bare path (only when
    it is not ``/`` — removing ``/`` would eat every slash of the markup and
    ``/`` vs ``/zz`` pages would fingerprint differently) are removed, each
    as-is, percent-encoded with ``quote(safe="")`` and ``quote(safe="/")``,
    longest first; then ONE volatility rule: every maximal run of
    ``[A-Za-z0-9+/=_.-]`` carrying any digit ``0-9`` is replaced WHOLE by the
    same private-use marker — dates, UUIDs, hex, numbers, IPs and base64 with
    no per-class rule and no minimum length (measured: Cloudflare's base64
    hour token escaped grouping and fingerprinted that page once per
    second). Everything runs in linear time: the HTML is written by the site
    being probed and must never hang the run.
    """
    with contextlib.suppress(ValueError):
        # A hostile numeric entity (&# followed by 4,300+ digits) trips
        # Python's int() limit inside unescape. Keep the RAW text: this HTML
        # is written by the site being probed and must never crash the run.
        text = html_lib.unescape(text)
    scrubbed = text.replace("\\/", "/")

    parts = urlsplit(url or "")
    query = parts.query
    path = parts.path
    bases: list[str] = [url]
    if query:
        bases.append(f"{path}?{query}")
    if path and path != "/":
        bases.append(path)
    variants: set[str] = set()
    for base in bases:
        if not base:
            continue
        variants.add(base)
        variants.add(quote(base, safe=""))
        variants.add(quote(base, safe="/"))
    for variant in sorted(variants, key=len, reverse=True):
        scrubbed = _remove_url_occurrences(scrubbed, variant)

    scrubbed = _VOLATILE_STRIP_RE.sub(_scrub_volatile_strip, scrubbed)
    return scrubbed


def _block_page_fingerprint(
    url: str,
    status_code: int | None,
    response_headers: Any,
    response_body: bytes | None,
) -> str:
    """sha256 fingerprint of a repeated block page, else ``""`` (D20).

    Only 401/403 responses whose ``Content-Type`` (up to ``;``) is
    ``text/html`` with a non-empty decompressed body get a fingerprint; the
    first :data:`MAX_BLOCK_PAGE_BYTES` bytes are read as UTF-8 with
    ``errors="replace"`` and reduced by :func:`_scrub_block_page_text`. The
    hash is all that is kept — never the body.
    """
    if status_code not in (401, 403):
        return ""
    content_type = (_content_type(response_headers) or "").split(";", 1)[0].strip().lower()
    if content_type != "text/html":
        return ""
    data = _decompress(response_body)
    if not data:
        return ""
    sample = data[:MAX_BLOCK_PAGE_BYTES].decode("utf-8", errors="replace")
    skeleton = _scrub_block_page_text(sample, url or "")
    return hashlib.sha256(skeleton.encode("utf-8")).hexdigest()


def _json_body(raw: bytes | None, content_type: str | None) -> Any | None:
    """Decode a (possibly gzipped) body to JSON when it is JSON.

    Decoding happens when ``Content-Type`` mentions JSON or when the payload
    sniff-looks like JSON (first non-whitespace byte is ``{`` or ``[``).
    UTF-8 decoding uses ``errors="replace"``; parse failures yield ``None``.
    """
    data = _decompress(raw)
    if not data:
        return None
    json_content = content_type is not None and "json" in content_type.lower()
    if not json_content and data.lstrip()[:1] not in (b"{", b"["):
        return None
    try:
        return json.loads(data.decode("utf-8", errors="replace"))
    except (ValueError, TypeError):
        return None


def _query_keys(url: str) -> list[str]:
    """Sanitized, order-preserving query parameter keys of ``url``."""
    keys: list[str] = []
    for raw_key, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        cleaned = sanitize_field_key(raw_key)
        if cleaned is not None and cleaned not in keys:
            keys.append(cleaned)
    return keys


# ── catalog ──────────────────────────────────────────────────────────────────


@dataclass
class CatalogFlow:
    """One traffic flow reduced to its PII-safe shape.

    ``origin_host``/``referer_host`` carry ONLY the ``host[:port]`` lowercase
    of the request's ``Origin``/``Referer`` headers (used to resolve the page
    that loaded an asset); cookies and ``Authorization`` are never read.

    D20 run signals (J3b), computed from data already read: ``authority`` is
    the persisted host form of the request URL (``normalize_host``, default
    port dropped, IPv6 without brackets — http and https stay together);
    ``page_requested`` says a page asked for the request (``Sec-Fetch-Site``
    ``same-origin``/``same-site``/``cross-site``) rather than a person or a
    script; ``block_page`` is the sha256 fingerprint of a 401/403 HTML error
    body (never the body itself), used to spot repeated block pages.
    """

    flow_id: int
    method: str
    host: str
    path: str
    status_code: int | None
    operation_key: str
    request_schema: dict[str, InferredValueType] = field(default_factory=dict)
    response_schema: dict[str, InferredValueType] = field(default_factory=dict)
    query_keys: list[str] = field(default_factory=list)
    origin_host: str = ""
    referer_host: str = ""
    authority: str = ""
    page_requested: bool = False
    block_page: str = ""


@dataclass
class TrafficCatalog:
    """All flows of one traffic database, in id order."""

    flows: list[CatalogFlow] = field(default_factory=list)


def _build_catalog_flow(
    flow_id: int,
    method: str,
    url: str,
    request_headers: Any,
    request_body: bytes | None,
    status_code: int | None,
    response_headers: Any,
    response_body: bytes | None,
) -> CatalogFlow | None:
    """One catalog row; ``None`` when ``urlsplit`` cannot split ``url`` (bad
    IPv6 brackets, NFKC-invalid netloc — D20): such a request stays OUT
    of the catalog and the rest of the load goes on. ONLY the parse is guarded
    — a real bug anywhere else in here must keep raising."""
    try:
        parts = urlsplit(url or "")
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    path = parts.path or "/"
    request_json = _json_body(request_body, _content_type(request_headers))
    response_json = _json_body(response_body, _content_type(response_headers))
    return CatalogFlow(
        flow_id=flow_id,
        method=(method or "").upper(),
        host=host,
        path=path,
        status_code=status_code,
        operation_key=extract_operation_key(path, request_json),
        request_schema=extract_json_schema_keys(request_json),
        response_schema=extract_json_schema_keys(response_json),
        query_keys=_query_keys(url),
        origin_host=_header_host(request_headers, "Origin"),
        referer_host=_header_host(request_headers, "Referer"),
        authority=_normalized_authority(url or ""),
        page_requested=_page_requested(request_headers),
        block_page=_block_page_fingerprint(url, status_code, response_headers, response_body),
    )


def _catalog_from_rows(rows: Sequence[Any]) -> TrafficCatalog:
    """CPU half of :func:`load_traffic_catalog_from_engine` (thread-safe).

    Per-flow JSON parsing + schema extraction: seconds of work on a real
    session, so it runs inside ``asyncio.to_thread`` — never on the event
    loop, where it would starve heartbeats and WebSocket relays.
    """
    flows: list[CatalogFlow] = []
    for row in rows:
        flow = _build_catalog_flow(
            row.id,
            row.method,
            row.url,
            row.request_headers,
            row.request_body,
            row.status_code,
            row.response_headers,
            row.response_body,
        )
        if flow is not None:
            flows.append(flow)  # unparsable URL: out of the catalog, run goes on
    return TrafficCatalog(flows=flows)


async def load_traffic_catalog_from_engine(engine: AsyncEngine) -> TrafficCatalog:
    """Load the traffic catalog through the SQLAlchemy async runtime."""
    statement = (
        select(
            FlowRecord.id,
            FlowRecord.method,
            FlowRecord.url,
            FlowRecord.request_headers,
            FlowRecord.request_body,
            FlowRecord.status_code,
            FlowRecord.response_headers,
            FlowRecord.response_body,
        )
        .order_by(FlowRecord.id)
    )
    async with engine.connect() as connection:
        result = await connection.execute(statement)
        rows = result.all()
    return await asyncio.to_thread(_catalog_from_rows, rows)


def load_traffic_catalog_from_sqlite(db_path: str | Path) -> TrafficCatalog:
    """Load the traffic catalog from a ``traffic.db`` file, read-only.

    Opens ``sqlite3.connect(f"file:...?mode=ro", uri=True)`` so the scan can
    never mutate the proxy database.
    """
    uri = f"file:{Path(db_path).as_posix()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    try:
        rows = connection.execute(
            "SELECT id, method, url, request_headers, request_body,"
            " status_code, response_headers, response_body"
            " FROM flows ORDER BY id"
        ).fetchall()
    finally:
        connection.close()

    flows: list[CatalogFlow] = []
    for row in rows:
        flow = _build_catalog_flow(
            row[0],
            row[1],
            row[2],
            _loads_headers(row[3]),
            row[4],
            row[5],
            _loads_headers(row[6]),
            row[7],
        )
        if flow is not None:
            flows.append(flow)  # unparsable URL: out of the catalog, run goes on
    return TrafficCatalog(flows=flows)


def _loads_headers(raw: Any) -> Any:
    """Parse a JSON header blob coming straight from SQLite."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


# ── diff ─────────────────────────────────────────────────────────────────────


@dataclass
class TrafficDiffResult:
    """Output of :func:`compute_traffic_diff`."""

    shadow_endpoints: list[EndpointEntry] = field(default_factory=list)
    blocked_endpoints: list[EndpointEntry] = field(default_factory=list)
    ghost_fields: list[GhostFieldEntry] = field(default_factory=list)


_BLOCKED_STATUSES = frozenset({401, 403, 404})

#: ``host_source`` values inferred after the bundle was sliced (not bundle facts):
#: their route-level fallback in the diff mirrors the ``host == ""`` one.
_INFERRED_HOST_SOURCES = frozenset({"page", "asset"})


def compute_traffic_diff(
    catalog: TrafficCatalog,
    js_endpoints: Sequence[EndpointEntry],
) -> TrafficDiffResult:
    """Compare JS endpoint candidates against observed traffic.

    - ``shadow_endpoints``: JS candidates whose
      ``(host, normalized_path, operation_key)`` key has zero hits in the
      catalog (host-less candidates — and candidates whose host was inferred,
      ``host_source`` ``page``/``asset`` — fall back to
      ``(normalized_path, operation_key)`` when NO host served that route;
      ``literal``/``config`` stay strict by their own host).
      ``body_keys``/``query_keys`` are re-sanitized on the way out.
    - ``blocked_endpoints``: observed groups whose statuses are all in
      ``{401, 403, 404}`` — ``high`` risk when any ``401/403``, ``medium``
      when only ``404`` — even when they never appear in ``js_endpoints``.
    - ``ghost_fields``: Write routes (POST/PUT/PATCH) paired with Read routes
      (GET) of the same ``(host, entity family)``; fields only ever sent by
      the reader are ``unsent_entity_field``, fields only ever written are
      ``blind_write_field``.
    """
    groups: dict[tuple[str, str, str], list[CatalogFlow]] = {}
    for flow in catalog.flows:
        key = (flow.host, normalize_path_template(flow.path), flow.operation_key)
        groups.setdefault(key, []).append(flow)

    shadow = _compute_shadow(js_endpoints, groups)
    blocked = _compute_blocked(groups)
    ghost_fields = _compute_ghost_fields(catalog)

    return TrafficDiffResult(shadow_endpoints=shadow, blocked_endpoints=blocked, ghost_fields=ghost_fields)


def _sanitize_keys(keys: Sequence[str]) -> list[str]:
    sanitized: list[str] = []
    for key in keys:
        cleaned = sanitize_field_key(key)
        if cleaned is not None and cleaned not in sanitized:
            sanitized.append(cleaned)
    return sanitized


def _operation_tail(operation_key: str) -> str:
    """Comparison form of an ``operation_key`` for the shadow lookup ONLY.

    The slicer publishes the full RPC suffix (``sessions.signIn``) while the
    traffic extractor keeps only the method after the last dot (``signIn``),
    so the lookup compares the trailing dotted segment of both sides. The
    normalized path is already part of the key, so two different routes never
    collide; a GraphQL operation name has no dot and compares unchanged. The
    published ``operation_key`` of either side is never rewritten.
    """
    return operation_key.rsplit(".", 1)[-1]


def _compute_shadow(
    js_endpoints: Sequence[EndpointEntry],
    groups: dict[tuple[str, str, str], list[CatalogFlow]],
) -> list[EndpointEntry]:
    """Candidates with zero hits in the catalog, with the inferred-host fallback.

    The discard by ``(host, normalized_path, operation_key)`` is STRICT for
    ``host_source`` ``literal``/``config`` (and for a host with no known
    source). When the host was inferred (``page``/``asset``) and has 0 hits,
    the same route-level fallback used for ``host == ""`` applies: the API may
    live on another host than the page that loaded the bundle. Operation keys
    are compared by their trailing dotted segment (:func:`_operation_tail`).
    """
    host_hits: Counter[tuple[str, str, str]] = Counter()
    route_hits: Counter[tuple[str, str]] = Counter()
    for (host, path, operation), flows in groups.items():
        tail = _operation_tail(operation)
        host_hits[(host, path, tail)] += len(flows)
        route_hits[(path, tail)] += len(flows)

    shadow: list[EndpointEntry] = []
    for endpoint in js_endpoints:
        normalized = normalize_path_template(endpoint.path_template)
        tail = _operation_tail(endpoint.operation_key)
        hit_count = host_hits.get((endpoint.host, normalized, tail), 0)
        if hit_count == 0 and (
            endpoint.host == "" or endpoint.host_source in _INFERRED_HOST_SOURCES
        ):
            hit_count = route_hits.get((normalized, tail), 0)
        if hit_count > 0:
            continue
        shadow.append(
            replace(
                endpoint,
                kind="shadow",
                body_keys=_sanitize_keys(endpoint.body_keys),
                query_keys=_sanitize_keys(endpoint.query_keys),
            )
        )
    return shadow


def _compute_blocked(
    groups: dict[tuple[str, str, str], list[CatalogFlow]],
) -> list[EndpointEntry]:
    blocked: list[EndpointEntry] = []
    for (host, normalized, operation_key), flows in groups.items():
        statuses = {flow.status_code for flow in flows if flow.status_code is not None}
        if not statuses or not statuses.issubset(_BLOCKED_STATUSES):
            continue
        method = Counter(flow.method for flow in flows).most_common(1)[0][0]
        risk: RiskLevel = "high" if statuses & {401, 403} else "medium"
        blocked.append(
            EndpointEntry(
                kind="blocked",
                method=method,
                host=host,
                path_template=normalized,
                operation_key=operation_key,
                risk=risk,
                observed_statuses=sorted(statuses),
                hit_count=len(flows),
            )
        )
    blocked.sort(key=lambda entry: (entry.host, entry.path_template, entry.operation_key))
    return blocked


def _merge_schemas(schemas: Sequence[dict[str, InferredValueType]]) -> dict[str, InferredValueType]:
    merged: dict[str, InferredValueType] = {}
    for schema in schemas:
        for key, value_type in schema.items():
            existing = merged.get(key)
            if existing is not None and existing != value_type:
                merged[key] = "unknown"
            else:
                merged[key] = value_type
    return merged


def _classify_field(key: str) -> RiskLevel:
    lowered = key.lower()
    if lowered in _LOW_RISK_KEYS:
        return "low"
    if any(marker in lowered for marker in _HIGH_RISK_MARKERS):
        return "high"
    return "medium"


def _entity_family(write_path: str, read_path: str | None) -> str:
    """Entity label for a write/read pairing.

    Exact path matches use the write path's last segment; alias matches
    (``user`` <-> ``userinfo``) collapse to the canonical ``user`` root.
    """
    if read_path is None:
        return write_path.rsplit("/", 1)[-1]
    write_last = write_path.rsplit("/", 1)[-1]
    read_last = read_path.rsplit("/", 1)[-1]
    if write_last == read_last:
        return write_last
    for alias_group in _ENTITY_ALIASES:
        if write_last in alias_group and read_last in alias_group:
            return "user"
    return write_last


def _sample_read_flow_id(read_flows: Sequence[CatalogFlow]) -> int:
    """Replayable read sample: the most recent 2xx, else the most recent flow.

    The sample is the flow ``pwnproxy-pro`` replays for the ``Write -> Read``
    cycle, so a 2xx wins even when an error flow came later; without any 2xx
    the most recent existing flow is returned.
    """
    successful = [
        flow.flow_id
        for flow in read_flows
        if flow.status_code is not None and 200 <= flow.status_code < 300
    ]
    if successful:
        return max(successful)
    return max(flow.flow_id for flow in read_flows)


def _compute_ghost_fields(catalog: TrafficCatalog) -> list[GhostFieldEntry]:
    """Pair Write routes with Read routes and diff their field keys.

    Pairing prefers an exact ``(host, normalized_path)`` match; otherwise it
    falls back to the same host with a final-segment noun alias (``user`` /
    ``userinfo``). A write route without any read counterpart produces no
    ghost fields. Body keys only (query keys are tracked in the catalog but
    entity fields live in bodies).
    """
    write_groups: dict[tuple[str, str], list[CatalogFlow]] = {}
    read_groups: dict[tuple[str, str], list[CatalogFlow]] = {}
    for flow in catalog.flows:
        normalized = normalize_path_template(flow.path)
        bucket = write_groups if flow.method in _WRITE_METHODS else read_groups if flow.method == "GET" else None
        if bucket is None:
            continue
        bucket.setdefault((flow.host, normalized), []).append(flow)

    ghost_fields: list[GhostFieldEntry] = []
    for (host, write_path), write_flows in sorted(write_groups.items()):
        read_pair = _find_read_counterpart(host, write_path, read_groups)
        if read_pair is None:
            continue
        read_host, read_path, read_flows = read_pair

        write_schema = _merge_schemas(flow.request_schema for flow in write_flows)
        # Error responses (>= 400) describe the error envelope, not the entity:
        # their keys (`code`, `message`, ...) would pollute `unsent_entity_field`.
        # Redirects (3xx) still contribute.
        read_schema = _merge_schemas(
            [
                flow.response_schema
                for flow in read_flows
                if flow.status_code is None or flow.status_code < 400
            ]
        )
        write_keys = set(write_schema)
        read_keys = set(read_schema)

        write_method = Counter(flow.method for flow in write_flows).most_common(1)[0][0]
        operation_key = next((flow.operation_key for flow in write_flows if flow.operation_key), "")
        sample_write_id = min(flow.flow_id for flow in write_flows)
        sample_read_id = _sample_read_flow_id(read_flows)
        entity_family = _entity_family(write_path, read_path)

        for field_key in sorted(read_keys - write_keys):
            ghost_fields.append(
                GhostFieldEntry(
                    direction="unsent_entity_field",
                    entity_family=entity_family,
                    write_method=write_method,
                    write_host=host,
                    write_path_template=write_path,
                    read_host=read_host,
                    read_path_template=read_path,
                    field_key=field_key,
                    operation_key=operation_key,
                    inferred_value_type=read_schema.get(field_key, "unknown"),
                    classification=_classify_field(field_key),
                    sample_write_flow_id=sample_write_id,
                    sample_read_flow_id=sample_read_id,
                )
            )
        for field_key in sorted(write_keys - read_keys):
            ghost_fields.append(
                GhostFieldEntry(
                    direction="blind_write_field",
                    entity_family=entity_family,
                    write_method=write_method,
                    write_host=host,
                    write_path_template=write_path,
                    read_host=read_host,
                    read_path_template=read_path,
                    field_key=field_key,
                    operation_key=operation_key,
                    inferred_value_type=write_schema.get(field_key, "unknown"),
                    classification=_classify_field(field_key),
                    sample_write_flow_id=sample_write_id,
                    sample_read_flow_id=sample_read_id,
                )
            )
    return ghost_fields


def _find_read_counterpart(
    host: str,
    write_path: str,
    read_groups: dict[tuple[str, str], list[CatalogFlow]],
) -> tuple[str, str, list[CatalogFlow]] | None:
    """Exact ``(host, path)`` match first, then final-segment noun aliases."""
    exact = read_groups.get((host, write_path))
    if exact:
        return host, write_path, exact

    write_last = write_path.rsplit("/", 1)[-1]
    candidates = [
        (read_host, read_path, flows)
        for (read_host, read_path), flows in read_groups.items()
        if read_host == host and read_path.rsplit("/", 1)[-1] in _aliases_for(write_last)
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda item: (len(item[1]), item[1]))
    return candidates[0]


def _aliases_for(segment: str) -> set[str]:
    for alias_group in _ENTITY_ALIASES:
        if segment in alias_group:
            return alias_group
    return {segment}