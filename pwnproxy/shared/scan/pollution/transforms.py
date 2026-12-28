"""The JSON transform of one replay: which bytes change, and which do not.

The core declares ``RequestReplayer._build_request`` as the one hook a subclass may
override. The hook receives the payload as a ``str``, so the transform travels as a
small JSON document and this module owns all three shapes of it:

.. code-block:: json

    {"kind": "duplicate-param", "name": "id", "first": "7", "second": "7pp3f9a1c2d"}
    {"kind": "duplicate-header", "name": "X-Forwarded-Host", "first": "a.test",
     "second": "a.testppMARKER"}
    {"kind": "unchanged"}

``first`` and ``second`` are the two values the parameter - or the header - is sent
with, in that order, so both rounds of a detector are the same shape: the control
sends the captured value twice (``first == second``) and the probe sends it plus its
marker.

``unchanged`` exists for the cache step: the only honest way to compare two responses
served under the same cache key is to send the **captured** request twice, with no
transform at all. It travels through the same hook as the other two, so the product
keeps one single send path.

**Nothing else changes.** The method, the URL, the body and every other header are
the ones captured; only the target parameter or header is rewritten, in place of its
first occurrence, and ``content-length`` is dropped **only when the body changed** so
the client recomputes it.

**No credentials are substituted anywhere here.** A request goes out as the operator's
browser sent it: these scanners observe how the server resolves a duplicate, not who
may reach what.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import quote_plus, unquote_plus

#: Parameter transform: the named parameter is sent twice.
PARAM_TRANSFORM = "duplicate-param"

#: Header transform: the named header is sent twice.
HEADER_TRANSFORM = "duplicate-header"

#: No transform: the captured request is replayed exactly as captured (cache step).
UNCHANGED_TRANSFORM = "unchanged"


class PollutionPayloadError(ValueError):
    """The transform handed to the replayer is not one this build implements.

    A ``ValueError`` on purpose: the core's send loop already treats any exception
    from ``_build_request`` as "nothing was sent" and returns ``None``, so a
    malformed transform can never become a request on the wire.
    """


@dataclass(frozen=True)
class DuplicateParam:
    """One duplicated parameter: its name and the two values, in order.

    Attributes:
        name: Parameter name as the captured request spells it (decoded).
        first: Value of the first pair sent.
        second: Value of the second pair sent (the marker in the probe round).
    """

    name: str
    first: str
    second: str


@dataclass(frozen=True)
class DuplicateHeader:
    """One duplicated header: its name and the two values, in order.

    Attributes:
        name: Header name as the operator configured it (case-insensitive on the wire).
        first: Value of the first occurrence sent.
        second: Value of the second occurrence sent (the marker in the probe round).
    """

    name: str
    first: str
    second: str


@dataclass(frozen=True)
class Unchanged:
    """The captured request, played again without a transform (the cache-step baseline)."""


#: Any transform :func:`parse_payload` may return.
Transform = DuplicateParam | DuplicateHeader | Unchanged


def duplicate_param_payload(name: str, first: str, second: str) -> str:
    """Build the JSON payload of one duplicated-parameter replay.

    Args:
        name: Parameter to repeat; it must be present in the captured request.
        first: Value of the first pair.
        second: Value of the second pair.

    Returns:
        The compact JSON document ``_build_request`` parses.
    """
    return json.dumps({"kind": PARAM_TRANSFORM, "name": name, "first": first, "second": second})


def duplicate_header_payload(name: str, first: str, second: str) -> str:
    """Build the JSON payload of one duplicated-header replay.

    Args:
        name: Header to repeat; it must be present in the captured request.
        first: Value of the first occurrence.
        second: Value of the second occurrence.

    Returns:
        The compact JSON document ``_build_request`` parses.
    """
    return json.dumps({"kind": HEADER_TRANSFORM, "name": name, "first": first, "second": second})


def unchanged_payload() -> str:
    """Build the JSON payload of a replay that changes nothing at all."""
    return json.dumps({"kind": UNCHANGED_TRANSFORM})


def parse_payload(payload: str) -> Transform:
    """Parse the JSON transform handed to ``replay(point, payload)``.

    Args:
        payload: The string a detector built with one of the builders above.

    Returns:
        The transform to apply.

    Raises:
        PollutionPayloadError: the payload is not JSON, is not an object, names a
            transform this build does not implement, has no parameter/header name, or
            its two values are not text.
    """
    try:
        document = json.loads(payload)
    except (TypeError, ValueError) as exc:
        raise PollutionPayloadError("the payload of a replay must be JSON") from exc
    if not isinstance(document, dict):
        raise PollutionPayloadError("the payload of a replay must be a JSON object")
    kind = document.get("kind")
    if kind == UNCHANGED_TRANSFORM:
        return Unchanged()
    if kind == PARAM_TRANSFORM:
        name, first, second = _two_values(document, "parameter")
        return DuplicateParam(name=name, first=first, second=second)
    if kind == HEADER_TRANSFORM:
        name, first, second = _two_values(document, "header")
        return DuplicateHeader(name=name, first=first, second=second)
    raise PollutionPayloadError(f"unsupported transform '{kind}'")


def _two_values(document: dict, what: str) -> tuple[str, str, str]:
    """Read the name and the two values of a duplicated ``what`` (``parameter``/``header``)."""
    name = document.get("name")
    if not isinstance(name, str) or not name:
        raise PollutionPayloadError(f"a duplicated {what} needs a name")
    first = document.get("first", "")
    second = document.get("second", "")
    if not isinstance(first, str) or not isinstance(second, str):
        raise PollutionPayloadError(f"the two values of a duplicated {what} must be text")
    return name, first, second


def with_duplicate_header(
    headers: Mapping[str, str], transform: DuplicateHeader
) -> list[tuple[str, str]]:
    """Rebuild the captured headers with ``transform.name`` sent exactly twice.

    The two occurrences replace the first appearance of the header, in place, and later
    repetitions of the same name are dropped, so the server always receives two values.
    Every other header is kept byte for byte. A list of pairs - not a dict - because the
    duplicated name has to survive into the request as two separate entries.

    Args:
        headers: The captured request headers.
        transform: The header and the two values.

    Returns:
        The header pairs to send, in order.
    """
    pairs: list[tuple[str, str]] = []
    placed = False
    for name, value in headers.items():
        if name.lower() != transform.name.lower():
            pairs.append((name, value))
            continue
        if placed:
            continue
        pairs.extend([(transform.name, transform.first), (transform.name, transform.second)])
        placed = True
    if not placed:
        pairs.extend([(transform.name, transform.first), (transform.name, transform.second)])
    return pairs


def with_duplicate_in_query(url: str, transform: DuplicateParam) -> str:
    """Return ``url`` with its query rebuilt around the duplicated parameter."""
    without_fragment, hash_mark, fragment = url.partition("#")
    base, question, query = without_fragment.partition("?")
    del question  # the query is replaced wholesale, never kept half-written
    rebuilt = duplicate_in_pairs(query, transform)
    return f"{base}?{rebuilt}{hash_mark}{fragment}"


def duplicate_in_pairs(raw: str, transform: DuplicateParam) -> str:
    """Rebuild a ``a=1&b=2`` string with ``transform.name`` sent exactly twice.

    The pair replaces the first occurrence of the parameter, in place, and any later
    occurrence of the same name is dropped, so the server always receives two values.
    Every other pair is kept byte for byte: a capture is not normalised on the way out.
    """
    pairs = [
        form_pair(transform.name, transform.first),
        form_pair(transform.name, transform.second),
    ]
    kept: list[str] = []
    placed = False
    for segment in raw.split("&"):
        if not segment:
            continue
        name, _, _ = segment.partition("=")
        if percent_decode(name) != transform.name:
            kept.append(segment)
            continue
        if placed:
            continue
        kept.extend(pairs)
        placed = True
    if not placed:
        kept.extend(pairs)
    return "&".join(kept)


def form_pair(name: str, value: str) -> str:
    """Render one ``application/x-www-form-urlencoded`` pair."""
    return f"{percent_encode(name)}={percent_encode(value)}"


def percent_encode(text: str) -> str:
    """Encode ``text`` as a form value (space as ``+``, RFC 3986 unreserved kept)."""
    return quote_plus(text)


def percent_decode(text: str) -> str:
    """Decode a form field name (``%XX`` escapes and ``+``)."""
    return unquote_plus(text, errors="replace")
