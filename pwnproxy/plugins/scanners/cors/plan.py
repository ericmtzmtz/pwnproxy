"""The JSON plan of one replay: which header changes, and which does not.

The core declares ``RequestReplayer._build_request`` as the one hook a subclass may
override, and the hook receives the payload as a ``str`` - so the plan travels as a
small JSON document and this module owns all three shapes of it::

    {"kind": "set-header", "name": "Origin", "value": "<scheme>://canario-3f2a9b1c.test"}
    {"kind": "drop-header", "name": "Cookie"}
    {"kind": "unchanged"}

``set-header`` **replaces** the named header (the replayer removes any captured
occurrence first, so the header is never sent twice); ``drop-header`` removes it;
``unchanged`` replays the captured request with no transform at all.

**The private-data control is one request with several plans**: it fixes the canary
``Origin`` **and** drops one credential header per name of
:data:`pwnproxy.plugins.scanners.cors.replayer.CREDENTIAL_STRIP_HEADERS` - six
``drop-header`` plans in the same document. So a payload is either one of the three
atomic shapes above or a JSON **array** of them, applied in order;
:func:`parse_payload` always returns the list.

**Nothing secret travels in a plan.** The canary origins are ours and random; a plan
never carries the captured ``Cookie`` or ``Authorization`` values.

This module is a deliberate **duplicate** of the plan machinery of the other scanner
families (same shape, no shared code): the pollution transforms duplicate parameters,
the JWT plans substitute a token slot, and here the plans fix or remove a header.
Keeping them apart is what lets each family evolve without touching the other.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass

#: Plan kind: the named header is replaced with the plan's value.
SET_HEADER = "set-header"

#: Plan kind: the named header is removed (the credential drop).
DROP_HEADER = "drop-header"

#: Plan kind: the captured request is replayed with no transform at all.
UNCHANGED = "unchanged"


class CorsPlanError(ValueError):
    """The plan handed to the replayer is not one this build implements.

    A ``ValueError`` on purpose: the core's send loop already treats any exception from
    ``_build_request`` as "nothing was sent" and returns ``None``, so an unknown plan can
    never become a request on the wire.
    """


@dataclass(frozen=True)
class SetHeader:
    """One header fixed to a value, replacing whatever the capture carried.

    Attributes:
        name: Header name to set (``Origin`` for the probes); the wire match is
            case-insensitive.
        value: The value the header carries - a canary origin or ``null``, never a
            captured credential.
    """

    name: str
    value: str


@dataclass(frozen=True)
class DropHeader:
    """One header removed from the captured request.

    Attributes:
        name: Header name to remove; the wire match is case-insensitive.
    """

    name: str


@dataclass(frozen=True)
class Unchanged:
    """The captured request, played again without a transform."""


#: Any plan :func:`parse_payload` may return.
Plan = SetHeader | DropHeader | Unchanged


def set_header_payload(name: str, value: str) -> str:
    """Build the JSON payload of one header replacement.

    Args:
        name: Header to fix (typically ``Origin``).
        value: The value it carries (a canary origin or ``null``).

    Returns:
        The compact JSON document ``_build_request`` parses.
    """
    return json.dumps({"kind": SET_HEADER, "name": name, "value": value})


def drop_header_payload(name: str) -> str:
    """Build the JSON payload of one header removal.

    Args:
        name: Header to remove (one of the credential names).

    Returns:
        The compact JSON document ``_build_request`` parses.
    """
    return json.dumps({"kind": DROP_HEADER, "name": name})


def unchanged_payload() -> str:
    """Build the JSON payload of a replay that changes nothing at all."""
    return json.dumps({"kind": UNCHANGED})


def plan_payload(plans: Sequence[Plan]) -> str:
    """Build the JSON payload of a replay that applies several plans in order.

    The private-data control is one such payload: the ``set-header`` of the canary
    origin followed by one ``drop-header`` per credential name.

    Raises:
        CorsPlanError: ``plans`` is empty - a replay with no plan at all is a bug, and
            it is refused here instead of silently sending the capture.
    """
    if not plans:
        raise CorsPlanError("a cors replay needs at least one plan")
    documents: list[dict] = []
    for plan in plans:
        match plan:
            case SetHeader(name=name, value=value):
                documents.append({"kind": SET_HEADER, "name": name, "value": value})
            case DropHeader(name=name):
                documents.append({"kind": DROP_HEADER, "name": name})
            case Unchanged():
                documents.append({"kind": UNCHANGED})
    return json.dumps(documents)


def parse_payload(payload: str) -> list[Plan]:
    """Parse the JSON plan handed to ``replay(point, payload)``.

    The document is either one atomic plan or an array of them (the private-data
    control); the result is always the list, in application order.

    Args:
        payload: The string a detector built with one of the builders above.

    Returns:
        One or more of :class:`SetHeader`, :class:`DropHeader`, :class:`Unchanged`.

    Raises:
        CorsPlanError: the payload is not JSON, is not an object or an array of them,
            is an empty array, or names a kind this build does not implement - an
            unknown plan produces no request.
    """
    try:
        document = json.loads(payload)
    except ValueError as exc:
        raise CorsPlanError(f"the replay payload is not JSON: {exc}") from exc
    if isinstance(document, dict):
        return [_parse_one(document)]
    if isinstance(document, list):
        if not document:
            raise CorsPlanError("a cors plan list cannot be empty")
        return [_parse_one(entry) for entry in document]
    raise CorsPlanError("the replay payload must be a JSON object or an array of them")


def _parse_one(document: object) -> Plan:
    """One JSON document as a plan, or a refusal naming what is wrong."""
    if not isinstance(document, dict):
        raise CorsPlanError("every cors plan must be a JSON object")
    kind = document.get("kind")
    if kind == SET_HEADER:
        return _parsed_set_header(document)
    if kind == DROP_HEADER:
        return _parsed_drop_header(document)
    if kind == UNCHANGED:
        return Unchanged()
    raise CorsPlanError(f"unknown cors plan kind {kind!r}")


def _parsed_set_header(document: dict) -> SetHeader:
    """The ``set-header`` document as a plan, or a refusal naming what is wrong."""
    name = document.get("name")
    value = document.get("value")
    if not isinstance(name, str) or not name:
        raise CorsPlanError("a set-header plan needs a non-empty 'name' string")
    if not isinstance(value, str):
        raise CorsPlanError("a set-header plan needs a 'value' string")
    return SetHeader(name=name, value=value)


def _parsed_drop_header(document: dict) -> DropHeader:
    """The ``drop-header`` document as a plan, or a refusal naming what is wrong."""
    name = document.get("name")
    if not isinstance(name, str) or not name:
        raise CorsPlanError("a drop-header plan needs a non-empty 'name' string")
    return DropHeader(name=name)
