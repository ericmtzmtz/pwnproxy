"""Replay a captured request with exactly one pollution transform.

The core declares ``RequestReplayer._build_request`` as the one hook a subclass may
override. This module overrides **that** and nothing else, so the client, the timeouts
and the rate limit stay in the core and the product never owns a connection.

The transform itself - the JSON payload, its three ``kind`` s and the bytes of the
request they rewrite - lives in :mod:`pwnproxy.shared.scan.pollution.transforms`;
this module adds the two pieces the detectors need on top of the core replayer:
:func:`point_for_flow` (the point that carries one replay) and
:class:`PollutionReplayer` (the hook that sends the transform).

**Nothing else changes.** The method, the URL, the body and every other header are the
ones captured; ``content-length`` is dropped - in any capitalisation - only when the
body changed, so the client recomputes it and the request never goes out with a false
length.

**No credentials are substituted here.** The request goes out as the operator's browser
sent it: these scanners test how the server resolves a duplicate, not who may reach
what.
"""

from __future__ import annotations

import httpx

from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint, _delete_header
from pwnproxy.shared.scan.pollution.transforms import (
    DuplicateHeader,
    DuplicateParam,
    PollutionPayloadError,
    Unchanged,
    duplicate_in_pairs,
    parse_payload,
    with_duplicate_header,
    with_duplicate_in_query,
)
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.scan.urls import netloc_of, path_of

__all__ = [
    "PollutionReplayer",
    "point_for_flow",
]


def point_for_flow(flow: Flow, name: str, value: str, location: str) -> InjectionPoint:
    """Build the point that carries one replay of ``flow`` for ``name``.

    The point is the vehicle the core's ``replay(point, payload)`` needs. It is built
    from the **captured** request - same method, URL, headers and body - so the only
    difference on the wire is the transform the replayer applies. No identity is
    involved and no credential is substituted.

    Args:
        flow: Flow the core delivered to the plugin.
        name: Parameter or header to duplicate.
        value: Its captured value (``""`` when the transform changes nothing).
        location: ``query``, ``body`` or ``header`` (validated by the replayer).

    Returns:
        A point whose ``original_headers``/``original_body`` are the captured ones.
    """
    body = flow.request_body.decode("utf-8", "replace") if flow.request_body else None
    return InjectionPoint(
        name=name,
        value=value,
        location=location,
        flow_id=str(flow.id),
        method=flow.method.upper(),
        url=flow.url,
        host=netloc_of(flow.url),
        path=path_of(flow.url),
        original_headers=dict(flow.request_headers),
        original_body=body,
    )


class PollutionReplayer(RequestReplayer):
    """The core replayer, told to send one parameter, one header, or the request as-is.

    Subclassing ``RequestReplayer`` is the contract: the core keeps the client, the
    timeouts and the rate limit, and the only decision here is the request that goes
    out.
    """

    def _build_request(
        self,
        point: InjectionPoint,
        payload: str = "",
        evasion_level: str = "none",
    ) -> httpx.Request:
        """Rebuild the captured request with the transform described by ``payload``.

        Args:
            point: Point built by :func:`point_for_flow`.
            payload: JSON transform built by one of the ``*_payload`` helpers.
            evasion_level: Unused: nothing here is an attack payload to disguise. Kept
                for signature compatibility with the core hook.

        Returns:
            The request the core's client will send.

        Raises:
            PollutionPayloadError: the transform is unknown or malformed, or a duplicated
                parameter is asked for a location without parameters.
        """
        transform = parse_payload(payload)
        body = _captured_body(point)
        if isinstance(transform, Unchanged):
            return httpx.Request(
                point.method.upper(),
                point.url,
                headers=list(point.original_headers.items()),
                content=body,
            )
        if isinstance(transform, DuplicateHeader):
            return httpx.Request(
                point.method.upper(),
                point.url,
                headers=with_duplicate_header(point.original_headers, transform),
                content=body,
            )
        return _duplicated_parameter_request(point, transform, body)


def _duplicated_parameter_request(
    point: InjectionPoint, transform: DuplicateParam, body: bytes | None
) -> httpx.Request:
    """Build the request whose ``query`` or ``body`` carries the duplicated parameter."""
    headers = dict(point.original_headers)
    if point.location == "query":
        url = with_duplicate_in_query(point.url, transform)
        content = body
    elif point.location == "body":
        url = point.url
        content = duplicate_in_pairs(point.original_body or "", transform).encode("utf-8")
    else:
        raise PollutionPayloadError(
            f"a duplicated parameter does not apply to a '{point.location}' point"
        )
    if content is not None:
        # The captured Content-Length is stale once the body changed, whatever
        # capitalisation it was written in; httpx keeps an explicit header as
        # given, so it goes and the client recomputes it.
        _delete_header(headers, "content-length")
    return httpx.Request(point.method.upper(), url, headers=headers, content=content)


def _captured_body(point: InjectionPoint) -> bytes | None:
    """The captured body as bytes (``None`` when the flow had none)."""
    return point.original_body.encode("utf-8") if point.original_body else None
