"""The CORS replayer: one captured request, one header fixed or removed.

Subclassing ``RequestReplayer`` is the contract: the core keeps the client, the
timeouts and the rate limit (5 in flight, 2 per host, 0.1 s between requests), and
this module overrides **only** the documented hook ``_build_request``. The plan
travels as JSON in the ``payload`` (the only channel the hook has), built by
:mod:`pwnproxy.plugins.scanners.cors.plan`:

* ``set-header`` - the named header is **replaced**: any captured occurrence is
  removed first (whatever its casing), so ``Origin`` is never sent twice;
* ``drop-header`` - the named header is removed; the private-data control is
  **one payload with several plans** - the ``set-header`` of the canary origin plus
  one ``drop-header`` per name of :data:`CREDENTIAL_STRIP_HEADERS` - applied in
  order;
* ``unchanged`` - the captured request played again with no transform.

**The method, the URL, the body and every other header are the ones captured** -
nothing else changes, and no credentials are substituted: the request goes out as the
operator's browser sent it, with one header fixed or removed. Nothing secret travels
in a payload: the canary origins are ours and random, and a plan never carries the
captured ``Cookie`` or ``Authorization`` values.
"""

from __future__ import annotations

import httpx

from pwnproxy.plugins.scanners.cors.plan import DropHeader, SetHeader, Unchanged, parse_payload
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.scan.urls import netloc_of, path_of

#: The credential headers the private-data control drops: the two identity
#: credentials (``Cookie`` and ``Authorization``) plus the four non-standard names
#: the control must also remove. One ``drop-header`` plan per name.
CREDENTIAL_STRIP_HEADERS: tuple[str, ...] = (
    "Cookie",
    "Authorization",
    "Proxy-Authorization",
    "X-API-Key",
    "X-Auth-Token",
    "X-Access-Token",
)


def point_for_flow(flow: Flow, origin: str = "") -> InjectionPoint:
    """Build the point that carries one replay of ``flow`` around ``Origin``.

    The point copies the **captured** request - same method, URL, headers and body -
    so the only difference on the wire is what the plan does to the header. No
    identity is involved and no credential is substituted.

    Args:
        flow: Flow the core delivered to the plugin.
        origin: The ``Origin`` value this replay sends (``""`` for the control that
            carries no plan of its own); it names the probe on the point, the plan
            still decides what goes on the wire.

    Returns:
        A point whose ``original_headers``/``original_body`` are the captured ones.
    """
    body = flow.request_body.decode("utf-8", "replace") if flow.request_body else None
    return InjectionPoint(
        name="Origin",
        value=origin,
        location="header",
        flow_id=str(flow.id),
        method=flow.method.upper(),
        url=flow.url,
        host=netloc_of(flow.url),
        path=path_of(flow.url),
        original_headers=dict(flow.request_headers),
        original_body=body,
    )


class CorsReplayer(RequestReplayer):
    """The core replayer, told which header of the captured request to fix or drop."""

    def _build_request(
        self,
        point: InjectionPoint,
        payload: str = "",
        evasion_level: str = "none",
    ) -> httpx.Request:
        """Rebuild the captured request with the header plan described by ``payload``.

        Args:
            point: Point built by :func:`point_for_flow`.
            payload: JSON plan (one document or an array of them) built by the helpers
                of :mod:`pwnproxy.plugins.scanners.cors.plan`.
            evasion_level: Unused: nothing here is an attack payload to disguise. Kept
                for signature compatibility with the core hook.

        Returns:
            The request the core's client will send.

        Raises:
            CorsPlanError: the plan is unknown or malformed - no request is built, and
                the core's send loop turns that into "nothing was sent" (``None``).
        """
        plans = parse_payload(payload)
        headers = dict(point.original_headers)
        for plan in plans:
            match plan:
                case SetHeader(name=name, value=value):
                    _replace_header(headers, name, value)
                case DropHeader(name=name):
                    _drop_header(headers, name)
                case Unchanged():
                    pass
        return httpx.Request(
            point.method.upper(),
            point.url,
            headers=headers,
            content=_captured_body(point),
        )


def _replace_header(headers: dict[str, str], name: str, value: str) -> None:
    """Fix ``name`` to ``value``, removing every captured occurrence first.

    The removal is what keeps the header from being sent twice: ``httpx`` has no
    stable notion of two values under one name, and a captured ``origin`` plus a set
    ``Origin`` would both reach the wire.
    """
    _drop_header(headers, name)
    headers[name] = value


def _drop_header(headers: dict[str, str], name: str) -> None:
    """Remove one header whatever its captured casing."""
    for key in [key for key in headers if key.lower() == name.lower()]:
        del headers[key]


def _captured_body(point: InjectionPoint) -> bytes | None:
    """The captured body as bytes (``None`` when the flow had none)."""
    return point.original_body.encode("utf-8") if point.original_body else None
