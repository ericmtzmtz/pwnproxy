"""The one module of the stateful probes that puts a request on the wire.

Both probes (shadow routes and ghost fields) send through :func:`send`, the single
``replay`` call of this family outside the identity-matrix cells, and every point is
built here — :func:`point_for_url` for a URL the session never sent,
:func:`point_for_write` for a captured write with its body replaced. Both run the
host rule of design D4 before building anything: an identity whose declaration does
not allow the host gets a
:class:`~pwnproxy.plugins.scanners.authorization_matrix.errors.HostNotPermittedError`
and nothing is sent.

The guard ``tests/architecture/test_single_send_path.py`` pins this: no other module
of this family calls ``replay``/``send_clean``, and this one names ``point_for_flow``
as its builder. The rate limit, the timeouts and the client belong to the core's
:class:`~pwnproxy.shared.scan.replayer.RequestReplayer` — never created here. The
shared replayer's ``_send()`` already records every answered probe as a tested route
(``tool="scan"``); delegating to :meth:`~pwnproxy.shared.scan.replayer.RequestReplayer.replay`
is what the cartographer's "never tested" view needs, with no call added here.
"""

from __future__ import annotations

import httpx

from pwnproxy.plugins.scanners.authorization_matrix.errors import HostNotPermittedError
from pwnproxy.plugins.scanners.authorization_matrix.hosts import host_key, permits
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import (
    ScopedPoint,
    point_for_flow,
    with_credentials,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan import urls
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer

#: The builders this module exposes; ``point_for_flow`` is re-exported so the guard
#: sees this module naming the matrix's builder (and callers have one import).
__all__ = [
    "point_for_flow",
    "point_for_url",
    "point_for_write",
    "send",
]


def _checked(url: str, identity: TestIdentity) -> str:
    """The host key of ``url``, refusing it when ``identity`` does not declare it.

    Raises:
        HostNotPermittedError: the identity is authenticated and does not declare
            the host; the caller builds nothing, so nothing can be sent.
    """
    key = host_key(url)
    if not identity.is_anonymous and not permits(identity.hosts, key):
        raise HostNotPermittedError(identity.label, key or url)
    return key


def point_for_url(url: str, method: str, identity: TestIdentity) -> ScopedPoint:
    """Build the point of a request the session never captured (a shadow route).

    Args:
        url: Absolute URL assembled from the map and an observed flow of the host.
        method: Safe method to send (the caller filters; GET/HEAD/OPTIONS only).
        identity: Identity whose credentials the request goes out with.

    Returns:
        A point bound to ``identity`` carrying the URL, the method and no body.

    Raises:
        HostNotPermittedError: the host is not one ``identity`` declares.
    """
    _checked(url, identity)
    path = urls.path_of(url)
    return ScopedPoint(
        name=urls.object_identifier(path) or "",
        value=urls.object_identifier(path) or "",
        location="path",
        flow_id="",
        method=method.upper(),
        url=url,
        host=urls.netloc_of(url),
        path=path,
        original_headers=with_credentials({}, identity),
        original_body=None,
        identity=identity,
    )


def point_for_write(
    flow: Flow,
    identity: TestIdentity,
    method: str,
    body: str | None,
) -> ScopedPoint:
    """Build the point of a captured write with its method and body replaced.

    The ghost-field probe writes through the captured write request: same URL and
    captured headers (credentials substituted), the map's method and an injected
    JSON body instead of the captured one.

    Args:
        flow: Captured write flow (the sample the cartographer mapped).
        identity: Identity whose credentials the write goes out with.
        method: Method to send (the mapped write method, upper-cased).
        body: Injected request body as text, or ``None`` for no body.

    Returns:
        A point bound to ``identity`` carrying the flow's URL.

    Raises:
        HostNotPermittedError: the host is not one ``identity`` declares.
    """
    _checked(flow.url, identity)
    path = urls.path_of(flow.url)
    return ScopedPoint(
        name=urls.object_identifier(path) or "",
        value=urls.object_identifier(path) or "",
        location="body",
        flow_id=str(flow.id),
        method=method.upper(),
        url=flow.url,
        host=urls.netloc_of(flow.url),
        path=path,
        original_headers=with_credentials(dict(flow.request_headers), identity),
        original_body=body,
        identity=identity,
    )


async def send(
    replayer: RequestReplayer,
    point: InjectionPoint,
    payload: str = "",
) -> httpx.Response | None:
    """The one ``replay`` call of the stateful probes.

    Args:
        replayer: The session's replayer (the matrix runner's, rate limit included).
        point: A point built by this module (host-checked, identity-bound).
        payload: Unused by the product's replayer; kept for the core's signature.

    Returns:
        The response, or ``None`` when the core's send loop could not send it.
    """
    return await replayer.replay(point, payload)
