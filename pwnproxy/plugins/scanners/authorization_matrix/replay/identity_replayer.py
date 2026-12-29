"""Replay with another identity inside the core's documented extension point.

``RequestReplayer`` declares ``_build_request`` as the one hook a subclass may
override (``docs/plugin-architecture.md`` §8). This module does exactly that and
nothing else: the payload is irrelevant here (the mutation is *identity*, not a
payload), so the request is rebuilt from the captured flow with **only**
``Cookie``/``Authorization`` replaced and the same method, URL and body.

Everything that makes a replayer safe is inherited and untouched: the rate limit
(5 global, 2 per host), the timeouts, and the fact that the client belongs to the
core — the plugin never creates a connection object of its own, which is why the
replays do not come back through the proxy as new flows.

**Last line of defence.** No credential leaves this module towards a host its own
identity does not declare. :func:`point_for_flow` binds the identity to the point it
builds, and ``_build_request`` refuses (``HostNotPermittedError``, nothing sent) when
the point and the credentials disagree or when the point carries no identity at all.
The matrix already filters by host before it gets here; this check exists so that a
future caller which forgets that filter cannot leak a cookie by omission.

Credential values are read from the identity store and written to the HTTP header
only. They never reach a log, a finding or an error message; the ``origin``/``attacker``
fields of a finding carry the ``label``.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from pwnproxy.plugins.scanners.authorization_matrix.errors import HostNotPermittedError
from pwnproxy.plugins.scanners.authorization_matrix.hosts import host_key, permits
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import CREDENTIAL_HEADERS, TestIdentity
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan import urls
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer

#: Header that httpx recomputes from the body; a captured one may describe a
#: truncated body, so it is never copied over.
_LENGTH_HEADER = "content-length"


@dataclass
class ScopedPoint(InjectionPoint):
    """An injection point that knows which identity it was built for.

    Still an ``InjectionPoint`` — the core's ``replay``/``send_clean`` take that type
    and only read its fields — with one extra field the replayer checks before it
    builds a request. Subclassing keeps the mutation on our own object: no core class
    is patched, no attribute is attached to an object we do not own.
    """

    identity: TestIdentity | None = None


def bound_identity(point: InjectionPoint) -> TestIdentity | None:
    """The identity a point was built for (``None`` when it was not built here)."""
    if isinstance(point, ScopedPoint):
        return point.identity
    return None


def without_credentials(headers: dict[str, str]) -> dict[str, str]:
    """Copy ``headers`` without the credential headers and the length header."""
    stripped: dict[str, str] = {}
    for name, value in headers.items():
        lowered = name.lower()
        if lowered in {header.lower() for header in CREDENTIAL_HEADERS} or lowered == _LENGTH_HEADER:
            continue
        stripped[name] = value
    return stripped


def with_credentials(headers: dict[str, str], identity: TestIdentity) -> dict[str, str]:
    """Return the flow headers with ``identity``'s credential headers in place.

    The captured credentials (the origin's) are removed first: the anonymous
    identity therefore sends **no** credential at all, which is the whole point of
    "what does an unauthenticated visitor see?".
    """
    substituted = without_credentials(headers)
    substituted.update(dict(identity.credential_headers))
    return substituted


def point_for_flow(flow: Flow, identity: TestIdentity) -> ScopedPoint:
    """Build the injection point that carries one replay of ``flow`` as ``identity``.

    The point is not a payload injection point: it is the vehicle the core's
    ``replay(point, payload)`` needs, carrying the original request with the
    attacker's credentials already substituted. It is bound to ``identity`` so the
    replayer can refuse it if the host is not one the identity declares.

    Args:
        flow: Captured flow to replay.
        identity: Identity whose credentials the request goes out with.

    Returns:
        A point whose ``url`` is the captured one (the object of A is what the
        attacker tries to reach) and whose ``original_headers`` are the captured
        headers with only the credentials replaced.

    Raises:
        HostNotPermittedError: the flow goes to a host ``identity`` does not declare;
            the point is never built, so nothing can be sent.
    """
    key = host_key(flow.url)
    if not identity.is_anonymous and not permits(identity.hosts, key):
        raise HostNotPermittedError(identity.label, key or flow.url)
    body = flow.request_body.decode("utf-8", "replace") if flow.request_body else None
    path = urls.path_of(flow.url)
    return ScopedPoint(
        name=urls.object_identifier(path) or "",
        value=urls.object_identifier(path) or "",
        location="path",
        flow_id=str(flow.id),
        method=flow.method.upper(),
        url=flow.url,
        host=urls.netloc_of(flow.url),
        path=path,
        original_headers=with_credentials(dict(flow.request_headers), identity),
        original_body=body,
        identity=identity,
    )


class IdentityReplayer(RequestReplayer):
    """The core replayer, told to send the point's headers as they are.

    Subclassing ``RequestReplayer`` (instead of adding a parameter to it) is the
    contract: the core's rate limit, timeouts and client are inherited unchanged,
    and the only thing this class decides is the request that goes out.
    """

    def _build_request(
        self,
        point: InjectionPoint,
        payload: str = "",
        evasion_level: str = "none",
    ) -> httpx.Request:
        """Rebuild the captured request with the point's (already substituted) headers.

        Args:
            point: Point built by :func:`point_for_flow`, holding the URL, method,
                body and the headers of the attacker identity.
            payload: Unused: the matrix changes the identity, not a payload. Kept
                for signature compatibility with the core hook.
            evasion_level: Unused for the same reason.

        Returns:
            The request the core's client will send.

        Raises:
            HostNotPermittedError: the point carries no identity, or the host is not
                one the identity declares. Nothing is built in that case, so the
                core's send loop has nothing to send (it logs and returns ``None``,
                which the cell records as inconclusive).
        """
        identity = bound_identity(point)
        if identity is None:
            raise HostNotPermittedError("<unbound>", urls.netloc_of(point.url))
        key = host_key(point.url)
        if not identity.is_anonymous and not permits(identity.hosts, key):
            raise HostNotPermittedError(identity.label, key or point.url)
        content = point.original_body.encode("utf-8") if point.original_body else None
        return httpx.Request(
            point.method.upper(),
            point.url,
            headers=dict(point.original_headers),
            content=content,
        )
