"""In-memory fakes for the stateful probes: the session window and the wire.

Same convention as ``tests/scanners/_fake_replayer.py`` used across the other
scanner suites: the fakes replace the **network** and the **session database**,
never the code under test. The points are the real ones ``stateful_sender``
builds (host rule included, proved separately in ``test_stateful_sender.py``
against a real loopback lab), the bodies are really parsed as JSON, and a wrong
transform fails here instead of hiding behind a mock.

``FakeSessionReader`` implements the exact protocol of the core's
``SessionReader`` (``pwnproxy.plugins.core.session_reader``): the same
properties and the same async methods with the same keyword-only arguments,
answering from in-memory lists. ``RecordingReplayer`` records every
``(point, payload)`` and answers from a callable the test writes.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlparse

import httpx

from pwnproxy.plugins.core.session_reader import MappedEndpoint, MappedGhostField
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity, anonymous_identity
from pwnproxy.services.session.scope_match import matches_in_scope, matches_out_of_scope
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint

#: The host the test identities declare (and the one the fake traffic lives on).
HOST = "app.client.test"

#: A host nobody declares: the sacred rule must keep every request away from it.
OUTSIDE_HOST = "partner.test"

#: The credential canary: it may never appear in a summary or a finding.
CANARY = "SECRET-CANARY-VALUE"


def resp(status: int = 200, body: str = "", content_type: str = "application/json") -> httpx.Response:
    """Build the response a scripted target answers with."""
    headers = {"content-type": content_type} if content_type else {}
    return httpx.Response(status_code=status, content=body.encode("utf-8"), headers=headers)


def identity(label: str = "ana", host: str = HOST, **values: Any) -> TestIdentity:
    """One authenticated identity declaring ``host`` and carrying the canary cookie."""
    return TestIdentity(
        label=label,
        hosts=(host,),
        credential_headers={"Cookie": f"session={CANARY}"},
        **values,
    )


def identities(*labels: str) -> list[TestIdentity]:
    """The anonymous identity plus one authenticated identity per label."""
    return [anonymous_identity(), *(identity(label) for label in labels)]


def flow(
    id: int,
    url: str,
    method: str = "GET",
    body: str | None = None,
    status: int = 200,
) -> Flow:
    """One captured flow, the shape the core's ``SessionReader`` hands out."""
    return Flow(
        id=str(id),
        method=method,
        url=url,
        request_headers={"content-type": "application/json"} if method != "GET" else {},
        request_body=body.encode("utf-8") if body is not None else None,
        status_code=status,
        response_headers={"content-type": "application/json"},
        response_body=None,
        tls=True,
        session_id="test-session",
    )


def endpoint(
    method: str = "GET",
    host: str = HOST,
    path_template: str = "/api/thing",
    risk: str = "medium",
    sink_tags: tuple[str, ...] = (),
    **values: Any,
) -> MappedEndpoint:
    """One shadow endpoint of the cartographer map."""
    return MappedEndpoint(
        kind="shadow", method=method, host=host, path_template=path_template, risk=risk, sink_tags=sink_tags, **values
    )


def ghost(
    field_key: str = "field",
    inferred_value_type: str = "string",
    classification: str = "medium",
    write_method: str = "POST",
    write_host: str = HOST,
    read_host: str = HOST,
    sample_write_flow_id: int = 1,
    sample_read_flow_id: int = 2,
    **values: Any,
) -> MappedGhostField:
    """One ghost field of the cartographer map, with both sample flows."""
    return MappedGhostField(
        direction="write-only",
        entity_family="order",
        write_method=write_method,
        write_host=write_host,
        write_path_template="/api/orders",
        read_host=read_host,
        read_path_template="/api/orders/42",
        field_key=field_key,
        inferred_value_type=inferred_value_type,
        classification=classification,
        sample_write_flow_id=sample_write_flow_id,
        sample_read_flow_id=sample_read_flow_id,
        **values,
    )


#: The captured write and read flows the ghost field samples point at.
WRITE_FLOW = flow(1, f"https://{HOST}/api/orders", method="POST", body='{"id": 42}')
READ_FLOW = flow(2, f"https://{HOST}/api/orders/42")


class FakeScope:
    """A live ``ScopeConfig`` stand-in: ``target_blocked_reason`` only.

    Implements the exact rule of ``ScopeConfig.target_blocked_reason`` over the
    two pattern lists: scope off -> ``scope_off``, no include rules ->
    ``scope_no_rules``, out of the lists -> ``out_of_scope``, otherwise ``None``.
    The lists are read on every call, so a test can change the scope between two
    sends (the probes judge right before each one).
    """

    def __init__(
        self,
        in_scope: Sequence[str] = (),
        out_of_scope: Sequence[str] = (),
        enabled: bool = True,
    ) -> None:
        self.in_scope = list(in_scope)
        self.out_of_scope = list(out_of_scope)
        self.enabled = enabled

    def target_blocked_reason(self, url: str) -> str | None:
        if not self.enabled:
            return "scope_off"
        if not self.in_scope:
            return "scope_no_rules"
        if matches_out_of_scope(self.out_of_scope, url):
            return "out_of_scope"
        if matches_in_scope(self.in_scope, url):
            return None
        return "out_of_scope"


def default_scope(host: str = HOST) -> FakeScope:
    """A scope that admits ``host`` (and nothing else): the usual test scope."""
    return FakeScope(in_scope=[host])


class FakeSessionReader:
    """The core's ``SessionReader`` protocol, answered from memory."""

    def __init__(
        self,
        endpoints: Sequence[MappedEndpoint] = (),
        ghosts: Sequence[MappedGhostField] = (),
        flows: Sequence[Flow] = (),
        has_session: bool = True,
        scope: FakeScope | None = None,
    ) -> None:
        self._endpoints = list(endpoints)
        self._ghosts = list(ghosts)
        self._flows = list(flows)
        self._has_session = has_session
        if scope is None:
            scope = self._default_scope()
        self.scope = scope
        self.endpoint_calls: list[dict[str, Any]] = []
        self.scope_calls: list[str] = []

    def _default_scope(self) -> FakeScope:
        """The scope a real session would have: admit the host being probed.

        A test whose traffic lives on the fake ``HOST`` (or on the real loopback
        lab that replaces it) gets an include rule for that host; a test whose
        only host is the undeclared one (``OUTSIDE_HOST``) keeps the usual
        ``HOST`` rule, so the sacred-rule skip stays the reason nothing is sent.
        """
        hosts = {urlparse(row.url).hostname for row in self._flows}
        hosts |= {row.write_host for row in self._ghosts} | {row.read_host for row in self._ghosts}
        hosts.discard(None)
        hosts.discard(OUTSIDE_HOST)
        if "127.0.0.1" in hosts:
            return FakeScope(in_scope=["127.0.0.1"])
        return default_scope()

    @property
    def has_active_session(self) -> bool:
        return self._has_session

    def target_blocked_reason(self, url: str) -> str | None:
        self.scope_calls.append(url)
        return self.scope.target_blocked_reason(url)

    @property
    def active_session_name(self) -> str | None:
        return "test-session" if self._has_session else None

    async def list_endpoints(
        self, *, kind: str | None = None, host: str | None = None, risk: str | None = None, limit: int = 200
    ) -> list[MappedEndpoint]:
        self.endpoint_calls.append({"kind": kind, "host": host, "risk": risk, "limit": limit})
        rows = self._endpoints
        if kind is not None:
            rows = [row for row in rows if row.kind == kind]
        if host is not None:
            rows = [row for row in rows if row.host == host]
        if risk is not None:
            rows = [row for row in rows if row.risk == risk]
        return rows[:limit]

    async def list_ghost_fields(
        self, *, host: str | None = None, risk: str | None = None, limit: int = 200
    ) -> list[MappedGhostField]:
        rows = self._ghosts
        if host is not None:
            rows = [row for row in rows if host in (row.write_host, row.read_host)]
        return rows[:limit]

    async def get_flow(self, flow_id: int) -> Flow | None:
        for item in self._flows:
            if item.id == str(flow_id):
                return item
        return None

    async def list_recent_flows(
        self, *, host: str | None = None, method: str | None = None, limit: int = 100
    ) -> list[Flow]:
        rows = self._flows
        if host:
            wanted = host.lower()
            rows = [row for row in rows if (urlparse(row.url).hostname or "").lower() == wanted]
        if method:
            rows = [row for row in rows if row.method.upper() == method.upper()]
        return rows[:limit]


class RecordingReplayer:
    """The ``replay`` half of ``RequestReplayer``: records and answers from a callable."""

    def __init__(self, responder: Callable[[InjectionPoint], httpx.Response | None]) -> None:
        self.responder = responder
        self.calls: list[tuple[InjectionPoint, str]] = []

    async def replay(
        self, point: InjectionPoint, payload: str = "", timeout: float = 5.0, evasion_level: str = "none"
    ) -> httpx.Response | None:
        del timeout, evasion_level  # the fake has no clock and no evasion
        self.calls.append((point, payload))
        return self.responder(point)

    async def close(self) -> None:
        """Mirror ``RequestReplayer.close``; the fake owns no client."""
        return None


class GhostTarget:
    """A target that stores what was written and reads it back (persistence on)."""

    def __init__(self, before: dict[str, Any]) -> None:
        self.store = dict(before)
        self.writes: list[dict[str, Any]] = []

    def __call__(self, point: InjectionPoint) -> httpx.Response:
        if point.method.upper() == "GET":
            return resp(200, json.dumps(self.store))
        if point.original_body:
            body = json.loads(point.original_body)
            self.writes.append(body)
            self.store.update(body)
        return resp(200, '{"ok": true}')


class IgnoringTarget:
    """A target whose write answers 200 but changes nothing (the false positive)."""

    def __init__(self, before: dict[str, Any]) -> None:
        self.answer = json.dumps(before)

    def __call__(self, point: InjectionPoint) -> httpx.Response:
        if point.method.upper() == "GET":
            return resp(200, self.answer)
        return resp(200, '{"ok": true}')


class RefusingTarget:
    """A target that refuses the write with 403 (the clean cut)."""

    def __init__(self, before: dict[str, Any]) -> None:
        self.answer = json.dumps(before)
        self.methods: list[str] = []

    def __call__(self, point: InjectionPoint) -> httpx.Response:
        self.methods.append(point.method.upper())
        if point.method.upper() == "GET":
            return resp(200, self.answer)
        return resp(403, '{"error": "denied"}')
