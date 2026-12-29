"""The one module of the stateful probes that puts a request on the wire.

Builds the point (host-checked, identity-bound) and sends it through the real
``IdentityReplayer`` against the loopback lab: nothing here mocks the replayer
under test, the same convention as ``test_matrix_cells.py``. ``TestSend`` also
proves the "fourth emitter": the cartographer's tested-route feed already fires
from inside ``shared/scan/replayer.py``'s ``_send()`` for every answered replay,
so ``stateful_sender.send`` gets it for free by delegating to the same
``replayer.replay()`` the identity-matrix cells use — no new call site needed.
"""

from __future__ import annotations

import pytest

from pwnproxy.plugins.scanners.authorization_matrix.errors import HostNotPermittedError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity, anonymous_identity
from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import IdentityReplayer
from pwnproxy.plugins.scanners.authorization_matrix.stateful_sender import point_for_url, point_for_write, send
from pwnproxy.shared import tested_routes
from pwnproxy.shared.models import Flow

from ._matrix_lab import Lab, Reply


def ana(host: str) -> TestIdentity:
    """Authenticated identity declared for ``host`` only."""
    return TestIdentity(
        label="ana",
        role_note="tenant-a user",
        credential_headers={"Cookie": "session=ana-SECRET"},
        hosts=(host,),
    )


class TestPointForUrl:
    def test_builds_a_scoped_point_bound_to_the_identity(self, lab: Lab):
        identity = ana(lab.host)

        point = point_for_url(lab.url("/api/admin/users"), "GET", identity)

        assert point.identity is identity
        assert point.method == "GET"
        assert point.url == lab.url("/api/admin/users")
        assert point.host == lab.host
        assert point.path == "/api/admin/users"
        assert point.location == "path"
        assert point.flow_id == ""
        assert point.original_body is None
        assert point.original_headers.get("Cookie") == "session=ana-SECRET"

    def test_the_anonymous_identity_sends_no_credential(self, lab: Lab):
        point = point_for_url(lab.url("/api/admin/users"), "GET", anonymous_identity())

        assert "Cookie" not in point.original_headers
        assert "Authorization" not in point.original_headers

    def test_refuses_a_host_the_identity_does_not_declare(self, lab: Lab):
        identity = ana("other-host.test")

        with pytest.raises(HostNotPermittedError):
            point_for_url(lab.url("/api/admin/users"), "GET", identity)


class TestPointForWrite:
    def _flow(self, lab: Lab, **overrides) -> Flow:
        values = {
            "id": "flow-1",
            "method": "PATCH",
            "url": lab.url("/api/orders/8812"),
            "request_headers": {"cookie": "session=victim-SECRET", "content-type": "application/json"},
            "status_code": 200,
            "response_headers": {"content-type": "application/json"},
            "response_body": b"{}",
        }
        values.update(overrides)
        return Flow(**values)

    def test_builds_a_scoped_point_from_the_flow_with_the_injected_body(self, lab: Lab):
        identity = ana(lab.host)
        flow = self._flow(lab)

        point = point_for_write(flow, identity, "PATCH", '{"isPro": true}')

        assert point.identity is identity
        assert point.method == "PATCH"
        assert point.url == flow.url
        assert point.location == "body"
        assert point.flow_id == "flow-1"
        assert point.original_body == '{"isPro": true}'
        # The victim's own captured credential never goes out as the attacker.
        assert point.original_headers.get("Cookie") == "session=ana-SECRET"

    def test_a_none_body_is_accepted_for_a_body_less_probe(self, lab: Lab):
        point = point_for_write(self._flow(lab), ana(lab.host), "PATCH", None)

        assert point.original_body is None

    def test_refuses_a_host_the_identity_does_not_declare(self, lab: Lab):
        identity = ana("other-host.test")

        with pytest.raises(HostNotPermittedError):
            point_for_write(self._flow(lab), identity, "PATCH", "{}")


class TestSend:
    pytestmark = pytest.mark.asyncio

    async def test_sends_through_the_replayer_and_feeds_the_tested_route_sink(self, lab: Lab):
        lab.route("GET", "/api/admin/users", Reply(200, "[]"))
        identity = ana(lab.host)
        point = point_for_url(lab.url("/api/admin/users"), "GET", identity)
        replayer = IdentityReplayer()
        recorded: list[tuple[str, str, str, int]] = []
        tested_routes.set_sink(
            lambda tool, method, url, status, body: recorded.append((tool, method, url, status))
        )
        try:
            response = await send(replayer, point)
        finally:
            tested_routes.set_sink(None)
            await replayer.close()

        assert response is not None
        assert response.status_code == 200
        assert lab.count("GET", "/api/admin/users") == 1
        # The shared replayer already records every answered probe as "scan";
        # this probe needs no new emitter to show up in the cartographer's
        # "never tested" view.
        assert recorded == [("scan", "GET", point.url, 200)]
