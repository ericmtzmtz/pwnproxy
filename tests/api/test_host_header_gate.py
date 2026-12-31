"""Host-header verdict in Repeater raw mode and Intruder (task 0.3).

Same rule as ``test_scan_host_scope.py``: a token that is not ``full`` gets
the ``Host`` header judged against the live scope, with the one exception of
a live OOB DNS canary ``Host`` (``<token>.<dns domain>``). The counting
loopback server proves a refusal by the absence of a connection, and an
allowance by the exact bytes received (the canary value carried as ``Host``,
the connection still going to the original target).
"""

# ruff: noqa: F811

from __future__ import annotations

import time

import pytest

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import (
    TARGET_OUT_OF_SCOPE,
    build_target_blocked_message,
)
from pwnproxy.shared import canary as canary_module
from pwnproxy.shared import dns_server as dns_server_module

from ._repeater_raw_fakes import agent_app, loopback, raw_app  # noqa: F401
from .test_scope_gate import (  # noqa: F401
    _CountingServer,
    _intruder_body,
    _poll_attack,
    _wordlist,
    intruder_scene,
)

DNS_DOMAIN = "oob.pwnproxy.local"


def _detail(reason: str, job: str, urls: list[str]) -> dict:
    return {
        "reason": reason,
        "message": build_target_blocked_message(reason, job=job, urls=urls),
        "urls": urls,
    }


def _scope(enabled: bool, in_scope: list[str]) -> ScopeConfig:
    return ScopeConfig({"enabled": enabled, "in_scope": in_scope})


@pytest.fixture(autouse=True)
def _fresh_registry_and_dns(monkeypatch):
    """Clean global canary registry and a running fake DNS server per test."""
    monkeypatch.setattr(canary_module, "_registry", canary_module.CanaryRegistry())
    monkeypatch.setattr(
        dns_server_module,
        "_server",
        type("FakeDns", (), {"domain": DNS_DOMAIN, "is_running": True})(),
    )


def _live_host(created_at: float | None = None, ttl_s: float = 60.0) -> str:
    canary = canary_module.get_registry().create("host-gate", ttl_s=ttl_s)
    if created_at is not None:
        canary.created_at = created_at
    return f"{canary.token}.{DNS_DOMAIN}"


# --- Repeater raw_http1 (the mode where the Host can diverge) ---------------


class TestRepeaterRawHostGate:
    """The raw-mode Host gate, exercised with an ``agent`` token.

    ``agent`` cannot send for real (``403`` over the token gate), so the gate
    is reached through ``dry_run=true``: a refusal is still proven by the
    ``409``/``422`` answer and the empty ``creates``, and an allowance by the
    plan's ``target_url`` and the absence of the ``403``.
    """

    def _raw(self, port: int, host: str) -> str:
        return f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"

    def _send(self, client, port: int, host: str):
        raw = self._raw(port, host)
        return client.post(
            "/api/v1/repeater/send",
            json={
                "raw_request": raw,
                "wire_mode": "raw_http1",
                "url": f"http://127.0.0.1:{port}",
                "dry_run": True,
            },
        )

    def test_agent_foreign_host_is_refused_and_no_task_is_created(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        with loopback() as server:
            r = self._send(client, server.port, "evil.example")
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(
                TARGET_OUT_OF_SCOPE, "Repeater", ["http://evil.example"]
            )
            assert server.connection_count == 0
            assert store.creates == []

    def test_agent_live_canary_host_is_allowed_in_the_plan(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        host = _live_host()
        with loopback() as server:
            r = self._send(client, server.port, host)
            assert r.status_code == 200, r.text
            assert r.json()["dry_run"] is True
            assert r.json()["target_url"] == f"http://127.0.0.1:{server.port}"
            assert server.connection_count == 0
            assert store.creates == []

    def test_agent_expired_canary_host_is_refused(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        host = _live_host(created_at=time.time() - 61)
        with loopback() as server:
            r = self._send(client, server.port, host)
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(
                TARGET_OUT_OF_SCOPE, "Repeater", [f"http://{host}"]
            )
            assert store.creates == []

    def test_agent_unminted_canary_lookalike_host_is_refused(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        host = f"0123456789abcdef.{DNS_DOMAIN}"
        with loopback() as server:
            r = self._send(client, server.port, host)
            assert r.status_code == 422
            assert store.creates == []

    def test_full_token_foreign_host_is_unchanged(self, raw_app):
        """A ``full`` token keeps the historical verdict (``is_in_scope``)."""
        client, store, mgr = raw_app
        mgr.scope = _scope(True, ["127.0.0.1:*", "evil.example"])
        with loopback() as server:
            raw = self._raw(server.port, "evil.example")
            r = client.post(
                "/api/v1/repeater/send",
                json={"raw_request": raw, "wire_mode": "raw_http1", "url": f"http://127.0.0.1:{server.port}"},
            )
            # ``full`` is never passed through ``judge_host_header``: the Host
            # verdict is not applied, so a scope that admits the host is
            # accepted and the send reaches the loopback server (an explicit
            # ``url`` keeps the connection on 127.0.0.1 while the bytes carry
            # the foreign ``Host``).
            assert r.status_code == 200, r.text
            assert server.connection_count == 1
            assert b"Host: evil.example" in server.records[0]


# --- Repeater standard mode (httpx): absolute-form target + Host header ------
#
# The standard mode sends for real with an ``agent`` token (there is no 403
# gate here). With an absolute-form request target the gate judges the URL
# host, while httpx sends the ``Host`` header value as written — so the Host
# verdict must run too, every Host header of the request.


class TestRepeaterStandardHostGate:
    def _absolute(self, port: int, host: str, header_name: str = "Host") -> str:
        return f"GET http://127.0.0.1:{port}/a HTTP/1.1\r\n{header_name}: {host}\r\n\r\n"

    def test_agent_absolute_form_with_a_foreign_host_is_refused_nothing_sent(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        with loopback() as server:
            r = client.post(
                "/api/v1/repeater/send", json={"raw_request": self._absolute(server.port, "evil.example")}
            )
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(
                TARGET_OUT_OF_SCOPE, "Repeater", ["http://evil.example/a"]
            )
            assert server.connection_count == 0
            assert store.creates == []

    def test_agent_absolute_form_with_an_allowed_host_and_a_foreign_lowercase_host_is_refused(
        self, agent_app
    ):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        with loopback() as server:
            raw = (
                f"GET http://127.0.0.1:{server.port}/a HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                "host: evil.example\r\n\r\n"
            )
            r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(
                TARGET_OUT_OF_SCOPE, "Repeater", ["http://evil.example/a"]
            )
            assert server.connection_count == 0
            assert store.creates == []

    def test_agent_absolute_form_with_a_matching_host_is_sent(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        with loopback() as server:
            raw = (
                f"GET http://127.0.0.1:{server.port}/a HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n\r\n"
            )
            r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
            assert r.status_code == 200, r.text
            assert server.connection_count == 1
            assert server.records[0].startswith(b"GET /a HTTP/1.1\r\n")

    def test_agent_absolute_form_with_a_live_canary_host_is_sent(self, agent_app):
        client, store, mgr = agent_app
        mgr.scope = _scope(True, ["127.0.0.1:*"])
        host = _live_host()
        with loopback() as server:
            raw = (
                f"GET http://127.0.0.1:{server.port}/a HTTP/1.1\r\n"
                f"Host: {host}\r\n\r\n"
            )
            r = client.post("/api/v1/repeater/send", json={"raw_request": raw})
            assert r.status_code == 200, r.text
            assert server.connection_count == 1

    def test_full_token_absolute_form_with_a_foreign_host_is_sent_as_before(self, raw_app):
        client, store, mgr = raw_app
        mgr.scope = _scope(True, ["127.0.0.1:*", "evil.example"])
        with loopback() as server:
            r = client.post(
                "/api/v1/repeater/send", json={"raw_request": self._absolute(server.port, "evil.example")}
            )
            assert r.status_code == 200, r.text
            assert server.connection_count == 1
            assert b"Host: evil.example" in server.records[0]


# --- Intruder per-payload gate (via _target_allowed) -------------------------


class TestIntruderPayloadHostGate:
    """The per-payload gate judges the rendered URL **and** its Host header.

    The engine resolves the connection URL from the rendered ``Host`` header
    unless the request line is absolute-form — that is the real divergence: an
    absolute-form target keeps the URL in scope while the ``Host`` header may
    name a foreign host. Those cases are run end to end through
    ``POST /intruder/run`` so the production ``_target_allowed`` closure of
    ``tasks._run_intruder`` is the one under test.
    """

    def _template(self, good_port: int, host: str) -> str:
        return (
            f"GET http://127.0.0.1:{good_port}/?u=§x§ HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "X-Forwarded-Proto: http\r\n\r\n"
        )

    def test_an_absolute_form_request_with_a_foreign_host_is_blocked(
        self, intruder_scene, tmp_path
    ):
        client, store, mgr = intruder_scene
        with _CountingServer() as good:
            good_port = good.server_address[1]
            mgr.scope = _scope(True, [f"127.0.0.1:{good_port}"])
            wl = _wordlist(tmp_path, ["one"])
            raw = self._template(good_port, "evil.example")
            # The template itself is judged first: the Host verdict refuses it.
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(
                TARGET_OUT_OF_SCOPE, "Intruder", ["http://evil.example/"]
            )
            assert good.received == []
            assert store.creates == []

    def test_an_absolute_form_request_with_a_live_canary_host_is_allowed(
        self, intruder_scene, tmp_path
    ):
        client, store, mgr = intruder_scene
        host = _live_host()
        with _CountingServer() as good:
            good_port = good.server_address[1]
            mgr.scope = _scope(True, [f"127.0.0.1:{good_port}"])
            wl = _wordlist(tmp_path, ["one"])
            raw = self._template(good_port, host)
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            assert r.status_code == 200, r.text
            poll = _poll_attack(client, r.json()["task_id"])
            assert poll["status"] == "completed", poll.get("error")
            assert [(i["payload"], i["status_code"], i["error"]) for i in poll["results"]] == [
                ("one", 200, None)
            ]
            assert [path for _, path, _ in good.received] == ["/?u=one"]

    def test_an_absolute_form_request_with_an_expired_canary_host_is_blocked(
        self, intruder_scene, tmp_path
    ):
        client, store, mgr = intruder_scene
        host = _live_host(created_at=time.time() - 61)
        with _CountingServer() as good:
            good_port = good.server_address[1]
            mgr.scope = _scope(True, [f"127.0.0.1:{good_port}"])
            wl = _wordlist(tmp_path, ["one"])
            raw = self._template(good_port, host)
            r = client.post("/api/v1/intruder/run", json=_intruder_body(raw, wl))
            assert r.status_code == 422
            assert r.json()["detail"] == _detail(
                TARGET_OUT_OF_SCOPE, "Intruder", [f"http://{host}/"]
            )
            assert good.received == []
