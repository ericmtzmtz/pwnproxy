"""The Interceptor editor over the real API: queue, detail, edit-and-forward.

Every flow here is a real ``mitmproxy.http.HTTPFlow`` (``mitmproxy.test.tflow``)
held by the real :class:`InterceptorAddon`; nothing of the piece under test is
mocked. The addon's ``resume``/``kill`` only toggle mitmproxy's own
``resume_event``/``kill_event`` on the flow, which is exactly what the proxy
worker would do with them.
"""
from __future__ import annotations

import asyncio
import gzip
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from mitmproxy import http as mhttp
from mitmproxy.test import tflow
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.proxy.interceptor.addon import InterceptorAddon
from pwnproxy.services.proxy.interceptor.controller import InterceptorController
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow as PwnFlow
from pwnproxy.transport.rest.app import app

API = "/api/v1"
AGENT_TOKEN = "test-agent-token-interceptor-editor"
FORBIDDEN = {"detail": "This token does not grant access to this resource"}


def _scope(data: dict) -> ScopeConfig:
    return ScopeConfig(data)


@pytest.fixture
def interceptor(api_client):
    """The API with a real addon + controller holding real mitmproxy flows."""
    q: asyncio.Queue = asyncio.Queue()
    addon = InterceptorAddon(q)
    addon.set_enabled(True)
    controller = InterceptorController(addon, lambda _f: None)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        traffic_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp)/'traffic.db'}")
        scanner_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp)/'scanner.db'}")

        async def _init():
            async with traffic_engine.begin() as conn:
                await conn.run_sync(CoreBase.metadata.create_all)
        asyncio.run(_init())

        app.state.hook_bus = HookBus()
        app.state.traffic_engine = traffic_engine
        app.state.scanner_engine = scanner_engine
        app.state.token_storage = None
        app.state.interceptor_controller = controller
        app.state.repeater_engine = None
        app.state.intruder_engine = None
        app.state.session_manager = SimpleNamespace(scope=_scope({
            "in_scope": ["in-scope.test", "*.in-scope.test"],
            "out_of_scope": [],
            "enabled": True,
        }))

        with api_client(app) as client:
            yield client, addon, q, controller, app

        if hasattr(app.state, "interceptor_controller"):
            del app.state.interceptor_controller
        asyncio.run(traffic_engine.dispose())
        asyncio.run(scanner_engine.dispose())


def _flow(addon, flow_id: str) -> PwnFlow:
    """The simplified Flow the addon's queue publishes for a held flow."""
    held = addon.get_held(flow_id)
    assert held is not None
    return PwnFlow.from_mitmproxy(held)


def _request() -> mhttp.HTTPFlow:
    f = tflow.tflow()
    f.request.method = "POST"
    f.request.url = "https://in-scope.test/api/orders"
    f.request.headers.clear()
    f.request.headers.add("Host", "in-scope.test")
    f.request.content = b"amount=10"
    f.response = None
    return f


def _hold_request(addon, q, controller, *, flow_id: str, method: str | None = None,
                  url: str | None = None, headers: list[tuple[str, str]] | None = None,
                  body: bytes | None = None):
    """Hold a real mitmproxy flow in its request phase and register its row."""
    f = _request()
    f.id = flow_id
    if method is not None:
        f.request.method = method
    if headers is not None:
        f.request.headers.clear()
        for k, v in headers:
            f.request.headers.add(k, v)
    if url is not None:
        f.request.url = url
    if body is not None:
        f.request.content = body
    addon.request(f)
    q.get_nowait()
    controller._pending[flow_id] = _flow(addon, flow_id)
    return f


def _hold_response(addon, q, controller, *, flow_id: str, status: int = 200,
                   headers: list[tuple[str, str]] | None = None, body: bytes = b"ok"):
    """Hold the request, then the response of the same real flow id."""
    f = _hold_request(addon, q, controller, flow_id=flow_id)
    resp = tflow.tresp()
    resp.status_code = status
    resp.headers.clear()
    for k, v in (headers if headers is not None else [("Content-Type", "text/plain")]):
        resp.headers.add(k, v)
    resp.content = body
    f.response = resp
    addon.response(f)
    q.get_nowait()
    controller._pending[flow_id] = _flow(addon, flow_id)
    return f


def _rows(client):
    r = client.get(f"{API}/interceptor/pending")
    assert r.status_code == 200, r.text
    return r.json()


class TestPendingPhase:
    def test_queue_rows_carry_the_phase(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="req-1")
        assert _rows(client) == [{
            "id": "req-1", "phase": "request", "method": "POST",
            "url": "https://in-scope.test/api/orders", "status_code": None, "timestamp": None,
        }]

    def test_response_phase_row_replaces_request_row(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_response(addon, q, controller, flow_id="req-2", status=201, body=b"created")
        assert _rows(client) == [{
            "id": "req-2", "phase": "response", "method": "POST",
            "url": "https://in-scope.test/api/orders", "status_code": 201, "timestamp": None,
        }]

    def test_queue_has_no_bodies_or_headers(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="req-3")
        row = _rows(client)[0]
        assert set(row) == {"id", "phase", "method", "url", "status_code", "timestamp"}


class TestPendingDetail:
    def test_detail_has_pairs_duplicates_and_body(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="det-1", headers=[
            ("Host", "in-scope.test"), ("X-Dup", "1"), ("x-dup", "2"),
            ("Set-Cookie", "a=1"), ("set-cookie", "b=2"), ("Content-Type", "text/plain"),
        ], body=b"amount=10")
        r = client.get(f"{API}/interceptor/pending/det-1")
        assert (r.status_code, r.json()) == (200, {
            "id": "det-1", "phase": "request", "method": "POST",
            "url": "https://in-scope.test/api/orders", "status_code": None,
            "request_headers": [
                ["Host", "in-scope.test"], ["X-Dup", "1"], ["x-dup", "2"],
                ["Set-Cookie", "a=1"], ["set-cookie", "b=2"],
                ["Content-Type", "text/plain"], ["content-length", "9"],
            ],
            "request_body": "amount=10",
            "response_headers": None, "response_body": None,
            "body_editable": True, "body_size": 9, "body_truncated": False,
        })

    def test_response_detail_carries_request_read_only(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_response(addon, q, controller, flow_id="det-res", status=204,
                       headers=[("Content-Type", "text/plain"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")],
                       body=b"done")
        r = client.get(f"{API}/interceptor/pending/det-res")
        assert (r.status_code, r.json()) == (200, {
            "id": "det-res", "phase": "response", "method": "POST",
            "url": "https://in-scope.test/api/orders", "status_code": 204,
            "request_headers": [
                ["Host", "in-scope.test"], ["content-length", "9"],
            ],
            "request_body": "amount=10",
            "response_headers": [
                ["Content-Type", "text/plain"], ["Set-Cookie", "a=1"], ["Set-Cookie", "b=2"],
                ["content-length", "4"],
            ],
            "response_body": "done",
            "body_editable": True, "body_size": 4, "body_truncated": False,
        })

    def test_detail_shows_gzip_decoded_text(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="det-gz")
        held = addon.get_held("det-gz")
        raw = gzip.compress(b"hello gzip")
        held.request.headers["Content-Encoding"] = "gzip"
        held.request.headers["Content-Type"] = "text/plain; charset=utf-8"
        held.request.raw_content = raw
        held.request.headers["Content-Length"] = str(len(raw))
        body = client.get(f"{API}/interceptor/pending/det-gz").json()
        assert (body["request_body"], body["body_editable"], body["body_size"]) == (
            "hello gzip", True, 10,
        )

    def test_binary_body_is_not_editable(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="det-bin")
        held = addon.get_held("det-bin")
        held.request.headers["Content-Type"] = "application/octet-stream"
        held.request.content = b"\x89PNG\r\n\x1a\n\xff\xfe\x00"
        body = client.get(f"{API}/interceptor/pending/det-bin").json()
        assert (body["body_editable"], body["body_size"], body["body_truncated"]) == (False, 11, False)
        assert body["request_body"] is None

    def test_unknown_flow_is_404_with_exact_body(self, interceptor):
        client, *_ = interceptor
        r = client.get(f"{API}/interceptor/pending/nope")
        assert (r.status_code, r.json()) == (404, {"detail": "Flow nope is no longer held"})

    def test_agent_token_may_read_the_detail(self, interceptor, tmp_path, monkeypatch):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="det-agent")
        cfg = tmp_path / "agent-cfg-read"
        cfg.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(cfg))
        write_token(SCOPE_AGENT, AGENT_TOKEN)
        r = client.get(f"{API}/interceptor/pending/det-agent",
                       headers={"Authorization": f"Bearer {AGENT_TOKEN}"})
        assert (r.status_code, r.json()["id"], r.json()["phase"]) == (200, "det-agent", "request")

    def test_no_token_is_401(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="det-401")
        r = TestClient(app).get(f"{API}/interceptor/pending/det-401")
        assert (r.status_code, r.json()) == (401, {"detail": "Missing or invalid API token"})


class TestEditedForward:
    def _edit(self, client, flow_id, body, headers=None):
        return client.post(f"{API}/interceptor/forward/{flow_id}/edited", json=body, headers=headers)

    def test_edit_applies_and_resumes_last(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-1", body=b"amount=10")
        r = self._edit(client, "ed-1", {
            "phase": "request", "method": "PUT", "url": "https://in-scope.test/api/orders/7",
            "request_headers": [["Host", "in-scope.test"], ["X-Test", "1"], ["x-test", "2"]],
            "request_body": "amount=99",
        })
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert (f.request.method, f.request.url, f.request.text) == (
            "PUT", "https://in-scope.test/api/orders/7", "amount=99",
        )
        assert list(f.request.headers.items(multi=True)) == [
            ("Host", "in-scope.test"), ("X-Test", "1"), ("x-test", "2"),
            ("content-length", "9"),
        ]
        assert addon.pending_count() == 0
        assert controller.pending_count == 0
        assert _rows(client) == []

    def test_phase_mismatch_is_409_with_exact_body_and_flow_intact(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-ph", body=b"a=1")
        r = self._edit(client, "ed-ph", {"phase": "response", "status_code": 200})
        assert (r.status_code, r.json()) == (
            409, {"detail": "Flow ed-ph is now held in its request phase, not response"},
        )
        assert addon.pending_count() == 1
        assert addon.get_held("ed-ph") is not None
        assert f.request.text == "a=1"

    def test_response_held_after_request_forwarded_rejects_request_phase(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_response(addon, q, controller, flow_id="ed-mismatch2")
        r = self._edit(client, "ed-mismatch2", {"phase": "request", "method": "GET"})
        assert (r.status_code, r.json()) == (
            409, {"detail": "Flow ed-mismatch2 is now held in its response phase, not request"},
        )
        assert addon.pending_count() == 1
        assert addon.get_held("ed-mismatch2") is not None

    def test_other_phase_field_is_422_with_exact_body(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-other", body=b"a=1")
        r = self._edit(client, "ed-other", {"phase": "request", "request_body": "b=2", "status_code": 418})
        assert (r.status_code, r.json()) == (422, {
            "detail": "Field 'status_code' belongs to the response phase; this flow is held in its request phase",
        })
        assert addon.pending_count() == 1 and f.request.text == "a=1"

    def test_response_phase_refuses_request_fields_422(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_response(addon, q, controller, flow_id="ed-other2")
        r = self._edit(client, "ed-other2", {"phase": "response", "method": "DELETE"})
        assert (r.status_code, r.json()) == (422, {
            "detail": "Field 'method' belongs to the request phase; this flow is held in its response phase",
        })
        assert addon.pending_count() == 1
        assert addon.get_held("ed-other2") is not None

    def test_unknown_flow_is_404(self, interceptor):
        client, *_ = interceptor
        r = self._edit(client, "gone", {"phase": "request", "method": "GET"})
        assert (r.status_code, r.json()) == (404, {"detail": "Flow gone is no longer held"})

    def test_agent_token_is_403_even_on_a_held_flow(self, interceptor, tmp_path, monkeypatch):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="ed-agent")
        cfg = tmp_path / "agent-cfg-write"
        cfg.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(cfg))
        write_token(SCOPE_AGENT, AGENT_TOKEN)
        r = self._edit(client, "ed-agent", {"phase": "request", "method": "GET"}, headers={
            "Authorization": f"Bearer {AGENT_TOKEN}",
        })
        assert (r.status_code, r.json()) == (403, FORBIDDEN)
        assert addon.pending_count() == 1

    @pytest.mark.parametrize("method", ["", "get", "GET / HTTP/1.1", "G3T", "GET\r\nX: 1", "BREW"])
    def test_invalid_method_is_422(self, interceptor, method):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="ed-m")
        r = self._edit(client, "ed-m", {"phase": "request", "method": method})
        assert r.status_code == 422
        assert f"Invalid method {method!r}" in r.json()["detail"]
        assert addon.pending_count() == 1

    @pytest.mark.parametrize("url, fragment", [
        ("", "URL must not be empty"),
        ("/relative", "URL must start with http:// or https://"),
        ("ftp://in-scope.test/", "URL must start with http:// or https://"),
        ("http://in-scope.test:99999/", "Invalid URL: Port out of range 0-65535"),
        ("http://in-scope.test/a b", "URL must not contain spaces"),
        ("http://in-scope.test/x\r\nX: 1", "URL must not contain spaces"),
        ("http://", "Invalid URL: No hostname given"),
    ])
    def test_invalid_url_is_422(self, interceptor, url, fragment):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="ed-u")
        r = self._edit(client, "ed-u", {"phase": "request", "url": url})
        assert r.status_code == 422
        assert fragment in r.json()["detail"]
        assert addon.pending_count() == 1

    @pytest.mark.parametrize("pair, fragment", [
        (["X-Bad\r\nName", "1"], "Invalid header name"),
        (["X-Ok", "value\r\nInjected: 1"], "must not contain CR, LF or NUL"),
        (["X-Ok", "value\nInjected: 1"], "must not contain CR, LF or NUL"),
        (["X-Ok", "value\0x"], "must not contain CR, LF or NUL"),
        (["X Ok", "1"], "Invalid header name"),
        (["", "1"], "Invalid header name"),
    ])
    def test_invalid_header_is_422(self, interceptor, pair, fragment):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="ed-h")
        r = self._edit(client, "ed-h", {"phase": "request", "request_headers": [pair]})
        assert r.status_code == 422
        assert fragment in r.json()["detail"]
        assert addon.pending_count() == 1

    def test_status_code_out_of_range_is_422(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_response(addon, q, controller, flow_id="ed-s")
        for status in (99, 600, 0, -1):
            r = self._edit(client, "ed-s", {"phase": "response", "status_code": status})
            assert (r.status_code, r.json()) == (422, {"detail": "Status code must be between 100 and 599"})
        assert addon.pending_count() == 1

    def test_non_integer_status_is_422(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_response(addon, q, controller, flow_id="ed-s2")
        for status in ("200", True, 20.5):
            r = self._edit(client, "ed-s2", {"phase": "response", "status_code": status})
            assert (r.status_code, r.json()) == (422, {"detail": "status_code must be an integer"})

    def test_response_edit_applies_status_headers_and_body(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_response(addon, q, controller, flow_id="ed-r", body=b"old")
        r = self._edit(client, "ed-r", {
            "phase": "response", "status_code": 404,
            "response_headers": [["Content-Type", "text/plain"], ["Set-Cookie", "a=1"], ["Set-Cookie", "b=2"]],
            "response_body": "gone",
        })
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert f.response.status_code == 404
        assert f.response.text == "gone"
        assert list(f.response.headers.items(multi=True)) == [
            ("Content-Type", "text/plain"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"),
            ("content-length", "4"),
        ]

    def test_body_not_editable_refuses_body_field_422(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="ed-b", body=b"")
        held = addon.get_held("ed-b")
        held.request.headers["Content-Type"] = "application/octet-stream"
        held.request.content = b"\xff\xfe\x00binary"
        r = self._edit(client, "ed-b", {"phase": "request", "request_body": "text"})
        assert (r.status_code, r.json()) == (
            422, {"detail": "This body is binary, incomplete or larger than 1 MiB; it cannot be edited."},
        )
        assert addon.pending_count() == 1
        r2 = self._edit(client, "ed-b", {"phase": "request", "method": "PATCH"})
        assert (r2.status_code, r2.json()) == (200, {"status": "forwarded"})

    def test_absent_field_untouched_and_empty_string_clears_body(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-e", body=b"amount=10")
        r = self._edit(client, "ed-e", {"phase": "request", "request_body": ""})
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert f.request.method == "POST"
        assert f.request.raw_content == b""
        assert f.request.headers.get("Content-Length") == "0"

    def test_gzip_body_edit_reencodes_and_recomputes_length(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="ed-gz")
        held = addon.get_held("ed-gz")
        raw = gzip.compress(b"hello gzip")
        held.request.headers["Content-Encoding"] = "gzip"
        held.request.headers["Content-Type"] = "text/plain; charset=utf-8"
        held.request.raw_content = raw
        held.request.headers["Content-Length"] = str(len(raw))
        r = self._edit(client, "ed-gz", {"phase": "request", "request_body": "edited gzip"})
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert held.request.raw_content[:2] == b"\x1f\x8b"
        assert held.request.get_text() == "edited gzip"
        assert held.request.headers["Content-Length"] == str(len(held.request.raw_content))

    def test_content_length_updated_for_plain_body(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-cl", body=b"amount=10")
        assert f.request.headers["Content-Length"] == "9"
        r = self._edit(client, "ed-cl", {"phase": "request", "request_body": "much longer body text"})
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert f.request.headers["Content-Length"] == "21"
        assert f.request.raw_content == b"much longer body text"

    def test_host_header_follows_an_edited_url(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-host")
        r = self._edit(client, "ed-host", {"phase": "request", "url": "https://other.in-scope.test:8443/x"})
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert (f.request.host, f.request.headers["Host"], f.request.url) == (
            "other.in-scope.test", "other.in-scope.test:8443",
            "https://other.in-scope.test:8443/x",
        )

    def test_host_header_in_the_edit_is_taken_as_sent_for_the_url(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-host2")
        r = self._edit(client, "ed-host2", {
            "phase": "request", "url": "https://other.in-scope.test/x",
            "request_headers": [["Host", "evil.test"], ["X-A", "1"]],
        })
        # The Host header names a host that is itself out of scope: the same
        # Host gate Repeater applies refuses it (422, structured detail) and
        # the flow keeps its original URL and headers.
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["reason"] == "out_of_scope"
        assert addon.get_held("ed-host2") is not None
        assert (f.request.url, f.request.headers["Host"]) == (
            "https://in-scope.test/api/orders", "in-scope.test",
        )

    def test_host_header_inside_scope_is_written_over_the_url_host(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-host3")
        r = self._edit(client, "ed-host3", {
            "phase": "request", "url": "https://other.in-scope.test/x",
            "request_headers": [["Host", "other.in-scope.test"], ["X-A", "1"]],
        })
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert f.request.headers["Host"] == "other.in-scope.test"
        assert list(f.request.headers.items(multi=True)) == [
            ("Host", "other.in-scope.test"), ("X-A", "1"),
        ]

    def test_host_header_edit_without_url_change_is_gated(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-host4")
        r = self._edit(client, "ed-host4", {
            "phase": "request",
            "request_headers": [["Host", "evil.test"], ["X-A", "1"]],
        })
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["reason"] == "out_of_scope"
        assert addon.get_held("ed-host4") is not None
        assert (f.request.url, f.request.headers["Host"]) == (
            "https://in-scope.test/api/orders", "in-scope.test",
        )

    def test_host_header_edit_inside_scope_without_url_change_is_allowed(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-host5")
        r = self._edit(client, "ed-host5", {
            "phase": "request",
            "request_headers": [["Host", "sub.in-scope.test"], ["X-A", "1"]],
        })
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert f.request.headers["Host"] == "sub.in-scope.test"

    def test_edit_refused_when_out_of_scope_422_and_flow_stays_held(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-osc", body=b"amount=10")
        r = self._edit(client, "ed-osc", {"phase": "request", "url": "https://evil.test/x"})
        assert r.status_code == 422
        assert r.json()["detail"]["reason"] == "out_of_scope"
        assert r.json()["detail"]["urls"] == ["https://evil.test/x"]
        assert addon.pending_count() == 1
        assert f.request.url == "https://in-scope.test/api/orders"

    def test_edit_with_scope_off_is_409_and_flow_stays_held(self, interceptor):
        client, addon, q, controller, app_ = interceptor
        app_.state.session_manager.scope.enabled = False
        f = _hold_request(addon, q, controller, flow_id="ed-off", body=b"amount=10")
        r = self._edit(client, "ed-off", {"phase": "request", "url": "https://in-scope.test/other"})
        assert r.status_code == 409
        assert r.json()["detail"]["reason"] == "scope_off"
        assert addon.pending_count() == 1 and f.request.url == "https://in-scope.test/api/orders"

    def test_edit_in_scope_url_passes_the_gate(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-in", body=b"a=1")
        r = self._edit(client, "ed-in", {"phase": "request", "url": "https://sub.in-scope.test/x"})
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert f.request.url == "https://sub.in-scope.test/x"

    def test_edit_without_url_change_does_not_run_the_gate(self, interceptor):
        client, addon, q, controller, app_ = interceptor
        app_.state.session_manager.scope.enabled = False
        f = _hold_request(addon, q, controller, flow_id="ed-nogate", body=b"a=1")
        r = self._edit(client, "ed-nogate", {"phase": "request", "request_body": "b=2"})
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert f.request.text == "b=2"

    def test_missing_phase_is_422(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="ed-noph")
        r = self._edit(client, "ed-noph", {"method": "GET"})
        assert (r.status_code, r.json()) == (422, {"detail": "phase must be 'request' or 'response'"})
        r2 = self._edit(client, "ed-noph", {"phase": "both", "method": "GET"})
        assert (r2.status_code, r2.json()) == (422, {"detail": "phase must be 'request' or 'response'"})

    def test_wrong_typed_fields_are_422(self, interceptor):
        client, addon, q, controller, _ = interceptor
        _hold_request(addon, q, controller, flow_id="ed-type")
        for body, detail in [
            ({"phase": "request", "method": 5}, "method must be a string"),
            ({"phase": "request", "request_body": ["x"]}, "request_body must be a string"),
            ({"phase": "request", "request_headers": "Host: x"},
             "request_headers must be a list of [name, value] pairs"),
            ({"phase": "request", "request_headers": [["only-name"]]},
             "request_headers must be a list of [name, value] pairs"),
        ]:
            r = self._edit(client, "ed-type", body)
            assert (r.status_code, r.json()) == (422, {"detail": detail}), body

    def test_non_object_body_is_422(self, interceptor):
        client, *_ = interceptor
        r = client.post(f"{API}/interceptor/forward/x/edited", content=b"not json",
                        headers={"Content-Type": "application/json"})
        assert (r.status_code, r.json()) == (422, {"detail": "Body must be a JSON object"})
        r2 = client.post(f"{API}/interceptor/forward/x/edited", json=["phase"])
        assert (r2.status_code, r2.json()) == (422, {"detail": "Body must be a JSON object"})

    def test_forward_drop_and_all_require_full_token(self, interceptor, tmp_path, monkeypatch):
        client, addon, q, controller, _ = interceptor
        cfg = tmp_path / "agent-cfg-writes"
        cfg.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(cfg))
        write_token(SCOPE_AGENT, AGENT_TOKEN)
        h = {"Authorization": f"Bearer {AGENT_TOKEN}"}
        _hold_request(addon, q, controller, flow_id="ed-w")
        for path in ("forward/ed-w", "drop/ed-w", "forward-all", "drop-all"):
            r = client.post(f"{API}/interceptor/{path}", headers=h)
            assert (r.status_code, r.json()) == (403, FORBIDDEN), path
        assert addon.pending_count() == 1


class TestHostHeaderGateEveryHostLine:
    """Every ``Host`` line of the edit is judged, not only the first one."""

    def _edit(self, client, flow_id, body):
        return client.post(f"{API}/interceptor/forward/{flow_id}/edited", json=body)

    def test_second_out_of_scope_host_header_is_refused(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-2host", body=b"amount=10")
        r = self._edit(client, "ed-2host", {
            "phase": "request",
            "request_headers": [
                ["Host", "in-scope.test"],
                ["X-A", "1"],
                ["Host", "evil.test"],
            ],
        })
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["reason"] == "out_of_scope"
        assert r.json()["detail"]["urls"] == ["https://evil.test/api/orders"]
        assert addon.pending_count() == 1
        assert addon.get_held("ed-2host") is f
        assert (f.request.url, list(f.request.headers.items(multi=True))) == (
            "https://in-scope.test/api/orders", [("Host", "in-scope.test"), ("content-length", "9")],
        )

    def test_every_in_scope_host_header_is_allowed(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-2host-ok", body=b"a=1")
        r = self._edit(client, "ed-2host-ok", {
            "phase": "request",
            "request_headers": [
                ["Host", "in-scope.test"],
                ["X-Dup", "1"],
                ["host", "sub.in-scope.test"],
            ],
        })
        assert (r.status_code, r.json()) == (200, {"status": "forwarded"})
        assert list(f.request.headers.items(multi=True)) == [
            ("Host", "in-scope.test"), ("X-Dup", "1"), ("host", "sub.in-scope.test"),
        ]


class TestSurrogateCharacters:
    """A lone UTF-16 surrogate cannot be encoded by mitmproxy: 422, flow intact."""

    BAD = "\ud800"

    def _edit(self, client, flow_id, body):
        return self._edit_raw(client, flow_id, json.dumps(body))

    def _edit_raw(self, client, flow_id, body_json: str):
        """POST the JSON text as-is: httpx refuses to encode a lone surrogate."""
        return client.post(
            f"{API}/interceptor/forward/{flow_id}/edited",
            content=body_json.encode("ascii"),
            headers={"Content-Type": "application/json"},
        )

    def test_surrogate_in_edited_url_is_422_and_flow_intact(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-sur-u", body=b"a=1")
        r = self._edit(client, "ed-sur-u", {
            "phase": "request", "url": "https://in-scope.test/x" + self.BAD,
        })
        assert r.status_code == 422, r.text
        assert "surrogate" in r.json()["detail"].lower() or "unicode" in r.json()["detail"].lower(), r.json()
        assert addon.pending_count() == 1 and addon.get_held("ed-sur-u") is f
        assert (f.request.url, list(f.request.headers.items(multi=True))) == (
            "https://in-scope.test/api/orders", [("Host", "in-scope.test"), ("content-length", "3")],
        )

    def test_surrogate_in_edited_header_is_422_and_flow_intact(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-sur-h", body=b"a=1")
        r = self._edit(client, "ed-sur-h", {
            "phase": "request",
            "request_headers": [["Host", "in-scope.test"], ["X-A", "v" + self.BAD]],
        })
        assert r.status_code == 422, r.text
        assert addon.pending_count() == 1 and addon.get_held("ed-sur-h") is f
        assert list(f.request.headers.items(multi=True)) == [
            ("Host", "in-scope.test"), ("content-length", "3"),
        ]

    def test_surrogate_in_edited_body_is_422_and_flow_intact(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-sur-b", body=b"a=1")
        r = self._edit(client, "ed-sur-b", {
            "phase": "request", "request_body": "body" + self.BAD,
        })
        assert r.status_code == 422, r.text
        assert addon.pending_count() == 1 and addon.get_held("ed-sur-b") is f
        assert (f.request.text, f.request.headers["Content-Length"]) == ("a=1", "3")

    def test_surrogate_in_response_body_is_422_and_flow_intact(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_response(addon, q, controller, flow_id="ed-sur-rb", body=b"old")
        r = self._edit(client, "ed-sur-rb", {
            "phase": "response", "response_body": "new" + self.BAD,
        })
        assert r.status_code == 422, r.text
        assert addon.pending_count() == 1 and addon.get_held("ed-sur-rb") is f
        assert f.response.text == "old"

    def test_surrogate_in_response_header_is_422_and_flow_intact(self, interceptor):
        client, addon, q, controller, _ = interceptor
        f = _hold_response(addon, q, controller, flow_id="ed-sur-rh", body=b"old")
        r = self._edit(client, "ed-sur-rh", {
            "phase": "response",
            "response_headers": [["Content-Type", "text/plain"], ["X-A", self.BAD]],
        })
        assert r.status_code == 422, r.text
        assert addon.pending_count() == 1 and addon.get_held("ed-sur-rh") is f
        assert f.response.headers["Content-Type"] == "text/plain"


class TestApplyFailureLeavesTheFlowIntact:
    """If ``apply`` fails halfway, the held flow is rolled back as it was."""

    def test_apply_failure_leaves_the_flow_held_and_unchanged(self, interceptor, monkeypatch):
        from pwnproxy.services.proxy.interceptor import editing as editing_mod

        client, addon, q, controller, _ = interceptor
        f = _hold_request(addon, q, controller, flow_id="ed-atomic", body=b"amount=10")
        before_request = (
            f.request.method, f.request.url, list(f.request.headers.items(multi=True)), f.request.raw_content,
        )
        real_set_body = editing_mod._set_body

        def boom(message, text):
            raise RuntimeError("simulated failure halfway")

        monkeypatch.setattr(editing_mod, "_set_body", boom)
        try:
            with pytest.raises(RuntimeError, match="simulated failure halfway"):
                client.post(f"{API}/interceptor/forward/ed-atomic/edited", json={
                    "phase": "request", "method": "PUT", "request_body": "amount=99",
                })
        finally:
            monkeypatch.setattr(editing_mod, "_set_body", real_set_body)
        assert addon.pending_count() == 1 and addon.get_held("ed-atomic") is f
        after_request = (
            f.request.method, f.request.url, list(f.request.headers.items(multi=True)), f.request.raw_content,
        )
        assert after_request == before_request
