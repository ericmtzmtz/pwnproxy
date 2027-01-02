"""Session identification headers (bug bounty programs) — shared hook + scope.

Every test wires a REAL ``ScopeConfig`` through the provider and a real
``httpx.AsyncClient`` with ``httpx.MockTransport`` (or a local asyncio server
for the live sender test); nothing about the hook under test is mocked.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.scan.replayer import RequestReplayer
from pwnproxy.shared.session_headers import (
    add_session_headers,
    headers_for_url,
    set_session_headers_provider,
)

IN_SCOPE = "https://app.example.test/"
OUT_OF_SCOPE = "https://thirdparty.other.test/"
HEADERS = {"X-Bugcrowd-Username": "me@bugcrowdninja.com"}


@pytest.fixture(autouse=True)
def _provider_reset():
    set_session_headers_provider(None)
    yield
    set_session_headers_provider(None)


def _scope(enabled: bool = True, in_scope: list[str] | None = None, headers: dict[str, str] | None = None) -> ScopeConfig:
    return ScopeConfig(
        {
            "enabled": enabled,
            "in_scope": ["*.example.test"] if in_scope is None else in_scope,
            "out_of_scope": [],
            "request_headers": dict(HEADERS if headers is None else headers),
        }
    )


def _wire(scope: ScopeConfig) -> None:
    set_session_headers_provider(lambda: scope)


class TestHeadersForUrl:
    def test_in_scope_gets_the_configured_headers(self):
        _wire(_scope())
        assert headers_for_url(IN_SCOPE) == HEADERS

    def test_out_of_scope_host_gets_nothing(self):
        _wire(_scope())
        assert headers_for_url(OUT_OF_SCOPE) == {}

    def test_scope_disabled_gets_nothing_even_for_a_matching_host(self):
        _wire(_scope(enabled=False))
        assert headers_for_url(IN_SCOPE) == {}

    def test_scope_with_no_include_rules_gets_nothing(self):
        _wire(_scope(in_scope=[]))
        assert headers_for_url(IN_SCOPE) == {}

    def test_no_provider_gets_nothing_even_with_no_scope(self):
        assert headers_for_url(IN_SCOPE) == {}

    def test_a_new_scope_object_applies_immediately(self):
        scope = _scope()
        _wire(scope)
        assert headers_for_url(IN_SCOPE) == HEADERS
        scope.in_scope = ["*.other.test"]
        assert headers_for_url(IN_SCOPE) == {}
        assert headers_for_url("https://app.other.test/") == HEADERS


class TestHttpxHook:
    @pytest.mark.asyncio
    async def test_redirect_to_an_out_of_scope_host_arrives_without_the_header(self):
        _wire(_scope())
        seen: list[tuple[str, dict[str, str]]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append((str(request.url), dict(request.headers)))
            if request.url.host == "app.example.test":
                return httpx.Response(302, headers={"location": OUT_OF_SCOPE})
            return httpx.Response(200, text="ok")

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            follow_redirects=True,
            event_hooks={"request": [add_session_headers]},
        ) as client:
            response = await client.get(IN_SCOPE)

        assert response.status_code == 200
        assert seen[0][0] == IN_SCOPE
        assert seen[0][1].get("x-bugcrowd-username") == HEADERS["X-Bugcrowd-Username"]
        assert seen[1][0] == OUT_OF_SCOPE
        assert "x-bugcrowd-username" not in seen[1][1]
        # Nothing else was stripped from the redirected request.
        assert "host" in seen[1][1]

    @pytest.mark.asyncio
    async def test_in_scope_request_replaces_an_existing_header_of_the_same_name(self):
        _wire(_scope())
        seen: list[dict[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(dict(request.headers))
            return httpx.Response(200)

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            event_hooks={"request": [add_session_headers]},
        ) as client:
            await client.get(IN_SCOPE, headers={"x-bugcrowd-username": "someone-else"})

        assert seen[0]["x-bugcrowd-username"] == HEADERS["X-Bugcrowd-Username"]
        assert [k for k in seen[0] if k.lower() == "x-bugcrowd-username"] == ["x-bugcrowd-username"]

    @pytest.mark.asyncio
    async def test_disabled_scope_sends_the_configured_header_to_no_host(self):
        _wire(_scope(enabled=False))
        seen: list[dict[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(dict(request.headers))
            return httpx.Response(200)

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            event_hooks={"request": [add_session_headers]},
        ) as client:
            await client.get(IN_SCOPE)

        assert "x-bugcrowd-username" not in seen[0]


class TestRestScopeRoundTrip:
    @pytest.fixture
    def client(self, api_client, tmp_path):
        from pwnproxy.transport.rest.app import app

        class _Manager:
            active_name = "s1"
            active_path = tmp_path / "s1"
            has_unsaved_changes = False
            scope = ScopeConfig()
            _on_scope_change = None

            async def save(self):
                return None

            def get_proxy_engine(self):
                return None

            async def update_scope(self, data):
                # Mirrors SessionManager.update_scope: absent/null keeps headers.
                merged = dict(data or {})
                if merged.get("request_headers") is None:
                    merged.pop("request_headers", None)
                    merged["request_headers"] = dict(self.scope.request_headers)
                self.scope = ScopeConfig(merged)
                return self.scope.to_dict()

        manager = _Manager()
        app.state.session_manager = manager
        app.state.plugin_loader = None
        app.state.proxy_port = 19999
        app.state.crawler_process = None
        app.state.interceptor_controller = None
        with api_client(app) as client:
            client.manager = manager  # type: ignore[attr-defined]
            yield client

    def test_put_and_get_round_trip_the_headers_and_omission_keeps_them(self, client):
        manager = client.manager
        put = client.put(
            "/api/v1/sessions/scope",
            json={"in_scope": ["https://app.example.test/*"], "request_headers": HEADERS},
        )
        assert put.status_code == 200
        got = client.get("/api/v1/sessions/scope")
        assert got.status_code == 200
        assert got.json() == {
            "in_scope": ["https://app.example.test/*"],
            "out_of_scope": [],
            "enabled": True,
            "request_headers": HEADERS,
            "active_scan_allowed": True,
            "active_scan_blocked_reason": None,
        }

        # A scope edit that omits the headers keeps them.
        omitted = client.put(
            "/api/v1/sessions/scope",
            json={"in_scope": ["https://app.example.test/*"], "enabled": True},
        )
        assert omitted.status_code == 200
        assert manager.scope.request_headers == HEADERS

        # Explicit {} clears them.
        cleared = client.put(
            "/api/v1/sessions/scope",
            json={"request_headers": {}},
        )
        assert cleared.status_code == 200
        assert manager.scope.request_headers == {}

    @pytest.mark.parametrize(
        "headers",
        [
            {"Bad\r\nName": "v"},
            {"X-A\n": "v"},
            {"X-Bad": "a\r\nInjected: 1"},
            {"X-Bad": "a\nb"},
            {"Authorization": "Bearer x"},
            {"content-length": "5"},
            {"Host": "evil.test"},
            {"X-Dup": "a", "x-dup": "b"},
            {"X-Bad": "v" * 501},
            {"X-Bad": ""},
            {"X-Bad": "caf\u00e9"},
            {f"X-H{n}": "v" for n in range(11)},
            {"X-" + "a" * 100: "v"},
        ],
    )
    def test_invalid_headers_are_422_and_stored_scope_is_unchanged(self, client, headers):
        manager = client.manager
        manager.scope = _scope()
        before = manager.scope
        resp = client.put(
            "/api/v1/sessions/scope",
            json={"in_scope": ["https://app.example.test/*"], "request_headers": headers},
        )
        assert resp.status_code == 422
        assert manager.scope is before
        assert manager.scope.request_headers == HEADERS


class TestHttpxHookDetails:
    @pytest.mark.asyncio
    async def test_no_provider_leaves_the_request_untouched(self):
        request = httpx.Request("GET", IN_SCOPE)
        await add_session_headers(request)
        assert dict(request.headers) == {
            "host": "app.example.test",
        }


class TestRealSender:
    @pytest.mark.asyncio
    async def test_replayer_against_a_local_server_sends_the_header(self):
        _wire(
            ScopeConfig(
                {
                    "enabled": True,
                    "in_scope": ["127.0.0.1:*"],
                    "out_of_scope": [],
                    "request_headers": HEADERS,
                }
            )
        )
        received: list[dict[str, str]] = []

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            data = await reader.readuntil(b"\r\n\r\n")
            lines = data.decode("latin-1").split("\r\n")
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    name, value = line.split(":", 1)
                    headers[name.strip().lower()] = value.strip()
            received.append(headers)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        replayer = RequestReplayer()
        try:
            from pwnproxy.shared.scan.params import InjectionPoint

            base = f"http://127.0.0.1:{port}"
            point = InjectionPoint(
                name="q",
                value="1",
                location="query",
                flow_id="f1",
                method="GET",
                url=f"{base}/x?q=1",
                host=f"127.0.0.1:{port}",
                path="/x",
                original_headers={"Host": f"127.0.0.1:{port}"},
                original_body=None,
            )
            response = await replayer.send_clean(point)
        finally:
            await replayer._client.aclose()
            server.close()
            await server.wait_closed()

        assert response is not None and response.status_code == 200
        assert received[0]["x-bugcrowd-username"] == HEADERS["X-Bugcrowd-Username"]
