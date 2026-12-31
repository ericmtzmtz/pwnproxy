"""REST contract of the cartographer "capture flow" action.

Two routes, both restricted to the ``full`` token:

- ``GET /api/v1/cartographer/capture-session?url=`` — the most recent captured
  flow of the EXACT same origin (scheme, host, port) that carries ``Cookie``
  or ``Authorization``: names + flow id + date, NEVER a value.
- ``POST /api/v1/cartographer/capture`` — one request for one persisted row,
  stored as a normal flow, the row's evidence/kind/risk recomputed with the
  ONE table of ``route_evidence``.

Every scenario sends against a real loopback HTTP server that records what it
received, so a success is proven by the request on the wire and a refusal by
the ABSENCE of traffic (never by a mocked send). Nothing here touches
``~/.pwnproxy``: every database is a temporary SQLite file.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import build_target_blocked_message
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.auth import FORBIDDEN_SCOPE_DETAIL

BASE = "/api/v1/cartographer"
CAPTURE = f"{BASE}/capture"
SESSION = f"{BASE}/capture-session"
AGENT_TOKEN = "test-agent-token-capture-7b3d9a2e"

#: The route row every test seeds: a JS-only shadow route of run-1.
SHADOW_PATH = "/api/users/{id}"
SHADOW_HOST = "shop.example.test"


class _Handler(http.server.BaseHTTPRequestHandler):
    """Records each request and answers with the server's configured status."""

    protocol_version = "HTTP/1.1"

    def _record(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.received.append(  # type: ignore[attr-defined]
            {
                "method": self.command,
                "path": self.path,
                "headers": dict(self.headers),
                "body": body,
            }
        )
        status = getattr(self.server, "status", 200)
        if getattr(self.server, "redirect_to", None):
            status = 302
        payload = getattr(self.server, "body", b"hello")
        self.send_response(status)
        if getattr(self.server, "redirect_to", None):
            self.send_header("Location", self.server.redirect_to)  # type: ignore[attr-defined]
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = lambda self: _Handler._record(self)  # noqa: E731
    do_HEAD = lambda self: _Handler._record(self)  # noqa: E731
    do_POST = lambda self: _Handler._record(self)  # noqa: E731
    do_PUT = lambda self: _Handler._record(self)  # noqa: E731
    do_PATCH = lambda self: _Handler._record(self)  # noqa: E731
    do_DELETE = lambda self: _Handler._record(self)  # noqa: E731

    def log_message(self, *args: object) -> None:
        """Keep the test output free of per-request logging."""


class _Loopback:
    """A real loopback HTTP server on an ephemeral port, recording requests."""

    def __enter__(self) -> _Loopback:
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.received = []  # type: ignore[attr-defined]
        self.server.status = 200  # type: ignore[attr-defined]
        self.server.redirect_to = None  # type: ignore[attr-defined]
        self.server.body = b"hello"  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    @property
    def received(self) -> list[dict[str, Any]]:
        return self.server.received  # type: ignore[attr-defined]

    @property
    def status(self) -> int:
        return self.server.status  # type: ignore[attr-defined]

    @status.setter
    def status(self, value: int) -> None:
        self.server.status = value  # type: ignore[attr-defined]

    @property
    def redirect_to(self) -> str | None:
        return self.server.redirect_to  # type: ignore[attr-defined]

    @redirect_to.setter
    def redirect_to(self, value: str | None) -> None:
        self.server.redirect_to = value  # type: ignore[attr-defined]

    @property
    def body(self) -> bytes:
        return self.server.body  # type: ignore[attr-defined]

    @body.setter
    def body(self, value: bytes) -> None:
        self.server.body = value  # type: ignore[attr-defined]


def _entry(
    *,
    method: str = "GET",
    host: str = SHADOW_HOST,
    path_template: str = SHADOW_PATH,
    kind: str = "shadow",
    evidence: str = "none",
    in_js: bool = True,
    observed_statuses: list[int] | None = None,
    risk: str = "medium",
) -> EndpointEntry:
    return EndpointEntry(
        kind=kind,
        method=method,
        host=host,
        path_template=path_template,
        risk=risk,  # type: ignore[arg-type]
        category="in_scope",
        host_source="literal",
        evidence=evidence,  # type: ignore[arg-type]
        in_js=in_js,
        observed_statuses=observed_statuses or [],
    )


def _trace(scope: str, method: str, host: str, path: str, status: int, **extra: Any) -> dict:
    """One FlowRecord row dict (same shape the traffic table stores)."""
    return {
        "method": method,
        "url": f"http://{host}{path}",
        "status_code": status,
        "request_headers": {"Host": host},
        "response_headers": {},
        "timestamp": extra.pop("timestamp", datetime(2026, 12, 27, 9, 0, tzinfo=UTC)),
        **extra,
    }


@contextlib.contextmanager
def _mounted(
    api_client,
    tmp_path,
    *,
    entries: list[EndpointEntry],
    flows: list[dict] | None = None,
    in_scope: list[str] | None = None,
) -> Iterator[SimpleNamespace]:
    """The real API app over temporary cartographer + traffic databases."""
    cart_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}"
    )
    traffic_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}"
    )

    async def _seed() -> None:
        storage = CartographerStorage(cart_engine)
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(
                run_id="run-1",
                session_id="demo",
                status="completed",
                # A run of the CURRENT cartographer is new-format: the stored
                # evidence/in_js trio is what the map publishes (the fused
                # path), instead of re-deriving it from the statuses.
                observed_endpoints_count=sum(
                    1 for e in entries if e.evidence == "confirmed"
                ),
            ),
            endpoints=entries,
        )
        async with traffic_engine.begin() as conn:
            await conn.run_sync(CoreBase.metadata.create_all)
        factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)
        async with factory() as session:
            for row in flows or []:
                session.add(FlowRecord(**row))
            await session.commit()

    asyncio.run(_seed())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.scope = ScopeConfig({"enabled": True, "in_scope": in_scope or [SHADOW_HOST, "127.0.0.1"]})
    sm.get_cartographer_engine.return_value = cart_engine
    sm.get_traffic_engine.return_value = traffic_engine
    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    try:
        with api_client(app) as client:
            yield SimpleNamespace(
                client=client,
                cart_engine=cart_engine,
                traffic_engine=traffic_engine,
                sm=sm,
                tmp_path=tmp_path,
            )
    finally:
        asyncio.run(cart_engine.dispose())
        asyncio.run(traffic_engine.dispose())
        for attribute in ("session_manager", "hook_bus"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    """Headers of an ``agent`` token (the MCP's) written to a temporary config dir."""
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


def _row_body(
    *,
    row_method: str = "GET",
    row_host: str | None = None,
    row_path_template: str = SHADOW_PATH,
    row_operation_key: str = "",
    method: str = "GET",
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    use_captured_session: bool = False,
) -> dict:
    """Body of the capture POST; ``row_host`` defaults to the URL's host."""
    host = row_host if row_host is not None else url.rsplit("//", 1)[-1].split("/", 1)[0]
    return {
        "row_method": row_method,
        "row_host": host,
        "row_path_template": row_path_template,
        "row_operation_key": row_operation_key,
        "method": method,
        "url": url,
        "headers": headers or {},
        "body": body,
        "use_captured_session": use_captured_session,
    }


def _map_row(
    client, *, method: str = "GET", path: str = SHADOW_PATH, host: str | None = None
) -> dict:
    body = client.get(f"{BASE}/map", params={"include_hidden": "true"}).json()
    rows = [
        row
        for row in body["endpoints"]
        if row["method"] == method
        and row["path_template"] == path
        and (host is None or row["host"] == host)
    ]
    assert rows, f"row {method} {path} not in map: {body['endpoints']}"
    return rows[0]


# ── capture-session ─────────────────────────────────────────────────────────


class TestCaptureSessionRoute:
    def test_same_origin_answers_names_id_and_date_never_values(self, api_client, tmp_path):
        flows = [
            _trace(
                "", "GET", "shop.example.test", "/api/orders", 200,
                request_headers={
                    "Host": "shop.example.test",
                    "Cookie": "session=SUPER-SECRET-COOKIE",
                    "Authorization": "Bearer SUPER-SECRET-TOKEN",
                },
            )
        ]
        with _mounted(
            api_client, tmp_path, entries=[_entry()], flows=flows
        ) as scene:
            resp = scene.client.get(
                SESSION, params={"url": "http://shop.example.test/api/users/1"}
            )
        assert resp.status_code == 200
        body = resp.json()
        assert body["available"] is True
        assert body["flow_id"] == 1
        assert body["header_names"] == ["Cookie", "Authorization"]
        assert body["captured_at"].startswith("2026-12-27T09:00:00")
        # No secret value ever travels in the answer.
        assert "SUPER-SECRET" not in resp.text

    def test_other_origin_is_unavailable(self, api_client, tmp_path):
        flows = [
            _trace(
                "", "GET", "shop.example.test", "/api/orders", 200,
                request_headers={"Cookie": "session=SECRET"},
            ),
            # A subdomain is NOT the same origin.
            _trace("", "GET", "api.shop.example.test", "/x", 200,
                   request_headers={"Cookie": "session=SECRET-2"}),
        ]
        with _mounted(api_client, tmp_path, entries=[_entry()], flows=flows) as scene:
            # Different port: same host but another origin.
            other_port = scene.client.get(
                SESSION, params={"url": "http://shop.example.test:8123/"}
            )
            other_host = scene.client.get(
                SESSION, params={"url": "http://other.example.test/"}
            )
        assert other_port.status_code == 200
        assert other_port.json() == {
            "available": False, "flow_id": None, "captured_at": None, "header_names": []
        }
        assert other_host.json() == {
            "available": False, "flow_id": None, "captured_at": None, "header_names": []
        }

    def test_latest_flow_of_the_origin_with_credentials_wins(self, api_client, tmp_path):
        flows = [
            _trace("", "GET", "shop.example.test", "/a", 200,
                   request_headers={"Cookie": "old=1"}),
            _trace("", "GET", "shop.example.test", "/b", 200,
                   request_headers={"Authorization": "Bearer NEW"}),
        ]
        with _mounted(api_client, tmp_path, entries=[_entry()], flows=flows) as scene:
            resp = scene.client.get(SESSION, params={"url": "http://shop.example.test/x"})
        assert resp.status_code == 200
        assert resp.json()["flow_id"] == 2
        assert resp.json()["header_names"] == ["Authorization"]

    def test_url_must_be_absolute_http(self, api_client, tmp_path):
        with _mounted(api_client, tmp_path, entries=[_entry()]) as scene:
            resp = scene.client.get(SESSION, params={"url": "not a url"})
        assert resp.status_code == 422

    def test_requires_full_token(self, api_client, tmp_path, agent_headers):
        with _mounted(api_client, tmp_path, entries=[_entry()]) as scene:
            resp = scene.client.get(
                SESSION,
                params={"url": "http://shop.example.test/x"},
                headers=agent_headers,
            )
        assert resp.status_code == 403
        assert resp.json()["detail"] == FORBIDDEN_SCOPE_DETAIL

    def test_no_active_session_is_409(self, api_client, tmp_path):
        with _mounted(api_client, tmp_path, entries=[_entry()]) as scene:
            scene.sm.has_active_session = False
            resp = scene.client.get(
                SESSION, params={"url": "http://shop.example.test/x"}
            )
        assert resp.status_code == 409


# ── capture POST: success and row update ────────────────────────────────────


class TestCapturePost:
    def test_confirmed_route_updates_row_and_stores_flow(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            listed = server.received
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(url=f"http://127.0.0.1:{server.port}/api/users/7"),
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["status_code"] == 200
            assert body["kind"] == "observed"
            assert body["evidence"] == "confirmed"
            assert body["observed_statuses"] == [200]
            assert body["route_updated"] is True
            assert body["used_session"] is False
            assert isinstance(body["flow_id"], int)
            # One request reached the server, on the exact path.
            assert [(r["method"], r["path"]) for r in listed] == [("GET", "/api/users/7")]
            # The row in the map now publishes the new evidence/kind.
            row = _map_row(scene.client)
            assert row["kind"] == "observed"
            assert row["evidence"] == "confirmed"
            assert row["observed_statuses"] == [200]

    def test_404_keeps_the_route_shadow(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            server.status = 404
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(url=f"http://127.0.0.1:{server.port}/api/users/7"),
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["status_code"] == 404
            assert body["evidence"] == "not_found"
            # A JS-mentioned route answered only 404 stays shadow.
            assert body["kind"] == "shadow"
            row = _map_row(scene.client)
            assert row["kind"] == "shadow"
            assert row["observed_statuses"] == [404]

    def test_401_marks_the_route_blocked(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[
                _entry(
                    host=f"127.0.0.1:{server.port}",
                    kind="shadow",
                    evidence="none",
                    in_js=False,
                    observed_statuses=[],
                )
            ],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            server.status = 401
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(url=f"http://127.0.0.1:{server.port}/api/users/7"),
            )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["status_code"] == 401
        assert body["kind"] == "blocked"
        assert body["evidence"] == "confirmed"

    def test_redirect_is_stored_as_is_never_followed(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            server.redirect_to = "http://127.0.0.1:1/elsewhere"
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(url=f"http://127.0.0.1:{server.port}/api/users/7"),
            )
            assert resp.status_code == 200, resp.text
            assert resp.json()["status_code"] == 302
            # Only the original request reached the server: nothing was followed.
            assert len(server.received) == 1


class TestCaptureGates:
    def test_requires_full_token_and_sends_nothing(self, api_client, tmp_path, agent_headers):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(url=f"http://127.0.0.1:{server.port}/api/users/7"),
                headers=agent_headers,
            )
            assert resp.status_code == 403
            assert resp.json()["detail"] == FORBIDDEN_SCOPE_DETAIL
            assert server.received == []

    def test_scope_off_is_409_and_sends_nothing(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry()],
        ) as scene:
            scene.sm.scope = ScopeConfig({"enabled": False, "in_scope": []})
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(url=f"http://127.0.0.1:{server.port}/api/users/7"),
            )
            assert resp.status_code == 409
            assert resp.json()["detail"]["reason"] == "scope_off"
            assert server.received == []

    def test_out_of_scope_url_is_422_and_sends_nothing(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry()],
            in_scope=["only-this.example.test"],
        ) as scene:
            url = f"http://127.0.0.1:{server.port}/api/users/7"
            resp = scene.client.post(CAPTURE, json=_row_body(url=url))
            assert resp.status_code == 422
            detail = resp.json()["detail"]
            assert detail == {
                "reason": "out_of_scope",
                "message": build_target_blocked_message(
                    "out_of_scope", job="Capture", urls=[url]
                ),
                "urls": [url],
            }
            assert server.received == []

    def test_host_header_out_of_scope_is_422_and_sends_nothing(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            url = f"http://127.0.0.1:{server.port}/api/users/7"
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(url=url, headers={"Host": "evil.example.test"}),
            )
            assert resp.status_code == 422
            assert resp.json()["detail"]["reason"] == "out_of_scope"
            assert server.received == []

    def test_missing_route_is_404(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    row_path_template="/nope",
                    url=f"http://127.0.0.1:{server.port}/nope",
                ),
            )
        assert resp.status_code == 404
        assert server.received == []

    def test_unfilled_placeholder_is_422_and_sends_nothing(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(url=f"http://127.0.0.1:{server.port}/api/users/{{id}}"),
            )
        assert resp.status_code == 422
        assert server.received == []

    @pytest.mark.parametrize(
        "headers",
        [
            {"X-Test": "hello\r\nInjected: 1"},
            {"X-Test\r\nInjected": "hello"},
            {"Cookie": "a=1\nb=2"},
        ],
    )
    def test_crlf_in_header_is_422_and_sends_nothing(self, api_client, tmp_path, headers):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    url=f"http://127.0.0.1:{server.port}/api/users/7",
                    headers=headers,
                ),
            )
        assert resp.status_code == 422
        assert server.received == []

    def test_bad_method_is_422(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    method="CONNECT",
                    url=f"http://127.0.0.1:{server.port}/api/users/7",
                ),
            )
        assert resp.status_code == 422
        assert server.received == []

    def test_network_error_is_502_and_nothing_is_stored(self, api_client, tmp_path):
        # A loopback server that is closed before the POST: the port refuses.
        with _Loopback() as server:
            port = server.port
        with _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{port}")],
            in_scope=[f"127.0.0.1:{port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(url=f"http://127.0.0.1:{port}/api/users/7"),
            )
            assert resp.status_code == 502
            # The route is NOT marked observed: the row kept its old evidence.
            row = _map_row(scene.client)
            assert row["kind"] == "shadow"
            assert row["observed_statuses"] == []
            # No flow was stored.
            clean = scene.traffic_engine
            async def _count() -> int:
                factory = sessionmaker(clean, class_=AsyncSession, expire_on_commit=False)
                async with factory() as session:
                    from sqlalchemy import func, select
                    return int(
                        (await session.execute(select(func.count(FlowRecord.id)))).scalar_one()
                    )
            assert asyncio.run(_count()) == 0


class TestCaptureRouteIdentity:
    def test_edited_url_on_another_route_stores_flow_but_does_not_update_row(
        self, api_client, tmp_path
    ):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    row_host=f"127.0.0.1:{server.port}",
                    row_path_template=SHADOW_PATH,
                    url=f"http://127.0.0.1:{server.port}/completely/other",
                ),
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["route_updated"] is False
            assert body["flow_id"] >= 1
            row = _map_row(scene.client)
            assert row["observed_statuses"] == []
            assert row["kind"] == "shadow"

    def test_edited_method_on_a_traffic_row_is_not_updated(self, api_client, tmp_path):
        """A row with real evidence (born from traffic) keeps ITS method: the
        next run would make a separate POST row, never rename a GET one."""
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[
                _entry(
                    host=f"127.0.0.1:{server.port}",
                    kind="observed",
                    evidence="confirmed",
                    in_js=False,
                    observed_statuses=[200],
                )
            ],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    row_method="GET",
                    method="POST",
                    url=f"http://127.0.0.1:{server.port}/api/users/7",
                ),
            )
            assert resp.status_code == 200, resp.text
            assert resp.json()["route_updated"] is False
            # And the values answered are the row's stored ones, not the send's.
            body = resp.json()
            assert body["observed_statuses"] == [200]
            assert body["kind"] == "observed"
            assert body["evidence"] == "confirmed"
            row = _map_row(scene.client)
            assert row["observed_statuses"] == [200]


class TestCaptureSessionInjection:
    def test_captured_credentials_are_added_and_never_echoed(self, api_client, tmp_path):
        with _Loopback() as server:
            origin = f"127.0.0.1:{server.port}"
            with _mounted(
                api_client,
                tmp_path,
                entries=[_entry(host=origin)],
                flows=[
                    _trace(
                        "", "GET", origin, "/api/orders", 200,
                        request_headers={
                            "Host": origin,
                            "Cookie": "session=CAPTURED-SECRET-COOKIE",
                            "Authorization": "Bearer CAPTURED-SECRET-TOKEN",
                        },
                    )
                ],
                in_scope=[origin],
            ) as scene:
                resp = scene.client.post(
                    CAPTURE,
                    json=_row_body(
                        row_host=origin,
                        url=f"http://{origin}/api/users/7",
                        use_captured_session=True,
                    ),
                )
                assert resp.status_code == 200, resp.text
                body = resp.json()
                assert body["used_session"] is True
                # The server received the captured credentials.
                headers = server.received[0]["headers"]
                assert headers["Cookie"] == "session=CAPTURED-SECRET-COOKIE"
                assert headers["Authorization"] == "Bearer CAPTURED-SECRET-TOKEN"
                # And the answer never echoes them.
                assert "CAPTURED-SECRET" not in resp.text

    def test_manual_cookie_wins_over_the_captured_session(self, api_client, tmp_path):
        with _Loopback() as server:
            origin = f"127.0.0.1:{server.port}"
            with _mounted(
                api_client,
                tmp_path,
                entries=[_entry(host=origin)],
                flows=[
                    _trace(
                        "", "GET", origin, "/api/orders", 200,
                        request_headers={"Cookie": "session=CAPTURED-SECRET-COOKIE"},
                    )
                ],
                in_scope=[origin],
            ) as scene:
                resp = scene.client.post(
                    CAPTURE,
                    json=_row_body(
                        row_host=origin,
                        url=f"http://{origin}/api/users/7",
                        headers={"Cookie": "manual=1"},
                        use_captured_session=True,
                    ),
                )
                assert resp.status_code == 200, resp.text
                headers = server.received[0]["headers"]
                assert headers["Cookie"] == "manual=1"
                # Only Cookie existed in the capture and the person wrote it:
                # the captured session was not used.
                assert resp.json()["used_session"] is False

    def test_credentials_of_another_origin_are_never_used(self, api_client, tmp_path):
        with _Loopback() as server:
            origin = f"127.0.0.1:{server.port}"
            with _mounted(
                api_client,
                tmp_path,
                entries=[_entry(host=origin)],
                flows=[
                    _trace(
                        "", "GET", "other.example.test", "/api/orders", 200,
                        request_headers={"Cookie": "session=OTHER-ORIGIN-SECRET"},
                    )
                ],
                in_scope=[origin],
            ) as scene:
                resp = scene.client.post(
                    CAPTURE,
                    json=_row_body(
                        row_host=origin,
                        url=f"http://{origin}/api/users/7",
                        use_captured_session=True,
                    ),
                )
                assert resp.status_code == 200, resp.text
                assert resp.json()["used_session"] is False
                assert "Cookie" not in server.received[0]["headers"]


class TestCaptureSessionLookup:
    """The server-side lookup of the origin's captured session (point 3).

    Only id/url/timestamp/request_headers are read, SQL drops other origins
    before any row is decoded, and pages are read newest-first until the
    newest hit — a huge table of other origins must not be loaded.
    """

    def test_newest_flow_of_the_same_origin_wins_across_batches(self, api_client, tmp_path):
        """The hit is older than a full batch of another host's flows."""

        with _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host="a.test")],
            in_scope=["a.test"],
        ) as scene:
            async def _seed():
                from sqlalchemy.ext.asyncio import AsyncSession as _AS
                from sqlalchemy.orm import sessionmaker as _smk

                from pwnproxy.shared.db import FlowRecord as _F

                factory = _smk(scene.traffic_engine, class_=_AS, expire_on_commit=False)
                async with factory() as session:
                    session.add(
                        _F(
                            method="GET",
                            url="http://a.test/old",
                            request_headers={"Cookie": "session=OLD-A"},
                            status_code=200,
                        )
                    )
                    session.add(
                        _F(
                            method="GET",
                            url="http://a.test/newest",
                            request_headers={"Cookie": "session=NEW-A"},
                            status_code=200,
                        )
                    )
                    # 250 flows of another host, newer than the a.test ones:
                    # more than one batch, all skipped by the SQL prefix.
                    for i in range(250):
                        session.add(
                            _F(
                                method="GET",
                                url=f"http://b.test/flow/{i}",
                                request_headers={"Cookie": f"session=B-{i}"},
                                status_code=200,
                            )
                        )
                    await session.commit()

            asyncio.run(_seed())
            from pwnproxy.services.cartographer.capture import find_captured_session

            found = asyncio.run(find_captured_session(scene.traffic_engine, "http://a.test/"))
            assert found is not None
            assert found.values == {"Cookie": "session=NEW-A"}
            assert found.header_names == ("Cookie",)
            # A flow of another origin is never returned (b.test has a
            # cookie too and a.test@b.test is another origin).
            assert asyncio.run(find_captured_session(scene.traffic_engine, "http://b2.test/")) is None

    def test_prefix_is_a_literal_prefix_not_a_like_wildcard(self):
        from pwnproxy.services.cartographer.capture import (
            _like_prefix,
            _origin_parts,
            _origin_sql_prefix,
            same_origin,
        )

        # Host with an underscore: `_` is a LIKE wildcard, it must be escaped.
        scheme, host, port = _origin_parts("http://a_b.test/")  # type: ignore[misc]
        prefix = _origin_sql_prefix(scheme, host, port)
        pattern = _like_prefix(prefix)
        assert "a\\_b.test" in pattern
        # `_origin_parts` treats https default port as the same origin as bare.
        assert _origin_parts("https://h.test:443/") == _origin_parts("https://h.test/")
        # Another port is another origin.
        assert not same_origin("https://h.test:8443/", "https://h.test/")
        # Userinfo cannot make another host same-origin.
        assert not same_origin("http://h.test@evil.test/", "http://h.test/")
        # A prefix of a host does not match a longer host.
        assert not same_origin("http://a.test.evil/", "http://a.test/")

    def test_lookup_sql_filters_origin_and_reads_only_needed_columns(
        self, api_client, tmp_path
    ):
        """The lookup must filter by URL prefix in SQL and read only the four
        columns (id, url, timestamp, request_headers) in batches — never the
        whole table with its bodies."""
        from sqlalchemy import event

        from pwnproxy.services.cartographer.capture import find_captured_session

        with _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host="a.test")],
            in_scope=["a.test"],
        ) as scene:
            statements: list[str] = []

            def _on_exec(conn, cursor, statement, parameters, context, executemany):
                statements.append(statement)

            engine = scene.traffic_engine.sync_engine
            event.listen(engine, "before_cursor_execute", _on_exec)
            try:
                asyncio.run(find_captured_session(scene.traffic_engine, "http://a.test/"))
            finally:
                event.remove(engine, "before_cursor_execute", _on_exec)

        selects = [s for s in statements if "FROM flows" in s or "from flows" in s]
        assert selects, statements
        sql = selects[0]
        # Filters the origin in SQL (WHERE on url) instead of loading all rows.
        assert "url LIKE" in sql or "url like" in sql
        # Reads only the needed columns, not `SELECT flows.*`.
        assert "request_headers" in sql
        assert "SELECT flows.id, flows.url, flows.timestamp, flows.request_headers" in sql
        # Batched newest-first.
        assert "LIMIT" in sql.upper()
        assert "ORDER BY flows.id DESC" in sql


class TestCaptureNoAutoScan:
    def test_capture_publishes_only_flow_stored(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            events: list[tuple[str, Any]] = []
            bus = app.state.hook_bus
            original = bus.publish

            def _capture(channel_name: str, data: Any) -> None:
                events.append((channel_name, data))
                original(channel_name, data)

            bus.publish = _capture  # type: ignore[method-assign]
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(url=f"http://127.0.0.1:{server.port}/api/users/7"),
            )
            assert resp.status_code == 200, resp.text
            channels = [name for name, _ in events]
            assert "flow_stored" in channels
            assert "flow" not in channels
            assert "done" not in channels


# ── UNKNOWN method: the next run's fusion rule ────────────────────────────────


class TestCaptureUnknownMethod:
    def test_unknown_row_captured_with_get_becomes_observed_get(
        self, api_client, tmp_path
    ):
        """A JS-only UNKNOWN mention row + a GET 200 flow is ONE observed GET
        row in the next run (the fallback mention joins the concrete group, see
        route_match rule 2). The capture must land the same way: the row's
        method becomes GET and the map shows it observed."""
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(method="UNKNOWN", host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    row_method="UNKNOWN",
                    method="GET",
                    url=f"http://127.0.0.1:{server.port}/api/users/7",
                ),
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["route_updated"] is True
            assert body["kind"] == "observed"
            assert body["evidence"] == "confirmed"
            assert body["observed_statuses"] == [200]
            # The published map row is the GET one now, observed, in JS.
            row = _map_row(scene.client, method="GET")
            assert row["kind"] == "observed"
            assert row["observed_statuses"] == [200]
            assert row["in_js"] is True
            # And the UNKNOWN row is gone (renamed, not duplicated).
            unknown_rows = [
                r
                for r in scene.client.get(
                    f"{BASE}/map", params={"include_hidden": "true"}
                ).json()["endpoints"]
                if r["method"] == "UNKNOWN"
            ]
            assert unknown_rows == []

    def test_unknown_row_matches_a_real_run_over_the_same_saved_flow(
        self, api_client, tmp_path
    ):
        """The capture's answer equals what a real cartographer run computes
        over the SAME saved flow + the same mention row."""
        from pwnproxy.services.cartographer.traffic_diff import (
            CatalogFlow,
            TrafficCatalog,
        )
        from pwnproxy.services.cartographer.traffic_routes import (
            build_traffic_routes,
        )

        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(method="UNKNOWN", host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            url = f"http://127.0.0.1:{server.port}/api/users/7"
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(row_method="UNKNOWN", method="GET", url=url),
            )
            assert resp.status_code == 200, resp.text
            captured = resp.json()

            authority = f"127.0.0.1:{server.port}"
            catalog = TrafficCatalog(
                flows=[
                    CatalogFlow(
                        flow_id=captured["flow_id"],
                        method="GET",
                        host="127.0.0.1",
                        path="/api/users/7",
                        status_code=200,
                        operation_key="",
                        request_schema={},
                        query_keys=[],
                        authority=authority,
                        page_requested=False,
                        block_page="",
                    )
                ]
            )
            mention = _entry(method="UNKNOWN", host=authority)
            run_rows = build_traffic_routes(catalog, [mention]).rows
            assert len(run_rows) == 1
            run_row = run_rows[0]
            assert run_row.method == "GET"
            assert run_row.kind == captured["kind"]
            assert run_row.evidence == captured["evidence"]
            assert run_row.observed_statuses == captured["observed_statuses"]

    def test_unknown_row_captured_with_get_renames_the_mention_of_every_run(
        self, api_client, tmp_path
    ):
        """Two runs carry the SAME UNKNOWN mention: the GET capture renames
        EVERY matched mention row (not only the newest run's), so the fused
        map shows ONE observed GET row for the route — never a stale UNKNOWN
        row left behind by the older run."""
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(method="UNKNOWN", host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            host = f"127.0.0.1:{server.port}"
            asyncio.run(
                CartographerStorage(scene.cart_engine).save_run(
                    CartographerRunSummary(
                        run_id="run-2",
                        session_id="demo",
                        status="completed",
                        observed_endpoints_count=0,
                    ),
                    endpoints=[_entry(method="UNKNOWN", host=host)],
                )
            )
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    row_method="UNKNOWN",
                    method="GET",
                    url=f"http://{host}/api/users/7",
                ),
            )
            assert resp.status_code == 200, resp.text
            assert resp.json()["route_updated"] is True
            body = scene.client.get(
                f"{BASE}/map", params={"include_hidden": "true"}
            ).json()
            rows = [
                row
                for row in body["endpoints"]
                if row["path_template"] == SHADOW_PATH and row["host"] == host
            ]
            assert len(rows) == 1, body["endpoints"]
            assert [
                (
                    r["method"],
                    r["kind"],
                    r["evidence"],
                    r["observed_statuses"],
                    r["in_js"],
                )
                for r in rows
            ] == [("GET", "observed", "confirmed", [200], True)]
            # And no UNKNOWN row survives anywhere in the map.
            assert [r for r in body["endpoints"] if r["method"] == "UNKNOWN"] == []

    def test_old_run_row_with_traffic_evidence_keeps_its_method(
        self, api_client, tmp_path
    ):
        """A traffic-evidence row never loses ITS method: run-1 carries a
        UNKNOWN row with its OWN 404 evidence and run-2 the pure mention, so
        the GET capture renames only the mention row. The old row is
        recomputed per the contract (its status list gains 200 -> [200, 404],
        evidence re-derived via ``evidence_from_statuses`` -> ``confirmed``,
        kind via ``route_kind`` -> ``observed``) while keeping method
        UNKNOWN; the map proves both halves."""
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[
                _entry(
                    method="UNKNOWN",
                    host=f"127.0.0.1:{server.port}",
                    observed_statuses=[404],
                    evidence="not_found",
                    kind="shadow",
                )
            ],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            host = f"127.0.0.1:{server.port}"
            asyncio.run(
                CartographerStorage(scene.cart_engine).save_run(
                    CartographerRunSummary(
                        run_id="run-2",
                        session_id="demo",
                        status="completed",
                        observed_endpoints_count=0,
                    ),
                    endpoints=[_entry(method="UNKNOWN", host=host)],
                )
            )
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    row_method="UNKNOWN",
                    method="GET",
                    url=f"http://{host}/api/users/7",
                ),
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["route_updated"] is True
            # The answer comes from the newest run's row after the update.
            assert (
                body["kind"],
                body["evidence"],
                body["observed_statuses"],
            ) == ("observed", "confirmed", [200])

            def _rows_of(payload: dict) -> list[tuple]:
                return [
                    (
                        r["method"],
                        r["kind"],
                        r["evidence"],
                        r["observed_statuses"],
                        r["in_js"],
                    )
                    for r in payload["endpoints"]
                    if r["path_template"] == SHADOW_PATH and r["host"] == host
                ]

            # The old run's OWN stored values, read through the run-scoped
            # map (only run-1 is fused): the appended-status recomputation of
            # the contract, method kept UNKNOWN.
            old = scene.client.get(
                f"{BASE}/map",
                params={"include_hidden": "true", "run_id": "run-1"},
            ).json()
            assert _rows_of(old) == [("UNKNOWN", "observed", "confirmed", [200, 404], True)]
            # The full-session fused map: the newest run's mention became the
            # observed GET row; the old run's traffic-evidence entrant arrives
            # normalized (statuses stripped, evidence none, kind shadow —
            # run_merge step 3) and keeps its UNKNOWN method.
            full = scene.client.get(
                f"{BASE}/map", params={"include_hidden": "true"}
            ).json()
            assert sorted(_rows_of(full)) == sorted(
                [
                    ("GET", "observed", "confirmed", [200], True),
                    ("UNKNOWN", "shadow", "none", [], True),
                ]
            )


# ── Response from another URL: the row is not touched ────────────────────────


class TestCaptureValuesOfAnotherRoute:
    def test_other_route_answers_the_row_stored_values_not_the_send(
        self, api_client, tmp_path
    ):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[
                _entry(
                    host=f"127.0.0.1:{server.port}",
                    observed_statuses=[404],
                    evidence="not_found",
                    kind="shadow",
                )
            ],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    row_host=f"127.0.0.1:{server.port}",
                    row_path_template=SHADOW_PATH,
                    url=f"http://127.0.0.1:{server.port}/completely/other",
                ),
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["route_updated"] is False
            # The 200 of the OTHER URL is never reported as this row's status.
            assert body["observed_statuses"] == [404]
            assert body["kind"] == "shadow"
            assert body["evidence"] == "not_found"
            assert body["status_code"] == 200  # the send's own answer travels
            row = _map_row(scene.client)
            assert row["observed_statuses"] == [404]
            assert row["kind"] == "shadow"


# ── Host form: default port only when the row has no port ────────────────────


class TestCaptureUrlFitsRow:
    def test_row_without_port_accepts_only_the_default_port(self):
        from pwnproxy.services.cartographer.capture import url_fits_row

        # The cartographer stores a host without its port only when the URL
        # used the scheme's default (traffic_diff._normalized_authority), so a
        # row "a.test" is https://a.test/ or http://a.test/ — never :8443.
        assert url_fits_row("https://a.test/x", "a.test", "/x") is True
        assert url_fits_row("http://a.test/x", "a.test", "/x") is True
        assert url_fits_row("https://a.test:443/x", "a.test", "/x") is True
        assert url_fits_row("https://a.test:8443/x", "a.test", "/x") is False
        assert url_fits_row("http://a.test:80/x", "a.test", "/x") is True
        assert url_fits_row("https://a.test:8443/x", "a.test:8443", "/x") is True
        assert url_fits_row("https://a.test/x", "a.test:8443", "/x") is False

    def test_store_keeps_host_without_port_only_for_the_default(self):
        """The stored authority the check above mirrors (line citation)."""
        from pwnproxy.services.cartographer.traffic_diff import _normalized_authority

        assert _normalized_authority("https://a.test/x") == "a.test"
        assert _normalized_authority("https://a.test:443/x") == "a.test"
        assert _normalized_authority("https://a.test:8443/x") == "a.test:8443"


# ── Validation: unparseable URLs, encoded/partial markers ────────────────────


class TestCaptureValidationHardening:
    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://[::1/x",
            "http://a.test:99999/x",
        ],
    )
    def test_unparseable_url_is_422_in_get_and_post(
        self, api_client, tmp_path, bad_url
    ):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            get_resp = scene.client.get(SESSION, params={"url": bad_url})
            post_resp = scene.client.post(
                CAPTURE, json=_row_body(url=bad_url)
            )
            assert get_resp.status_code == 422, get_resp.text
            assert post_resp.status_code == 422, post_resp.text
            assert server.received == []

    def test_userinfo_url_is_judged_by_its_real_host(self, api_client, tmp_path):
        with _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host="allowed.test")],
            in_scope=["allowed.test"],
        ) as scene:
            # allowed.test is in scope, but the real host is other.test.
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    row_host="allowed.test",
                    url="http://allowed.test@other.test/api/users/7",
                ),
            )
            assert resp.status_code == 422, resp.text
            assert resp.json()["detail"]["reason"] == "out_of_scope"

    @pytest.mark.parametrize(
        "url_path",
        [
            "/x/%7Bid%7D",
            "/x/{id}.json",
            "/x/%7Bid%7D.json",
        ],
    )
    def test_marker_in_path_is_422_in_get_and_post(
        self, api_client, tmp_path, url_path
    ):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            url = f"http://127.0.0.1:{server.port}{url_path}"
            get_resp = scene.client.get(SESSION, params={"url": url})
            post_resp = scene.client.post(CAPTURE, json=_row_body(url=url))
            assert get_resp.status_code == 422, get_resp.text
            assert post_resp.status_code == 422, post_resp.text
            assert server.received == []

    def test_partial_marker_row_matches_its_filled_url(self, api_client, tmp_path):
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[
                _entry(
                    host=f"127.0.0.1:{server.port}",
                    path_template="/api/users/{id}.json",
                )
            ],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    row_host=f"127.0.0.1:{server.port}",
                    row_path_template="/api/users/{id}.json",
                    url=f"http://127.0.0.1:{server.port}/api/users/7.json",
                ),
            )
            assert resp.status_code == 200, resp.text
            assert resp.json()["route_updated"] is True


# ── Body cap: 1 MiB (same as the proxy capture), truncation marked ───────────


class TestCaptureBodyCap:
    def test_large_response_is_cut_at_one_mebibyte_and_marked_truncated(
        self, api_client, tmp_path
    ):
        # Same cap as the proxy capture: 1 MiB (shared/models.py MAX_BODY).
        one_mib = 1_048_576
        big = b"x" * (one_mib + 4096)
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            server.body = big
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    url=f"http://127.0.0.1:{server.port}/api/users/7",
                    body="z" * 10,
                ),
            )
            assert resp.status_code == 200, resp.text
            flow_id = resp.json()["flow_id"]

            async def _flow():
                from sqlalchemy import select

                factory = sessionmaker(
                    scene.traffic_engine, class_=AsyncSession, expire_on_commit=False
                )
                async with factory() as session:
                    return (
                        await session.execute(
                            select(FlowRecord).where(FlowRecord.id == flow_id)
                        )
                    ).scalar_one()

            stored = asyncio.run(_flow())
            assert len(stored.response_body or b"") == one_mib
            assert stored.response_body_truncated is True
            # A small request body is not marked truncated.
            assert stored.request_body == b"z" * 10
            assert stored.request_body_truncated is False

    def test_request_body_over_the_cap_is_marked_truncated(self, api_client, tmp_path):
        one_mib = 1_048_576
        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[_entry(host=f"127.0.0.1:{server.port}")],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            resp = scene.client.post(
                CAPTURE,
                json=_row_body(
                    method="POST",
                    url=f"http://127.0.0.1:{server.port}/api/users/7",
                    body="z" * (one_mib + 10),
                ),
            )
            assert resp.status_code == 200, resp.text
            flow_id = resp.json()["flow_id"]

            async def _flow():
                from sqlalchemy import select

                factory = sessionmaker(
                    scene.traffic_engine, class_=AsyncSession, expire_on_commit=False
                )
                async with factory() as session:
                    return (
                        await session.execute(
                            select(FlowRecord).where(FlowRecord.id == flow_id)
                        )
                    ).scalar_one()

            stored = asyncio.run(_flow())
            assert len(stored.request_body or b"") == one_mib
            assert stored.request_body_truncated is True


# ── Concurrent captures: the rows are re-read INSIDE the write transaction ────


class TestCaptureConcurrentUpdate:
    def test_second_capture_reads_the_first_one_inside_the_transaction(
        self, api_client, tmp_path
    ):
        """A snapshot loaded before the send is stale: a concurrent capture
        may have added a status while this one was sending. The update must
        re-read the rows inside its write transaction, not write back the
        stale list (which would drop the other capture's status)."""
        from sqlalchemy import update as _upd
        from sqlalchemy.ext.asyncio import AsyncSession as _AS
        from sqlalchemy.orm import sessionmaker as _smk

        from pwnproxy.services.cartographer.capture import (
            _update_matching_rows,
            load_endpoint_rows_by_key,
        )
        from pwnproxy.services.cartographer.storage import EndpointORM as _E

        with _Loopback() as server, _mounted(
            api_client,
            tmp_path,
            entries=[
                _entry(
                    host=f"127.0.0.1:{server.port}",
                    observed_statuses=[404],
                    kind="shadow",
                    evidence="not_found",
                )
            ],
            in_scope=[f"127.0.0.1:{server.port}"],
        ) as scene:
            storage = CartographerStorage(scene.cart_engine)
            row_host = f"127.0.0.1:{server.port}"

            async def _stage():
                # 1. This capture reads its snapshot BEFORE the send (stale).
                stale = await load_endpoint_rows_by_key(
                    storage,
                    method="GET",
                    host=row_host,
                    path_template=SHADOW_PATH,
                    operation_key="",
                )
                assert [s.observed_statuses for s in stale] == [[404]]
                # 2. A concurrent capture finishes first and stores its 500.
                factory = _smk(scene.cart_engine, class_=_AS, expire_on_commit=False)
                async with factory() as session, session.begin():
                    await session.execute(
                        _upd(_E)
                        .where(_E.id == stale[0].endpoint_id)
                        .values(observed_statuses=json.dumps([404, 500]))
                    )
                # 3. Now this capture updates with its own 200.
                result = await _update_matching_rows(
                    storage,
                    row_method="GET",
                    row_host=row_host,
                    row_path_template=SHADOW_PATH,
                    row_operation_key="",
                    status_code=200,
                    sent_method="GET",
                    sent_url=f"http://{row_host}/api/users/7",
                )
                return result

            route_updated, _ev, _kind, statuses, _rename = asyncio.run(_stage())
            assert route_updated is True
            # The concurrent 500 survived (the stale snapshot's [404] did not
            # overwrite it), and the 200 of this capture is there too.
            assert statuses == [200, 404, 500]
            stored = asyncio.run(
                load_endpoint_rows_by_key(
                    storage,
                    method="GET",
                    host=row_host,
                    path_template=SHADOW_PATH,
                    operation_key="",
                )
            )
            assert stored[0].observed_statuses == [200, 404, 500]


# ── Send error message: fixed per kind, never the raw text ───────────────────


class TestCaptureSendErrorMessages:
    def test_send_error_never_quotes_the_secret_header(self, monkeypatch):
        """A h11/httpx error can quote the outgoing header value; the message
        the person sees is a fixed sentence per kind and never the exception's
        text."""
        import httpx

        from pwnproxy.services.cartographer import capture as mod

        secret = "session=CAPTURED-SECRET-COOKIE"

        class _BoomEngine:
            async def send(self, parsed):  # noqa: D401
                raise httpx.LocalProtocolError(
                    f"Illegal header value b'Cookie: {secret}'"
                )

            async def close(self):
                return None

        monkeypatch.setattr(mod, "RepeaterEngine", _BoomEngine)
        with pytest.raises(mod.CaptureSendError) as excinfo:
            asyncio.run(
                mod.send_capture(
                    method="GET",
                    url="http://127.0.0.1:9/x",
                    headers={"Cookie": secret},
                    body=None,
                )
            )
        message = str(excinfo.value)
        assert secret not in message
        assert "CAPTURED-SECRET" not in message
        assert message == "Send failed: the request could not be sent as written"

    def test_connect_error_is_the_fixed_connect_message(self, monkeypatch):
        import httpx

        from pwnproxy.services.cartographer import capture as mod

        class _BoomEngine:
            async def send(self, parsed):
                raise httpx.ConnectError("connection refused 10.0.0.9:443")

            async def close(self):
                return None

        monkeypatch.setattr(mod, "RepeaterEngine", _BoomEngine)
        with pytest.raises(mod.CaptureSendError) as excinfo:
            asyncio.run(
                mod.send_capture(
                    method="GET", url="http://127.0.0.1:9/x", headers={}, body=None
                )
            )
        assert str(excinfo.value) == "Send failed: could not connect to the target"


# ── "tested" annotation: the capture is recorded like a Repeater send ────────


class TestCaptureRecordsTested:
    def test_capture_records_the_probe_like_repeater(self, api_client, tmp_path):
        from pwnproxy.shared.tested_routes import get_sink, set_sink

        previous = get_sink()
        recorded: list[tuple[str, str, str, int, Any]] = []
        set_sink(lambda tool, method, url, status, body: recorded.append((tool, method, url, status, body)))
        try:
            with _Loopback() as server, _mounted(
                api_client,
                tmp_path,
                entries=[_entry(host=f"127.0.0.1:{server.port}")],
                in_scope=[f"127.0.0.1:{server.port}"],
            ) as scene:
                url = f"http://127.0.0.1:{server.port}/api/users/7"
                resp = scene.client.post(CAPTURE, json=_row_body(url=url))
                assert resp.status_code == 200, resp.text
        finally:
            set_sink(previous)
        # Same call the Repeater engine itself makes on every send
        # (services/repeater/engine.py): tool "repeater", the answered status,
        # an empty body string when none was sent.
        assert recorded == [("repeater", "GET", url, 200, "")]
