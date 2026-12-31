"""Per-hop scope gate of scan redirects (task 0.2 of ``pwnagent-framework-gaps``).

Contract:

- A scan launched with an ``agent`` token carries the server-set
  ``enforce_scope`` mark in its config. Its runner judges every hop — the
  initial URL and each redirect — against the live scope before sending it,
  and stops before the first hop out of scope: the redirect response becomes
  the base of the scan (``Flow.status_code`` = ``302``, its headers and body),
  the scanners still run, and the task result gains
  ``blocked_redirect = {"url", "reason"}``. A refused hop is never sent.
- A redirect that stays in scope is followed and the base is the final
  response (no ``blocked_redirect`` key in the result).
- A hop to the link-local range ``169.254.0.0/16`` (literal or DNS) is refused
  with reason ``link_local`` even when the scope admits it.
- Turning the scope off between creating the task and running it refuses the
  initial URL: nothing is sent and the task ends ``failed``.
- The mark cannot come from the client: a client value is discarded before the
  scope decision; ``agent`` + ``false`` stays guarded and ``full`` + ``true``
  keeps following redirects like before.
- A redirect loop inside the scope hits httpx's hop cap and raises its own
  ``TooManyRedirects``.

Two loopback HTTP servers stand in for an in-scope and a foreign host; the
scope rules name the ports (``127.0.0.1:<port>``), which is what tells them
apart. The runner is the production one end to end (``POST /scan`` and
``POST /tasks`` with ``type="scan"``) with a stub plugin loader that records
the flow it was handed.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import importlib
import socket
import threading
from types import SimpleNamespace

import pytest

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.services.session.target_policy import TARGET_OUT_OF_SCOPE
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.schemas import TaskCreateRequest
from pwnproxy.shared.task_model import create_task_engine, init_task_db

plugins_rest = importlib.import_module("pwnproxy.transport.rest.plugins")
tasks_rest = importlib.import_module("pwnproxy.transport.rest.tasks")


def _scope(enabled: bool, in_scope: list[str]) -> ScopeConfig:
    return ScopeConfig({"enabled": enabled, "in_scope": in_scope})


# --- Counting loopback servers -------------------------------------------------


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    """Answers per-path: redirect, final 200, or a loop; records the request."""

    protocol_version = "HTTP/1.1"

    def _handle(self) -> None:
        self.server.received.append(  # type: ignore[attr-defined]
            (self.command, self.path, tuple(self.headers.items()))
        )
        self.server.raw_heads.append(  # type: ignore[attr-defined]
            f"{self.requestline}\r\n" + str(self.headers)
        )
        routes: dict = self.server.routes  # type: ignore[attr-defined]
        entry = routes.get(self.path, (200, "OK", b"final"))
        status, label, body = entry
        self.send_response(status, label)
        if status in (301, 302, 303, 307, 308):
            self.send_header("Location", body.decode())
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Final", "yes")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _handle  # noqa: N815
    do_POST = _handle  # noqa: N815

    def log_message(self, *args: object) -> None:
        """Keep the output free of per-request logging."""


class _Server:
    """One loopback HTTP server with a routes table, on 127.0.0.1."""

    def __init__(self, routes: dict | None = None) -> None:
        self.routes: dict = dict(routes or {})

    def __enter__(self) -> _Server:
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        self.server.received = []  # type: ignore[attr-defined]
        self.server.raw_heads = []  # type: ignore[attr-defined]
        self.server.routes = self.routes  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    @property
    def raw_heads(self) -> list[str]:
        return self.server.raw_heads  # type: ignore[attr-defined]

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def received(self) -> list[tuple]:
        return self.server.received  # type: ignore[attr-defined]

    @property
    def paths(self) -> list[str]:
        return [path for _, path, _ in self.received]


def _redirect(url: str, status: int = 302) -> tuple[int, str, bytes]:
    return (status, "Found", url.encode())


def _ok(body: bytes = b"final", status: int = 200) -> tuple[int, str, bytes]:
    return (status, "OK", body)


# --- Runner stub ---------------------------------------------------------------


class _StubLoader:
    """Loader that records every flow ``scan_target`` builds and returns one finding."""

    def __init__(self) -> None:
        self.flows: list = []

    async def run_scan(self, flow):
        self.flows.append(flow)
        return [
            Finding(
                scanner="stub",
                url=flow.url,
                method=flow.method,
                param_name="id",
                param_location="query",
                technique="reflection",
                severity="medium",
                confidence="confirmed",
                payload="1",
                evidence="ran",
            )
        ]

    def collect_coverage(self):
        return {}


# --- Task helpers --------------------------------------------------------------


@pytest.fixture
def store(tmp_path):
    engine = create_task_engine(str(tmp_path / "tasks.db"))
    asyncio.run(init_task_db(engine))
    task_store = TaskStore(engine)
    asyncio.run(task_store.init())
    yield task_store
    asyncio.run(engine.dispose())


def _request(store, scope: ScopeConfig | None, token_scope: str):
    from starlette.requests import Request as StarletteRequest

    mgr = SimpleNamespace(active_name="default", task_store=store, scope=scope)
    app = SimpleNamespace(
        state=SimpleNamespace(
            session_manager=mgr, task_store=store, hook_bus=None, plugin_loader=None
        )
    )
    request = StarletteRequest({"type": "http", "app": app})
    request.state.scope = token_scope
    return request


async def _wait_terminal(store, task_id, timeout_s=15.0):
    deadline = asyncio.get_event_loop().time() + timeout_s
    while asyncio.get_event_loop().time() < deadline:
        task = await store.get(task_id)
        if task and task["status"] in ("completed", "failed", "cancelled"):
            return task
        await asyncio.sleep(0.02)
    raise AssertionError("scan task did not reach terminal state in time")


async def _launch_scan(
    store, scope: ScopeConfig | None, token_scope: str, url: str, **params
):
    """Run ``POST /scan`` against the production runner with a stub loader."""
    loader = _StubLoader()
    request = _request(store, scope, token_scope)
    with _patch_loader(loader):
        response = await plugins_rest.launch_scan(request=request, url=url, **params)
        task = await _wait_terminal(store, response["task_id"])
    return loader, response, task


@contextlib.contextmanager
def _patch_loader(loader: _StubLoader):
    from unittest.mock import AsyncMock, patch

    with patch(
        "pwnproxy.plugins.core.catalog.build_scan_loader",
        new=AsyncMock(return_value=loader),
    ):
        yield


_REAL_GETADDRINFO = socket.getaddrinfo


def _real_or_fail(host, *args, **kwargs):
    """Pass loopback literals through; fail on any real name lookup."""
    try:
        import ipaddress

        ipaddress.ip_address(host)
    except ValueError:
        raise AssertionError(f"unexpected DNS lookup: {host}") from None
    return _REAL_GETADDRINFO(host, *args, **kwargs)


# --- Tests: the guard refuses a hop outside the scope --------------------------


class TestRedirectOutOfScope:
    @pytest.mark.asyncio
    async def test_agent_redirect_out_of_scope_sends_nothing_and_scans_the_302(
        self, store, monkeypatch
    ):
        with _Server() as good, _Server() as foreign:
            good.routes["/start"] = _redirect(f"{foreign.url}/evil")
            monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
            loader, _, task = await _launch_scan(
                store,
                _scope(True, [f"127.0.0.1:{good.port}"]),
                "agent",
                f"{good.url}/start",
            )
        # Zero requests reached the foreign server.
        assert foreign.received == []
        assert good.paths == ["/start"]
        # The base of the scan is the 302 response itself.
        assert (len(loader.flows), loader.flows[0].status_code) == (1, 302)
        assert loader.flows[0].response_headers["location"] == f"{foreign.url}/evil"
        assert task["status"] == "completed"
        assert task["result"]["blocked_redirect"] == {
            "url": f"{foreign.url}/evil",
            "reason": TARGET_OUT_OF_SCOPE,
        }
        # The scanners ran (one finding from the stub) on that 302.
        assert task["result"]["count"] == 1
        assert task["result"]["findings"][0]["url"] == f"{good.url}/start"

    @pytest.mark.asyncio
    async def test_agent_two_in_scope_hops_then_out_is_stopped_at_the_last(
        self, store, monkeypatch
    ):
        with _Server() as a, _Server() as b, _Server() as foreign:
            a.routes["/start"] = _redirect(f"{b.url}/mid")
            b.routes["/mid"] = _redirect(f"{foreign.url}/evil")
            monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
            loader, _, task = await _launch_scan(
                store,
                _scope(True, [f"127.0.0.1:{a.port}", f"127.0.0.1:{b.port}"]),
                "agent",
                f"{a.url}/start",
            )
        assert (a.paths, b.paths, foreign.received) == (["/start"], ["/mid"], [])
        assert loader.flows[0].status_code == 302
        assert loader.flows[0].response_headers["location"] == f"{foreign.url}/evil"
        assert task["result"]["blocked_redirect"] == {
            "url": f"{foreign.url}/evil",
            "reason": TARGET_OUT_OF_SCOPE,
        }


class TestRedirectInScope:
    @pytest.mark.asyncio
    async def test_agent_in_scope_redirect_is_followed_and_the_base_is_the_final(
        self, store, monkeypatch
    ):
        """The flow keeps the ORIGINAL request's headers (its url/method/body).

        ``Flow.url``, ``method`` and ``request_body`` are the original target
        and request. The headers must match them: an in-scope redirect
        ``a -> b`` sends ``Host: b`` on the wire, but the flow handed to the
        scanners is the request to ``a`` — ``Host: a`` and the client's
        ``Authorization`` intact. Saving the last hop's headers would pair
        ``url=a`` with ``Host: b`` and lose the ``Authorization`` httpx strips
        on a cross-origin hop.
        """
        auth = "Bearer original-secret-token"
        with _Server() as a, _Server() as b:
            a.routes["/start"] = _redirect(f"{b.url}/end")
            b.routes["/end"] = _ok(b"reached", status=200)
            monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
            loader, _, task = await _launch_scan(
                store,
                _scope(True, [f"127.0.0.1:{a.port}", f"127.0.0.1:{b.port}"]),
                "agent",
                f"{a.url}/start",
                headers=f'{{"Authorization": "{auth}"}}',
            )
        assert (a.paths, b.paths) == (["/start"], ["/end"])
        assert (loader.flows[0].status_code, loader.flows[0].response_body) == (200, b"reached")
        assert loader.flows[0].url == f"{a.url}/start"
        # The wire of the first hop carried the client's Authorization; the
        # cross-origin second hop did NOT receive it (httpx strips it).
        a_headers = dict(a.received[0][2])
        b_headers = dict(b.received[0][2])
        assert a_headers.get("Authorization") == auth
        assert "Authorization" not in b_headers
        assert [k for k, _ in b.received[0][2] if k.lower() == "host"] == ["Host"]
        assert b_headers["Host"] == f"127.0.0.1:{b.port}"
        # The flow is the ORIGINAL request: original Host and Authorization.
        # The derived ``host`` is the URL hostname (no port), as before 0.2.
        assert dict(loader.flows[0].request_headers) == {
            "host": "127.0.0.1",
            "Authorization": auth,
        }
        assert task["status"] == "completed"
        assert "blocked_redirect" not in task["result"]

    @pytest.mark.asyncio
    async def test_full_token_over_scan_still_follows_redirects_as_before(self, store):
        with _Server() as a, _Server() as foreign:
            a.routes["/start"] = _redirect(f"{foreign.url}/evil")
            _, _, task = await _launch_scan(
                store, _scope(True, [f"127.0.0.1:{a.port}"]), "full", f"{a.url}/start"
            )
        # ``full`` is exempt: the foreign server IS reached and no key appears.
        assert (a.paths, foreign.paths) == (["/start"], ["/evil"])
        assert "blocked_redirect" not in task["result"]


class TestLinkLocalHop:
    @pytest.mark.asyncio
    async def test_agent_redirect_to_link_local_is_refused_even_when_in_scope(
        self, store, monkeypatch
    ):
        """The scope admits 169.254.0.0/16, the agent gate still refuses it."""
        with _Server() as good:
            good.routes["/start"] = _redirect("http://169.254.169.254/latest/meta-data/")
            monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
            loader, _, task = await _launch_scan(
                store,
                _scope(True, [f"127.0.0.1:{good.port}", "169.254.0.0/16", "*"]),
                "agent",
                f"{good.url}/start",
            )
        assert good.paths == ["/start"]  # only the in-scope 302 was fetched
        assert loader.flows[0].status_code == 302
        assert task["result"]["blocked_redirect"] == {
            "url": "http://169.254.169.254/latest/meta-data/",
            "reason": "link_local",
        }


class TestScopeOffBeforeRun:
    @pytest.mark.asyncio
    async def test_scope_turned_off_between_create_and_run_refuses_the_initial_url(
        self, store, monkeypatch
    ):
        with _Server({"/start": _ok(b"would-be-sent")}) as good:
            mgr = SimpleNamespace(
                active_name="default",
                task_store=store,
                scope=_scope(True, [f"127.0.0.1:{good.port}"]),
            )
            request = _request(store, mgr.scope, "agent")
            request.app.state.session_manager = mgr
            monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
            loader = _StubLoader()
            config = {"url": f"{good.url}/start", "enforce_scope": True, "method": "GET"}
            task_id = await store.create("scan", config, session_name="default")
            # The scope goes off after the row exists and before the runner runs.
            mgr.scope = _scope(False, [f"127.0.0.1:{good.port}"])
            with _patch_loader(loader):
                await tasks_rest._launch_task_runner("scan", config, task_id, store, request)
            task = await store.get(task_id)
        assert good.received == []  # nothing left the process
        assert task["status"] == "failed"
        assert task["error"] == f"Target {good.url}/start refused: scope_off"
        assert loader.flows == []


class TestClientSentMarkIsDiscarded:
    @pytest.mark.asyncio
    async def test_agent_sending_false_still_gets_the_guard_and_the_row_is_marked(
        self, store, monkeypatch
    ):
        with _Server() as good, _Server() as foreign:
            good.routes["/start"] = _redirect(f"{foreign.url}/evil")
            monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
            loader = _StubLoader()
            request = _request(
                store, _scope(True, [f"127.0.0.1:{good.port}"]), "agent"
            )
            body = TaskCreateRequest(
                type="scan",
                config={
                    "url": f"{good.url}/start",
                    "enforce_scope": False,
                    "method": "GET",
                },
            )
            with _patch_loader(loader):
                response = await tasks_rest.create_task(request, body)
                task = await _wait_terminal(store, response.task_id)
        assert foreign.received == []  # the False did not disable the guard
        assert task["config"]["enforce_scope"] is True  # server value, not client's
        assert task["result"]["blocked_redirect"] == {
            "url": f"{foreign.url}/evil",
            "reason": TARGET_OUT_OF_SCOPE,
        }

    @pytest.mark.asyncio
    async def test_full_sending_true_still_follows_redirects_and_the_mark_is_dropped(
        self, store
    ):
        with _Server() as good, _Server() as foreign:
            good.routes["/start"] = _redirect(f"{foreign.url}/evil")
            loader = _StubLoader()
            request = _request(store, _scope(True, [f"127.0.0.1:{good.port}"]), "full")
            body = TaskCreateRequest(
                type="scan",
                config={
                    "url": f"{good.url}/start",
                    "enforce_scope": True,
                    "method": "GET",
                },
            )
            with _patch_loader(loader):
                response = await tasks_rest.create_task(request, body)
                task = await _wait_terminal(store, response.task_id)
        assert foreign.paths == ["/evil"]  # followed as before
        assert "enforce_scope" not in task["config"]  # the client's True was discarded
        assert "blocked_redirect" not in task["result"]

    @pytest.mark.asyncio
    async def test_server_marks_agent_scan_and_not_full_scan(self, store):
        with _Server({"/x": _ok()}) as good:
            target = f"{good.url}/x"
            _, response_agent, task_agent = await _launch_scan(
                store, _scope(True, [f"127.0.0.1:{good.port}"]), "agent", target
            )
        assert task_agent["config"]["enforce_scope"] is True
        with _Server({"/x": _ok()}) as good2:
            _, response_full, task_full = await _launch_scan(
                store, _scope(True, [f"127.0.0.1:{good2.port}"]), "full", f"{good2.url}/x"
            )
        assert "enforce_scope" not in task_full["config"]


class TestRedirectLoop:
    @pytest.mark.asyncio
    async def test_in_scope_redirect_loop_raises_too_many_redirects(self, store, monkeypatch):
        with _Server() as a:
            a.routes["/start"] = _redirect(f"{a.url}/loop", status=302)
            a.routes["/loop"] = _redirect(f"{a.url}/loop", status=302)
            config = {"url": f"{a.url}/start", "enforce_scope": True, "method": "GET"}
            request = _request(store, _scope(True, [f"127.0.0.1:{a.port}"]), "agent")
            monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
            task_id = await store.create("scan", config, session_name="default")
            loader = _StubLoader()
            with _patch_loader(loader):
                await tasks_rest._launch_task_runner(
                    "scan", config, task_id, store, request
                )
            task = await store.get(task_id)
        assert task["status"] == "failed"
        assert "Exceeded maximum allowed redirects" in task["error"]
        # httpx's default cap of 20 redirects: 1 initial + 20 loop hops.
        assert len(a.received) == 21
        assert loader.flows == []
