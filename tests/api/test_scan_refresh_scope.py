"""The refresh recipe of an ``authorization-matrix`` scan respects the live scope (task 0.4).

Contract:

- A scan launched with an ``agent`` token carries the server-set ``enforce_scope``
  mark. With the mark, the scanner plugins loaded for that one-shot scan get a
  read-only session window (``SessionReader``) over the session manager, so the
  refresh recipe of an identity is judged against the live scope before it is
  sent — the same verdict every layer uses (``scope_off`` / ``scope_no_rules`` /
  ``out_of_scope`` / ``None``).
- A marked scan whose refresh URL is out of scope sends **no** refresh request
  (the loopback lab counts zero), the cells that needed the refresh are
  ``inconclusive`` (kind ``refresh-scope-blocked``) and the identity is not
  marked expired.
- A marked scan whose refresh URL is in scope sends it (the refreshed credential
  gets through and the leak is confirmed), exactly as before.
- A ``full`` scan (no ``enforce_scope`` mark in its config) does not get the
  reader: the plugin runs historically, with no judge.
- A marked scan with no session manager still gets a reader, which answers
  ``scope_off`` and fails closed: the initial URL is refused before anything is
  fetched, and the task ends ``failed``.

The setup is the production runner end to end (``POST /scan`` → ``_run_scan`` →
``scan_target`` → the real ``authorization-matrix`` plugin from the catalog) with a
real loopback lab and a real identity store in an isolated config dir. The
loader is real (``build_scan_loader`` is **not** patched): the point is that it
receives the reader from the scan's config.
"""

from __future__ import annotations

import asyncio
import importlib
import socket
from types import SimpleNamespace

import pytest
from starlette.requests import Request as StarletteRequest

from pwnproxy.plugins.core.config import set_plugin_enabled
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.plugin import PLUGIN_NAME
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.task_model import create_task_engine, init_task_db

from ._scan_refresh_lab import Lab, Reply

plugins_rest = importlib.import_module("pwnproxy.transport.rest.plugins")
tasks_rest = importlib.import_module("pwnproxy.transport.rest.tasks")

ANA_COOKIE = "session=ana-SECRET-COOKIE"
BIA_TOKEN = "Bearer bia-SECRET-JWT"
ORDER_PATH = "/api/orders/8812"
TOKEN_PATH = "/token"


def _scope(*, in_scope: list[str], out_of_scope: list[str] | None = None, enabled: bool = True) -> ScopeConfig:
    return ScopeConfig({"enabled": enabled, "in_scope": list(in_scope), "out_of_scope": list(out_of_scope or [])})


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    """Point the config dir (identity store + plugin activation) at ``tmp_path``."""
    home = tmp_path / "pwnproxy-config"
    home.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(home))
    return home


@pytest.fixture
def store(tmp_path):
    engine = create_task_engine(str(tmp_path / "tasks.db"))
    asyncio.run(init_task_db(engine))
    task_store = TaskStore(engine)
    asyncio.run(task_store.init())
    yield task_store
    asyncio.run(engine.dispose())


@pytest.fixture
def lab():
    server = Lab()
    try:
        yield server
    finally:
        server.close()


def _seed_identities(home, lab: Lab) -> None:
    """ana (Cookie, seeded marker) and bia (Authorization, refresh recipe to /token)."""
    store = IdentityStore(home / "identities.db")
    try:
        store.add(
            TestIdentity(
                label="ana",
                hosts=(lab.host,),
                credential_headers={"Cookie": ANA_COOKIE},
                seeded_markers=("MARKER",),
            )
        )
        store.add(
            TestIdentity(
                label="bia",
                hosts=(lab.host,),
                credential_headers={"Authorization": BIA_TOKEN},
                refresh_recipe={"method": "POST", "url": lab.url(TOKEN_PATH), "extract": "token"},
            )
        )
    finally:
        store.close()


def _lab_routes(lab: Lab) -> None:
    """The scanned order carries ana's seeded marker; every other credential is 401.

    bia's stale token gets 401 → the cell asks for a refresh; the refreshed
    credential ("fresh") gets the order back, which is how a leak is confirmed."""
    def orders(headers: dict[str, str]) -> Reply:
        auth = headers.get("authorization", "")
        cookie = headers.get("cookie", "")
        if "fresh" in auth or ANA_COOKIE in cookie:
            return Reply(200, '{"order": "MARKER"}')
        return Reply(401, '{"detail": "stale"}')

    lab.route("POST", TOKEN_PATH, Reply(200, '{"token": "fresh-SECRET"}'))
    lab.route("GET", ORDER_PATH, orders)


def _request(store, scope: ScopeConfig | None, token_scope: str, *, session_manager=None):
    """A Starlette request over a stub session manager (only the surface _run_scan reads)."""
    if session_manager is None:
        mgr = SimpleNamespace(
            active_name="default",
            task_store=store,
            scope=scope,
            get_scope=lambda scope=scope: scope,
            get_scanner_engine=lambda: None,
        )
    else:
        mgr = session_manager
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


async def _launch_scan(store, scope: ScopeConfig, token_scope: str, url: str, **params):
    """Run ``POST /scan`` against the production runner and the real scan loader."""
    request = _request(store, scope, token_scope)
    response = await plugins_rest.launch_scan(request=request, url=url, **params)
    return response, await _wait_terminal(store, response["task_id"])


_REAL_GETADDRINFO = socket.getaddrinfo


def _real_or_fail(host, *args, **kwargs):
    """Pass loopback literals through; fail on any real name lookup."""
    try:
        import ipaddress

        ipaddress.ip_address(host)
    except ValueError:
        raise AssertionError(f"unexpected DNS lookup: {host}") from None
    return _REAL_GETADDRINFO(host, *args, **kwargs)


def _scan_params() -> dict:
    return {"scanners": "authorization-matrix", "cookies": ANA_COOKIE}


# --- Tests ---------------------------------------------------------------------


class TestRefreshRecipeScope:
    @pytest.mark.asyncio
    async def test_agent_mark_refuses_out_of_scope_refresh_and_sends_no_token_request(
        self, store, isolated_home, lab, monkeypatch
    ):
        set_plugin_enabled(PLUGIN_NAME, True)
        _seed_identities(isolated_home, lab)
        _lab_routes(lab)
        monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
        scope = _scope(in_scope=["127.0.0.1"], out_of_scope=[lab.url(TOKEN_PATH)])

        _, task = await _launch_scan(store, scope, "agent", lab.url(ORDER_PATH), **_scan_params())

        # The scope refused the refresh: the token route never saw a request.
        # 3 GETs: the scan fetch + the two cell replays (anonymous, then bia).
        assert (lab.count("POST", TOKEN_PATH), lab.count("GET", ORDER_PATH), task["status"]) == (0, 3, "completed")
        # No leak confirmed (the refreshed credential never arrived) and no expiry.
        assert task["result"]["count"] == 0
        assert task["result"]["coverage"][PLUGIN_NAME]["status"] == "ran"

    @pytest.mark.asyncio
    async def test_agent_mark_in_scope_refresh_is_sent_and_the_leak_confirmed(
        self, store, isolated_home, lab, monkeypatch
    ):
        set_plugin_enabled(PLUGIN_NAME, True)
        _seed_identities(isolated_home, lab)
        _lab_routes(lab)
        monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
        scope = _scope(in_scope=["127.0.0.1"])

        _, task = await _launch_scan(store, scope, "agent", lab.url(ORDER_PATH), **_scan_params())

        # 4 GETs: the scan fetch, the anonymous cell, bia's 401 and bia's retry.
        assert (lab.count("POST", TOKEN_PATH), lab.count("GET", ORDER_PATH), task["status"]) == (1, 4, "completed")
        assert task["result"]["count"] == 1
        finding = task["result"]["findings"][0]
        assert (finding["scanner"], finding["technique"], finding["url"]) == (
            PLUGIN_NAME,
            "bola",
            lab.url(ORDER_PATH),
        )

    @pytest.mark.asyncio
    async def test_full_token_scan_has_no_mark_and_keeps_the_historical_behaviour(
        self, store, isolated_home, lab, monkeypatch
    ):
        """No ``enforce_scope`` mark: the loader gets no reader and the plugin runs as before."""
        set_plugin_enabled(PLUGIN_NAME, True)
        _seed_identities(isolated_home, lab)
        _lab_routes(lab)
        monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
        # In the full path the live scope is irrelevant: no mark, no judge.
        scope = _scope(in_scope=["127.0.0.1"], out_of_scope=[lab.url(TOKEN_PATH)])

        _, task = await _launch_scan(store, scope, "full", lab.url(ORDER_PATH), **_scan_params())

        assert "enforce_scope" not in task["config"]
        assert (lab.count("POST", TOKEN_PATH), lab.count("GET", ORDER_PATH), task["status"]) == (1, 4, "completed")
        assert task["result"]["count"] == 1

    @pytest.mark.asyncio
    async def test_agent_mark_without_session_manager_fails_closed_before_any_request(
        self, store, isolated_home, lab, monkeypatch
    ):
        set_plugin_enabled(PLUGIN_NAME, True)
        _seed_identities(isolated_home, lab)
        _lab_routes(lab)
        monkeypatch.setattr(socket, "getaddrinfo", _real_or_fail)
        request = _request(store, _scope(in_scope=["127.0.0.1"]), "agent")
        # Drop the session manager from the app state: the reader must answer scope_off.
        request.app.state.session_manager = None
        config = {
            "url": lab.url(ORDER_PATH),
            "enforce_scope": True,
            "method": "GET",
            "scanners": "authorization-matrix",
            "cookies": ANA_COOKIE,
        }
        task_id = await store.create("scan", config, session_name="default")
        await tasks_rest._launch_task_runner("scan", config, task_id, store, request)
        task = await store.get(task_id)

        assert lab.seen == []
        assert (task["status"], task["error"]) == ("failed", f"Target {lab.url(ORDER_PATH)} refused: scope_off")
