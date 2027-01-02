"""``PUT /api/v1/proxy/auto-scan``: the per-session switch, wired end to end.

The route flips ``ProxyConfig.auto_scan_enabled``, persists it to the session's
``proxy.json`` immediately, and pushes it live to the main-process ``FlowFilter``,
the proxy engine and the worker (``auto_scan.updated`` over stdin). The switch
must be a literal JSON boolean, needs a ``full`` token, and works with the
proxy stopped. The published status of ``GET /proxy/status`` and the
``auto_scan_*`` fields of ``GET /workers`` carry the switch and the verdict of
the one rule; ``active_scan_allowed`` stays the scope-only verdict.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.proxy.proxy_process import ProxyProcess, _LaunchParams
from pwnproxy.services.session.manager import ProxyConfig, ScopeConfig, SessionManager
from pwnproxy.services.session.storage import TokenStorage
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.flow_filter import AUTO_SCAN_BLOCKED_SWITCH_OFF, FlowFilter
from pwnproxy.transport.rest.app import app

URL = "http://localhost:3000/rest/user/login"
SCOPE_ON = {"enabled": True, "in_scope": ["localhost:3000"], "out_of_scope": []}
SCOPE_OFF = {
    "enabled": False,
    "in_scope": ["localhost:3000"],
    "out_of_scope": [],
}
SWITCH_OFF_ON_SCOPE_ON = {
    "enabled": False,
    "allowed": False,
    "blocked_reason": AUTO_SCAN_BLOCKED_SWITCH_OFF,
}
SWITCH_ON_SCOPE_ON = {"enabled": True, "allowed": True, "blocked_reason": None}
ENV_BRAKE = "Auto-scan is disabled (PWNPROXY_AUTO_SCAN=false)."
SCOPE_OFF_REASON = (
    "Scope is off: active scanners only run on in-scope traffic. Turn the scope on."
)


async def _make_manager(tmp_path: Path) -> SessionManager:
    return SessionManager(
        traffic_engine=create_async_engine(
            f"sqlite+aiosqlite:///{tmp_path / 'traffic_root.db'}"
        ),
        scanner_engine=create_async_engine(
            f"sqlite+aiosqlite:///{tmp_path / 'scanner_root.db'}"
        ),
        token_storage=TokenStorage(db_path=str(tmp_path / "tokens_root.db")),
    )


async def _dispose_manager(mgr: SessionManager) -> None:
    with contextlib.suppress(asyncio.CancelledError):
        await mgr.stop()
    for engine in (
        mgr.get_traffic_engine(),
        mgr.get_scanner_engine(),
        mgr.get_crawler_engine(),
        mgr.get_cartographer_engine(),
        mgr.get_hunt_engine(),
    ):
        if engine is not None:
            await engine.dispose()
    if mgr.task_store is not None:
        await mgr.task_store.dispose()
    await mgr.get_token_storage().engine.dispose()


@pytest.fixture
def sessions_root(monkeypatch, tmp_path):
    root = tmp_path / "sessions"
    root.mkdir()
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", root)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", root / ".last_session"
    )
    return root


def _wire_main_filter(mgr: SessionManager) -> FlowFilter:
    """The boot wiring of ``cli/start.py``: providers over the manager."""
    return FlowFilter(
        mgr.scope,
        scope_provider=mgr.get_scope,
        auto_scan_provider=lambda: mgr.proxy_config.auto_scan_enabled,
    )


@pytest.fixture
def auto_scan_app(api_client, sessions_root, tmp_path, monkeypatch):
    """API client over a REAL SessionManager with session A loaded.

    The proxy engine is a subprocess-shaped stand-in: it only records what the
    route sends (``send_auto_scan_update``) and has no ``running`` state to
    boot, which is also the "proxy stopped" shape.
    """
    monkeypatch.delenv("PWNPROXY_AUTO_SCAN", raising=False)
    mgr = asyncio.run(_make_manager(tmp_path))

    class _RecordingEngine:
        running = False
        starting = False
        last_error = None
        flow_filter = None

        def __init__(self) -> None:
            self.sent_auto_scan: list[bool] = []

        def send_auto_scan_update(self, enabled: bool) -> bool:
            self.sent_auto_scan.append(enabled)
            return False  # no live worker in these tests

    engine = _RecordingEngine()
    mgr.set_proxy_engine(engine)

    async def _setup() -> None:
        await mgr.create("A")
        await mgr.update_scope(SCOPE_ON)
        await mgr.save()
        # create() already left A active; a load() is what a real boot does.
        await mgr.load("A")

    asyncio.run(_setup())
    mgr.flow_filter = _wire_main_filter(mgr)

    app.state.session_manager = mgr
    app.state.interceptor_controller = None
    with api_client(app) as client:
        yield client, mgr, engine

    for attribute in ("session_manager", "interceptor_controller"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)
    asyncio.run(_dispose_manager(mgr))


class TestAutoScanRouteValidation:
    def test_missing_or_non_boolean_body_is_422(self, auto_scan_app):
        client, mgr, _engine = auto_scan_app
        bodies = [{}, {"enabled": "yes"}, {"enabled": 1}, {"enabled": None}]
        statuses = [
            (body, client.put("/api/v1/proxy/auto-scan", json=body).status_code)
            for body in bodies
        ]
        # A missing body entirely is also refused, with the same 422.
        no_body = client.put("/api/v1/proxy/auto-scan")

        assert statuses == [
            ({}, 422),
            ({"enabled": "yes"}, 422),
            ({"enabled": 1}, 422),
            ({"enabled": None}, 422),
        ]
        assert no_body.status_code == 422
        # Nothing changed on disk or in memory.
        assert (mgr.proxy_config.auto_scan_enabled, mgr.flow_filter.auto_scan_enabled) == (
            False,
            False,
        )

    def test_agent_token_is_403_and_value_unchanged(self, auto_scan_app, tmp_path, monkeypatch):
        client, mgr, _engine = auto_scan_app
        config_dir = tmp_path / "agent-config"
        config_dir.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
        write_token(SCOPE_AGENT, "agent-token-auto-scan-switch-test")
        agent_headers = {"Authorization": "Bearer agent-token-auto-scan-switch-test"}

        response = client.put(
            "/api/v1/proxy/auto-scan", json={"enabled": True}, headers=agent_headers
        )

        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )
        assert (mgr.proxy_config.auto_scan_enabled, mgr.flow_filter.auto_scan_enabled) == (
            False,
            False,
        )

    def test_no_session_manager_is_503(self, api_client):
        app.state.session_manager = None
        try:
            with api_client(app) as client:
                response = client.put("/api/v1/proxy/auto-scan", json={"enabled": True})
        finally:
            if hasattr(app.state, "session_manager"):
                delattr(app.state, "session_manager")
        assert (response.status_code, response.json()) == (
            503,
            {"detail": "Session manager not available"},
        )


class TestAutoScanRouteWiring:
    def test_put_200_both_ways_returns_the_full_verdict(self, auto_scan_app):
        client, mgr, engine = auto_scan_app

        on = client.put("/api/v1/proxy/auto-scan", json={"enabled": True})
        after_on = (mgr.proxy_config.auto_scan_enabled, mgr.flow_filter.auto_scan_enabled)
        off = client.put("/api/v1/proxy/auto-scan", json={"enabled": False})

        assert (on.status_code, on.json()) == (200, SWITCH_ON_SCOPE_ON)
        assert after_on == (True, True)
        assert (off.status_code, off.json()) == (200, SWITCH_OFF_ON_SCOPE_ON)
        assert (mgr.proxy_config.auto_scan_enabled, mgr.flow_filter.auto_scan_enabled) == (
            False,
            False,
        )
        assert engine.sent_auto_scan == [True, False]
        # Idempotent: the same value again keeps the same answer.
        assert (
            client.put("/api/v1/proxy/auto-scan", json={"enabled": False}).json()
        ) == SWITCH_OFF_ON_SCOPE_ON
        assert engine.sent_auto_scan == [True, False, False]

    def test_proxy_stopped_still_answers_200(self, auto_scan_app):
        client, mgr, engine = auto_scan_app
        assert engine.running is False
        response = client.put("/api/v1/proxy/auto-scan", json={"enabled": True})
        assert (response.status_code, response.json()) == (200, SWITCH_ON_SCOPE_ON)

    def test_proxy_json_on_disk_has_the_new_value_right_after_the_put(
        self, auto_scan_app, sessions_root
    ):
        client, _mgr, _engine = auto_scan_app
        proxy_json = sessions_root / "A" / "proxy.json"

        client.put("/api/v1/proxy/auto-scan", json={"enabled": True})
        on_disk = json.loads(proxy_json.read_text(encoding="utf-8"))["auto_scan_enabled"]
        client.put("/api/v1/proxy/auto-scan", json={"enabled": False})
        off_disk = json.loads(proxy_json.read_text(encoding="utf-8"))["auto_scan_enabled"]

        assert (on_disk, off_disk) == (True, False)

    def test_worker_receives_the_boolean(self, auto_scan_app):
        client, _mgr, engine = auto_scan_app
        client.put("/api/v1/proxy/auto-scan", json={"enabled": True})

        assert engine.sent_auto_scan == [True]


class TestLauncherArgs:
    def test_build_args_carries_the_switch_both_ways(self):
        on = ProxyProcess._build_args(ProxyConfig({"auto_scan_enabled": True}), None)
        off = ProxyProcess._build_args(ProxyConfig({"auto_scan_enabled": False}), None)

        assert (on.count("--auto-scan"), "--no-auto-scan" in on) == (1, False)
        assert ("--auto-scan" in off, off.count("--no-auto-scan")) == (False, 1)

    def test_launch_params_does_not_include_the_switch(self):
        # Six fields: host, port, ssl_insecure, upstream, db_path, capture.
        # A flip never restarts the worker (the live worker gets the topic).
        assert len(_LaunchParams.__args__) == 6


class TestSessionSwitchAndPublishing:
    def test_switching_sessions_a_on_b_off_a_changes_allow_active_scan(
        self, auto_scan_app, sessions_root
    ):
        client, mgr, _engine = auto_scan_app
        client.put("/api/v1/proxy/auto-scan", json={"enabled": True})
        assert mgr.flow_filter.allow_active_scan(URL) is True

        with client:
            asyncio.run(mgr.create("B"))
        assert (mgr.active_name, mgr.flow_filter.allow_active_scan(URL)) == ("B", False)
        assert mgr.flow_filter.auto_scan_enabled is False

        with client:
            asyncio.run(mgr.load("A"))
        assert (mgr.active_name, mgr.flow_filter.allow_active_scan(URL)) == ("A", True)
        assert (sessions_root / "A" / "proxy.json").exists()


class TestAutoScanStatusThroughTheRest:
    """``GET /proxy/status`` and the ``auto_scan_*`` fields of ``GET /workers``."""

    def _status(self, client, mgr) -> tuple[dict, dict]:
        real_engine = mgr.get_proxy_engine()

        class _StatusEngine:
            running = False
            starting = False
            last_error = None

            def send_auto_scan_update(self, enabled):
                return False

        mgr.set_proxy_engine(_StatusEngine())
        try:
            status = client.get("/api/v1/proxy/status")
        finally:
            mgr.set_proxy_engine(real_engine)
        workers = client.get("/api/v1/workers")
        return status.json(), workers.json()

    def test_switch_off(self, auto_scan_app):
        client, mgr, _engine = auto_scan_app
        status, workers = self._status(client, mgr)
        assert (
            status["auto_scan_enabled"],
            status["auto_scan_allowed"],
            status["auto_scan_blocked_reason"],
        ) == (False, False, AUTO_SCAN_BLOCKED_SWITCH_OFF)
        assert (
            workers["auto_scan_enabled"],
            workers["auto_scan_allowed"],
            workers["auto_scan_blocked_reason"],
        ) == (False, False, AUTO_SCAN_BLOCKED_SWITCH_OFF)
        # Scope-only verdict is untouched by the switch.
        assert (workers["active_scan_allowed"], workers["active_scan_blocked_reason"]) == (
            True,
            None,
        )

    def test_switch_on(self, auto_scan_app):
        client, mgr, _engine = auto_scan_app
        client.put("/api/v1/proxy/auto-scan", json={"enabled": True})
        status, workers = self._status(client, mgr)
        assert (
            status["auto_scan_enabled"],
            status["auto_scan_allowed"],
            status["auto_scan_blocked_reason"],
        ) == (True, True, None)
        assert (
            workers["auto_scan_enabled"],
            workers["auto_scan_allowed"],
            workers["auto_scan_blocked_reason"],
        ) == (True, True, None)

    def test_switch_on_with_scope_closed(self, auto_scan_app):
        client, mgr, _engine = auto_scan_app

        async def _close_scope() -> None:
            await mgr.update_scope(SCOPE_OFF)

        client.put("/api/v1/proxy/auto-scan", json={"enabled": True})
        asyncio.run(_close_scope())
        status, workers = self._status(client, mgr)
        assert (
            status["auto_scan_enabled"],
            status["auto_scan_allowed"],
            status["auto_scan_blocked_reason"],
        ) == (True, False, SCOPE_OFF_REASON)
        assert (
            workers["auto_scan_enabled"],
            workers["auto_scan_allowed"],
            workers["auto_scan_blocked_reason"],
        ) == (True, False, SCOPE_OFF_REASON)

    def test_env_brake_blocks_even_with_switch_and_scope_on(
        self, auto_scan_app, monkeypatch
    ):
        client, mgr, _engine = auto_scan_app
        client.put("/api/v1/proxy/auto-scan", json={"enabled": True})
        monkeypatch.setenv("PWNPROXY_AUTO_SCAN", "false")
        status, workers = self._status(client, mgr)
        assert (
            status["auto_scan_enabled"],
            status["auto_scan_allowed"],
            status["auto_scan_blocked_reason"],
        ) == (True, False, ENV_BRAKE)
        assert (
            workers["auto_scan_enabled"],
            workers["auto_scan_allowed"],
            workers["auto_scan_blocked_reason"],
        ) == (True, False, ENV_BRAKE)

    def test_sessions_scope_unaffected_by_switch_off(self, auto_scan_app):
        """The switch off must not change the scope-only verdict."""
        client, mgr, _engine = auto_scan_app
        client.put("/api/v1/proxy/auto-scan", json={"enabled": False})
        response = client.get("/api/v1/sessions/scope")
        assert (response.status_code, response.json()) == (
            200,
            {
                "in_scope": ["localhost:3000"],
                "out_of_scope": [],
                "enabled": True,
                "active_scan_allowed": True,
                "request_headers": {},
                "active_scan_blocked_reason": None,
            },
        )
        assert isinstance(mgr.scope, ScopeConfig)
