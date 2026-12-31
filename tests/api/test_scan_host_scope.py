"""``POST /api/v1/scan`` and ``POST /api/v1/tasks`` (scan): the Host verdict.

Contract (tasks 0.1 and 0.3 of ``pwnagent-framework-gaps``):

- A token that is not ``full`` passes the strict target-policy gate: the
  target URL **and** the ``Host`` header of ``headers`` are judged against the
  live session scope. A foreign ``Host`` is refused ``409``/``422`` with the
  shared ``TargetBlockedDetail`` and creates no task row — the gate runs
  before ``store.create``.
- The single exception is a ``Host`` that is exactly
  ``<token>.<dns domain>`` for a **live** DNS canary minted through
  ``POST /api/v1/oob/canary``. The connection still goes to the original
  target URL (the canary is a Host value, not a new target). A token that was
  never minted, or one whose TTL ran out, is refused like any foreign host.
- A ``full`` token stays exempt (historical parity): any ``Host`` is allowed.

The route runs directly (no HTTP) like ``test_scan_validation.py``: the scope
is installed on the fake session manager and the DNS domain is read from a
fake running DNS server, so no lookup or socket ever happens. The canary
registry is the global one, emptied around each test.
"""
from __future__ import annotations

import asyncio
import importlib
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request as StarletteRequest

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.services.session.target_policy import (
    TARGET_OUT_OF_SCOPE,
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)
from pwnproxy.shared import canary as canary_module
from pwnproxy.shared import dns_server as dns_server_module
from pwnproxy.shared.task_model import create_task_engine, init_task_db

plugins_rest = importlib.import_module("pwnproxy.transport.rest.plugins")

#: The scan target (in scope for the tests); the runner is patched, never dialed.
TARGET = "http://127.0.0.1:9/"
DNS_DOMAIN = "oob.pwnproxy.local"


def _detail(reason: str, urls: list[str]) -> dict:
    return {
        "reason": reason,
        "message": build_target_blocked_message(reason, job="Scan", urls=urls),
        "urls": urls,
    }


def _scope(enabled: bool, in_scope: list[str]) -> ScopeConfig:
    return ScopeConfig({"enabled": enabled, "in_scope": in_scope})


@pytest.fixture
def store(tmp_path):
    engine = create_task_engine(str(tmp_path / "tasks.db"))
    asyncio.run(init_task_db(engine))
    task_store = TaskStore(engine)
    asyncio.run(task_store.init())
    yield task_store
    asyncio.run(engine.dispose())


@pytest.fixture(autouse=True)
def _fresh_registry(monkeypatch):
    """Each test owns a clean global canary registry and a running fake DNS server."""
    monkeypatch.setattr(canary_module, "_registry", canary_module.CanaryRegistry())
    fake_dns = SimpleNamespace(domain=DNS_DOMAIN, is_running=True)
    monkeypatch.setattr(dns_server_module, "_server", fake_dns)


def _create_token(ttl_s: float = 60.0, created_at: float | None = None):
    """Create a live-registry canary, optionally back-dating its clock."""
    canary = canary_module.get_registry().create("scan-host-scope", ttl_s=ttl_s)
    if created_at is not None:
        canary.created_at = created_at
    return canary


def _request(store, mgr_scope: ScopeConfig | None, token_scope: str) -> StarletteRequest:
    mgr = SimpleNamespace(active_name="default", task_store=store, scope=mgr_scope)
    app = SimpleNamespace(
        state=SimpleNamespace(
            session_manager=mgr, task_store=store, hook_bus=None, plugin_loader=None
        )
    )
    request = StarletteRequest({"type": "http", "app": app})
    # The auth middleware publishes the resolved scope exactly like this.
    request.state.scope = token_scope
    return request


async def _wait_terminal(store, task_id, timeout_s=10.0):
    loop = asyncio.get_event_loop()
    deadline = loop.time() + timeout_s
    while loop.time() < deadline:
        task = await store.get(task_id)
        if task and task["status"] in ("completed", "failed", "cancelled"):
            return task
        await asyncio.sleep(0.02)
    raise AssertionError("scan task did not reach terminal state in time")


async def _launch(store, scope: ScopeConfig | None, token_scope: str, **params):
    with patch("pwnproxy.services.scan.runner.scan_target", new=AsyncMock(return_value=[])):
        response = await plugins_rest.launch_scan(
            request=_request(store, scope, token_scope), **params
        )
        task = await _wait_terminal(store, response["task_id"])
    return response, task


class TestScanHostGateRefusals:
    @pytest.mark.asyncio
    async def test_agent_foreign_host_is_refused_before_the_task_row(self, store):
        """RED before task 0.1: /scan had no scope gate at all."""
        scope = _scope(True, ["127.0.0.1:*"])
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(
                request=_request(store, scope, "agent"),
                url=TARGET,
                headers='{"Host": "evil.example"}',
            )
        assert exc.value.status_code == 422
        assert exc.value.detail == _detail(TARGET_OUT_OF_SCOPE, ["http://evil.example/"])
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_agent_foreign_host_lowercase_key_is_refused(self, store):
        scope = _scope(True, ["127.0.0.1:*"])
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(
                request=_request(store, scope, "agent"),
                url=TARGET,
                headers='{"host": "evil.example"}',
            )
        assert (exc.value.status_code, exc.value.detail["reason"]) == (
            422,
            TARGET_OUT_OF_SCOPE,
        )
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_agent_scope_off_answers_409_without_a_task(self, store):
        scope = _scope(False, ["127.0.0.1:*"])
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(
                request=_request(store, scope, "agent"), url=TARGET
            )
        assert exc.value.status_code == 409
        assert exc.value.detail == _detail(TARGET_SCOPE_OFF, [])
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_agent_out_of_scope_target_is_refused(self, store):
        scope = _scope(True, ["acme.example"])
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(
                request=_request(store, scope, "agent"), url=TARGET
            )
        assert exc.value.status_code == 422
        assert exc.value.detail == _detail(TARGET_OUT_OF_SCOPE, [TARGET])
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_an_unminted_canary_lookalike_host_is_still_refused(self, store):
        """16 invented hex chars that were never minted are just a foreign host."""
        scope = _scope(True, ["127.0.0.1:*"])
        fake = f"0123456789abcdef.{DNS_DOMAIN}"
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(
                request=_request(store, scope, "agent"),
                url=TARGET,
                headers=f'{{"Host": "{fake}"}}',
            )
        assert exc.value.status_code == 422
        assert exc.value.detail == _detail(TARGET_OUT_OF_SCOPE, [f"http://{fake}/"])
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_an_expired_canary_host_is_refused(self, store):
        """A canary whose TTL ran out is treated exactly like any foreign host."""
        scope = _scope(True, ["127.0.0.1:*"])
        canary = _create_token(ttl_s=60.0, created_at=time.time() - 61)
        host = f"{canary.token}.{DNS_DOMAIN}"
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(
                request=_request(store, scope, "agent"),
                url=TARGET,
                headers=f'{{"Host": "{host}"}}',
            )
        assert exc.value.status_code == 422
        assert exc.value.detail == _detail(TARGET_OUT_OF_SCOPE, [f"http://{host}/"])
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_a_host_for_another_dns_domain_is_refused(self, store):
        scope = _scope(True, ["127.0.0.1:*"])
        canary = _create_token()
        host = f"{canary.token}.other.example"
        with pytest.raises(HTTPException) as exc:
            await plugins_rest.launch_scan(
                request=_request(store, scope, "agent"),
                url=TARGET,
                headers=f'{{"Host": "{host}"}}',
            )
        assert (exc.value.status_code, exc.value.detail["reason"]) == (
            422,
            TARGET_OUT_OF_SCOPE,
        )
        assert await store.count(task_type="scan") == 0


class TestScanHostGateAllows:
    @pytest.mark.asyncio
    async def test_agent_live_canary_host_is_allowed_and_keeps_the_original_url(self, store):
        scope = _scope(True, ["127.0.0.1:*"])
        canary = _create_token()
        host = f"{canary.token}.{DNS_DOMAIN}"
        response, task = await _launch(
            store, scope, "agent", url=TARGET, headers=f'{{"Host": "{host}"}}'
        )
        assert (
            response["status"],
            task["status"],
            task["config"]["url"],
            task["config"]["headers"],
        ) == ("running", "completed", TARGET, {"Host": host})

    @pytest.mark.asyncio
    async def test_agent_in_scope_host_equal_to_the_url_host_is_allowed(self, store):
        scope = _scope(True, ["127.0.0.1:*"])
        response, task = await _launch(
            store, scope, "agent", url=TARGET, headers='{"Host": "127.0.0.1:9"}'
        )
        assert (response["status"], task["status"]) == ("running", "completed")

    @pytest.mark.asyncio
    async def test_agent_in_scope_foreign_host_within_scope_is_allowed(self, store):
        scope = _scope(True, ["127.0.0.1:*", "app.acme.example"])
        response, task = await _launch(
            store, scope, "agent", url=TARGET, headers='{"Host": "app.acme.example"}'
        )
        assert (response["status"], task["status"]) == ("running", "completed")

    @pytest.mark.asyncio
    async def test_full_token_is_exempt_with_any_host(self, store):
        """Historical parity: a person typing the target is never gated."""
        scope = _scope(True, ["acme.example"])
        response, task = await _launch(
            store, scope, "full", url=TARGET, headers='{"Host": "whatever.example"}'
        )
        assert (
            response["status"],
            task["status"],
            task["config"]["headers"],
        ) == ("running", "completed", {"Host": "whatever.example"})


class TestTasksScanRouteGate:
    """``POST /tasks`` with ``type="scan"`` gives the same verdict as ``/scan``."""

    def _app(self, api_client, store, scope):
        from pwnproxy.transport.rest.app import app

        mgr = SimpleNamespace(active_name="default", task_store=store, scope=scope)
        app.state.session_manager = mgr
        app.state.task_store = store
        app.state.hook_bus = None
        app.state.plugin_loader = None
        return mgr

    @pytest.mark.asyncio
    async def test_agent_tasks_scan_foreign_host_is_refused(self, store):
        from pwnproxy.shared.schemas import TaskCreateRequest
        from pwnproxy.transport.rest.tasks import create_task

        scope = _scope(True, ["127.0.0.1:*"])
        request = _request(store, scope, "agent")
        body = TaskCreateRequest(
            type="scan", config={"url": TARGET, "headers": {"Host": "evil.example"}}
        )
        with pytest.raises(HTTPException) as exc:
            await create_task(request, body)
        assert exc.value.status_code == 422
        assert exc.value.detail == _detail(TARGET_OUT_OF_SCOPE, ["http://evil.example/"])
        assert await store.count(task_type="scan") == 0
