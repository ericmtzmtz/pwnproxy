"""``POST /api/v1/scan`` refuses ``agent`` scans of link-local targets.

Contract: a token of scope ``agent`` (the MCP's) must never make the
process scan ``169.254.0.0/16`` — the link-local range where cloud
metadata services live — whether the target is written as a literal IP
or as a domain that *resolves* (DNS) into that range. The refusal is
``403`` (the same code the scope guards in ``auth.require_scope``,
``plugin_config`` and ``repeater`` use) raised **before** any task row
exists, before the scan loader is built and before any traffic is sent.
A ``full`` token (a person, CLI/Web UI) is never restricted, and an
``agent`` scan of a normal target is unchanged.

The route runs directly (no HTTP), like ``test_scan_validation.py``,
with ``request.state.scope`` set the way the auth middleware sets it and
the DNS resolver mocked: no real lookup ever happens.
"""

import asyncio
import importlib
import socket
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request as StarletteRequest

from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.auth import WWW_AUTHENTICATE

plugins_rest = importlib.import_module("pwnproxy.transport.rest.plugins")

#: Exact ``403`` body of the refusal (written before the code existed).
EXPECTED_DETAIL = (
    "Scanning a target in the link-local range 169.254.0.0/16 requires a "
    "token of scope 'full'; agent tokens must not reach cloud metadata services."
)

NULL_LOADER = SimpleNamespace()


@pytest.fixture
def store(tmp_path):
    engine = create_task_engine(str(tmp_path / "tasks.db"))
    asyncio.run(init_task_db(engine))
    task_store = TaskStore(engine)
    asyncio.run(task_store.init())
    yield task_store
    asyncio.run(engine.dispose())


def _request(store, scope: str, in_scope: list[str] | None = None) -> StarletteRequest:
    """A fake request carrying the published token scope.

    ``in_scope`` builds a real ``ScopeConfig`` on the fake session manager,
    which the scope gate of ``POST /scan`` needs to read a live gate: without
    one an ``agent`` scan fails closed (``409 scope_off``) before any guard
    runs. Callers that exercise the agent gate pass the targets they admit.
    """
    mgr_kwargs: dict[str, object] = {"active_name": "default", "task_store": store}
    if in_scope is not None:
        from pwnproxy.services.session.manager import ScopeConfig

        mgr_kwargs["scope"] = ScopeConfig({"enabled": True, "in_scope": in_scope})
    mgr = SimpleNamespace(**mgr_kwargs)
    app = SimpleNamespace(
        state=SimpleNamespace(
            session_manager=mgr, task_store=store, hook_bus=None, plugin_loader=None
        )
    )
    request = StarletteRequest({"type": "http", "app": app})
    # The auth middleware publishes the resolved scope exactly like this.
    request.state.scope = scope
    return request


def _addrinfo(*ips: str):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]


async def _wait_terminal(store, task_id, timeout_s=10.0):
    deadline = asyncio.get_event_loop().time() + timeout_s
    while asyncio.get_event_loop().time() < deadline:
        task = await store.get(task_id)
        if task and task["status"] in ("completed", "failed", "cancelled"):
            return task
        await asyncio.sleep(0.02)
    raise AssertionError("scan task did not reach terminal state in time")


class TestAgentLinkLocalRefusal:
    @pytest.mark.parametrize(
        "url",
        [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254:80/latest/meta-data/",
            "169.254.169.254",
        ],
    )
    @pytest.mark.asyncio
    async def test_an_agent_literal_metadata_ip_is_403_and_launches_nothing(self, store, url):
        with (
            patch("pwnproxy.services.scan.runner.scan_target", new=AsyncMock(return_value=[])) as scan_target,
            patch(
                "pwnproxy.plugins.core.catalog.build_scan_loader",
                new=AsyncMock(return_value=NULL_LOADER),
            ) as build_loader,
            patch("socket.getaddrinfo") as resolver,
            pytest.raises(HTTPException) as exc,
        ):
            await plugins_rest.launch_scan(request=_request(store, "agent"), url=url)

        assert (
            exc.value.status_code,
            exc.value.detail,
            exc.value.headers,
            scan_target.call_count,
            build_loader.call_count,
            resolver.call_count,
        ) == (
            403,
            EXPECTED_DETAIL,
            {"WWW-Authenticate": WWW_AUTHENTICATE},
            0,
            0,
            0,
        )
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_an_agent_domain_resolving_to_metadata_is_403(self, store):
        """The case a naive string check misses: the name is innocent, DNS is not."""
        with (
            patch("pwnproxy.services.scan.runner.scan_target", new=AsyncMock(return_value=[])) as scan_target,
            patch(
                "pwnproxy.plugins.core.catalog.build_scan_loader",
                new=AsyncMock(return_value=NULL_LOADER),
            ) as build_loader,
            patch("socket.getaddrinfo", return_value=_addrinfo("169.254.169.254")) as resolver,
            pytest.raises(HTTPException) as exc,
        ):
            await plugins_rest.launch_scan(
                request=_request(store, "agent"),
                url="http://metadata.invalid/latest/meta-data/",
            )

        assert (
            exc.value.status_code,
            exc.value.detail,
            exc.value.headers,
            scan_target.call_count,
            build_loader.call_count,
            resolver.call_count,
            resolver.call_args.args[0],
        ) == (
            403,
            EXPECTED_DETAIL,
            {"WWW-Authenticate": WWW_AUTHENTICATE},
            0,
            0,
            1,
            "metadata.invalid",
        )
        assert await store.count(task_type="scan") == 0

    @pytest.mark.asyncio
    async def test_an_agent_domain_with_one_metadata_address_among_many_is_403(self, store):
        with (
            patch("socket.getaddrinfo", return_value=_addrinfo("93.184.216.34", "169.254.0.1")),
            pytest.raises(HTTPException) as exc,
        ):
            await plugins_rest.launch_scan(
                request=_request(store, "agent"), url="http://mixed.invalid/"
            )

        assert (exc.value.status_code, exc.value.detail) == (403, EXPECTED_DETAIL)
        assert await store.count(task_type="scan") == 0


class TestUnaffectedScopesAndTargets:
    @pytest.mark.asyncio
    async def test_a_full_token_may_scan_a_metadata_ip(self, store):
        with (
            patch("pwnproxy.services.scan.runner.scan_target", new=AsyncMock(return_value=[])) as scan_target,
            patch(
                "pwnproxy.plugins.core.catalog.build_scan_loader",
                new=AsyncMock(return_value=NULL_LOADER),
            ) as build_loader,
            patch("socket.getaddrinfo", return_value=_addrinfo("169.254.169.254")) as resolver,
        ):
            response = await plugins_rest.launch_scan(
                request=_request(store, "full"),
                url="http://169.254.169.254/latest/meta-data/",
            )
            task = await _wait_terminal(store, response["task_id"])

        assert (
            response["status"],
            task["status"],
            task["config"]["url"],
            build_loader.call_count,
            scan_target.call_count,
            resolver.call_count,
        ) == (
            "running",
            "completed",
            "http://169.254.169.254/latest/meta-data/",
            1,
            1,
            0,
        )

    @pytest.mark.asyncio
    async def test_an_agent_normal_target_is_unchanged(self, store):
        with (
            patch("pwnproxy.services.scan.runner.scan_target", new=AsyncMock(return_value=[])) as scan_target,
            patch(
                "pwnproxy.plugins.core.catalog.build_scan_loader",
                new=AsyncMock(return_value=NULL_LOADER),
            ),
            patch("socket.getaddrinfo", return_value=_addrinfo("93.184.216.34")) as resolver,
        ):
            response = await plugins_rest.launch_scan(
                request=_request(store, "agent", in_scope=["example.invalid"]),
                url="http://example.invalid/",
            )
            task = await _wait_terminal(store, response["task_id"])

        assert (
            response["status"],
            task["status"],
            task["config"]["url"],
            scan_target.call_count,
            resolver.call_count,
            resolver.call_args.args[0],
        ) == (
            "running",
            "completed",
            "http://example.invalid/",
            1,
            1,
            "example.invalid",
        )

    @pytest.mark.asyncio
    async def test_an_agent_unresolvable_target_is_not_refused_by_this_guard(self, store):
        """A DNS failure proves nothing about the range: the scan itself
        surfaces the resolution error downstream, as it always has."""
        with (
            patch("pwnproxy.services.scan.runner.scan_target", new=AsyncMock(return_value=[])) as scan_target,
            patch(
                "pwnproxy.plugins.core.catalog.build_scan_loader",
                new=AsyncMock(return_value=NULL_LOADER),
            ),
            patch("socket.getaddrinfo", side_effect=socket.gaierror("name not known")),
        ):
            response = await plugins_rest.launch_scan(
                request=_request(store, "agent", in_scope=["nx.invalid"]),
                url="http://nx.invalid/",
            )
            task = await _wait_terminal(store, response["task_id"])

        assert (
            response["status"],
            task["status"],
            task["config"]["url"],
            scan_target.call_count,
        ) == ("running", "completed", "http://nx.invalid/", 1)
