"""Contract tests for the read-only plugin session bridge (``plugin-session-reader``).

Covers the frozen contract every plugin sees:

- :class:`SessionReader` returns clean empties with no active session, no
  cartographer engine or no run yet (an empty database is never an error);
- map sections convert to immutable ``MappedEndpoint``/``MappedGhostField``
  snapshots with their ``kind``/``risk``/``host`` filters and limits;
- flows come back as read-only ``pwnproxy.shared.models.Flow`` views tagged
  with the active session name, newest first, filtered by host/method;
- a hot session switch is picked up on the next call (nothing is cached);
- ``PwnPlugin.emit_finding`` publishes through the hook bus and the finding
  lands in ``FindingStorage`` via the loader's standard consumer;
- ``UniversalPluginLoader.load_builtin`` wires the reader into the context.

Every rule keeps its negative case. Expected values come from the frozen
contract in ``openspec/changes/plugin-session-reader``, never from the code.
"""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import FrozenInstanceError
from types import SimpleNamespace

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.plugins.core.base import PluginMetadata, PwnPlugin
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.plugins.core.session_reader import (
    MappedEndpoint,
    MappedGhostField,
    SessionReader,
)
from pwnproxy.services.cartographer.schemas import (
    CartographerRunSummary,
    EndpointEntry,
    GhostFieldEntry,
)
from pwnproxy.services.cartographer.storage import CartographerStorage, DiscardORM
from pwnproxy.shared.bus.topics import FINDING_STORED
from pwnproxy.shared.db import FlowRecord, init_db
from pwnproxy.shared.findings.storage import FindingORM, FindingStorage
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding


class FakeSessionManager:
    """Minimal stand-in exposing exactly the surface ``SessionReader`` reads."""

    def __init__(self, name=None, cartographer_engine=None, traffic_engine=None):
        self.active_name = name
        self._cartographer_engine = cartographer_engine
        self._traffic_engine = traffic_engine

    @property
    def has_active_session(self) -> bool:
        return self.active_name is not None

    def get_traffic_engine(self):
        return self._traffic_engine

    def get_cartographer_engine(self):
        return self._cartographer_engine


async def _make_cartographer_engine(tmp_path, name: str, run_id: str, endpoints=(), ghost_fields=()):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / name).as_posix()}")
    storage = CartographerStorage(engine)
    await storage.create_table()
    if run_id is not None:
        await storage.save_run(
            CartographerRunSummary(
                run_id=run_id, session_id="sess", status="completed",
                started_at="2026-12-23T10:00:00+00:00",
            ),
            endpoints=list(endpoints),
            ghost_fields=list(ghost_fields),
        )
    return engine


async def _make_traffic_engine(tmp_path, name: str, flows=()):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / name).as_posix()}")
    await init_db(engine)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        async with session.begin():
            for method, url, status, tls in flows:
                session.add(
                    FlowRecord(
                        method=method, url=url, request_headers={},
                        status_code=status, response_headers={}, tls=tls,
                    )
                )
    return engine


SHADOW_ENDPOINT = EndpointEntry(
    kind="shadow", method="POST", host="app.example.com",
    path_template="/api/admin/users/{id}", operation_key="adminUserWrite",
    risk="high", body_keys=["role", "email"], query_keys=["verbose"],
    required_gates=["isAdmin"], sink_tags=["admin"],
)
BLOCKED_ENDPOINT = EndpointEntry(
    kind="blocked", method="GET", host="api.example.com",
    path_template="/public/health", risk="low", query_keys=["debug"],
    # D20: a blocked row with no observed status is ``evidence=none`` and is
    # hidden as ``unconfirmed``; 403 keeps this fixture visible (confirmed).
    observed_statuses=[403],
)
GHOST_FIELD = GhostFieldEntry(
    direction="unsent_entity_field", entity_family="user",
    write_method="PUT", write_host="app.example.com",
    write_path_template="/api/users/{id}", read_host="api.example.com",
    read_path_template="/v2/users/{id}", field_key="approval_state",
    operation_key="userWrite", inferred_value_type="string",
    classification="high", sample_write_flow_id=11, sample_read_flow_id=12,
)

#: Expected snapshots of the fixtures above (frozen contract values).
SHADOW_SNAPSHOT = MappedEndpoint(
    kind="shadow", method="POST", host="app.example.com",
    path_template="/api/admin/users/{id}", operation_key="adminUserWrite",
    risk="high", body_keys=("role", "email"), query_keys=("verbose",),
    required_gates=("isAdmin",), sink_tags=("admin",),
    category="unknown", host_source="", candidate_hosts=("app.example.com",),
)
BLOCKED_SNAPSHOT = MappedEndpoint(
    kind="blocked", method="GET", host="api.example.com",
    path_template="/public/health", risk="low", query_keys=("debug",),
    category="unknown", host_source="", candidate_hosts=("api.example.com",),
)
GHOST_SNAPSHOT = MappedGhostField(
    direction="unsent_entity_field", entity_family="user",
    write_method="PUT", write_host="app.example.com",
    write_path_template="/api/users/{id}", read_host="api.example.com",
    read_path_template="/v2/users/{id}", field_key="approval_state",
    operation_key="userWrite", inferred_value_type="string",
    classification="high", sample_write_flow_id=11, sample_read_flow_id=12,
)


# ---------------------------------------------------------------------------
# No session / no engine / no run: clean empties, never an exception
# ---------------------------------------------------------------------------


class TestNoSessionNoRun:
    @pytest.mark.asyncio
    async def test_manager_none_is_all_empties(self):
        reader = SessionReader(None)
        assert (
            reader.has_active_session,
            reader.active_session_name,
            await reader.list_endpoints(),
            await reader.list_ghost_fields(),
            await reader.get_flow(1),
            await reader.list_recent_flows(),
        ) == (False, None, [], [], None, [])

    @pytest.mark.asyncio
    async def test_session_without_active_name_is_all_empties(self):
        engine = create_async_engine("sqlite+aiosqlite:///unused.db")
        reader = SessionReader(FakeSessionManager(name=None, cartographer_engine=engine))
        assert (
            reader.has_active_session,
            reader.active_session_name,
            await reader.list_endpoints(),
            await reader.get_flow(1),
        ) == (False, None, [], None)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_active_session_without_cartographer_engine_is_empty(self):
        reader = SessionReader(FakeSessionManager(name="sess-a"))
        assert (
            reader.has_active_session,
            reader.active_session_name,
            await reader.list_endpoints(),
            await reader.list_ghost_fields(),
        ) == (True, "sess-a", [], [])

    @pytest.mark.asyncio
    async def test_session_without_any_run_is_empty(self, tmp_path):
        engine = await _make_cartographer_engine(tmp_path, "cart-empty.db", run_id=None)
        reader = SessionReader(FakeSessionManager(name="sess-a", cartographer_engine=engine))
        assert (await reader.list_endpoints(), await reader.list_ghost_fields()) == ([], [])
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_falls_back_to_private_engine_attribute(self, tmp_path):
        engine = await _make_cartographer_engine(
            tmp_path, "cart-fallback.db", "run-1", endpoints=[SHADOW_ENDPOINT],
        )

        class PrivateOnlyManager(FakeSessionManager):
            def get_cartographer_engine(self):
                return None  # no public getter: the private attribute must work

        manager = PrivateOnlyManager(name="sess-a", cartographer_engine=engine)
        assert await SessionReader(manager).list_endpoints() == [SHADOW_SNAPSHOT]
        await engine.dispose()


# ---------------------------------------------------------------------------
# Map sections: conversion, filters, limits
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def map_manager(tmp_path):
    engine = await _make_cartographer_engine(
        tmp_path, "cart.db", "run-1",
        endpoints=[SHADOW_ENDPOINT, BLOCKED_ENDPOINT],
        ghost_fields=[GHOST_FIELD],
    )
    manager = FakeSessionManager(name="sess-a", cartographer_engine=engine)
    try:
        yield manager
    finally:
        await engine.dispose()


class TestListEndpoints:
    @pytest.mark.asyncio
    async def test_converts_every_endpoint_risk_first(self, map_manager):
        reader = SessionReader(map_manager)
        # get_map orders risk-first: the high-risk shadow endpoint leads.
        assert await reader.list_endpoints() == [SHADOW_SNAPSHOT, BLOCKED_SNAPSHOT]

    @pytest.mark.asyncio
    async def test_kind_filter(self, map_manager):
        reader = SessionReader(map_manager)
        assert await reader.list_endpoints(kind="shadow") == [SHADOW_SNAPSHOT]
        assert await reader.list_endpoints(kind="blocked") == [BLOCKED_SNAPSHOT]
        assert await reader.list_endpoints(kind="unknown") == []

    @pytest.mark.asyncio
    async def test_risk_and_host_filters(self, map_manager):
        reader = SessionReader(map_manager)
        assert await reader.list_endpoints(risk="low") == [BLOCKED_SNAPSHOT]
        assert await reader.list_endpoints(host="app.example.com") == [SHADOW_SNAPSHOT]
        assert await reader.list_endpoints(host="nowhere.example") == []

    @pytest.mark.asyncio
    async def test_limit_caps_the_page(self, map_manager):
        reader = SessionReader(map_manager)
        assert await reader.list_endpoints(limit=1) == [SHADOW_SNAPSHOT]
        # limit=0 is clamped to 1, never an empty page nor an error.
        assert await reader.list_endpoints(limit=0) == [SHADOW_SNAPSHOT]

    @pytest.mark.asyncio
    async def test_active_discard_hides_rows_and_proposed_does_not(self, map_manager):
        engine = map_manager._cartographer_engine
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            async with session.begin():
                row = DiscardORM(
                    host="app.example.com",
                    path_prefix="/api/admin",
                    reason="static_content",
                    status="proposed",
                    created_by="agent",
                    created_at="2026-12-27T00:00:00+00:00",
                )
                session.add(row)
        reader = SessionReader(map_manager)
        # A proposal hides nothing: the reader keeps returning the row.
        assert await reader.list_endpoints() == [SHADOW_SNAPSHOT, BLOCKED_SNAPSHOT]

        async with factory() as session:
            async with session.begin():
                row = (
                    await session.execute(select(DiscardORM))
                ).scalar_one()
                row.status = "active"
        # Confirmed by a person: the branch leaves list_endpoints (default).
        assert await reader.list_endpoints() == [BLOCKED_SNAPSHOT]

    @pytest.mark.asyncio
    async def test_host_is_never_derived_from_source_asset(self, tmp_path):
        # D7: a persisted ``host=""`` stays empty — the reader never derives
        # it from ``source_asset`` (that rule lives in the service, D6).
        relative = EndpointEntry(
            kind="shadow", method="UNKNOWN", host="",
            path_template="/api/sandbox-file-delete",
            source_asset="https://cdn.globex.test/assets/Chat.client.js",
        )
        non_http = EndpointEntry(
            kind="shadow", method="GET", host="",
            path_template="/local/thing", source_asset="chunk.js",
        )
        engine = await _make_cartographer_engine(
            tmp_path, "cart-relative.db", "run-1",
            endpoints=[relative, non_http],
        )
        reader = SessionReader(FakeSessionManager(name="sess-a", cartographer_engine=engine))
        try:
            endpoints = await reader.list_endpoints()
            assert sorted(
                (e.host, e.path_template, e.candidate_hosts) for e in endpoints
            ) == [
                # Even an in-scope-looking asset URL never fills the host.
                ("", "/api/sandbox-file-delete", ()),
                ("", "/local/thing", ()),
            ]
        finally:
            await engine.dispose()


VISIBLE_ENDPOINT = EndpointEntry(
    kind="shadow", method="GET", host="app.acme.example",
    path_template="/api/panel", category="in_scope", host_source="page",
)
THIRD_PARTY_ENDPOINT = EndpointEntry(
    kind="shadow", method="GET", host="cdn.globex.test",
    path_template="/api/track", category="third_party", host_source="literal",
)
STATIC_ENDPOINT = EndpointEntry(
    kind="shadow", method="GET", host="cdn.globex.test",
    path_template="/app.css", category="static", host_source="literal",
)
NOISE_ENDPOINT = EndpointEntry(
    kind="shadow", method="GET", host="",
    path_template="/api/not a path", category="noise",
)
OUT_OF_SCOPE_ENDPOINT = EndpointEntry(
    kind="blocked", method="GET", host="status.acme.example",
    path_template="/health", category="out_of_scope", host_source="asset",
)


@pytest_asyncio.fixture
async def categorized_manager(tmp_path):
    engine = await _make_cartographer_engine(
        tmp_path, "cart-cat.db", "run-1",
        endpoints=[
            VISIBLE_ENDPOINT,
            THIRD_PARTY_ENDPOINT,
            STATIC_ENDPOINT,
            NOISE_ENDPOINT,
            OUT_OF_SCOPE_ENDPOINT,
        ],
    )
    manager = FakeSessionManager(name="sess-a", cartographer_engine=engine)
    try:
        yield manager
    finally:
        await engine.dispose()


class TestCategoriesAndCandidateHosts:
    @pytest.mark.asyncio
    async def test_hidden_categories_are_excluded_by_default(self, categorized_manager):
        reader = SessionReader(categorized_manager)
        assert await reader.list_endpoints() == [
            MappedEndpoint(
                kind="shadow", method="GET", host="app.acme.example",
                path_template="/api/panel", risk="medium",
                category="in_scope", host_source="page",
                candidate_hosts=("app.acme.example",),
            )
        ]

    @pytest.mark.asyncio
    async def test_explicit_category_returns_hidden_rows(self, categorized_manager):
        reader = SessionReader(categorized_manager)
        assert await reader.list_endpoints(category="third_party") == [
            MappedEndpoint(
                kind="shadow", method="GET", host="cdn.globex.test",
                path_template="/api/track", risk="medium",
                category="third_party", host_source="literal",
                candidate_hosts=("cdn.globex.test",),
            )
        ]

    @pytest.mark.asyncio
    async def test_include_hidden_returns_every_category(self, categorized_manager):
        reader = SessionReader(categorized_manager)
        rows = await reader.list_endpoints(include_hidden=True)
        assert [
            (e.path_template, e.category, e.host, e.host_source, e.candidate_hosts)
            for e in rows
        ] == [
            ("/api/panel", "in_scope", "app.acme.example", "page", ("app.acme.example",)),
            ("/api/track", "third_party", "cdn.globex.test", "literal", ("cdn.globex.test",)),
            ("/health", "out_of_scope", "status.acme.example", "asset", ("status.acme.example",)),
            ("/app.css", "static", "cdn.globex.test", "literal", ("cdn.globex.test",)),
            ("/api/not a path", "noise", "", "", ()),
        ]

    @pytest.mark.asyncio
    async def test_grouped_row_exposes_ordered_candidate_hosts(self, tmp_path):
        grouped = [
            EndpointEntry(
                kind="shadow", method="GET", host="app.acme.example",
                path_template="/api/items", category="in_scope", host_source="page",
            ),
            EndpointEntry(
                kind="shadow", method="GET", host="acme.saashost.test",
                path_template="/api/items", category="related", host_source="asset",
            ),
            EndpointEntry(
                kind="shadow", method="GET", host="",
                path_template="/api/items", category="unknown",
            ),
        ]
        engine = await _make_cartographer_engine(
            tmp_path, "cart-group.db", "run-1", endpoints=grouped,
        )
        reader = SessionReader(FakeSessionManager(name="sess-a", cartographer_engine=engine))
        try:
            assert await reader.list_endpoints() == [
                MappedEndpoint(
                    kind="shadow", method="GET", host="app.acme.example",
                    path_template="/api/items", risk="medium",
                    category="in_scope", host_source="page",
                    candidate_hosts=("app.acme.example", "acme.saashost.test"),
                )
            ]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_literal_row_is_not_grouped(self, tmp_path):
        # Negative: a literal row with the same route stays a separate row.
        rows = [
            EndpointEntry(
                kind="shadow", method="GET", host="app.acme.example",
                path_template="/api/items", category="in_scope",
                host_source="literal",
            ),
            EndpointEntry(
                kind="shadow", method="GET", host="acme.saashost.test",
                path_template="/api/items", category="related",
                host_source="asset",
            ),
        ]
        engine = await _make_cartographer_engine(
            tmp_path, "cart-literal.db", "run-1", endpoints=rows,
        )
        reader = SessionReader(FakeSessionManager(name="sess-a", cartographer_engine=engine))
        try:
            endpoints = await reader.list_endpoints()
            assert [
                (e.host, e.category, sorted(e.candidate_hosts)) for e in endpoints
            ] == [
                ("app.acme.example", "in_scope", ["app.acme.example"]),
                ("acme.saashost.test", "related", ["acme.saashost.test"]),
            ]
        finally:
            await engine.dispose()


class TestListGhostFields:
    @pytest.mark.asyncio
    async def test_converts_every_ghost_field(self, map_manager):
        reader = SessionReader(map_manager)
        assert await reader.list_ghost_fields() == [GHOST_SNAPSHOT]

    @pytest.mark.asyncio
    async def test_host_matches_write_or_read_host(self, map_manager):
        reader = SessionReader(map_manager)
        assert await reader.list_ghost_fields(host="app.example.com") == [GHOST_SNAPSHOT]
        assert await reader.list_ghost_fields(host="api.example.com") == [GHOST_SNAPSHOT]
        assert await reader.list_ghost_fields(host="other.example") == []

    @pytest.mark.asyncio
    async def test_risk_filter_and_limit(self, map_manager):
        reader = SessionReader(map_manager)
        assert await reader.list_ghost_fields(risk="high") == [GHOST_SNAPSHOT]
        assert await reader.list_ghost_fields(risk="low") == []
        assert await reader.list_ghost_fields(limit=1) == [GHOST_SNAPSHOT]


# ---------------------------------------------------------------------------
# Traffic: get_flow / list_recent_flows
# ---------------------------------------------------------------------------

FLOWS_SEED = (
    ("GET", "https://app.example.com/public", 200, False),
    ("GET", "https://api.example.com/v2/users", 200, False),
    ("POST", "https://app.example.com/api/users", 201, True),
)


@pytest_asyncio.fixture
async def traffic_manager(tmp_path):
    engine = await _make_traffic_engine(tmp_path, "traffic.db", FLOWS_SEED)
    manager = FakeSessionManager(name="sess-a", traffic_engine=engine)
    try:
        yield manager
    finally:
        await engine.dispose()


def _expected_flow(flow_id: int, method: str, url: str, status: int, tls: bool) -> Flow:
    return Flow(
        id=str(flow_id), method=method, url=url, request_headers={},
        status_code=status, response_headers={}, tls=tls, session_id="sess-a",
    )


class TestGetFlow:
    @pytest.mark.asyncio
    async def test_returns_the_stored_flow_tagged_with_the_session(self, traffic_manager):
        reader = SessionReader(traffic_manager)
        assert await reader.get_flow(3) == _expected_flow(
            3, "POST", "https://app.example.com/api/users", 201, True,
        )

    @pytest.mark.asyncio
    async def test_nonexistent_id_is_none(self, traffic_manager):
        assert await SessionReader(traffic_manager).get_flow(999) is None

    @pytest.mark.asyncio
    async def test_non_positive_id_is_none(self, traffic_manager):
        reader = SessionReader(traffic_manager)
        assert (await reader.get_flow(0), await reader.get_flow(-1)) == (None, None)

    @pytest.mark.asyncio
    async def test_without_active_session_is_none(self, tmp_path):
        engine = await _make_traffic_engine(tmp_path, "traffic-idle.db", FLOWS_SEED)
        reader = SessionReader(FakeSessionManager(name=None, traffic_engine=engine))
        assert await reader.get_flow(1) is None
        await engine.dispose()


class TestListRecentFlows:
    @pytest.mark.asyncio
    async def test_newest_first(self, traffic_manager):
        reader = SessionReader(traffic_manager)
        flows = await reader.list_recent_flows()
        assert [(f.id, f.url) for f in flows] == [
            ("3", "https://app.example.com/api/users"),
            ("2", "https://api.example.com/v2/users"),
            ("1", "https://app.example.com/public"),
        ]

    @pytest.mark.asyncio
    async def test_host_filter_is_case_insensitive(self, traffic_manager):
        reader = SessionReader(traffic_manager)
        flows = await reader.list_recent_flows(host="API.example.com")
        assert [f.id for f in flows] == ["2"]

    @pytest.mark.asyncio
    async def test_method_filter_is_upper_cased(self, traffic_manager):
        reader = SessionReader(traffic_manager)
        flows = await reader.list_recent_flows(method="post")
        assert [(f.id, f.method) for f in flows] == [("3", "POST")]

    @pytest.mark.asyncio
    async def test_combined_filters_and_limit(self, traffic_manager):
        reader = SessionReader(traffic_manager)
        both = await reader.list_recent_flows(method="get", host="app.example.com")
        assert [f.id for f in both] == ["1"]
        assert [f.id for f in await reader.list_recent_flows(limit=2)] == ["3", "2"]

    @pytest.mark.asyncio
    async def test_without_active_session_is_empty(self, tmp_path):
        engine = await _make_traffic_engine(tmp_path, "traffic-idle2.db", FLOWS_SEED)
        reader = SessionReader(FakeSessionManager(name=None, traffic_engine=engine))
        assert await reader.list_recent_flows() == []
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_empty_host_returns_nothing_while_none_returns_recent(self, traffic_manager):
        # D7: host="" must never mean "any host" (an active probe would be
        # aimed at a foreign host); host=None keeps meaning any host.
        reader = SessionReader(traffic_manager)
        assert (
            await reader.list_recent_flows(host=""),
            [f.id for f in await reader.list_recent_flows(host=None)],
        ) == ([], ["3", "2", "1"])


# ---------------------------------------------------------------------------
# Regression: SQL-side truncation must not starve Python-side filters
# ---------------------------------------------------------------------------


class TestFilterStarvationRegressions:
    """Old code applied the page limit before the ``kind``/``host`` filter,
    so matching rows older than the page never came back. These two tests
    fail against that behaviour."""

    @pytest.mark.asyncio
    async def test_kind_filter_is_not_starved_by_preceding_blocked_rows(self, tmp_path):
        # 5 high-risk blocked endpoints (ordered first by risk) + 2 medium
        # shadow endpoints: kind="shadow" with limit=2 must still find them.
        blocked = [
            EndpointEntry(
                kind="blocked", method="GET", host="api.example.com",
                path_template=f"/public/{index}", risk="high",
                # D20: a 403 keeps each blocked row visible (confirmed); with
                # no status they would be hidden as ``unconfirmed``.
                observed_statuses=[403],
            )
            for index in range(5)
        ]
        shadows = [
            EndpointEntry(
                kind="shadow", method="POST", host="app.example.com",
                path_template=f"/api/{index}", risk="medium",
            )
            for index in range(2)
        ]
        engine = await _make_cartographer_engine(
            tmp_path, "cart-starve.db", "run-1",
            endpoints=[*blocked, *shadows],
        )
        reader = SessionReader(FakeSessionManager(name="sess-a", cartographer_engine=engine))
        try:
            endpoints = await reader.list_endpoints(kind="shadow", limit=2)
            assert sorted((e.kind, e.path_template) for e in endpoints) == [
                ("shadow", "/api/0"),
                ("shadow", "/api/1"),
            ]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_host_filter_is_not_starved_by_newer_unrelated_flows(self, tmp_path):
        # 1 older target flow + 5 newer noise flows: host="target..." with
        # limit=2 must still return the target flow.
        seed = (
            ("GET", "https://target.example.com/secret", 200, False),
            *(
                ("GET", f"https://noise.example.com/telemetry/{index}", 200, False)
                for index in range(5)
            ),
        )
        engine = await _make_traffic_engine(tmp_path, "traffic-starve.db", seed)
        reader = SessionReader(FakeSessionManager(name="sess-a", traffic_engine=engine))
        try:
            flows = await reader.list_recent_flows(host="target.example.com", limit=2)
            assert [(f.id, f.url) for f in flows] == [
                ("1", "https://target.example.com/secret"),
            ]
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# Hot session switch: nothing is cached
# ---------------------------------------------------------------------------


class TestHotSessionSwitch:
    @pytest.mark.asyncio
    async def test_reader_follows_the_session_manager_on_every_call(self, tmp_path):
        engine_a = await _make_cartographer_engine(
            tmp_path, "cart-a.db", "run-a", endpoints=[SHADOW_ENDPOINT],
        )
        traffic_a = await _make_traffic_engine(tmp_path, "traffic-a.db", FLOWS_SEED)
        engine_b = await _make_cartographer_engine(
            tmp_path, "cart-b.db", "run-b", endpoints=[BLOCKED_ENDPOINT],
        )
        traffic_b = await _make_traffic_engine(
            tmp_path, "traffic-b.db",
            (("DELETE", "https://b.example.com/x", 204, True),),
        )
        manager = FakeSessionManager(name="sess-a", cartographer_engine=engine_a, traffic_engine=traffic_a)
        reader = SessionReader(manager)
        try:
            assert await reader.list_endpoints() == [SHADOW_SNAPSHOT]
            assert (await reader.get_flow(1)).session_id == "sess-a"

            # Hot switch to session B.
            manager.active_name = "sess-b"
            manager._cartographer_engine = engine_b
            manager._traffic_engine = traffic_b

            assert reader.active_session_name == "sess-b"
            assert await reader.list_endpoints() == [BLOCKED_SNAPSHOT]
            flow_b = await reader.get_flow(1)
            assert (flow_b.method, flow_b.url, flow_b.session_id) == (
                "DELETE", "https://b.example.com/x", "sess-b",
            )

            # Switch away: every read goes clean again.
            manager.active_name = None
            assert reader.has_active_session is False
            assert (
                await reader.list_endpoints(),
                await reader.list_recent_flows(),
                await reader.get_flow(1),
            ) == ([], [], None)
        finally:
            await engine_a.dispose()
            await engine_b.dispose()
            await traffic_a.dispose()
            await traffic_b.dispose()


# ---------------------------------------------------------------------------
# emit_finding + loader wiring
# ---------------------------------------------------------------------------


def _finding(**overrides) -> Finding:
    base = dict(
        scanner="session-reader-e2e",
        url="http://target.local/item?id=1",
        method="GET",
        param_name="id",
        param_location="query",
        technique="error-based",
        severity="high",
        confidence="confirmed",
        payload="' OR 1=1-- -",
        evidence="SQL syntax error in the response body",
    )
    return Finding(**{**base, **overrides})


class _EmitterPlugin(PwnPlugin):
    def __init__(self):
        super().__init__(PluginMetadata(
            name="session-reader-emitter", version="1.0.0",
            consumes=[], produces=["finding"],
        ))


class TestEmitFinding:
    def test_without_context_returns_false(self):
        assert _EmitterPlugin().emit_finding(_finding()) is False

    def test_without_hook_bus_returns_false(self):
        from pwnproxy.plugins.core.base import PluginContext

        plugin = _EmitterPlugin()
        plugin.context = PluginContext()
        assert plugin.emit_finding(_finding()) is False

    @pytest.mark.asyncio
    async def test_publishes_on_the_finding_channel(self):
        from pwnproxy.plugins.core.base import PluginContext

        bus = HookBus()
        queue = bus.register("finding")
        plugin = _EmitterPlugin()
        plugin.context = PluginContext(hook_bus=bus)

        assert plugin.emit_finding(_finding()) is True
        published = await asyncio.wait_for(queue.get(), timeout=0.5)
        assert published.scanner == "session-reader-e2e"


@pytest_asyncio.fixture
async def loader_env(tmp_path, monkeypatch):
    """A real loader on a real bus/storage, driven without the HTTP app."""
    from pwnproxy.plugins.core import loader as loader_module

    hook_bus = HookBus()
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'scanner_results.db').as_posix()}")
    await FindingStorage(engine).create_table()
    session_manager = SimpleNamespace(
        active_name="demo",
        has_active_session=True,
        get_scanner_engine=lambda: engine,
    )
    loader = PluginLoader(hook_bus)
    loader._session_manager = session_manager
    monkeypatch.setattr(loader_module, "discover_plugins", lambda path=None: [])
    stored_queue = hook_bus.register(FINDING_STORED)
    env = SimpleNamespace(bus=hook_bus, engine=engine, loader=loader, stored=stored_queue)
    try:
        yield env
    finally:
        with contextlib.suppress(Exception):
            await loader.shutdown()
        await engine.dispose()


async def _read_finding_rows(engine) -> list[dict]:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        rows = (await session.execute(select(FindingORM))).scalars().all()
    return [
        {
            "id": row.id, "scanner": row.scanner, "url": row.url,
            "occurrences": row.occurrences,
        }
        for row in rows
    ]


class TestLoaderWiring:
    @pytest.mark.asyncio
    async def test_load_builtin_wires_the_session_reader(self, loader_env):
        plugin = _EmitterPlugin()
        await loader_env.loader.load_builtin(plugin)
        assert isinstance(plugin.context.session_reader, SessionReader)
        assert plugin.context.session_reader.has_active_session is True
        assert plugin.context.session_reader.active_session_name == "demo"

    @pytest.mark.asyncio
    async def test_load_builtin_without_session_manager_leaves_no_reader(self, tmp_path, monkeypatch):
        from pwnproxy.plugins.core import loader as loader_module

        monkeypatch.setattr(loader_module, "discover_plugins", lambda path=None: [])
        loader = PluginLoader(HookBus())  # no _session_manager
        plugin = _EmitterPlugin()
        await loader.load_builtin(plugin)
        assert plugin.context.session_reader is None
        assert plugin.emit_finding(_finding()) is True  # the bus still works

    @pytest.mark.asyncio
    async def test_emit_finding_reaches_finding_storage_via_the_loader(self, loader_env):
        env = loader_env
        plugin = _EmitterPlugin()
        await env.loader.load_builtin(plugin)
        await env.loader.start()

        assert plugin.emit_finding(_finding()) is True
        await asyncio.sleep(0.6)

        assert await _read_finding_rows(env.engine) == [
            {"id": 1, "scanner": "session-reader-e2e",
             "url": "http://target.local/item?id=1", "occurrences": 1},
        ]
        events = []
        while True:
            try:
                events.append(await asyncio.wait_for(env.stored.get(), timeout=0.4))
            except TimeoutError:
                break
        assert [(e["id"], e["scanner"]) for e in events] == [(1, "session-reader-e2e")]


# ---------------------------------------------------------------------------
# Public contract shape
# ---------------------------------------------------------------------------


class TestContractShape:
    def test_module_exports_the_public_names(self):
        import pwnproxy.plugins.core.session_reader as module

        assert module.__all__ == ["MappedEndpoint", "MappedGhostField", "SessionReader"]

    def test_snapshots_are_frozen(self):
        endpoint = MappedEndpoint(kind="shadow", method="GET", host="h", path_template="/p")
        ghost = MappedGhostField(
            direction="unsent_entity_field", entity_family="user",
            write_method="POST", write_host="h", write_path_template="/w",
            read_host="h", read_path_template="/r", field_key="role",
        )
        with pytest.raises(FrozenInstanceError):
            endpoint.kind = "blocked"
        with pytest.raises(FrozenInstanceError):
            ghost.classification = "high"

    def test_snapshot_defaults_match_the_contract(self):
        endpoint = MappedEndpoint(kind="shadow", method="GET", host="h", path_template="/p")
        assert endpoint == MappedEndpoint(
            kind="shadow", method="GET", host="h", path_template="/p",
            operation_key="", risk="medium", body_keys=(), query_keys=(),
            required_gates=(), sink_tags=(),
            category="unknown", host_source="", candidate_hosts=(),
        )
        ghost = MappedGhostField(
            direction="blind_write_field", entity_family="org",
            write_method="POST", write_host="h", write_path_template="/w",
            read_host="h", read_path_template="/r", field_key="plan",
        )
        assert (ghost.operation_key, ghost.inferred_value_type, ghost.classification) == (
            "", "unknown", "medium",
        )
        assert (ghost.sample_write_flow_id, ghost.sample_read_flow_id) == (None, None)


class TestTargetBlockedReason:
    """``SessionReader.target_blocked_reason(url)``: the verdict of the live scope.

    Task 0.4-1: read from the session manager on every call (never a copy),
    the same rule every layer uses (``ScopeConfig.target_blocked_reason``),
    failing closed with ``scope_off`` when there is no readable scope, and
    never handing the ``ScopeConfig`` itself to a plugin.
    """

    @staticmethod
    def _status(manager):
        class _Manager:
            def __init__(self):
                self.scope = manager

            def get_scope(self):
                return self.scope

        return SessionReader(_Manager())

    def test_live_verdict_is_read_from_the_manager_on_every_call(self):
        from pwnproxy.services.session.manager import ScopeConfig

        manager = SimpleNamespace(scope=ScopeConfig({"enabled": True, "in_scope": ["app.client.test"]}))

        class _M:
            def get_scope(self):
                return manager.scope

        reader = SessionReader(_M())
        url = "https://app.client.test/api/orders"
        verdicts = [reader.target_blocked_reason(url)]
        for scope in (
            ScopeConfig({"enabled": True, "in_scope": ["app.client.test"], "out_of_scope": ["https://app.client.test/api/*"]}),
            ScopeConfig({"enabled": True, "in_scope": ["other.client.test"]}),
            ScopeConfig({"enabled": False, "in_scope": ["app.client.test"]}),
            ScopeConfig({"enabled": True, "in_scope": []}),
        ):
            manager.scope = scope
            verdicts.append(reader.target_blocked_reason(url))
        assert verdicts == [None, "out_of_scope", "out_of_scope", "scope_off", "scope_no_rules"]

    def test_no_manager_fails_closed_with_scope_off(self):
        assert SessionReader(None).target_blocked_reason("https://app.client.test/x") == "scope_off"

    def test_a_manager_without_get_scope_fails_closed_with_scope_off(self):
        assert SessionReader(FakeSessionManager(name=None)).target_blocked_reason(
            "https://app.client.test/x"
        ) == "scope_off"

    def test_a_scope_without_the_rule_fails_closed_with_scope_off(self):
        class _IsInScopeOnly:
            def is_in_scope(self, url: str) -> bool:
                return True

        reader = self._status(_IsInScopeOnly())
        assert reader.target_blocked_reason("https://app.client.test/x") == "scope_off"

    def test_a_manager_that_says_in_scope_is_never_asked_when_scope_is_off(self):
        """``is_in_scope`` accepts everything with the scope off: the reader must not use it."""
        from pwnproxy.services.session.manager import ScopeConfig

        class _M:
            def get_scope(self):
                return ScopeConfig({"enabled": False, "in_scope": ["app.client.test"]})

        reader = SessionReader(_M())
        assert reader.target_blocked_reason("https://app.client.test/x") == "scope_off"

    def test_the_scope_object_itself_is_never_exposed(self):
        from pwnproxy.services.session.manager import ScopeConfig

        class _M:
            def get_scope(self):
                return ScopeConfig({"enabled": True, "in_scope": ["app.client.test"]})

        reader = SessionReader(_M())
        exposed = [name for name in ("scope", "scope_config", "get_scope", "_scope") if hasattr(reader, name)]
        assert exposed == []


class TestCanTargetAttribute:
    @pytest.mark.asyncio
    async def test_can_target_is_false_for_placeholder_hosts_and_defaults_true(self, tmp_path):
        rows = [
            EndpointEntry(
                kind="shadow", method="GET", host="app.acme.example",
                path_template="/api/a", category="unknown",
            ),
            EndpointEntry(
                kind="shadow", method="GET", host="www.{param}",
                path_template="/api/b", category="unknown",
            ),
            EndpointEntry(
                kind="shadow", method="GET", host="{param}.app.acme.example",
                path_template="/api/c", category="in_scope",
            ),
        ]
        engine = await _make_cartographer_engine(
            tmp_path, "cart-target.db", "run-1", endpoints=rows,
        )
        reader = SessionReader(FakeSessionManager(name="sess-a", cartographer_engine=engine))
        try:
            endpoints = await reader.list_endpoints()
            assert [(e.host, e.can_target) for e in endpoints] == [
                ("{param}.app.acme.example", False),
                ("app.acme.example", True),
                ("www.{param}", False),
            ]
            # Consumers constructing the snapshot without the field keep working.
            assert MappedEndpoint(
                kind="shadow", method="GET", host="app.acme.example", path_template="/api/a"
            ).can_target is True
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# D19 (J2c): discarded rows of the reader
# ---------------------------------------------------------------------------


class TestIncludeDiscarded:
    """The reader offers discards: default hides, include_discarded marks rows."""

    @pytest_asyncio.fixture
    async def discarded_manager(self, tmp_path):
        engine = await _make_cartographer_engine(
            tmp_path, "cart-discards.db", "run-1",
            endpoints=[SHADOW_ENDPOINT, BLOCKED_ENDPOINT],
            ghost_fields=[GHOST_FIELD],
        )
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            async with session.begin():
                session.add_all(
                    [
                        DiscardORM(
                            host="app.example.com",
                            path_prefix="/api/admin",
                            reason="static_content",
                            status="active",
                            created_by="user",
                            created_at="2026-12-27T00:00:00+00:00",
                        ),
                        DiscardORM(
                            host="app.example.com",
                            path_prefix="/api/users",
                            reason="already_tested",
                            status="active",
                            created_by="user",
                            created_at="2026-12-27T00:00:01+00:00",
                        ),
                        DiscardORM(
                            host="api.example.com",
                            path_prefix="/public",
                            reason="dead_route",
                            status="proposed",
                            created_by="agent",
                            created_at="2026-12-27T00:00:02+00:00",
                        ),
                    ]
                )
        manager = FakeSessionManager(name="sess-a", cartographer_engine=engine)
        try:
            yield manager
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_default_omits_discarded_and_include_marks_them(self, discarded_manager):
        reader = SessionReader(discarded_manager)
        # Active discards hide the shadow endpoint and the ghost field; the
        # proposed discard on api.example.com/public hides nothing.
        assert await reader.list_endpoints() == [BLOCKED_SNAPSHOT]
        assert await reader.list_ghost_fields() == []

        with_discarded = await reader.list_endpoints(include_discarded=True)
        assert with_discarded == [
            MappedEndpoint(
                kind="shadow", method="POST", host="app.example.com",
                path_template="/api/admin/users/{id}", operation_key="adminUserWrite",
                risk="high", body_keys=("role", "email"), query_keys=("verbose",),
                required_gates=("isAdmin",), sink_tags=("admin",),
                category="unknown", host_source="",
                candidate_hosts=("app.example.com",), discarded=True,
            ),
            BLOCKED_SNAPSHOT,
        ]
        ghosts = await reader.list_ghost_fields(include_discarded=True)
        assert ghosts == [
            MappedGhostField(
                direction="unsent_entity_field", entity_family="user",
                write_method="PUT", write_host="app.example.com",
                write_path_template="/api/users/{id}", read_host="api.example.com",
                read_path_template="/v2/users/{id}", field_key="approval_state",
                operation_key="userWrite", inferred_value_type="string",
                classification="high", sample_write_flow_id=11,
                sample_read_flow_id=12, discarded=True,
            )
        ]

    @pytest.mark.asyncio
    async def test_proposed_discard_does_not_mark_a_visible_row(self, discarded_manager):
        """A proposal hides nothing: the covered row stays visible, unmarked."""
        reader = SessionReader(discarded_manager)
        endpoints = await reader.list_endpoints(include_discarded=True)
        blocked = next(e for e in endpoints if e.kind == "blocked")
        assert (blocked.host, blocked.path_template, blocked.discarded) == (
            "api.example.com",
            "/public/health",
            False,
        )

    def test_discarded_is_the_last_field_and_defaults_false(self):
        assert list(MappedEndpoint.__dataclass_fields__)[-1] == "discarded"
        assert list(MappedGhostField.__dataclass_fields__)[-1] == "discarded"
        assert MappedEndpoint(
            kind="shadow", method="GET", host="app.example.com", path_template="/api/a"
        ).discarded is False
        assert MappedGhostField(
            direction="unsent_entity_field", entity_family="user",
            write_method="PUT", write_host="app.example.com",
            write_path_template="/api/users/{id}", read_host="api.example.com",
            read_path_template="/v2/users/{id}", field_key="approval_state",
        ).discarded is False


# ---------------------------------------------------------------------------
# ``include_observed`` — normal routes never starve the leads
# ---------------------------------------------------------------------------


def _observed_endpoint(index: int) -> EndpointEntry:
    # A real run stores the settled verdict WITH the row: traffic that
    # answered 200 is ``confirmed``. Storing ``none`` would make the fused
    # verdict hide every row — correct behaviour, wrong fixture.
    return EndpointEntry(
        kind="observed",
        method="GET",
        host=f"h{index % 7}.acme.example",
        path_template=f"/api/v1/resource/{index}",
        risk="medium",
        observed_statuses=[200],
        hit_count=1,
        evidence="confirmed",
    )


SHADOW_LEAD = EndpointEntry(
    kind="shadow",
    method="POST",
    host="auth.initech.test",
    path_template="/api/internal/token",
    operation_key="issueToken",
    risk="high",
    source_asset="https://app.acme.example/main.js",
    observed_statuses=[],
    # A mention nobody asked for carries no traffic evidence: it settles to
    # ``none`` WITH the JS mark, exactly as a real run stores it.
    evidence="none",
    in_js=True,
)


class TestIncludeObserved:
    @pytest_asyncio.fixture
    async def crowded_manager(self, tmp_path):
        """1,500 normal routes + ONE lead, far ahead of any page cut."""
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'crowded.db').as_posix()}"
        )
        storage = CartographerStorage(engine)
        await storage.create_table()
        endpoints = [_observed_endpoint(i) for i in range(1_500)]
        # The lead sits mid-list: if the exclusion ran AFTER a page cut over
        # the first rows, it would never be reached.
        endpoints.insert(750, SHADOW_LEAD)
        await storage.save_run(
            CartographerRunSummary(
                run_id="run-1", session_id="sess", status="completed",
                started_at="2026-12-23T10:00:00+00:00",
                observed_endpoints_count=1_501,
            ),
            endpoints=endpoints,
        )
        manager = FakeSessionManager(name="sess", cartographer_engine=engine)
        try:
            yield manager
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_default_hides_observed_rows_and_keeps_the_lead(self, crowded_manager):
        reader = SessionReader(crowded_manager)
        # Only the lead survives the exclusion: 1,500 normal rows are gone
        # BEFORE the page cut, so the lead is never starved behind them.
        endpoints = await reader.list_endpoints(limit=200)
        assert len(endpoints) == 1
        lead = endpoints[0]
        assert (lead.kind, lead.host, lead.path_template, lead.operation_key) == (
            "shadow",
            "auth.initech.test",
            "/api/internal/token",
            "issueToken",
        )

    @pytest.mark.asyncio
    async def test_include_observed_brings_the_normal_routes_back(self, crowded_manager):
        reader = SessionReader(crowded_manager)
        endpoints = await reader.list_endpoints(limit=200, include_observed=True)
        assert len(endpoints) == 200
        assert any(endpoint.kind == "observed" for endpoint in endpoints)

    @pytest.mark.asyncio
    async def test_explicit_kind_observed_overrides_the_exclusion(self, crowded_manager):
        reader = SessionReader(crowded_manager)
        endpoints = await reader.list_endpoints(kind="observed", limit=50)
        assert len(endpoints) == 50
        assert all(endpoint.kind == "observed" for endpoint in endpoints)

    @pytest.mark.asyncio
    async def test_unknown_kind_still_yields_empty(self, crowded_manager):
        reader = SessionReader(crowded_manager)
        assert await reader.list_endpoints(kind="telepathy") == []
