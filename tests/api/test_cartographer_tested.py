"""REST contract tests for the published ``tested`` signal.

Covers what :mod:`pwnproxy.services.cartographer.tested_view` decides over
the real HTTP surface (``GET /api/v1/cartographer/map`` and ``/tree``):

- every endpoint row carries ``tested`` (``null`` or the published dict)
  and the envelopes carry ``tested_count``/``tested_since``/``tested_truncated``;
- ``tested=true|false`` filters the rows like any other filter while
  ``tested_count`` stays the request WITHOUT the filter; an invalid value
  is ``422`` on both routes;
- with ``tested=false`` a wholly tested tree branch disappears and opening
  its ``node`` answers ``404``;
- an explicit ``run_id`` still carries the trio (what was tested belongs
  to the session);
- a session database WITHOUT the route-test tables publishes ``null`` rows
  and a zero count — never a 500;
- a new annotation shows up on the very next read (the overlay cache is
  pinned by ``tested_version``, which goes up with the write);
- ONE failed read does not poison the overlay: ``/map`` and ``/tree``
  recover on the very next read.

The pairing rules themselves live in ``tests/cartographer/test_tested_view.py``;
here only the wiring through REST matters. Nothing here touches
``~/.pwnproxy``: every database is a temporary SQLite file.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Iterator
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from pwnproxy.services.cartographer.route_tests import (
    META_TESTED_SINCE,
    META_TESTED_TRUNCATED,
    META_TESTED_VERSION,
    RouteTestMetaORM,
    RouteTestORM,
    create_route_test_tables,
)
from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage, DiscardORM
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

SINCE = "2026-01-01T00:00:00+00:00"
TS_A = "2026-01-02T00:00:00+00:00"
TS_B = "2026-01-03T00:00:00+00:00"
TS_C = "2026-01-04T00:00:00+00:00"
TS_D = "2026-01-05T00:00:00+00:00"


def _entries() -> list[EndpointEntry]:
    """Four deterministic rows: two traffic rows on one host, one JS-only
    mention and one whole-host branch on another."""
    return [
        EndpointEntry(
            kind="observed",
            method="POST",
            host="app.acme.example",
            path_template="/api/v1/users",
            risk="high",
            observed_statuses=[200],
            hit_count=3,
            category="in_scope",
            host_source="literal",
            evidence="confirmed",
            in_js=False,
        ),
        EndpointEntry(
            kind="shadow",
            method="GET",
            host="app.acme.example",
            path_template="/users/{param}/settings",
            observed_statuses=[],
            category="in_scope",
            host_source="literal",
            evidence="none",
            in_js=True,
        ),
        EndpointEntry(
            kind="observed",
            method="GET",
            host="app.acme.example",
            path_template="/health",
            observed_statuses=[200],
            category="in_scope",
            host_source="literal",
            evidence="confirmed",
            in_js=False,
        ),
        EndpointEntry(
            kind="observed",
            method="GET",
            host="internal.acme.test",
            path_template="/internal/debug",
            observed_statuses=[200],
            category="in_scope",
            host_source="literal",
            evidence="confirmed",
            in_js=False,
        ),
    ]


def _annotations() -> list[RouteTestORM]:
    """The recorded probes of the seeded session."""
    return [
        RouteTestORM(
            host="app.acme.example",
            method="POST",
            path_template="/api/v1/users",
            operation_key="",
            tool="scan",
            request_count=2,
            last_status=200,
            first_at=TS_A,
            last_at=TS_B,
        ),
        RouteTestORM(
            host="app.acme.example",
            method="GET",
            path_template="/users/{id}/settings",
            operation_key="",
            tool="repeater",
            request_count=1,
            last_status=200,
            first_at=TS_A,
            last_at=TS_A,
        ),
        RouteTestORM(
            host="internal.acme.test",
            method="GET",
            path_template="/internal/debug",
            operation_key="",
            tool="intruder",
            request_count=5,
            last_status=200,
            first_at=TS_A,
            last_at=TS_C,
        ),
    ]


@contextlib.contextmanager
def _mounted_session(
    api_client,
    tmp_path,
    *,
    entries: list[EndpointEntry],
    annotations: list[RouteTestORM] = (),
    discards: list[DiscardORM] = (),
    route_tests: bool = True,
    version: str = "3",
    raise_server_exceptions: bool = True,
) -> Iterator[SimpleNamespace]:
    """THE setup of this file: one temporary session database over the real
    API app, seeded from arguments only.

    ``entries`` are the map rows of run ``run-1`` (session ``demo``);
    ``annotations``/``discards`` seed the probe record and the branch
    discards together with the meta keys; ``route_tests=False`` simulates a
    session database that never passed through the route-test tables.
    Yields the HTTP client, the engine and a storage over it; disposes
    everything and restores the app state afterwards.
    """
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}"
    )

    async def _seed() -> None:
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(run_id="run-1", session_id="demo", status="completed"),
            endpoints=entries,
        )
        if not route_tests:
            return
        await create_route_test_tables(engine)
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        async with factory() as session:
            session.add_all(list(annotations))
            session.add_all(list(discards))
            for meta in (
                RouteTestMetaORM(key=META_TESTED_SINCE, value=SINCE),
                RouteTestMetaORM(key=META_TESTED_TRUNCATED, value="0"),
                RouteTestMetaORM(key=META_TESTED_VERSION, value=version),
            ):
                await session.merge(meta)
            await session.commit()

    asyncio.run(_seed())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_cartographer_engine.return_value = engine
    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    try:
        with api_client(app, raise_server_exceptions=raise_server_exceptions) as client:
            yield SimpleNamespace(
                client=client, engine=engine, storage=CartographerStorage(engine)
            )
    finally:
        asyncio.run(engine.dispose())
        for attribute in ("session_manager", "hook_bus"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)


#: With the seeded record the map publishes exactly these marks.
EXPECTED_MARKS = {
    ("POST", "/api/v1/users"): {
        "tools": ["scan"],
        "count": 2,
        "last_status": 200,
        "last_at": TS_B,
    },
    ("GET", "/users/{param}/settings"): {
        "tools": ["repeater"],
        "count": 1,
        "last_status": 200,
        "last_at": TS_A,
    },
    ("GET", "/health"): None,
    ("GET", "/internal/debug"): {
        "tools": ["intruder"],
        "count": 5,
        "last_status": 200,
        "last_at": TS_C,
    },
}


def _marks(body) -> dict[tuple[str, str], object]:
    """The ``(method, path) -> tested`` mapping of one response's rows."""
    return {(row["method"], row["path_template"]): row.get("tested") for row in body["endpoints"]}


@pytest.fixture
def tested_app(api_client, tmp_path):
    """The real API app over a session WITH the route-test record."""
    with _mounted_session(
        api_client, tmp_path, entries=_entries(), annotations=_annotations()
    ) as mounted:
        yield mounted


@pytest.fixture
def old_database_app(api_client, tmp_path):
    """The same session on a session database WITHOUT the route-test tables."""
    with _mounted_session(
        api_client, tmp_path, entries=_entries(), route_tests=False
    ) as mounted:
        yield mounted


class TestMapSignal:
    def test_rows_carry_their_probes_and_the_envelope_trio(self, tested_app):
        resp = tested_app.client.get("/api/v1/cartographer/map")

        assert resp.status_code == 200
        body = resp.json()
        assert _marks(body) == EXPECTED_MARKS
        assert body["tested_count"] == 3
        assert body["tested_since"] == SINCE
        assert body["tested_truncated"] is False

    def test_tested_true_filters_the_rows_but_not_the_count(self, tested_app):
        resp = tested_app.client.get("/api/v1/cartographer/map", params={"tested": "true"})

        assert resp.status_code == 200
        body = resp.json()
        assert sorted(path for _, path in _marks(body)) == sorted(
            ["/api/v1/users", "/users/{param}/settings", "/internal/debug"]
        )
        # The counter is the request WITHOUT the tested filter.
        assert body["tested_count"] == 3

    def test_tested_false_returns_only_the_untested_row(self, tested_app):
        resp = tested_app.client.get("/api/v1/cartographer/map", params={"tested": "false"})

        assert resp.status_code == 200
        body = resp.json()
        assert _marks(body) == {("GET", "/health"): None}
        assert body["tested_count"] == 3

    def test_invalid_tested_is_422_on_both_routes(self, tested_app):
        for path in ("/api/v1/cartographer/map", "/api/v1/cartographer/tree"):
            resp = tested_app.client.get(path, params={"tested": "banana"})
            assert resp.status_code == 422, path

    def test_explicit_run_id_keeps_the_trio(self, tested_app):
        resp = tested_app.client.get("/api/v1/cartographer/map", params={"run_id": "run-1"})

        assert resp.status_code == 200
        body = resp.json()
        # What was tested belongs to the session, not to a single run.
        assert body["tested_count"] == 3
        assert body["tested_since"] == SINCE
        assert body["tested_truncated"] is False
        assert _marks(body) == EXPECTED_MARKS

    def test_a_new_annotation_shows_up_on_the_next_read(self, tested_app):
        first = tested_app.client.get("/api/v1/cartographer/map").json()
        assert _marks(first)[("GET", "/health")] is None

        async def _annotate() -> None:
            factory = async_sessionmaker(tested_app.engine, class_=AsyncSession, expire_on_commit=False)
            async with factory() as session:
                session.add(
                    RouteTestORM(
                        host="app.acme.example",
                        method="GET",
                        path_template="/health",
                        operation_key="",
                        tool="repeater",
                        request_count=1,
                        last_status=200,
                        first_at=TS_D,
                        last_at=TS_D,
                    )
                )
                # The version goes up with the write: that is what unpins
                # the cached overlay of the unchanged view.
                await session.merge(RouteTestMetaORM(key=META_TESTED_VERSION, value="4"))
                await session.commit()

        asyncio.run(_annotate())

        second = tested_app.client.get("/api/v1/cartographer/map").json()
        assert _marks(second)[("GET", "/health")] == {
            "tools": ["repeater"],
            "count": 1,
            "last_status": 200,
            "last_at": TS_D,
        }
        assert second["tested_count"] == 4

    def test_an_old_database_publishes_nulls_never_fails(self, old_database_app):
        resp = old_database_app.client.get("/api/v1/cartographer/map")

        assert resp.status_code == 200
        body = resp.json()
        assert set(_marks(body).values()) == {None}
        assert body["tested_count"] == 0
        assert body["tested_since"] is None
        assert body["tested_truncated"] is False

    def test_an_old_database_tree_still_answers(self, old_database_app):
        resp = old_database_app.client.get("/api/v1/cartographer/tree")

        assert resp.status_code == 200
        body = resp.json()
        assert body["tested_count"] == 0
        assert body["tested_since"] is None
        assert body["tested_truncated"] is False


class TestAFailedReadDoesNotPoisonTheOverlay:
    """ONE locked read answers ``500`` exactly once: the failed pairing
    leaves the cache instead of being replayed forever, and ``/map`` and
    ``/tree`` recover on the very next read with their signals."""

    def test_map_and_tree_recover_on_the_next_read(
        self, api_client, tmp_path, monkeypatch
    ):
        from sqlalchemy.exc import OperationalError

        from pwnproxy.services.cartographer import tested_view

        with _mounted_session(
            api_client,
            tmp_path,
            entries=_entries(),
            annotations=_annotations(),
            raise_server_exceptions=False,
        ) as mounted:
            real_load = tested_view.load_tested_rows
            calls = {"n": 0}

            async def flaky(session):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise OperationalError(
                        "SELECT", {}, RuntimeError("database is locked")
                    )
                return await real_load(session)

            monkeypatch.setattr(tested_view, "load_tested_rows", flaky)

            first = mounted.client.get("/api/v1/cartographer/map")
            assert first.status_code == 500

            second = mounted.client.get("/api/v1/cartographer/map")
            assert second.status_code == 200
            body = second.json()
            assert _marks(body) == EXPECTED_MARKS
            assert body["tested_count"] == 3
            assert body["tested_since"] == SINCE

            tree = mounted.client.get("/api/v1/cartographer/tree")
            assert tree.status_code == 200
            tree_body = tree.json()
            assert tree_body["tested_count"] == 3
            assert tree_body["tested_since"] == SINCE


class TestTreeSignal:
    def _open(self, client, node: str | None, **params):
        query = {"node": node} if node else {}
        query.update(params)
        return client.get("/api/v1/cartographer/tree", params=query)

    def test_rows_and_nodes_carry_the_signal(self, tested_app):
        root = self._open(tested_app.client, None).json()
        assert root["tested_count"] == 3
        category = self._open(tested_app.client, root["children"][0]["id"]).json()
        hosts = {child["label"]: child for child in category["children"]}
        public = self._open(tested_app.client, hosts["app.acme.example"]["id"]).json()
        internal = self._open(tested_app.client, hosts["internal.acme.test"]["id"]).json()

        # Node counters respect the subtree: the public host has 2 probed
        # rows, the internal branch has exactly 1.
        assert public["node"]["tested_count"] == 2
        assert internal["node"]["tested_count"] == 1
        assert _marks(public) == {
            ("POST", "/api/v1/users"): EXPECTED_MARKS[("POST", "/api/v1/users")],
            ("GET", "/users/{param}/settings"): EXPECTED_MARKS[("GET", "/users/{param}/settings")],
            ("GET", "/health"): None,
        }

    def test_tested_false_removes_the_whole_branch_and_its_node_404s(self, tested_app):
        root = self._open(tested_app.client, None).json()
        category = self._open(tested_app.client, root["children"][0]["id"]).json()
        hosts = {child["label"]: child for child in category["children"]}
        internal_id = hosts["internal.acme.test"]["id"]

        opened = self._open(tested_app.client, internal_id)
        assert opened.status_code == 200
        assert [row["path_template"] for row in opened.json()["endpoints"]] == ["/internal/debug"]

        gone = self._open(tested_app.client, internal_id, tested="false")
        assert gone.status_code == 404

    def test_tested_filter_on_a_host_keeps_only_the_matching_rows(self, tested_app):
        root = self._open(tested_app.client, None).json()
        category = self._open(tested_app.client, root["children"][0]["id"]).json()
        hosts = {child["label"]: child for child in category["children"]}
        host_id = hosts["app.acme.example"]["id"]
        probed = self._open(tested_app.client, host_id, tested="true").json()
        assert sorted(row["path_template"] for row in probed["endpoints"]) == sorted(
            ["/api/v1/users", "/users/{param}/settings"]
        )
        unprobed = self._open(tested_app.client, host_id, tested="false").json()
        assert [row["path_template"] for row in unprobed["endpoints"]] == ["/health"]


# ---------------------------------------------------------------------------
# Node ``tested_count`` counts the request WITHOUT the ``tested`` filter
# ---------------------------------------------------------------------------


def _node_entries() -> list[EndpointEntry]:
    """Nine routes under ``/api`` on one host: seven probed, two not."""
    rows = [
        ("GET", "/api/users", True),
        ("GET", "/api/users/{id}", True),
        ("POST", "/api/orders", True),
        ("GET", "/api/orders/{id}", False),
        ("GET", "/api/health", False),
        ("GET", "/api/admin/panel", True),
        ("GET", "/api/admin/panel/x", True),
        ("GET", "/api/long/nested/one", True),
        ("GET", "/api/long/nested/two", True),
    ]
    return [
        EndpointEntry(
            kind="observed",
            method=method,
            host="app.acme.example",
            path_template=path,
            observed_statuses=[200],
            hit_count=1,
            category="in_scope",
            host_source="literal",
            evidence="confirmed",
            in_js=False,
        )
        for method, path, _ in rows
    ]


def _node_annotations() -> list[RouteTestORM]:
    """Seven probes marking exactly the ``True`` rows above."""
    marked = [
        ("scan", "GET", "/api/users", TS_A),
        ("repeater", "GET", "/api/users/{id}", TS_A),
        ("scan", "POST", "/api/orders", TS_B),
        ("intruder", "GET", "/api/admin/panel", TS_C),
        ("intruder", "GET", "/api/admin/panel/x", TS_C),
        ("scan", "GET", "/api/long/nested/one", TS_D),
        ("scan", "GET", "/api/long/nested/two", TS_D),
    ]
    return [
        RouteTestORM(
            host="app.acme.example",
            method=method,
            path_template=path,
            operation_key="",
            tool=tool,
            request_count=1,
            last_status=200,
            first_at=at,
            last_at=at,
        )
        for tool, method, path, at in marked
    ]


@pytest.fixture
def node_count_app(api_client, tmp_path):
    """Session with the nine-route ``/api`` subtree and seven probes."""
    with _mounted_session(
        api_client,
        tmp_path,
        entries=_node_entries(),
        annotations=_node_annotations(),
        version="7",
    ) as mounted:
        yield mounted


def _walk(client, node: str | None, label: str) -> dict:
    """Open the tree down to the child with *label* and return it."""
    body = client.get("/api/v1/cartographer/tree", params={"node": node} if node else {}).json()
    for child in body["children"]:
        if child["label"] == label:
            return child
    raise AssertionError(f"no child labeled {label!r}")


class TestNodeTestedCountIgnoresTheFilter:
    """A node's ``tested_count`` counts the SAME request WITHOUT the
    ``tested`` filter; the tree SHAPE still follows the filtered rows."""

    def test_node_counter_survives_the_filter_and_shrinks_nothing(self, node_count_app):
        client = node_count_app.client
        scope = _walk(client, None, "in_scope")
        host = _walk(client, scope["id"], "app.acme.example")
        api = _walk(client, host["id"], "/api")

        # Nine routes under /api, seven of them probed; ``tested=false``
        # keeps two rows and the node STILL reports every probed row of its
        # prefix.
        opened = client.get(
            "/api/v1/cartographer/tree", params={"node": api["id"], "tested": "false"}
        ).json()
        assert opened["node"]["endpoint_count"] == 2
        assert opened["node"]["tested_count"] == 7
        # Without the filter the same node tells the same story.
        plain = client.get(
            "/api/v1/cartographer/tree", params={"node": api["id"]}
        ).json()
        assert plain["node"]["endpoint_count"] == 9
        assert plain["node"]["tested_count"] == 7
        # And ``tested=true`` neither inflates nor hides the counter.
        probed = client.get(
            "/api/v1/cartographer/tree", params={"node": api["id"], "tested": "true"}
        ).json()
        assert probed["node"]["endpoint_count"] == 7
        assert probed["node"]["tested_count"] == 7

    def test_empty_but_existing_node_still_counts_tested_rows(
        self, api_client, tmp_path
    ):
        """A node that exists but ends up EMPTY in this placement still
        counts what was probed inside it: ``empty_node_level`` answers 200
        with empty lists and its own ``tested_count``."""
        discards = [
            DiscardORM(
                host="app.acme.example",
                path_prefix="/api/health",
                reason="test",
                detail="",
                status="active",
                created_by="agent",
                decided_by="user",
                created_at=SINCE,
                decided_at=TS_A,
            ),
            DiscardORM(
                host="app.acme.example",
                path_prefix="/api/orders",
                reason="test",
                detail="",
                status="active",
                created_by="agent",
                decided_by="user",
                created_at=SINCE,
                decided_at=TS_A,
            ),
        ]
        with _mounted_session(
            api_client,
            tmp_path,
            entries=_node_entries(),
            annotations=_node_annotations(),
            discards=discards,
            version="7",
        ) as mounted:
            client = mounted.client
            scope = _walk(client, None, "in_scope")
            host = _walk(client, scope["id"], "app.acme.example")
            api = _walk(client, host["id"], "/api")
            opened = client.get(
                "/api/v1/cartographer/tree",
                params={"node": api["id"], "tested": "false"},
            )
            assert opened.status_code == 200
            body = opened.json()
            # The only untested rows are the discarded ones: the placement
            # is empty (both lists and counters at zero) yet the node lives.
            assert body["children"] == []
            assert body["endpoints"] == []
            assert body["node"]["endpoint_count"] == 0
            # Seven probed rows minus POST /api/orders, which the discard
            # took out of the tested population too.
            assert body["node"]["tested_count"] == 6

    def test_every_ancestor_counts_its_whole_prefix(self, node_count_app):
        client = node_count_app.client
        scope = _walk(client, None, "in_scope")
        host = _walk(client, scope["id"], "app.acme.example")
        assert scope["tested_count"] == 7
        assert host["tested_count"] == 7
        opened = client.get(
            "/api/v1/cartographer/tree",
            params={"node": scope["id"], "tested": "false"},
        ).json()
        assert opened["node"]["tested_count"] == 7

    def test_vanished_branch_counts_in_its_mother_never_in_a_sibling(
        self, node_count_app
    ):
        client = node_count_app.client
        scope = _walk(client, None, "in_scope")
        host = _walk(client, scope["id"], "app.acme.example")
        api = _walk(client, host["id"], "/api")

        # The admin and long branches are WHOLLY probed: with
        # ``tested=false`` they disappear (their node answers 404) and their
        # probed rows count in the mother /api — not in the surviving sister
        # /api/orders, which keeps exactly its own single probed row.
        admin = _walk(client, api["id"], "/api/admin/panel")
        gone = client.get(
            "/api/v1/cartographer/tree", params={"node": admin["id"], "tested": "false"}
        )
        assert gone.status_code == 404
        orders = _walk(client, api["id"], "/api/orders")
        assert orders["tested_count"] == 1
        mother = client.get(
            "/api/v1/cartographer/tree", params={"node": api["id"], "tested": "false"}
        ).json()
        assert mother["node"]["endpoint_count"] == 2
        assert mother["node"]["tested_count"] == 7

    def test_compressed_prefix_node_counts_too(self, node_count_app):
        client = node_count_app.client
        scope = _walk(client, None, "in_scope")
        host = _walk(client, scope["id"], "app.acme.example")
        api = _walk(client, host["id"], "/api")
        # ``/api/long/nested`` materializes as ONE compressed-prefix node
        # (the ``long`` chain has no own rows): wholly probed, so it vanishes
        # under ``tested=false`` and its rows live on in the mother.
        nested = _walk(client, api["id"], "/api/long/nested")
        assert nested["path_prefix"] == "/api/long/nested"
        opened = client.get(
            "/api/v1/cartographer/tree", params={"node": nested["id"], "tested": "false"}
        )
        assert opened.status_code == 404
        mother = client.get(
            "/api/v1/cartographer/tree",
            params={"node": api["id"], "tested": "false"},
        ).json()
        assert mother["node"]["tested_count"] == 7

    def test_tree_envelope_counts_the_whole_request_even_with_a_node(
        self, node_count_app
    ):
        """Like ``kind_counts``, the trio describes the WHOLE request — a
        ``node`` read counts the entire session too."""
        client = node_count_app.client
        root = client.get("/api/v1/cartographer/tree").json()
        scope = _walk(client, None, "in_scope")
        host = _walk(client, scope["id"], "app.acme.example")
        api = _walk(client, host["id"], "/api")
        narrowed = client.get(
            "/api/v1/cartographer/tree",
            params={"node": api["id"], "tested": "false", "kind": "observed"},
        ).json()
        assert root["tested_count"] == 7
        assert narrowed["tested_count"] == 7
        assert narrowed["tested_since"] == SINCE
        assert narrowed["tested_truncated"] is False


# ---------------------------------------------------------------------------
# The OTHER counters under ``tested=true|false``
# ---------------------------------------------------------------------------

_CATEGORIES = (
    "in_scope",
    "related",
    "unknown",
    "third_party",
    "static",
    "noise",
    "out_of_scope",
    "unconfirmed",
)
_KINDS = ("shadow", "blocked", "observed")


def _zero(mapping: dict[str, int], names) -> dict[str, int]:
    return {name: mapping.get(name, 0) for name in names}


def _counter_entries() -> list[EndpointEntry]:
    """Six rows: four of them probed — three visible in-scope and one hidden
    ``third_party`` on a foreign host — plus one hidden unprobed row."""
    return [
        EndpointEntry(
            kind="observed",
            method="POST",
            host="app.acme.example",
            path_template="/api/v1/users",
            risk="high",
            observed_statuses=[200],
            hit_count=1,
            category="in_scope",
            host_source="literal",
            evidence="confirmed",
            in_js=False,
        ),
        EndpointEntry(
            kind="shadow",
            method="GET",
            host="app.acme.example",
            path_template="/users/{param}/settings",
            observed_statuses=[],
            category="in_scope",
            host_source="literal",
            evidence="none",
            in_js=True,
        ),
        EndpointEntry(
            kind="observed",
            method="GET",
            host="app.acme.example",
            path_template="/health",
            observed_statuses=[200],
            category="in_scope",
            host_source="literal",
            evidence="confirmed",
            in_js=False,
        ),
        EndpointEntry(
            kind="observed",
            method="GET",
            host="internal.acme.test",
            path_template="/internal/debug",
            observed_statuses=[200],
            category="in_scope",
            host_source="literal",
            evidence="confirmed",
            in_js=False,
        ),
        EndpointEntry(
            kind="observed",
            method="GET",
            host="cdn.vendor.test",
            path_template="/cdn/app.js",
            observed_statuses=[200],
            category="third_party",
            host_source="literal",
            evidence="confirmed",
            in_js=False,
        ),
        EndpointEntry(
            kind="observed",
            method="GET",
            host="app.acme.example",
            path_template="/static/logo.png",
            observed_statuses=[200],
            category="static",
            host_source="literal",
            evidence="confirmed",
            in_js=False,
        ),
    ]


def _counter_annotations() -> list[RouteTestORM]:
    """Probes marking rows 1, 2, 4 and 5 (four tested rows in total)."""
    marked = [
        ("scan", "POST", "app.acme.example", "/api/v1/users", TS_A),
        ("repeater", "GET", "app.acme.example", "/users/{id}/settings", TS_A),
        ("intruder", "GET", "internal.acme.test", "/internal/debug", TS_B),
        ("scan", "GET", "cdn.vendor.test", "/cdn/app.js", TS_C),
    ]
    return [
        RouteTestORM(
            host=host,
            method=method,
            path_template=path,
            operation_key="",
            tool=tool,
            request_count=1,
            last_status=200,
            first_at=at,
            last_at=at,
        )
        for tool, method, host, path, at in marked
    ]


@pytest.fixture
def counter_app(api_client, tmp_path):
    """Session for the counter contract (no discards)."""
    with _mounted_session(
        api_client,
        tmp_path,
        entries=_counter_entries(),
        annotations=_counter_annotations(),
        version="4",
    ) as mounted:
        yield mounted


class TestCountersUnderTheTestedFilter:
    def test_row_counters_respect_tested(self, counter_app):
        client = counter_app.client
        probed = client.get("/api/v1/cartographer/map", params={"tested": "true"}).json()
        # ``category_counts`` counts the base population ignoring category
        # visibility; ``kind_counts`` ALSO respects it (see below). Both DO
        # respect ``tested``.
        assert probed["category_counts"] == _zero(
            {"in_scope": 3, "third_party": 1}, _CATEGORIES
        ), probed["category_counts"]
        assert probed["kind_counts"] == _zero({"observed": 2, "shadow": 1}, _KINDS)
        unprobed = client.get("/api/v1/cartographer/map", params={"tested": "false"}).json()
        assert unprobed["category_counts"] == _zero(
            {"in_scope": 1, "static": 1}, _CATEGORIES
        ), unprobed["category_counts"]
        # ``kind_counts`` ALSO respects category visibility: the only visible
        # untested row is /health (observed).
        assert unprobed["kind_counts"] == _zero({"observed": 1}, _KINDS)

    def test_tested_count_respects_kind_category_and_visibility(self, counter_app):
        client = counter_app.client

        def count(**params) -> int:
            body = client.get("/api/v1/cartographer/map", params=params).json()
            return body["tested_count"]

        # Hidden categories leave the default population: three of the four
        # tested rows are visible; asking for the hidden ones adds the fourth.
        assert count() == 3
        assert count(include_hidden="true") == 4
        # An explicit category picks its rows whatever the visibility.
        assert count(category="third_party") == 1
        assert count(kind="shadow") == 1
        # The counter itself never changes WITH the tested filter ...
        assert count(kind="shadow", tested="true") == 1
        assert count(kind="shadow", tested="false") == 1
        assert count(category="third_party", tested="false") == 1
        # ... but the other filters do move it.
        assert count(kind="observed") == 2
        assert count(kind="observed", include_hidden="true") == 3

    def test_discarded_count_respects_tested(self, api_client, tmp_path):
        discard = DiscardORM(
            host="app.acme.example",
            path_prefix="/api/v1",
            reason="test",
            detail="",
            status="active",
            created_by="agent",
            decided_by="user",
            created_at=SINCE,
            decided_at=TS_A,
        )
        with _mounted_session(
            api_client,
            tmp_path,
            entries=_counter_entries(),
            annotations=_counter_annotations(),
            discards=[discard],
            version="4",
        ) as mounted:
            client = mounted.client
            # The discard hides the probed POST /api/v1/users: it stays
            # counted while ``tested=true`` keeps it in scope ...
            plain = client.get("/api/v1/cartographer/map").json()
            assert plain["discarded_count"] == 1
            probed = client.get(
                "/api/v1/cartographer/map", params={"tested": "true"}
            ).json()
            assert probed["discarded_count"] == 1
            # ... and leaves the population empty under ``tested=false``.
            unprobed = client.get(
                "/api/v1/cartographer/map", params={"tested": "false"}
            ).json()
            assert unprobed["discarded_count"] == 0
            # The only visible UNtested row left is /health: /internal/debug
            # is probed, /cdn/app.js is hidden ``third_party`` and
            # /static/logo.png is hidden; the discard took the probed POST.
            assert {row["path_template"] for row in unprobed["endpoints"]} == {
                "/health"
            }


# ---------------------------------------------------------------------------
# Hidden and discarded MENTIONS still compete for their probe signal
# ---------------------------------------------------------------------------


def _compete_entries(literal_category: str) -> list[EndpointEntry]:
    """Two JS-only mentions of one shape on the same host: the literal
    ``/users/me/settings`` (its category decides whether it is hidden or
    visible; the discard case discards it separately) and the ``{param}``
    mention, always visible."""
    return [
        EndpointEntry(
            kind="shadow",
            method="GET",
            host="app.acme.example",
            path_template="/users/me/settings",
            observed_statuses=[],
            category=literal_category,
            host_source="literal",
            evidence="none",
            in_js=True,
        ),
        EndpointEntry(
            kind="shadow",
            method="GET",
            host="app.acme.example",
            path_template="/users/{param}/settings",
            observed_statuses=[],
            category="in_scope",
            host_source="literal",
            evidence="none",
            in_js=True,
        ),
    ]


def _compete_probe() -> RouteTestORM:
    """The ONE answered probe of the scenario: the literal
    ``GET /users/me/settings`` (nothing probed the ``{param}`` shape)."""
    return RouteTestORM(
        host="app.acme.example",
        method="GET",
        path_template="/users/me/settings",
        operation_key="",
        tool="scan",
        request_count=1,
        last_status=200,
        first_at=SINCE,
        last_at=TS_A,
    )


#: The signal the literal mention must carry when it is revealed.
COMPETE_SIGNAL = {
    "tools": ["scan"],
    "count": 1,
    "last_status": 200,
    "last_at": TS_A,
}


class TestHiddenAndDiscardedMentionsStillCompete:
    """The REAL hide/discard guarantee over the HTTP surface: probing the
    literal ``/users/me/settings`` marks THAT mention, and the visible
    ``{param}`` mention stays ``null`` even while the literal is hidden or
    discarded — hiding/discarding moves WHERE a row shows up, never WHAT it
    counts tested (ALL view rows compete as patterns)."""

    @staticmethod
    def _marks_of(body) -> dict[tuple[str, str], object]:
        return {
            (row["method"], row["path_template"]): row.get("tested")
            for row in body["endpoints"]
        }

    def test_a_hidden_literal_keeps_its_signal_out_of_the_param_row(
        self, api_client, tmp_path
    ):
        with _mounted_session(
            api_client,
            tmp_path,
            entries=_compete_entries("third_party"),
            annotations=[_compete_probe()],
            version="1",
        ) as mounted:
            client = mounted.client
            plain = client.get("/api/v1/cartographer/map")
            assert plain.status_code == 200
            # Default view: the hidden ``third_party`` literal is out, and
            # the visible ``{param}`` row did NOT receive its signal.
            assert self._marks_of(plain.json()) == {
                ("GET", "/users/{param}/settings"): None
            }
            revealed = client.get(
                "/api/v1/cartographer/map", params={"include_hidden": "true"}
            )
            assert revealed.status_code == 200
            assert self._marks_of(revealed.json()) == {
                ("GET", "/users/me/settings"): COMPETE_SIGNAL,
                ("GET", "/users/{param}/settings"): None,
            }

    def test_a_discarded_literal_keeps_its_signal_out_of_the_param_row(
        self, api_client, tmp_path
    ):
        discard = DiscardORM(
            host="app.acme.example",
            path_prefix="/users/me",
            reason="test",
            detail="",
            status="active",
            created_by="agent",
            decided_by="user",
            created_at=SINCE,
            decided_at=TS_A,
        )
        with _mounted_session(
            api_client,
            tmp_path,
            entries=_compete_entries("in_scope"),
            annotations=[_compete_probe()],
            discards=[discard],
            version="1",
        ) as mounted:
            client = mounted.client
            plain = client.get("/api/v1/cartographer/map").json()
            # The discard took the literal; the visible ``{param}`` row
            # stays null — the probe belongs to the literal alone.
            assert self._marks_of(plain) == {
                ("GET", "/users/{param}/settings"): None
            }
            assert plain["discarded_count"] == 1
            revealed = client.get(
                "/api/v1/cartographer/map", params={"include_discarded": "true"}
            ).json()
            marks = {
                row["path_template"]: row
                for row in revealed["endpoints"]
            }
            literal = marks["/users/me/settings"]
            assert literal["discarded"] is True
            assert literal["tested"] == COMPETE_SIGNAL
            assert marks["/users/{param}/settings"]["tested"] is None
