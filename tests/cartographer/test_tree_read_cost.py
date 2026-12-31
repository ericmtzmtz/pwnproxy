"""Cost guards and invalidation contract of the cartographer tree read.

Two things this file pins, neither of them by the clock:

1. **The response is exactly the one the tree contract publishes.** A scenario
   with three hosts, two runs, an active discard, a proposed discard, a ghost
   field, a lazy chunk, a verified cross-host id key and a route test is read
   at every level (root, category, host, path, leaf) and compared in full
   against the expected envelopes, field by field, order included.

2. **The read does not grow with the number of hosts.** Opening a category
   with forty hosts used to cost one ``cartographer_node_labels`` query per
   host and one LLM-client construction (:func:`_current_node_label_model_id`
   built a ``UnifiedLLMClient``, which loaded every CA bundle: over a second
   of blocked event loop per read). The number of SQL statements of a category
   read is now asserted constant as hosts double, the label query happens
   once, no SQL statement reads the ``slice_snippet`` body column on a compact
   read, and building an LLM client is forbidden on the tree path.

And every cause that changes the tree must show on the very next read: a new
run, a new discard decision, a revoked discard, a route test, a session switch
and a change of request filters. There is no cache of its own to go stale:
the shared view cache already keys on the run generation and the tested
version, and these tests say so by reading the real stores.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from pwnproxy.services.cartographer.discard_store import DiscardStore
from pwnproxy.services.cartographer.route_tests import (
    META_TESTED_SINCE,
    META_TESTED_TRUNCATED,
    META_TESTED_VERSION,
    RouteTestMetaORM,
    RouteTestORM,
    RouteTestRecorder,
    create_route_test_tables,
)
from pwnproxy.services.cartographer.schemas import (
    CartographerRunSummary,
    ChunkManifestEntry,
    EndpointEntry,
    GhostFieldEntry,
)
from pwnproxy.services.cartographer.storage import (
    CartographerStorage,
    DiscardORM,
    _current_node_label_model_id,
)

AT = "2026-12-29T10:00:00+00:00"
EMPTY_CONNECTIONS: dict[str, Any] = {
    "source_assets": [],
    "entities": [],
    "shared_id_keys": [],
    "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
}


def _engine(db_path: Path):
    return create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")


def _ep(**overrides: Any) -> EndpointEntry:
    data: dict[str, Any] = {
        "kind": "shadow",
        "method": "GET",
        "host": "",
        "path_template": "",
        "operation_key": "",
        "source_asset": "",
        "risk": "medium",
        "body_keys": [],
        "query_keys": [],
        "required_gates": [],
        "sink_tags": [],
        "observed_statuses": [],
        "hit_count": 0,
        "category": "in_scope",
        "host_source": "literal",
    }
    data.update(overrides)
    return EndpointEntry(**data)


def _node(
    node_id: str,
    level: str,
    label: str,
    *,
    category: str,
    host: str,
    path_prefix: str,
    endpoint_count: int,
    tested_count: int,
    kind_counts: dict[str, int],
    risk_counts: dict[str, int],
    expandable: bool,
) -> dict[str, Any]:
    return {
        "id": node_id,
        "level": level,
        "label": label,
        "llm_label": None,
        "category": category,
        "host": host,
        "path_prefix": path_prefix,
        "endpoint_count": endpoint_count,
        "tested_count": tested_count,
        "not_found_only_count": 0,
        "kind_counts": kind_counts,
        "risk_counts": risk_counts,
        "expandable": expandable,
        "discard": None,
    }


def _endpoint(
    *,
    kind: str,
    risk: str,
    evidence: str,
    in_js: bool,
    method: str,
    host: str,
    path_template: str,
    source_asset: str,
    observed_statuses: list[int] | None = None,
    hit_count: int = 0,
    candidate_hosts: list[str] | None = None,
    discard: dict[str, Any] | None = None,
    node: str | None = None,
    tested: dict[str, Any] | None = None,
    category: str = "in_scope",
    operation_key: str = "",
) -> dict[str, Any]:
    return {
        "kind": kind,
        "risk": risk,
        "category": category,
        "evidence": evidence,
        "in_js": in_js,
        "access_varies": False,
        "method": method,
        "host": host,
        "path_template": path_template,
        "operation_key": operation_key,
        "observed_statuses": observed_statuses or [],
        "hit_count": hit_count,
        "can_target": True,
        "source_asset": source_asset,
        "candidate_hosts": candidate_hosts or [host],
        "discarded": False,
        "discard": discard,
        "node": node,
        "tested": tested,
    }


TESTED_SIGNAL: dict[str, Any] = {
    "tools": ["scan"],
    "count": 2,
    "last_status": 200,
    "last_at": AT,
}

IN_SCOPE_KIND_COUNTS: dict[str, int] = {"shadow": 6, "blocked": 0, "observed": 1}
IN_SCOPE_RISK_COUNTS: dict[str, int] = {"high": 2, "medium": 2, "low": 2}

IN_SCOPE_NODE: dict[str, Any] = _node(
    "in_scope",
    "category",
    "in_scope",
    category="in_scope",
    host="",
    path_prefix="",
    endpoint_count=6,
    tested_count=2,
    kind_counts={"shadow": 5, "blocked": 0, "observed": 1},
    risk_counts=IN_SCOPE_RISK_COUNTS,
    expandable=True,
)
RELATED_NODE: dict[str, Any] = _node(
    "related",
    "category",
    "related",
    category="related",
    host="",
    path_prefix="",
    endpoint_count=1,
    tested_count=0,
    kind_counts={"shadow": 1, "blocked": 0, "observed": 0},
    risk_counts={"high": 0, "medium": 0, "low": 1},
    expandable=True,
)
ALPHA_NODE: dict[str, Any] = _node(
    "in_scope|alpha.test",
    "host",
    "alpha.test",
    category="in_scope",
    host="alpha.test",
    path_prefix="",
    endpoint_count=5,
    tested_count=2,
    kind_counts={"shadow": 4, "blocked": 0, "observed": 1},
    risk_counts={"high": 2, "medium": 1, "low": 2},
    expandable=True,
)
BETA_NODE: dict[str, Any] = _node(
    "in_scope|beta.test",
    "host",
    "beta.test",
    category="in_scope",
    host="beta.test",
    path_prefix="",
    endpoint_count=1,
    tested_count=0,
    kind_counts={"shadow": 1, "blocked": 0, "observed": 0},
    risk_counts={"high": 0, "medium": 1, "low": 0},
    expandable=False,
)
API_NODE: dict[str, Any] = _node(
    "in_scope|alpha.test|/api",
    "path",
    "/api",
    category="in_scope",
    host="alpha.test",
    path_prefix="/api",
    endpoint_count=4,
    tested_count=2,
    kind_counts={"shadow": 3, "blocked": 0, "observed": 1},
    risk_counts={"high": 2, "medium": 1, "low": 1},
    expandable=True,
)
ORDERS_NODE: dict[str, Any] = _node(
    "in_scope|alpha.test|/api/orders",
    "path",
    "/api/orders",
    category="in_scope",
    host="alpha.test",
    path_prefix="/api/orders",
    endpoint_count=3,
    tested_count=2,
    kind_counts={"shadow": 2, "blocked": 0, "observed": 1},
    risk_counts={"high": 2, "medium": 1, "low": 0},
    expandable=False,
)

CONNECTIONS: dict[str, Any] = {
    "source_assets": [
        {"asset": "https://alpha.test/app.js", "loaded_from": None, "endpoint_count": 2},
        {"asset": "https://alpha.test/old.js", "loaded_from": None, "endpoint_count": 1},
    ],
    "entities": [
        {
            "entity_family": "order",
            "field_key": "amount",
            "direction": "unsent_entity_field",
            "write": {
                "method": "POST",
                "host": "alpha.test",
                "path_template": "/api/orders/{id}",
                "trail": [
                    "in_scope",
                    "in_scope|alpha.test",
                    "in_scope|alpha.test|/api",
                    "in_scope|alpha.test|/api/orders",
                    "in_scope|alpha.test|/api/orders/%7Bid%7D",
                ],
            },
            "read": {
                "host": "beta.test",
                "path_template": "/api/orders",
                "trail": [
                    "in_scope",
                    "in_scope|beta.test",
                    "in_scope|beta.test|/api/orders",
                ],
            },
        }
    ],
    "shared_id_keys": [
        {
            "key": "item_id",
            "inside_count": 1,
            "outside": [
                {
                    "host": "beta.test",
                    "path_template": "/api/orders",
                    "trail": [
                        "in_scope",
                        "in_scope|beta.test",
                        "in_scope|beta.test|/api/orders",
                    ],
                }
            ],
        }
    ],
    "totals": {"source_assets": 2, "entities": 1, "shared_id_keys": 1},
}

ENVELOPE_FIXED: dict[str, Any] = {
    "has_run": True,
    "run_id": "run-2",
    "category_counts": {
        "in_scope": 7,
        "related": 1,
        "unknown": 0,
        "third_party": 0,
        "static": 0,
        "noise": 0,
        "out_of_scope": 0,
        "unconfirmed": 0,
    },
    "kind_counts": IN_SCOPE_KIND_COUNTS,
    "discarded_count": 1,
    "discarded_new_count": 0,
    "tested_count": 2,
    "tested_since": AT,
    "tested_truncated": False,
}


def _envelope(
    *,
    node: dict[str, Any] | None,
    children: list[dict[str, Any]],
    endpoints: list[dict[str, Any]],
    total_endpoints: int,
    connections: dict[str, Any],
    trail: list[str],
    discarded_count: int = 1,
) -> dict[str, Any]:
    data = dict(ENVELOPE_FIXED)
    data["discarded_count"] = discarded_count
    data.update(
        {
            "node": node,
            "children": children,
            "total_children": len(children),
            "endpoints": endpoints,
            "total_endpoints": total_endpoints,
            "connections": connections,
            "trail": trail,
        }
    )
    return data


async def _seed_scenario(engine) -> None:
    storage = CartographerStorage(engine)
    await storage.create_table()
    await storage.save_run(
        CartographerRunSummary(
            run_id="run-1",
            session_id="demo",
            status="completed",
            rules_version="2.0",
            started_at="2026-12-24T10:00:00+00:00",
            finished_at="2026-12-24T10:05:00+00:00",
        ),
        endpoints=[
            _ep(
                host="alpha.test",
                path_template="/api/orders",
                risk="high",
                body_keys=["item_id"],
                query_keys=["page"],
                source_asset="https://alpha.test/app.js",
            ),
            _ep(
                host="alpha.test",
                path_template="/api/orders/{id}",
                method="POST",
                risk="medium",
                body_keys=["reason"],
                source_asset="https://alpha.test/app.js",
            ),
            _ep(
                host="alpha.test",
                path_template="/api/legacy/old",
                risk="low",
                source_asset="https://alpha.test/old.js",
            ),
            _ep(
                host="beta.test",
                path_template="/api/orders",
                risk="medium",
                query_keys=["item_id"],
                source_asset="https://beta.test/app.js",
            ),
            _ep(
                host="beta.test",
                path_template="/api/legacy/old",
                risk="low",
                source_asset="https://beta.test/app.js",
            ),
            _ep(
                host="gamma.test",
                path_template="/widget",
                category="related",
                risk="low",
                source_asset="https://gamma.test/w.js",
            ),
        ],
        ghost_fields=[
            GhostFieldEntry(
                direction="unsent_entity_field",
                entity_family="order",
                write_method="POST",
                write_host="alpha.test",
                write_path_template="/api/orders/{id}",
                read_host="beta.test",
                read_path_template="/api/orders",
                field_key="amount",
                classification="high",
            )
        ],
        chunks=[
            ChunkManifestEntry(
                chunk_url="https://alpha.test/lazy.js",
                from_asset="https://alpha.test/app.js",
            )
        ],
    )
    await storage.save_run(
        CartographerRunSummary(
            run_id="run-2",
            session_id="demo",
            status="completed",
            rules_version="2.0",
            started_at="2026-12-25T10:00:00+00:00",
            finished_at="2026-12-25T10:05:00+00:00",
        ),
        endpoints=[
            _ep(
                host="alpha.test",
                path_template="/api/orders",
                kind="observed",
                method="POST",
                risk="high",
                body_keys=["item_id"],
                observed_statuses=[200],
                hit_count=3,
            ),
            _ep(host="alpha.test", path_template="/status", risk="low"),
        ],
    )
    await create_route_test_tables(engine)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        session.add_all(
            [
                RouteTestORM(
                    host="alpha.test",
                    method="POST",
                    path_template="/api/orders",
                    operation_key="",
                    tool="scan",
                    request_count=2,
                    last_status=200,
                    first_at=AT,
                    last_at=AT,
                ),
                DiscardORM(
                    host="alpha.test",
                    path_prefix="/api/legacy",
                    status="proposed",
                    reason="test",
                    detail="",
                    decided_by=None,
                    decided_at=None,
                    decided_run_id=None,
                    rows_at_decision=None,
                    created_at="2026-12-27T09:00:00+00:00",
                ),
                DiscardORM(
                    host="beta.test",
                    path_prefix="/api/legacy",
                    status="active",
                    reason="test",
                    detail="",
                    decided_by="user",
                    decided_at=AT,
                    decided_run_id="run-2",
                    rows_at_decision=1,
                    created_at="2026-12-27T09:00:00+00:00",
                ),
            ]
        )
        for meta in (
            RouteTestMetaORM(key=META_TESTED_SINCE, value=AT),
            RouteTestMetaORM(key=META_TESTED_TRUNCATED, value="0"),
            RouteTestMetaORM(key=META_TESTED_VERSION, value="3"),
        ):
            await session.merge(meta)
        await session.commit()


class TestTreeResponseIsUnchanged:
    """The whole response, compared to the contract, at every level."""

    @pytest.mark.asyncio
    async def test_root_category_host_path_and_leaf_match_the_contract(
        self, tmp_path: Path
    ) -> None:
        engine = _engine(tmp_path / "cartographer.db")
        await _seed_scenario(engine)
        storage = CartographerStorage(engine)

        root = await storage.get_tree(limit=50)
        assert root == _envelope(
            node=None,
            children=[IN_SCOPE_NODE, RELATED_NODE],
            endpoints=[],
            total_endpoints=0,
            connections=EMPTY_CONNECTIONS,
            trail=[],
        )

        category = await storage.get_tree(node="in_scope", limit=50)
        assert category == _envelope(
            node=IN_SCOPE_NODE,
            children=[ALPHA_NODE, BETA_NODE],
            endpoints=[],
            total_endpoints=0,
            connections=EMPTY_CONNECTIONS,
            trail=["in_scope"],
        )

        host = await storage.get_tree(node="in_scope|alpha.test", limit=50)
        assert host == _envelope(
            node=ALPHA_NODE,
            children=[API_NODE],
            endpoints=[
                _endpoint(
                    kind="shadow",
                    risk="low",
                    evidence="none",
                    in_js=True,
                    method="GET",
                    host="alpha.test",
                    path_template="/status",
                    source_asset="",
                    node="in_scope|alpha.test|/status",
                )
            ],
            total_endpoints=1,
            connections=CONNECTIONS,
            trail=["in_scope", "in_scope|alpha.test"],
            discarded_count=0,
        )

        path = await storage.get_tree(node="in_scope|alpha.test|/api", limit=50)
        assert path == _envelope(
            node=API_NODE,
            children=[ORDERS_NODE],
            endpoints=[
                _endpoint(
                    kind="shadow",
                    risk="low",
                    evidence="none",
                    in_js=True,
                    method="GET",
                    host="alpha.test",
                    path_template="/api/legacy/old",
                    source_asset="https://alpha.test/old.js",
                    discard={
                        "id": 1,
                        "status": "proposed",
                        "reason": "test",
                        "node": "in_scope|alpha.test|/api/legacy",
                    },
                    node="in_scope|alpha.test|/api/legacy/old",
                )
            ],
            total_endpoints=1,
            connections=CONNECTIONS,
            trail=["in_scope", "in_scope|alpha.test", "in_scope|alpha.test|/api"],
            discarded_count=0,
        )

        leaf = await storage.get_tree(node="in_scope|alpha.test|/api/orders", limit=50)
        assert leaf == _envelope(
            node=ORDERS_NODE,
            children=[],
            endpoints=[
                _endpoint(
                    kind="observed",
                    risk="high",
                    evidence="confirmed",
                    in_js=False,
                    method="POST",
                    host="alpha.test",
                    path_template="/api/orders",
                    source_asset="",
                    observed_statuses=[200],
                    hit_count=3,
                    tested=TESTED_SIGNAL,
                ),
                _endpoint(
                    kind="shadow",
                    risk="high",
                    evidence="none",
                    in_js=True,
                    method="GET",
                    host="alpha.test",
                    path_template="/api/orders",
                    source_asset="https://alpha.test/app.js",
                    tested=TESTED_SIGNAL,
                ),
                _endpoint(
                    kind="shadow",
                    risk="medium",
                    evidence="none",
                    in_js=True,
                    method="POST",
                    host="alpha.test",
                    path_template="/api/orders/{id}",
                    source_asset="https://alpha.test/app.js",
                    node="in_scope|alpha.test|/api/orders/%7Bid%7D",
                ),
            ],
            total_endpoints=3,
            # Connections are scoped to the node's subtree: /api/orders only
            # carries the asset that exposes its rows, but the ghost field
            # still joins both sides and the id key crosses to beta.
            connections={
                **CONNECTIONS,
                "source_assets": [
                    {
                        "asset": "https://alpha.test/app.js",
                        "loaded_from": None,
                        "endpoint_count": 2,
                    }
                ],
                "totals": {"source_assets": 1, "entities": 1, "shared_id_keys": 1},
            },
            trail=[
                "in_scope",
                "in_scope|alpha.test",
                "in_scope|alpha.test|/api",
                "in_scope|alpha.test|/api/orders",
            ],
            discarded_count=0,
        )

        beta = await storage.get_tree(node="in_scope|beta.test", limit=50)
        assert beta == _envelope(
            node=BETA_NODE,
            children=[],
            endpoints=[
                _endpoint(
                    kind="shadow",
                    risk="medium",
                    evidence="none",
                    in_js=True,
                    method="GET",
                    host="beta.test",
                    path_template="/api/orders",
                    source_asset="https://beta.test/app.js",
                    node="in_scope|beta.test|/api/orders",
                )
            ],
            total_endpoints=1,
            # The ghost field's read side and the cross-host id key both sit in
            # beta's subtree; the key's "outside" points back at alpha.
            connections={
                **CONNECTIONS,
                "source_assets": [
                    {
                        "asset": "https://beta.test/app.js",
                        "loaded_from": None,
                        "endpoint_count": 1,
                    }
                ],
                "shared_id_keys": [
                    {
                        "key": "item_id",
                        "inside_count": 1,
                        "outside": [
                            {
                                "host": "alpha.test",
                                "path_template": "/api/orders",
                                "trail": [
                                    "in_scope",
                                    "in_scope|alpha.test",
                                    "in_scope|alpha.test|/api",
                                    "in_scope|alpha.test|/api/orders",
                                ],
                            }
                        ],
                    }
                ],
                "totals": {"source_assets": 1, "entities": 1, "shared_id_keys": 1},
            },
            trail=["in_scope", "in_scope|beta.test"],
            discarded_count=1,
        )
        await engine.dispose()


class TestTreeSeesEveryChangeOnTheNextRead:
    """No stale answer: each cause is visible on the very next read."""

    @pytest.mark.asyncio
    async def test_a_run_saved_from_another_connection_shows_up(self, tmp_path: Path) -> None:
        db_path = tmp_path / "cartographer.db"
        engine = _engine(db_path)
        await _seed_scenario(engine)
        storage = CartographerStorage(engine)

        before = await storage.get_tree(node="in_scope", limit=50)
        assert before["category_counts"]["in_scope"] == 7
        assert [child["id"] for child in before["children"]] == [
            "in_scope|alpha.test",
            "in_scope|beta.test",
        ]

        # Another connection over the same file (the worker writing the run).
        other_engine = _engine(db_path)
        other = CartographerStorage(other_engine)
        await other.save_run(
            CartographerRunSummary(
                run_id="run-3",
                session_id="demo",
                status="completed",
                rules_version="2.0",
                started_at="2026-12-26T10:00:00+00:00",
                finished_at="2026-12-26T10:05:00+00:00",
            ),
            endpoints=[_ep(host="delta.test", path_template="/fresh", risk="high")],
        )
        await other_engine.dispose()

        after = await storage.get_tree(node="in_scope", limit=50)
        assert after["run_id"] == "run-3"
        assert after["category_counts"]["in_scope"] == 8
        # Highest-risk branch first: alpha (high) and delta (high, newer) sit
        # ahead of beta, whose only visible row is medium.
        assert [child["id"] for child in after["children"]] == [
            "in_scope|alpha.test",
            "in_scope|delta.test",
            "in_scope|beta.test",
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_discard_decision_hides_and_a_revocation_shows_again(
        self, tmp_path: Path
    ) -> None:
        engine = _engine(tmp_path / "cartographer.db")
        await _seed_scenario(engine)
        storage = CartographerStorage(engine)
        store = DiscardStore(storage, session_id="demo")

        before = await storage.get_tree(node="in_scope", limit=50)
        assert before["kind_counts"]["shadow"] == 6
        assert before["discarded_count"] == 1

        # A proposed discard (agent scope) stays visible but is annotated, and
        # its prefix covers every row of its subtree.
        await store.create(
            host="alpha.test",
            path_prefix="/api/orders",
            reason="reported",
            detail="",
            scope="agent",
        )
        proposed = await storage.get_tree(node="in_scope|alpha.test|/api/orders", limit=50)
        assert proposed["node"]["endpoint_count"] == 3
        assert [ep["discard"]["status"] if ep["discard"] else None for ep in proposed["endpoints"]] == [
            "proposed",
            "proposed",
            "proposed",
        ]
        assert {ep["discard"]["node"] for ep in proposed["endpoints"]} == {
            "in_scope|alpha.test|/api/orders"
        }

        # A full-scope discard is active at once: its branch leaves the tree.
        await store.create(
            host="beta.test",
            path_prefix="/api/orders",
            reason="not a route",
            detail="",
            scope="full",
        )
        hidden = await storage.get_tree(node="in_scope", limit=50)
        # beta's only remaining visible row (GET /api/orders) is now hidden by
        # the active discard: 6 -> 5 shadow rows and beta leaves the category.
        assert hidden["kind_counts"]["shadow"] == 5
        assert [child["id"] for child in hidden["children"]] == ["in_scope|alpha.test"]
        assert hidden["discarded_count"] == 2

        # Revoking it brings the branch back on the next read.
        live = await store.list(status="active", limit=50, offset=0, scope="full")
        target = next(item for item in live["items"] if item["host"] == "beta.test")
        await store.revoke(discard_id=target["id"], scope="full")
        restored = await storage.get_tree(node="in_scope", limit=50)
        assert restored["kind_counts"]["shadow"] == 6
        assert [child["id"] for child in restored["children"]] == [
            "in_scope|alpha.test",
            "in_scope|beta.test",
        ]
        assert restored["discarded_count"] == 1
        beta_after = await storage.get_tree(node="in_scope|beta.test", limit=50)
        assert beta_after["node"]["endpoint_count"] == 1
        assert [ep["path_template"] for ep in beta_after["endpoints"]] == ["/api/orders"]
        assert [ep["discard"] for ep in beta_after["endpoints"]] == [None]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_route_test_is_visible_on_the_next_read(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path / "cartographer.db")
        await _seed_scenario(engine)
        storage = CartographerStorage(engine)

        # A second host with an untested shadow route on an unannotated path.
        recorder = RouteTestRecorder(lambda: engine)
        before = await storage.get_tree(node="in_scope|beta.test", limit=50)
        assert before["node"]["tested_count"] == 0
        assert [ep["tested"] for ep in before["endpoints"]] == [None]

        recorder.record("intruder", "GET", "https://beta.test/api/orders", 403)
        await recorder.flush()

        after = await storage.get_tree(node="in_scope|beta.test", limit=50)
        assert after["node"]["tested_count"] == 1
        assert after["tested_count"] == 3
        [signal] = [ep["tested"] for ep in after["endpoints"]]
        assert signal is not None
        # The timestamp comes from the wall clock when the probe is recorded;
        # the rest of the signal is the contract and is compared literally.
        assert isinstance(signal["last_at"], str) and signal["last_at"]
        assert {**signal, "last_at": AT} == {
            "tools": ["intruder"],
            "count": 1,
            "last_status": 403,
            "last_at": AT,
        }
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_another_session_never_shows_the_first_tree(self, tmp_path: Path) -> None:
        first = _engine(tmp_path / "one.db")
        second = _engine(tmp_path / "two.db")
        await _seed_scenario(first)
        second_storage = CartographerStorage(second)
        await second_storage.create_table()

        first_tree = await CartographerStorage(first).get_tree(node="in_scope", limit=50)
        assert first_tree["category_counts"]["in_scope"] == 7

        second_tree = await second_storage.get_tree(node="in_scope", limit=50)
        assert second_tree == {
            "has_run": False,
            "run_id": None,
            "category_counts": {
                "in_scope": 0,
                "related": 0,
                "unknown": 0,
                "third_party": 0,
                "static": 0,
                "noise": 0,
                "out_of_scope": 0,
                "unconfirmed": 0,
            },
            "kind_counts": {"shadow": 0, "blocked": 0, "observed": 0},
            "node": None,
            "children": [],
            "total_children": 0,
            "endpoints": [],
            "total_endpoints": 0,
            "connections": EMPTY_CONNECTIONS,
            "trail": [],
            "discarded_count": 0,
            "discarded_new_count": 0,
            # No route-test tables exist on a brand-new session: the tested
            # overlay answers None (unknown), not a fabricated zero.
            "tested_count": None,
            "tested_since": None,
            "tested_truncated": None,
        }
        await first.dispose()
        await second.dispose()

    @pytest.mark.asyncio
    async def test_a_filter_change_is_never_answered_from_the_previous_read(
        self, tmp_path: Path
    ) -> None:
        engine = _engine(tmp_path / "cartographer.db")
        await _seed_scenario(engine)
        storage = CartographerStorage(engine)

        everything = await storage.get_tree(node="in_scope|alpha.test", limit=50)
        assert everything["node"]["endpoint_count"] == 5

        high_only = await storage.get_tree(node="in_scope|alpha.test", risk="high", limit=50)
        # risk is applied BEFORE the category counters: only alpha's two high
        # rows survive (GET /api/orders shadow + POST /api/orders observed).
        assert high_only["category_counts"]["in_scope"] == 2
        assert high_only["category_counts"]["related"] == 0
        assert high_only["kind_counts"] == {"shadow": 1, "blocked": 0, "observed": 1}
        assert high_only["node"]["endpoint_count"] == 2
        assert high_only["node"]["risk_counts"] == {"high": 2, "medium": 0, "low": 0}
        assert [ep["method"] for ep in high_only["endpoints"]] == []
        assert [ep["path_template"] for ep in high_only["endpoints"]] == []

        with_discarded = await storage.get_tree(
            node="in_scope|beta.test", include_discarded=True, limit=50
        )
        assert with_discarded["node"]["endpoint_count"] == 2
        assert with_discarded["discarded_count"] == 1
        assert [child["endpoint_count"] for child in with_discarded["children"]] == [2]
        api = await storage.get_tree(
            node="in_scope|beta.test|/api", include_discarded=True, limit=50
        )
        assert api["discarded_count"] == 1
        assert [(ep["path_template"], ep["discarded"]) for ep in api["endpoints"]] == [
            ("/api/orders", False),
            ("/api/legacy/old", True),
        ]
        assert api["endpoints"][1]["discard"] == {
            "id": 2,
            "status": "active",
            "reason": "test",
            "node": "in_scope|beta.test|/api/legacy",
        }

        full_again = await storage.get_tree(node="in_scope|alpha.test", limit=50)
        assert full_again["node"]["endpoint_count"] == 5
        await engine.dispose()


class TestTreeReadCostDoesNotGrowWithHosts:
    """Clock-free guards: statement count, label queries, body columns, LLM client."""

    @staticmethod
    async def _seed_hosts(storage: CartographerStorage, hosts: list[str]) -> None:
        await storage.save_run(
            CartographerRunSummary(
                run_id="run-1",
                session_id="demo",
                status="completed",
                rules_version="2.0",
                started_at="2026-12-24T10:00:00+00:00",
                finished_at="2026-12-24T10:05:00+00:00",
            ),
            endpoints=[
                _ep(
                    host=host,
                    path_template=f"/api/v1/item{index:02d}",
                    source_asset=f"https://{host}/app.js",
                )
                for index, host in enumerate(hosts)
            ],
        )

    @pytest.mark.asyncio
    async def test_category_read_issues_one_label_query_however_many_hosts(
        self, tmp_path: Path
    ) -> None:
        counts: dict[int, tuple[int, int]] = {}
        for size in (20, 40):
            db_path = tmp_path / f"cartographer-{size}.db"
            engine = _engine(db_path)
            storage = CartographerStorage(engine)
            await storage.create_table()
            hosts = [f"h{index:02d}.app.test" for index in range(size)]
            await self._seed_hosts(storage, hosts)
            await storage.get_tree(node="in_scope", limit=50)  # prime the view cache

            seen: list[str] = []

            def _record(
                conn, cursor, statement, parameters, context, executemany,
                _sink: list[str] = seen,
            ) -> None:
                _sink.append(" ".join(statement.split()))

            event.listen(engine.sync_engine, "before_cursor_execute", _record)
            try:
                tree = await storage.get_tree(node="in_scope", limit=50)
            finally:
                event.remove(engine.sync_engine, "before_cursor_execute", _record)
            assert tree["total_children"] == size
            label_queries = [
                statement
                for statement in seen
                if "cartographer_node_labels" in statement
                and statement.lstrip().upper().startswith("SELECT")
            ]
            counts[size] = (len(seen), len(label_queries))
            await engine.dispose()

        assert counts[20] == counts[40]
        assert counts[40][1] == 1
        assert counts[40][0] <= 8

    @pytest.mark.asyncio
    async def test_compact_tree_never_selects_the_body_column(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path / "cartographer.db")
        await _seed_scenario(engine)
        storage = CartographerStorage(engine)
        await storage.get_tree(node="in_scope", limit=50)

        seen: list[str] = []

        def _record(conn, cursor, statement, parameters, context, executemany) -> None:
            seen.append(" ".join(statement.split()))

        event.listen(engine.sync_engine, "before_cursor_execute", _record)
        try:
            await storage.get_tree(node="in_scope", limit=50)
            await storage.get_tree(node="in_scope|alpha.test|/api/orders", limit=50)
        finally:
            event.remove(engine.sync_engine, "before_cursor_execute", _record)

        assert seen
        assert [s for s in seen if "slice_snippet" in s] == []
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_tree_read_never_builds_an_llm_client(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import httpx

        import pwnproxy.ai.llm.providers as providers_module
        from pwnproxy.ai.llm import client as llm_client

        calls: list[str] = []

        def _forbidden_client(*args: Any, **kwargs: Any) -> Any:
            calls.append("create_client_from_config")
            raise AssertionError("the tree read must not build an LLM client")

        class _ForbiddenUnified:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                calls.append("UnifiedLLMClient")
                raise AssertionError("the tree read must not build an LLM client")

        class _ForbiddenAsyncClient:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                calls.append("httpx.AsyncClient")
                raise AssertionError("the tree read must not open an HTTP client")

        monkeypatch.setattr(
            providers_module, "create_client_from_config", _forbidden_client
        )
        monkeypatch.setattr(llm_client, "UnifiedLLMClient", _ForbiddenUnified)
        monkeypatch.setattr(httpx, "AsyncClient", _ForbiddenAsyncClient)

        engine = _engine(tmp_path / "cartographer.db")
        await _seed_scenario(engine)
        storage = CartographerStorage(engine)
        assert await storage.get_tree(node="in_scope", limit=50)
        assert await storage.get_tree(node="in_scope|alpha.test", limit=50)
        assert calls == []
        assert _current_node_label_model_id()
        assert calls == []
        await engine.dispose()
