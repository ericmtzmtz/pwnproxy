"""REST contract tests for the branch discard routes (D19, J2b).

Four routes under ``/api/v1/cartographer/discards``:

- ``GET``: envelope ``{reasons, counts, total, items}``; item shape, today's
  counts, ordering (proposed -> active -> closed, newest first), ``status``
  filter (``counts`` always the whole session, ``total`` before pagination),
  default ``limit`` 200 and an invalid ``status`` answered ``400`` with the
  valid values.
- ``POST``: create from the opaque tree ``node`` (``201``); an ``agent`` token
  proposes, a ``full`` token activates; ``400`` bad node, ``404`` branch
  without rows, ``409`` conflicts with ``detail = {reason, message, discard_id}``,
  ``422`` for reason/detail content with fixed text (shape errors stay
  FastAPI's standard ones).
- ``POST /{id}/decision``: ``full`` token only (``403`` for an agent), ``409``
  ``not_proposed`` when the row is not waiting.
- ``POST /{id}/revoke``: withdraw a live discard (``footer``: agent only its own
  proposal, ``409`` when already closed).

Error order: body ``422`` -> session/engine ``409``/``503`` -> scope ``403``
-> ``node`` ``400`` -> branch without rows ``404`` -> conflicts ``409``.
Every committed mutation publishes ``cartographer.discards_changed`` exactly
once, after the commit; a failing bus does not break the request.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage, DiscardORM
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.bus.topics import CARTOGRAPHER_DISCARDS_CHANGED
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.auth import FORBIDDEN_SCOPE_DETAIL, WWW_AUTHENTICATE

BASE = "/api/v1/cartographer/discards"
AGENT_TOKEN = "test-agent-token-discards-2c4e6f8a"
NO_SESSION = "No active session — select or create a session first"
NO_ENGINE = "Cartographer storage engine not available"
NOT_FOUND_DISCARD = "Discard not found"
NOT_FOUND_BRANCH = "No endpoint row belongs to this branch"


def _endpoint(
    path: str,
    *,
    host: str = "app.acme.example",
    category: str = "in_scope",
    risk: str = "medium",
) -> EndpointEntry:
    return EndpointEntry(
        kind="shadow",
        method="GET",
        host=host,
        path_template=path,
        risk=risk,  # type: ignore[arg-type]
        category=category,
        host_source="literal",
    )


SEED_ENDPOINTS = [
    _endpoint("/static/a", risk="low"),
    _endpoint("/static/b", risk="high"),
    _endpoint("/api/users/{id}", risk="medium"),
    _endpoint("/x", host="other.acme.example", category="third_party", risk="low"),
    _endpoint("/bare", host="", category="unknown", risk="low"),
]


async def _seed_engine(engine) -> None:
    storage = CartographerStorage(engine)
    await storage.create_table()
    await storage.save_run(
        CartographerRunSummary(
            run_id="run-1",
            session_id="demo",
            status="completed",
            started_at="2026-12-27T00:00:00+00:00",
        ),
        endpoints=SEED_ENDPOINTS,
    )


async def _insert_rows(engine, rows: list[dict]) -> list[int]:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    defaults = {
        "detail": "",
        "decided_by": None,
        "decided_at": None,
        "decided_run_id": None,
        "rows_at_decision": None,
        "created_at": "2026-12-27T09:00:00+00:00",
    }
    async with factory() as session:
        objects = [DiscardORM(**{**defaults, **row}) for row in rows]
        session.add_all(objects)
        await session.commit()
        return [int(obj.id) for obj in objects]


async def _new_engine(tmp_path, name: str):
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / name).as_posix()}"
    )
    await CartographerStorage(engine).create_table()
    return engine


@pytest.fixture
def discards_app(api_client, tmp_path):
    """The real API app over a seeded cartographer database of session ``demo``."""
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}"
    )
    asyncio.run(_seed_engine(engine))
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_cartographer_engine.return_value = engine
    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    with api_client(app) as client:
        yield SimpleNamespace(client=client, sm=sm, engine=engine, tmp_path=tmp_path)
    asyncio.run(engine.dispose())
    for attribute in (
        "session_manager",
        "hook_bus",
        "cartographer_engine",
        "traffic_engine",
    ):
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


def _is_utc_iso(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return False
    return parsed.utcoffset() == timedelta(0)


def _normalized(item: dict) -> dict:
    """Item with its UTC timestamps masked (validity is asserted separately)."""
    out = dict(item)
    for key in ("created_at", "decided_at"):
        if out.get(key) is not None:
            out[key] = "<ts>" if _is_utc_iso(out[key]) else out[key]
    return out


def _expected_item(**overrides) -> dict:
    """Exact item shape of D19 (design lines 779-801)."""
    item = {
        "id": 1,
        "host": "app.acme.example",
        "path_prefix": "/static",
        "node": "in_scope|app.acme.example|/static",
        "reason": "static_content",
        "reason_label": "Static content",
        "detail": "",
        "status": "proposed",
        "created_by": "agent",
        "created_at": "<ts>",
        "decided_by": None,
        "decided_at": None,
        "rows_at_decision": None,
        "endpoint_count": 2,
        "shared_count": 0,
        "risk_counts": {"high": 1, "medium": 0, "low": 1},
        "new_since_count": None,
        "can_confirm": False,
        "can_reject": False,
        "can_revoke": True,
    }
    item.update(overrides)
    return item


class _RecordingBus:
    """Sync bus double that records every ``publish`` call."""

    def __init__(self) -> None:
        self.published: list[tuple[str, object]] = []

    def publish(self, channel: str, data: object) -> None:
        self.published.append((channel, data))


class _ExplodingBus:
    def publish(self, channel: str, data: object) -> None:
        raise RuntimeError("bus down")


# ── Authentication and token scope ───────────────────────────────────────────


class TestScope:
    def test_agent_token_creates_a_proposal_and_cannot_decide(self, discards_app, agent_headers):
        client = discards_app.client
        headers = agent_headers
        node = "in_scope|app.acme.example|/static"
        created = client.post(
            BASE, json={"node": node, "reason": "static_content"}, headers=headers
        )
        decision = client.post(
            f"{BASE}/1/decision", json={"decision": "confirm"}, headers=headers
        )
        assert (
            created.status_code,
            _normalized(created.json()),
            decision.status_code,
            decision.json(),
            decision.headers.get("www-authenticate"),
        ) == (
            201,
            _expected_item(),
            403,
            {"detail": FORBIDDEN_SCOPE_DETAIL},
            WWW_AUTHENTICATE,
        )

    def test_full_token_confirms_and_agent_can_no_longer_withdraw_it(self, discards_app, agent_headers):
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        proposal = client.post(
            BASE, json={"node": node, "reason": "static_content"}, headers=agent_headers
        )
        assert proposal.status_code == 201
        confirmed = client.post(f"{BASE}/1/decision", json={"decision": "confirm"})
        refused = client.post(f"{BASE}/1/revoke", headers=agent_headers)
        listed = client.get(BASE, headers=agent_headers)
        assert (
            confirmed.status_code,
            confirmed.json()["status"],
            confirmed.json()["decided_by"],
            refused.status_code,
            refused.json(),
            [(i["status"], i["can_confirm"], i["can_reject"], i["can_revoke"]) for i in listed.json()["items"]],
        ) == (
            200,
            "active",
            "user",
            403,
            {"detail": FORBIDDEN_SCOPE_DETAIL},
            [("active", False, False, False)],
        )

    def test_agent_withdraws_its_own_proposal(self, discards_app, agent_headers):
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        client.post(BASE, json={"node": node, "reason": "static_content"}, headers=agent_headers)
        withdrawn = client.post(f"{BASE}/1/revoke", headers=agent_headers)
        body = withdrawn.json()
        assert (
            withdrawn.status_code,
            body["status"],
            body["decided_by"],
            _is_utc_iso(body["decided_at"]),
            body["can_revoke"],
        ) == (200, "revoked", "agent", True, False)


# ── Session / engine gates and the error order ───────────────────────────────


class TestGates:
    def test_no_active_session_is_409_on_every_route(self, discards_app, agent_headers):
        discards_app.sm.has_active_session = False
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        results = [
            (r.status_code, r.json())
            for r in (
                client.get(BASE),
                client.post(BASE, json={"node": node, "reason": "static_content"}),
                client.post(f"{BASE}/1/decision", json={"decision": "confirm"}),
                client.post(f"{BASE}/1/revoke"),
            )
        ]
        assert results == [(409, {"detail": NO_SESSION})] * 4

    def test_missing_engine_is_503_on_every_route(self, discards_app):
        discards_app.sm.get_cartographer_engine.return_value = None
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        results = [
            (r.status_code, r.json())
            for r in (
                client.get(BASE),
                client.post(BASE, json={"node": node, "reason": "static_content"}),
                client.post(f"{BASE}/1/decision", json={"decision": "confirm"}),
                client.post(f"{BASE}/1/revoke"),
            )
        ]
        assert results == [(503, {"detail": NO_ENGINE})] * 4

    def test_body_errors_win_over_the_session_gate(self, discards_app):
        discards_app.sm.has_active_session = False
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        extra = client.post(
            BASE, json={"node": node, "reason": "static_content", "extra": 1}
        )
        bad_reason = client.post(
            BASE, json={"node": node, "reason": "not-a-reason"}
        )
        assert (
            extra.status_code,
            extra.json(),
            bad_reason.status_code,
            bad_reason.json(),
        ) == (
            422,
            {
                "detail": [
                    {
                        "type": "extra_forbidden",
                        "loc": ["body", "extra"],
                        "msg": "Extra inputs are not permitted",
                        "input": 1,
                    }
                ]
            },
            422,
            {
                "detail": "reason must be one of: third_party_service, static_content, "
                "telemetry, framework_internal, dead_route, already_tested, "
                "out_of_program, other"
            },
        )

    def test_session_and_engine_win_over_the_token_scope(self, discards_app, agent_headers):
        client = discards_app.client
        discards_app.sm.has_active_session = False
        no_session = client.post(
            f"{BASE}/1/decision", json={"decision": "confirm"}, headers=agent_headers
        )
        discards_app.sm.has_active_session = True
        discards_app.sm.get_cartographer_engine.return_value = None
        no_engine = client.post(
            f"{BASE}/1/decision", json={"decision": "confirm"}, headers=agent_headers
        )
        assert (
            (no_session.status_code, no_session.json()),
            (no_engine.status_code, no_engine.json()),
        ) == ((409, {"detail": NO_SESSION}), (503, {"detail": NO_ENGINE}))

    def test_engine_gate_wins_over_node_validation(self, discards_app):
        discards_app.sm.get_cartographer_engine.return_value = None
        response = discards_app.client.post(
            BASE, json={"node": "in_scope", "reason": "static_content"}
        )
        assert (response.status_code, response.json()) == (503, {"detail": NO_ENGINE})

    def test_unknown_discard_id_is_404(self, discards_app):
        client = discards_app.client
        decision = client.post(f"{BASE}/999/decision", json={"decision": "confirm"})
        revoke = client.post(f"{BASE}/999/revoke")
        assert ((decision.status_code, decision.json()), (revoke.status_code, revoke.json())) == (
            (404, {"detail": NOT_FOUND_DISCARD}),
            (404, {"detail": NOT_FOUND_DISCARD}),
        )

    def test_non_integer_id_is_422(self, discards_app):
        response = discards_app.client.post(
            f"{BASE}/abc/decision", json={"decision": "confirm"}
        )
        assert response.status_code == 422
        assert response.json()["detail"][0]["loc"] == ["path", "discard_id"]


# ── GET /discards ────────────────────────────────────────────────────────────


class TestListRoute:
    def test_empty_session_envelope(self, discards_app):
        response = discards_app.client.get(BASE)
        assert (response.status_code, response.json()) == (
            200,
            {
                "reasons": [
                    {"key": "third_party_service", "label": "Third-party service", "requires_detail": False},
                    {"key": "static_content", "label": "Static content", "requires_detail": False},
                    {"key": "telemetry", "label": "Telemetry", "requires_detail": False},
                    {"key": "framework_internal", "label": "Framework internal", "requires_detail": False},
                    {"key": "dead_route", "label": "Dead route", "requires_detail": False},
                    {"key": "already_tested", "label": "Already tested", "requires_detail": False},
                    {"key": "out_of_program", "label": "Out of program", "requires_detail": False},
                    {"key": "other", "label": "Other", "requires_detail": True},
                ],
                "counts": {"proposed": 0, "active": 0, "rejected": 0, "revoked": 0},
                "total": 0,
                "items": [],
            },
        )

    def test_list_orders_groups_filters_and_counts_whole_session(self, discards_app, agent_headers):
        client = discards_app.client
        headers = agent_headers
        node_static = "in_scope|app.acme.example|/static"
        node_api = "in_scope|app.acme.example|/api/users"
        # 1 proposed (stays), 2 proposed -> rejected, 3 proposed -> revoked,
        # 4 active, 5 proposed.
        client.post(BASE, json={"node": node_static, "reason": "static_content"}, headers=headers)
        client.post(BASE, json={"node": node_api, "reason": "dead_route"}, headers=headers)
        client.post(f"{BASE}/2/decision", json={"decision": "reject"})
        client.post(BASE, json={"node": "in_scope|app.acme.example|/static/a", "reason": "telemetry"}, headers=headers)
        client.post(f"{BASE}/3/revoke", headers=headers)
        client.post(BASE, json={"node": node_api, "reason": "dead_route"})
        client.post(BASE, json={"node": "in_scope|app.acme.example|/static/b", "reason": "telemetry"}, headers=headers)

        everything = client.get(BASE).json()
        proposed = client.get(BASE, params={"status": "proposed"}).json()
        active = client.get(BASE, params={"status": "active"}).json()
        rejected = client.get(BASE, params={"status": "rejected"}).json()
        revoked = client.get(BASE, params={"status": "revoked"}).json()
        page = client.get(BASE, params={"status": "proposed", "limit": 1, "offset": 1}).json()
        session_counts = {"proposed": 2, "active": 1, "rejected": 1, "revoked": 1}
        assert (
            [(i["id"], i["status"]) for i in everything["items"]],
            everything["counts"],
            everything["total"],
            [(i["id"], i["status"]) for i in proposed["items"]],
            proposed["counts"],
            proposed["total"],
            [i["id"] for i in active["items"]],
            [i["id"] for i in rejected["items"]],
            [i["id"] for i in revoked["items"]],
            [i["id"] for i in page["items"]],
            page["total"],
        ) == (
            [(5, "proposed"), (1, "proposed"), (4, "active"), (3, "revoked"), (2, "rejected")],
            session_counts,
            5,
            [(5, "proposed"), (1, "proposed")],
            session_counts,
            2,
            [4],
            [2],
            [3],
            [1],
            2,
        )

    def test_invalid_status_is_400_with_the_valid_values(self, discards_app):
        response = discards_app.client.get(BASE, params={"status": "open"})
        assert (response.status_code, response.json()) == (
            400,
            {"detail": "status must be one of: proposed, active, rejected, revoked"},
        )

    def test_limit_and_offset_bounds(self, discards_app):
        client = discards_app.client
        zero = client.get(BASE, params={"limit": 0})
        too_big = client.get(BASE, params={"limit": 1001})
        negative = client.get(BASE, params={"offset": -1})
        assert (zero.status_code, too_big.status_code, negative.status_code) == (422, 422, 422)

    def test_default_limit_is_two_hundred_and_total_counts_everything(
        self, discards_app, agent_headers
    ):
        client = discards_app.client
        client.post(
            BASE,
            json={"node": "in_scope|app.acme.example|/api/users", "reason": "dead_route"},
            headers=agent_headers,
        )
        asyncio.run(
            _insert_rows(
                discards_app.engine,
                [
                    {
                        "host": "bulk.acme.test",
                        "path_prefix": f"/p{index}",
                        "reason": "telemetry",
                        "status": "proposed",
                        "created_by": "agent",
                    }
                    for index in range(205)
                ],
            )
        )
        body = client.get(BASE).json()
        assert (body["total"], len(body["items"]), body["counts"]["proposed"]) == (
            206,
            200,
            206,
        )

    def test_session_without_runs_lists_zero_counts_and_null_nodes(
        self, discards_app, tmp_path
    ):
        engine = asyncio.run(_new_engine(tmp_path, "noruns.db"))
        try:
            asyncio.run(
                _insert_rows(
                    engine,
                    [
                        {
                            "host": "app.acme.example",
                            "path_prefix": "/static",
                            "reason": "static_content",
                            "status": "proposed",
                            "created_by": "agent",
                        },
                        {
                            "host": "app.acme.example",
                            "path_prefix": "/api",
                            "reason": "dead_route",
                            "status": "active",
                            "created_by": "user",
                            "decided_by": "user",
                            "decided_at": "2026-12-27T09:00:01+00:00",
                            "decided_run_id": "run-1",
                            "rows_at_decision": 1,
                        },
                    ],
                )
            )
            discards_app.sm.get_cartographer_engine.return_value = engine
            body = discards_app.client.get(BASE).json()
            assert (
                body["total"],
                [
                    (
                        i["status"],
                        i["endpoint_count"],
                        i["shared_count"],
                        i["risk_counts"],
                        i["new_since_count"],
                        i["node"],
                    )
                    for i in body["items"]
                ],
            ) == (
                2,
                [
                    ("proposed", 0, 0, {"high": 0, "medium": 0, "low": 0}, None, None),
                    ("active", 0, 0, {"high": 0, "medium": 0, "low": 0}, 0, None),
                ],
            )
        finally:
            discards_app.sm.get_cartographer_engine.return_value = discards_app.engine
            asyncio.run(engine.dispose())

    def test_active_item_count_matches_map_and_tree_for_its_node(self, discards_app):
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        created = client.post(BASE, json={"node": node, "reason": "static_content"})
        assert created.status_code == 201
        item = created.json()
        mapped = client.get(
            "/api/v1/cartographer/map",
            params={"section": "endpoints", "include_discarded": "true", "limit": 1000},
        ).json()
        tree = client.get("/api/v1/cartographer/tree", params={"node": item["node"]}).json()
        discarded_paths = [row["path_template"] for row in mapped["endpoints"] if row["discarded"]]
        assert (
            item["endpoint_count"],
            sorted(discarded_paths),
            tree["node"]["endpoint_count"],
            tree["node"]["discard"]["id"],
            tree["discarded_count"],
        ) == (
            2,
            ["/static/a", "/static/b"],
            2,
            item["id"],
            2,
        )


# ── POST /discards ───────────────────────────────────────────────────────────


class TestCreateRoute:
    def test_agent_create_returns_the_full_item(self, discards_app, agent_headers):
        response = discards_app.client.post(
            BASE,
            json={"node": "in_scope|app.acme.example|/static", "reason": "static_content"},
            headers=agent_headers,
        )
        body = response.json()
        assert (
            response.status_code,
            _normalized(body),
            _is_utc_iso(body.get("created_at")),
        ) == (201, _expected_item(), True)

    def test_full_create_is_active_and_names_the_decided_branch(self, discards_app):
        response = discards_app.client.post(
            BASE,
            json={"node": "in_scope|app.acme.example", "reason": "dead_route"},
        )
        body = response.json()
        assert (
            response.status_code,
            _normalized(body),
            body["decided_at"] == body["created_at"],
            _is_utc_iso(body.get("decided_at")),
        ) == (
            201,
            _expected_item(
                path_prefix="",
                node="in_scope|app.acme.example",
                reason="dead_route",
                reason_label="Dead route",
                status="active",
                created_by="user",
                decided_by="user",
                decided_at="<ts>",
                rows_at_decision=3,
                endpoint_count=3,
                risk_counts={"high": 1, "medium": 1, "low": 1},
                new_since_count=0,
                can_revoke=True,
            ),
            True,
            True,
        )

    def test_detail_is_cleaned_and_other_requires_it(self, discards_app, agent_headers):
        client = discards_app.client
        created = client.post(
            BASE,
            json={
                "node": "in_scope|app.acme.example|/api/users",
                "reason": "other",
                "detail": "  a\u200b\x00b\n c  ",
            },
            headers=agent_headers,
        )
        missing = client.post(
            BASE,
            json={"node": "in_scope|app.acme.example|/api/users", "reason": "other"},
            headers=agent_headers,
        )
        blank = client.post(
            BASE,
            json={
                "node": "in_scope|app.acme.example|/api/users",
                "reason": "other",
                "detail": " \t\u200b ",
            },
            headers=agent_headers,
        )
        body = created.json()
        assert (
            created.status_code,
            body["reason"],
            body["reason_label"],
            body["detail"],
            (missing.status_code, missing.json()),
            (blank.status_code, blank.json()),
        ) == (
            201,
            "other",
            "Other",
            "ab c",
            (422, {"detail": "detail is required for this reason"}),
            (422, {"detail": "detail is required for this reason"}),
        )

    def test_hostless_prefix_is_a_valid_branch(self, discards_app, agent_headers):
        response = discards_app.client.post(
            BASE,
            json={"node": "unknown||/bare", "reason": "dead_route"},
            headers=agent_headers,
        )
        body = response.json()
        assert (
            response.status_code,
            body["host"],
            body["path_prefix"],
            body["node"],
            body["endpoint_count"],
            body["risk_counts"],
        ) == (201, "", "/bare", "unknown||/bare", 1, {"high": 0, "medium": 0, "low": 1})

    @pytest.mark.parametrize(
        ("node", "detail"),
        [
            ("in_scope", "a category node cannot be discarded"),
            ("unknown|", "the hostless node cannot be discarded as a whole"),
            ("a|b|c|d", "node must be a tree node id"),
            ("nope|app.acme.example", "node category is unknown"),
            ("in_scope|app.acme.example|/", "node path prefix is invalid"),
            ("in_scope|app.acme.example|no-slash", "node path prefix is invalid"),
        ],
    )
    def test_bad_node_is_400_with_fixed_text(self, discards_app, agent_headers, node, detail):
        response = discards_app.client.post(
            BASE, json={"node": node, "reason": "static_content"}, headers=agent_headers
        )
        assert (response.status_code, response.json()) == (400, {"detail": detail})

    @pytest.mark.parametrize(
        "node",
        ["in_scope|nowhere.acme.test", "in_scope|app.acme.example|/nope", "unknown||/nope"],
    )
    def test_branch_without_rows_is_404(self, discards_app, agent_headers, node):
        response = discards_app.client.post(
            BASE, json={"node": node, "reason": "static_content"}, headers=agent_headers
        )
        assert (response.status_code, response.json()) == (404, {"detail": NOT_FOUND_BRANCH})

    def test_conflicts_carry_reason_message_and_discard_id(self, discards_app, agent_headers):
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        first = client.post(
            BASE, json={"node": node, "reason": "static_content"}, headers=agent_headers
        )
        duplicate = client.post(
            BASE, json={"node": node, "reason": "telemetry"}, headers=agent_headers
        )
        reject = client.post(f"{BASE}/1/decision", json={"decision": "reject"})
        by_person = client.post(
            BASE, json={"node": node, "reason": "telemetry"}, headers=agent_headers
        )
        active_host = client.post(
            BASE, json={"node": "in_scope|app.acme.example", "reason": "dead_route"}
        )
        covered = client.post(
            BASE, json={"node": node, "reason": "telemetry"}, headers=agent_headers
        )
        decided_again = client.post(f"{BASE}/1/decision", json={"decision": "confirm"})
        assert (
            first.status_code,
            (duplicate.status_code, duplicate.json()),
            reject.status_code,
            (by_person.status_code, by_person.json()),
            (active_host.status_code, active_host.json()["status"]),
            (covered.status_code, covered.json()),
            (decided_again.status_code, decided_again.json()),
        ) == (
            201,
            (
                409,
                {
                    "detail": {
                        "reason": "already_live",
                        "message": "This branch already has a live discard",
                        "discard_id": 1,
                    }
                },
            ),
            200,
            (
                409,
                {
                    "detail": {
                        "reason": "decided_by_user",
                        "message": "A person already rejected or revoked this branch; "
                        "only a person can discard it again",
                        "discard_id": 1,
                    }
                },
            ),
            (201, "active"),
            (
                409,
                {
                    "detail": {
                        "reason": "covered_by_active",
                        "message": "An active discard already covers this branch",
                        "discard_id": 2,
                    }
                },
            ),
            (
                409,
                {
                    "detail": {
                        "reason": "not_proposed",
                        "message": "This discard is not waiting for a decision",
                        "discard_id": 1,
                    }
                },
            ),
        )

    def test_revoking_a_closed_discard_is_not_live(self, discards_app, agent_headers):
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        client.post(BASE, json={"node": node, "reason": "static_content"}, headers=agent_headers)
        client.post(f"{BASE}/1/decision", json={"decision": "reject"})
        by_agent = client.post(f"{BASE}/1/revoke", headers=agent_headers)
        by_full = client.post(f"{BASE}/1/revoke")
        expected = {
            "detail": {
                "reason": "not_live",
                "message": "This discard is already closed",
                "discard_id": 1,
            }
        }
        assert (
            (by_agent.status_code, by_agent.json()),
            (by_full.status_code, by_full.json()),
        ) == ((409, expected), (409, expected))

    def test_caps_answer_409_with_a_null_discard_id(self, discards_app, agent_headers):
        asyncio.run(
            _insert_rows(
                discards_app.engine,
                [
                    {
                        "host": "bulk.acme.test",
                        "path_prefix": f"/p{index}",
                        "reason": "telemetry",
                        "status": "proposed",
                        "created_by": "agent",
                    }
                    for index in range(100)
                ],
            )
        )
        response = discards_app.client.post(
            BASE,
            json={"node": "in_scope|app.acme.example|/static", "reason": "static_content"},
            headers=agent_headers,
        )
        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": {
                    "reason": "too_many_proposed",
                    "message": "Too many pending discard proposals in this session",
                    "discard_id": None,
                }
            },
        )

    def test_content_errors_are_fixed_text_and_never_echo_the_input(
        self, discards_app, agent_headers
    ):
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        reason_echo = "SECRET-REASON-MARKER"
        detail_echo = "SECRET-DETAIL-MARKER"
        unknown_reason = client.post(
            BASE, json={"node": node, "reason": reason_echo}, headers=agent_headers
        )
        too_long_raw = client.post(
            BASE,
            json={"node": node, "reason": "static_content", "detail": detail_echo * 400},
            headers=agent_headers,
        )
        too_long_clean = client.post(
            BASE,
            json={"node": node, "reason": "static_content", "detail": detail_echo * 30},
            headers=agent_headers,
        )
        assert (
            unknown_reason.status_code,
            unknown_reason.json(),
            reason_echo in unknown_reason.text,
            too_long_raw.status_code,
            too_long_raw.json(),
            too_long_raw.text.count(detail_echo),
            too_long_clean.status_code,
            too_long_clean.json(),
            too_long_clean.text.count(detail_echo),
        ) == (
            422,
            {
                "detail": "reason must be one of: third_party_service, static_content, "
                "telemetry, framework_internal, dead_route, already_tested, "
                "out_of_program, other"
            },
            False,
            422,
            {"detail": "detail must be at most 4096 characters"},
            0,
            422,
            {"detail": "detail must be at most 500 characters"},
            0,
        )

    def test_shape_errors_stay_fastapi_standard(self, discards_app, agent_headers):
        client = discards_app.client
        headers = agent_headers
        node = "in_scope|app.acme.example|/static"
        cases = [
            (
                client.post(BASE, json={"reason": "static_content"}, headers=headers),
                [
                    {
                        "type": "missing",
                        "loc": ["body", "node"],
                        "msg": "Field required",
                        "input": {"reason": "static_content"},
                    }
                ],
            ),
            (
                client.post(BASE, json={"node": node, "reason": 5}, headers=headers),
                [
                    {
                        "type": "string_type",
                        "loc": ["body", "reason"],
                        "msg": "Input should be a valid string",
                        "input": 5,
                    }
                ],
            ),
            (
                client.post(BASE, json={"node": "", "reason": "static_content"}, headers=headers),
                [
                    {
                        "type": "string_too_short",
                        "loc": ["body", "node"],
                        "msg": "String should have at least 1 character",
                        "input": "",
                        "ctx": {"min_length": 1},
                    }
                ],
            ),
            (
                client.post(BASE, json={"node": "a" * 4097, "reason": "static_content"}, headers=headers),
                [
                    {
                        "type": "string_too_long",
                        "loc": ["body", "node"],
                        "msg": "String should have at most 4096 characters",
                        "input": "a" * 4097,
                        "ctx": {"max_length": 4096},
                    }
                ],
            ),
            (
                client.post(BASE, json=[], headers=headers),
                [
                    {
                        "type": "model_attributes_type",
                        "loc": ["body"],
                        "msg": "Input should be a valid dictionary or object to extract fields from",
                        "input": [],
                    }
                ],
            ),
            (
                client.post(BASE, headers=headers),
                [
                    {
                        "type": "missing",
                        "loc": ["body"],
                        "msg": "Field required",
                        "input": None,
                    }
                ],
            ),
            (
                client.post(f"{BASE}/1/decision", json={"decision": "maybe"}, headers=headers),
                [
                    {
                        "type": "literal_error",
                        "loc": ["body", "decision"],
                        "msg": "Input should be 'confirm' or 'reject'",
                        "input": "maybe",
                        "ctx": {"expected": "'confirm' or 'reject'"},
                    }
                ],
            ),
            (
                client.post(
                    f"{BASE}/1/decision",
                    json={"decision": "confirm", "extra": 1},
                    headers=headers,
                ),
                [
                    {
                        "type": "extra_forbidden",
                        "loc": ["body", "extra"],
                        "msg": "Extra inputs are not permitted",
                        "input": 1,
                    }
                ],
            ),
            (
                client.post(
                    BASE,
                    content=b"{not json",
                    headers={**headers, "content-type": "application/json"},
                ),
                [
                    {
                        "type": "json_invalid",
                        "loc": ["body", 1],
                        "msg": "JSON decode error",
                        "input": {},
                        "ctx": {"error": "Expecting property name enclosed in double quotes"},
                    }
                ],
            ),
        ]
        assert [(resp.status_code, resp.json()) for resp, _ in cases] == [
            (422, {"detail": expected}) for _, expected in cases
        ]


# ── Events ───────────────────────────────────────────────────────────────────


class TestEvents:
    def test_each_committed_mutation_publishes_one_event_with_the_exact_payload(
        self, discards_app, agent_headers
    ):
        bus = _RecordingBus()
        app.state.hook_bus = bus
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        created = client.post(
            BASE, json={"node": node, "reason": "static_content"}, headers=agent_headers
        )
        confirmed = client.post(f"{BASE}/1/decision", json={"decision": "confirm"})
        revoked = client.post(f"{BASE}/1/revoke")
        published = bus.published
        payloads = [
            (
                channel,
                {
                    **payload,
                    "timestamp": "<ts>" if _is_utc_iso(payload["timestamp"]) else payload["timestamp"],
                },
            )
            for channel, payload in published
        ]
        assert (
            created.status_code,
            confirmed.status_code,
            revoked.status_code,
            payloads,
            [sorted(payload) for _, payload in published],
        ) == (
            201,
            200,
            200,
            [
                (
                    CARTOGRAPHER_DISCARDS_CHANGED,
                    {
                        "session_id": "demo",
                        "id": 1,
                        "status": "proposed",
                        "counts": {"proposed": 1, "active": 0, "rejected": 0, "revoked": 0},
                        "timestamp": "<ts>",
                    },
                ),
                (
                    CARTOGRAPHER_DISCARDS_CHANGED,
                    {
                        "session_id": "demo",
                        "id": 1,
                        "status": "active",
                        "counts": {"proposed": 0, "active": 1, "rejected": 0, "revoked": 0},
                        "timestamp": "<ts>",
                    },
                ),
                (
                    CARTOGRAPHER_DISCARDS_CHANGED,
                    {
                        "session_id": "demo",
                        "id": 1,
                        "status": "revoked",
                        "counts": {"proposed": 0, "active": 0, "rejected": 0, "revoked": 1},
                        "timestamp": "<ts>",
                    },
                ),
            ],
            [["counts", "id", "session_id", "status", "timestamp"]] * 3,
        )

    def test_refused_requests_publish_nothing(self, discards_app, agent_headers):
        bus = _RecordingBus()
        app.state.hook_bus = bus
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        client.post(BASE, json={"node": node, "reason": "static_content"}, headers=agent_headers)
        bus.published.clear()
        client.post(BASE, json={"node": "in_scope", "reason": "static_content"}, headers=agent_headers)
        client.post(BASE, json={"node": node, "reason": "not-a-reason"}, headers=agent_headers)
        client.post(BASE, json={"node": "in_scope|nowhere.acme.test", "reason": "static_content"}, headers=agent_headers)
        client.post(BASE, json={"node": node, "reason": "static_content"}, headers=agent_headers)
        client.post(f"{BASE}/1/decision", json={"decision": "confirm"}, headers=agent_headers)
        client.post(f"{BASE}/999/decision", json={"decision": "confirm"})
        assert bus.published == []

    def test_a_failing_bus_is_logged_and_the_request_still_answers(self, discards_app):
        app.state.hook_bus = _ExplodingBus()
        client = discards_app.client
        node = "in_scope|app.acme.example|/static"
        created = client.post(BASE, json={"node": node, "reason": "static_content"})
        listed = client.get(BASE).json()
        assert (
            created.status_code,
            created.json()["status"],
            listed["counts"],
        ) == (201, "active", {"proposed": 0, "active": 1, "rejected": 0, "revoked": 0})
