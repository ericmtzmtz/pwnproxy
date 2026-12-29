"""Contract tests for the discard store (D19, J2b).

Every test runs over a real temporary SQLite database with the real
:class:`~pwnproxy.services.cartographer.storage.CartographerStorage` and a
seeded run, through :class:`~pwnproxy.services.cartographer.discard_store.DiscardStore`.
Expected values come from D19 of ``openspec/changes/cartographer-signal-map``
(item shape and counts, conflict table order with its ``discard_id``, write
first / check after with no row left behind, what each decision stores, the
listing order and tally, and the race-free transitions).
"""

from __future__ import annotations

import asyncio
import threading

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.cartographer import discard_store as discard_store_module
from pwnproxy.services.cartographer.discard_store import (
    BRANCH_NOT_FOUND_DETAIL,
    DISCARD_NOT_FOUND_DETAIL,
    DiscardChange,
    DiscardConflict,
    DiscardForbidden,
    DiscardNotFound,
    DiscardStore,
)
from pwnproxy.services.cartographer.discards import (
    CONFLICT_ALREADY_LIVE,
    CONFLICT_COVERED_BY_ACTIVE,
    CONFLICT_DECIDED_BY_USER,
    CONFLICT_MESSAGES,
    CONFLICT_NOT_LIVE,
    CONFLICT_NOT_PROPOSED,
    CONFLICT_TOO_MANY_LIVE,
    CONFLICT_TOO_MANY_PROPOSED,
    DISCARD_REASONS,
)
from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage, DiscardORM

ZERO_RISK = {"high": 0, "medium": 0, "low": 0}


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


DEFAULT_ENDPOINTS = [
    _endpoint("/static/a", risk="low"),
    _endpoint("/static/b", risk="high"),
    _endpoint("/api/users/{id}", risk="medium"),
    _endpoint("/x", host="other.acme.example", category="third_party", risk="low"),
]


class _Clock:
    """Deterministic ``_utc_now_iso`` so full items can be asserted verbatim."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self) -> str:
        self.calls += 1
        return f"2026-12-27T10:00:{self.calls:02d}+00:00"


@pytest.fixture
def frozen_clock(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(discard_store_module, "_utc_now_iso", clock)
    return clock


async def _make_store(
    tmp_path,
    *,
    endpoints: list[EndpointEntry] | None = None,
    runs: list[tuple[str, str, list[EndpointEntry]]] | None = None,
) -> tuple[DiscardStore, object, CartographerStorage]:
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}"
    )
    storage = CartographerStorage(engine)
    await storage.create_table()
    if runs is None:
        runs = [("run-1", "2026-12-27T00:00:00+00:00", endpoints or DEFAULT_ENDPOINTS)]
    for run_id, started_at, run_endpoints in runs:
        await storage.save_run(
            CartographerRunSummary(
                run_id=run_id,
                session_id="demo",
                status="completed",
                started_at=started_at,
            ),
            endpoints=run_endpoints,
        )
    return DiscardStore(storage, session_id="demo"), engine, storage


async def _insert_rows(engine, rows: list[dict]) -> list[int]:
    """Insert discard rows straight through the ORM (seed / caps / legacy)."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        defaults = {
            "detail": "",
            "decided_by": None,
            "decided_at": None,
            "decided_run_id": None,
            "rows_at_decision": None,
            "created_at": "2026-12-27T09:00:00+00:00",
        }
        objects = [DiscardORM(**{**defaults, **row}) for row in rows]
        session.add_all(objects)
        await session.commit()
        return [int(obj.id) for obj in objects]


async def _rows(engine) -> list[DiscardORM]:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        result = await session.execute(select(DiscardORM).order_by(DiscardORM.id))
        return list(result.scalars().all())


def _item(
    *,
    discard_id: int,
    host: str = "app.acme.example",
    path_prefix: str = "/static",
    node: str | None = "in_scope|app.acme.example|/static",
    reason: str = "static_content",
    reason_label: str = "Static content",
    detail: str = "",
    status: str = "proposed",
    created_by: str = "agent",
    created_at: str = "2026-12-27T10:00:01+00:00",
    decided_by: str | None = None,
    decided_at: str | None = None,
    rows_at_decision: int | None = None,
    endpoint_count: int = 2,
    shared_count: int = 0,
    risk_counts: dict[str, int] | None = None,
    new_since_count: int | None = None,
    can_confirm: bool = False,
    can_reject: bool = False,
    can_revoke: bool = True,
) -> dict:
    """The exact published item shape of D19 (every field, no extras)."""
    return {
        "id": discard_id,
        "host": host,
        "path_prefix": path_prefix,
        "node": node,
        "reason": reason,
        "reason_label": reason_label,
        "detail": detail,
        "status": status,
        "created_by": created_by,
        "created_at": created_at,
        "decided_by": decided_by,
        "decided_at": decided_at,
        "rows_at_decision": rows_at_decision,
        "endpoint_count": endpoint_count,
        "shared_count": shared_count,
        "risk_counts": risk_counts if risk_counts is not None else {"high": 1, "medium": 0, "low": 1},
        "new_since_count": new_since_count,
        "can_confirm": can_confirm,
        "can_reject": can_reject,
        "can_revoke": can_revoke,
    }


# ── Creation ─────────────────────────────────────────────────────────────────


class TestCreate:
    @pytest.mark.asyncio
    async def test_agent_create_stores_a_proposal_with_null_decision_fields(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            change = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            row = (await _rows(engine))[0]
            assert (
                change.item,
                change.counts,
                (
                    row.host,
                    row.path_prefix,
                    row.reason,
                    row.detail,
                    row.status,
                    row.created_by,
                    row.created_at,
                    row.decided_by,
                    row.decided_at,
                    row.decided_run_id,
                    row.rows_at_decision,
                ),
            ) == (
                _item(discard_id=1, created_at="2026-12-27T10:00:01+00:00"),
                {"proposed": 1, "active": 0, "rejected": 0, "revoked": 0},
                (
                    "app.acme.example",
                    "/static",
                    "static_content",
                    "",
                    "proposed",
                    "agent",
                    "2026-12-27T10:00:01+00:00",
                    None,
                    None,
                    None,
                    None,
                ),
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_full_create_is_active_and_stores_the_decision_fields(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            change = await store.create(
                host="app.acme.example",
                path_prefix="",
                reason="dead_route",
                detail="",
                scope="full",
            )
            row = (await _rows(engine))[0]
            assert (
                change.item,
                change.counts,
                row.decided_run_id,
                row.rows_at_decision,
            ) == (
                _item(
                    discard_id=1,
                    path_prefix="",
                    node="in_scope|app.acme.example",
                    reason="dead_route",
                    reason_label="Dead route",
                    status="active",
                    created_by="user",
                    decided_by="user",
                    decided_at="2026-12-27T10:00:01+00:00",
                    rows_at_decision=3,
                    endpoint_count=3,
                    risk_counts={"high": 1, "medium": 1, "low": 1},
                    new_since_count=0,
                    can_revoke=True,
                ),
                {"proposed": 0, "active": 1, "rejected": 0, "revoked": 0},
                "run-1",
                3,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_full_create_covers_hidden_categories_too(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            change = await store.create(
                host="other.acme.example",
                path_prefix="",
                reason="third_party_service",
                detail="",
                scope="full",
            )
            assert (
                change.item["endpoint_count"],
                change.item["risk_counts"],
                change.item["node"],
            ) == (1, {"high": 0, "medium": 0, "low": 1}, "third_party|other.acme.example")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_branch_without_rows_is_not_found_and_leaves_no_row(self, tmp_path):
        store, engine, _ = await _make_store(tmp_path)
        try:
            outcomes = []
            for host, prefix in (
                ("nowhere.acme.test", ""),
                ("app.acme.example", "/nope"),
                ("app.acme.example", "/api/users/{id}/deeper"),
            ):
                with pytest.raises(DiscardNotFound) as excinfo:
                    await store.create(
                        host=host,
                        path_prefix=prefix,
                        reason="static_content",
                        detail="",
                        scope="agent",
                    )
                outcomes.append(str(excinfo.value))
            assert (outcomes, await _rows(engine)) == (
                [BRANCH_NOT_FOUND_DETAIL] * 3,
                [],
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_session_without_runs_has_no_branch_to_discard(self, tmp_path):
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'empty.db').as_posix()}"
        )
        storage = CartographerStorage(engine)
        await storage.create_table()
        store = DiscardStore(storage, session_id="demo")
        try:
            with pytest.raises(DiscardNotFound) as excinfo:
                await store.create(
                    host="app.acme.example",
                    path_prefix="",
                    reason="dead_route",
                    detail="",
                    scope="full",
                )
            assert (str(excinfo.value), await _rows(engine)) == (
                BRANCH_NOT_FOUND_DETAIL,
                [],
            )
        finally:
            await engine.dispose()


class TestCreateConflicts:
    @pytest.mark.asyncio
    async def test_same_live_key_wins_over_every_other_check(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            with pytest.raises(DiscardConflict) as on_proposal:
                await store.create(
                    host="app.acme.example",
                    path_prefix="/static",
                    reason="telemetry",
                    detail="",
                    scope="full",
                )
            active = await store.create(
                host="app.acme.example",
                path_prefix="",
                reason="dead_route",
                detail="",
                scope="full",
            )
            with pytest.raises(DiscardConflict) as on_active:
                await store.create(
                    host="app.acme.example",
                    path_prefix="",
                    reason="dead_route",
                    detail="",
                    scope="agent",
                )
            assert (
                (on_proposal.value.reason, on_proposal.value.discard_id, on_proposal.value.message),
                (on_active.value.reason, on_active.value.discard_id, on_active.value.message),
                [r.id for r in await _rows(engine)],
            ) == (
                (CONFLICT_ALREADY_LIVE, proposal.item["id"], CONFLICT_MESSAGES[CONFLICT_ALREADY_LIVE]),
                (CONFLICT_ALREADY_LIVE, active.item["id"], CONFLICT_MESSAGES[CONFLICT_ALREADY_LIVE]),
                [proposal.item["id"], active.item["id"]],
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_active_ancestor_blocks_creation_and_most_specific_is_named(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            prefix_active = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="full",
            )
            host_active = await store.create(
                host="app.acme.example",
                path_prefix="",
                reason="dead_route",
                detail="",
                scope="full",
            )
            with pytest.raises(DiscardConflict) as both:
                await store.create(
                    host="app.acme.example",
                    path_prefix="/static/a",
                    reason="telemetry",
                    detail="",
                    scope="agent",
                )
            with pytest.raises(DiscardConflict) as host_only:
                await store.create(
                    host="app.acme.example",
                    path_prefix="/api",
                    reason="telemetry",
                    detail="",
                    scope="full",
                )
            assert (
                (both.value.reason, both.value.discard_id),
                (host_only.value.reason, host_only.value.discard_id),
                [r.id for r in await _rows(engine)],
            ) == (
                (CONFLICT_COVERED_BY_ACTIVE, prefix_active.item["id"]),
                (CONFLICT_COVERED_BY_ACTIVE, host_active.item["id"]),
                [prefix_active.item["id"], host_active.item["id"]],
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_proposed_ancestor_does_not_block_creation(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            parent = await store.create(
                host="app.acme.example",
                path_prefix="/api",
                reason="dead_route",
                detail="",
                scope="agent",
            )
            child = await store.create(
                host="app.acme.example",
                path_prefix="/api/users",
                reason="dead_route",
                detail="",
                scope="agent",
            )
            assert (
                parent.item["status"],
                child.item["status"],
                child.item["endpoint_count"],
                child.item["node"],
            ) == ("proposed", "proposed", 1, "in_scope|app.acme.example|/api/users")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_proposal_can_be_confirmed_under_an_active_ancestor(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/api",
                reason="dead_route",
                detail="",
                scope="agent",
            )
            await store.create(
                host="app.acme.example",
                path_prefix="",
                reason="dead_route",
                detail="",
                scope="full",
            )
            decided = await store.decide(
                discard_id=proposal.item["id"], decision="confirm", scope="full"
            )
            assert (decided.item["status"], decided.counts) == (
                "active",
                {"proposed": 0, "active": 2, "rejected": 0, "revoked": 0},
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_agent_cannot_repropose_a_key_a_person_rejected(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            rejected = await store.decide(
                discard_id=proposal.item["id"], decision="reject", scope="full"
            )
            with pytest.raises(DiscardConflict) as excinfo:
                await store.create(
                    host="app.acme.example",
                    path_prefix="/static",
                    reason="static_content",
                    detail="",
                    scope="agent",
                )
            full_again = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="full",
            )
            assert (
                rejected.item["status"],
                (excinfo.value.reason, excinfo.value.discard_id),
                (full_again.item["status"], full_again.item["created_by"]),
                len(await _rows(engine)),
            ) == (
                "rejected",
                (CONFLICT_DECIDED_BY_USER, proposal.item["id"]),
                ("active", "user"),
                2,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_agent_cannot_repropose_a_key_a_person_revoked(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            active = await store.create(
                host="app.acme.example",
                path_prefix="/api",
                reason="dead_route",
                detail="",
                scope="full",
            )
            revoked = await store.revoke(discard_id=active.item["id"], scope="full")
            with pytest.raises(DiscardConflict) as excinfo:
                await store.create(
                    host="app.acme.example",
                    path_prefix="/api",
                    reason="dead_route",
                    detail="",
                    scope="agent",
                )
            assert (
                revoked.item["status"],
                (excinfo.value.reason, excinfo.value.discard_id, len(await _rows(engine))),
            ) == ("revoked", (CONFLICT_DECIDED_BY_USER, active.item["id"], 1))
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_agent_may_repropose_after_withdrawing_its_own_proposal(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            first = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            revoked = await store.revoke(discard_id=first.item["id"], scope="agent")
            again = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="telemetry",
                detail="",
                scope="agent",
            )
            assert (
                revoked.item["status"],
                revoked.item["decided_by"],
                revoked.item["decided_at"],
                again.item["status"],
                again.item["id"],
                again.item["reason"],
            ) == (
                "revoked",
                "agent",
                "2026-12-27T10:00:02+00:00",
                "proposed",
                2,
                "telemetry",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_covered_by_active_wins_over_decided_by_user(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            await store.decide(discard_id=proposal.item["id"], decision="reject", scope="full")
            host_active = await store.create(
                host="app.acme.example",
                path_prefix="",
                reason="dead_route",
                detail="",
                scope="full",
            )
            with pytest.raises(DiscardConflict) as excinfo:
                await store.create(
                    host="app.acme.example",
                    path_prefix="/static",
                    reason="telemetry",
                    detail="",
                    scope="agent",
                )
            assert (excinfo.value.reason, excinfo.value.discard_id) == (
                CONFLICT_COVERED_BY_ACTIVE,
                host_active.item["id"],
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_decided_by_user_wins_over_the_pending_cap(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            (rejected_id,) = await _insert_rows(
                engine,
                [
                    {
                        "host": "app.acme.example",
                        "path_prefix": "/static",
                        "reason": "static_content",
                        "status": "rejected",
                        "created_by": "agent",
                        "decided_by": "user",
                        "decided_at": "2026-12-27T09:00:01+00:00",
                        "decided_run_id": "run-1",
                        "rows_at_decision": 2,
                    }
                ],
            )
            await _insert_rows(
                engine,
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
            with pytest.raises(DiscardConflict) as excinfo:
                await store.create(
                    host="app.acme.example",
                    path_prefix="/static",
                    reason="static_content",
                    detail="",
                    scope="agent",
                )
            assert (excinfo.value.reason, excinfo.value.discard_id) == (
                CONFLICT_DECIDED_BY_USER,
                rejected_id,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_hundred_pending_proposals_is_the_cap(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            await _insert_rows(
                engine,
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
            with pytest.raises(DiscardConflict) as excinfo:
                await store.create(
                    host="app.acme.example",
                    path_prefix="/static",
                    reason="telemetry",
                    detail="",
                    scope="agent",
                )
            rows = await _rows(engine)
            assert (
                excinfo.value.reason,
                excinfo.value.discard_id,
                excinfo.value.message,
                len(rows),
                sum(1 for r in rows if r.status == "proposed"),
            ) == (
                CONFLICT_TOO_MANY_PROPOSED,
                None,
                CONFLICT_MESSAGES[CONFLICT_TOO_MANY_PROPOSED],
                100,
                100,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_the_hundredth_proposal_is_still_allowed(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            await _insert_rows(
                engine,
                [
                    {
                        "host": "bulk.acme.test",
                        "path_prefix": f"/p{index}",
                        "reason": "telemetry",
                        "status": "proposed",
                        "created_by": "agent",
                    }
                    for index in range(99)
                ],
            )
            created = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="telemetry",
                detail="",
                scope="agent",
            )
            assert created.counts == {
                "proposed": 100,
                "active": 0,
                "rejected": 0,
                "revoked": 0,
            }
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_five_hundred_live_discards_is_the_cap(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            await _insert_rows(
                engine,
                [
                    {
                        "host": "bulk.acme.test",
                        "path_prefix": f"/p{index}",
                        "reason": "telemetry",
                        "status": "active",
                        "created_by": "user",
                        "decided_by": "user",
                        "decided_at": "2026-12-27T09:00:01+00:00",
                        "decided_run_id": "run-1",
                        "rows_at_decision": 0,
                    }
                    for index in range(500)
                ],
            )
            with pytest.raises(DiscardConflict) as excinfo:
                await store.create(
                    host="app.acme.example",
                    path_prefix="/static",
                    reason="telemetry",
                    detail="",
                    scope="full",
                )
            assert (
                excinfo.value.reason,
                excinfo.value.discard_id,
                len(await _rows(engine)),
            ) == (CONFLICT_TOO_MANY_LIVE, None, 500)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_pending_cap_wins_over_the_live_cap(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            await _insert_rows(
                engine,
                [
                    {
                        "host": "bulk.acme.test",
                        "path_prefix": f"/p{index}",
                        "reason": "telemetry",
                        "status": "proposed",
                        "created_by": "agent",
                    }
                    for index in range(100)
                ]
                + [
                    {
                        "host": "bulk-2.acme.test",
                        "path_prefix": f"/q{index}",
                        "reason": "telemetry",
                        "status": "active",
                        "created_by": "user",
                        "decided_by": "user",
                        "decided_at": "2026-12-27T09:00:01+00:00",
                        "decided_run_id": "run-1",
                        "rows_at_decision": 0,
                    }
                    for index in range(400)
                ],
            )
            with pytest.raises(DiscardConflict) as excinfo:
                await store.create(
                    host="app.acme.example",
                    path_prefix="/static",
                    reason="telemetry",
                    detail="",
                    scope="agent",
                )
            assert (excinfo.value.reason, excinfo.value.discard_id) == (
                CONFLICT_TOO_MANY_PROPOSED,
                None,
            )
        finally:
            await engine.dispose()


# ── Decisions ────────────────────────────────────────────────────────────────


class TestDecide:
    @pytest.mark.asyncio
    async def test_confirming_activates_and_stores_the_decision_fields(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            decided = await store.decide(
                discard_id=proposal.item["id"], decision="confirm", scope="full"
            )
            row = (await _rows(engine))[0]
            assert (
                decided.item,
                decided.counts,
                row.decided_run_id,
                row.rows_at_decision,
                row.decided_by,
                row.decided_at,
            ) == (
                _item(
                    discard_id=1,
                    created_at="2026-12-27T10:00:01+00:00",
                    status="active",
                    decided_by="user",
                    decided_at="2026-12-27T10:00:02+00:00",
                    rows_at_decision=2,
                    endpoint_count=2,
                    new_since_count=0,
                    can_confirm=False,
                    can_reject=False,
                    can_revoke=True,
                ),
                {"proposed": 0, "active": 1, "rejected": 0, "revoked": 0},
                "run-1",
                2,
                "user",
                "2026-12-27T10:00:02+00:00",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_rejecting_closes_and_stores_the_same_decision_fields(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            decided = await store.decide(
                discard_id=proposal.item["id"], decision="reject", scope="full"
            )
            row = (await _rows(engine))[0]
            assert (
                decided.item,
                decided.counts,
                row.decided_run_id,
                row.rows_at_decision,
            ) == (
                _item(
                    discard_id=1,
                    created_at="2026-12-27T10:00:01+00:00",
                    status="rejected",
                    decided_by="user",
                    decided_at="2026-12-27T10:00:02+00:00",
                    rows_at_decision=2,
                    endpoint_count=2,
                    new_since_count=None,
                    can_confirm=False,
                    can_reject=False,
                    can_revoke=False,
                ),
                {"proposed": 0, "active": 0, "rejected": 1, "revoked": 0},
                "run-1",
                2,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_decided_run_id_is_the_newest_run_of_the_session(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(
            tmp_path,
            runs=[
                ("run-1", "2026-12-27T00:00:00+00:00", [_endpoint("/static/a")]),
                ("run-2", "2026-12-27T01:00:00+00:00", [_endpoint("/static/b")]),
            ],
        )
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            await store.decide(
                discard_id=proposal.item["id"], decision="confirm", scope="full"
            )
            row = (await _rows(engine))[0]
            assert (row.decided_run_id, row.rows_at_decision) == ("run-2", 2)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_deciding_anything_not_proposed_is_a_conflict_with_its_own_id(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            active = await store.create(
                host="other.acme.example",
                path_prefix="",
                reason="dead_route",
                detail="",
                scope="full",
            )
            pending = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            rejected = await store.decide(
                discard_id=pending.item["id"], decision="reject", scope="full"
            )
            pending2 = await store.create(
                host="app.acme.example",
                path_prefix="/api",
                reason="static_content",
                detail="",
                scope="agent",
            )
            revoked = await store.revoke(discard_id=pending2.item["id"], scope="agent")
            outcomes = []
            for decided in (active, rejected, revoked):
                with pytest.raises(DiscardConflict) as excinfo:
                    await store.decide(
                        discard_id=decided.item["id"], decision="confirm", scope="full"
                    )
                outcomes.append(
                    (
                        excinfo.value.reason,
                        excinfo.value.discard_id,
                        excinfo.value.message,
                    )
                )
            assert outcomes == [
                (
                    CONFLICT_NOT_PROPOSED,
                    active.item["id"],
                    CONFLICT_MESSAGES[CONFLICT_NOT_PROPOSED],
                ),
                (
                    CONFLICT_NOT_PROPOSED,
                    rejected.item["id"],
                    CONFLICT_MESSAGES[CONFLICT_NOT_PROPOSED],
                ),
                (
                    CONFLICT_NOT_PROPOSED,
                    revoked.item["id"],
                    CONFLICT_MESSAGES[CONFLICT_NOT_PROPOSED],
                ),
            ]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_decide_unknown_id_is_not_found(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            with pytest.raises(DiscardNotFound) as excinfo:
                await store.decide(discard_id=999, decision="confirm", scope="full")
            assert str(excinfo.value) == DISCARD_NOT_FOUND_DETAIL
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_agent_scope_never_decides_and_leaves_the_row_alone(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            with pytest.raises(DiscardForbidden):
                await store.decide(
                    discard_id=proposal.item["id"], decision="confirm", scope="agent"
                )
            assert [r.status for r in await _rows(engine)] == ["proposed"]
        finally:
            await engine.dispose()


# ── Revoke ───────────────────────────────────────────────────────────────────


class TestRevoke:
    @pytest.mark.asyncio
    async def test_full_revoke_of_a_proposal_writes_who_and_when_only(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            revoked = await store.revoke(discard_id=proposal.item["id"], scope="full")
            row = (await _rows(engine))[0]
            assert (
                revoked.item["status"],
                revoked.item["decided_by"],
                revoked.item["decided_at"],
                revoked.item["rows_at_decision"],
                revoked.item["can_revoke"],
                row.decided_run_id,
                row.rows_at_decision,
            ) == (
                "revoked",
                "user",
                "2026-12-27T10:00:02+00:00",
                None,
                False,
                None,
                None,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_revoking_a_confirmed_discard_keeps_the_confirmation_data(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            active = await store.create(
                host="other.acme.example",
                path_prefix="",
                reason="dead_route",
                detail="",
                scope="full",
            )
            revoked = await store.revoke(discard_id=active.item["id"], scope="full")
            row = (await _rows(engine))[0]
            assert (
                revoked.item["status"],
                revoked.item["decided_by"],
                revoked.item["decided_at"],
                revoked.item["rows_at_decision"],
                row.decided_run_id,
                row.rows_at_decision,
                row.decided_by,
                row.decided_at,
            ) == (
                "revoked",
                "user",
                "2026-12-27T10:00:02+00:00",
                1,
                "run-1",
                1,
                "user",
                "2026-12-27T10:00:02+00:00",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_agent_only_revokes_its_own_proposal(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            active = await store.create(
                host="other.acme.example",
                path_prefix="",
                reason="dead_route",
                detail="",
                scope="full",
            )
            own = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            (foreign_id,) = await _insert_rows(
                engine,
                [
                    {
                        "host": "app.acme.example",
                        "path_prefix": "/api",
                        "reason": "dead_route",
                        "status": "proposed",
                        "created_by": "user",
                    }
                ],
            )
            outcomes = []
            for row_id in (active.item["id"], foreign_id):
                with pytest.raises(DiscardForbidden):
                    await store.revoke(discard_id=row_id, scope="agent")
                outcomes.append(row_id)
            withdrawn = await store.revoke(discard_id=own.item["id"], scope="agent")
            statuses = {r.id: r.status for r in await _rows(engine)}
            assert (
                outcomes,
                withdrawn.item["status"],
                withdrawn.item["decided_by"],
                statuses,
            ) == (
                [active.item["id"], foreign_id],
                "revoked",
                "agent",
                {
                    active.item["id"]: "active",
                    own.item["id"]: "revoked",
                    foreign_id: "proposed",
                },
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_revoking_a_closed_row_is_not_live_before_any_scope_refusal(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            await store.decide(
                discard_id=proposal.item["id"], decision="reject", scope="full"
            )
            outcomes = []
            for scope in ("agent", "full"):
                with pytest.raises(DiscardConflict) as excinfo:
                    await store.revoke(discard_id=proposal.item["id"], scope=scope)
                outcomes.append(
                    (
                        excinfo.value.reason,
                        excinfo.value.discard_id,
                        excinfo.value.message,
                    )
                )
            assert outcomes == [
                (
                    CONFLICT_NOT_LIVE,
                    proposal.item["id"],
                    CONFLICT_MESSAGES[CONFLICT_NOT_LIVE],
                )
            ] * 2
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_revoke_unknown_id_is_not_found(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            with pytest.raises(DiscardNotFound) as excinfo:
                await store.revoke(discard_id=404, scope="full")
            assert str(excinfo.value) == DISCARD_NOT_FOUND_DETAIL
        finally:
            await engine.dispose()


# ── List ─────────────────────────────────────────────────────────────────────


class TestList:
    @pytest.mark.asyncio
    async def test_empty_session_envelope(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            listing = await store.list(status=None, limit=200, offset=0, scope=None)
            assert listing == {
                "reasons": [reason.to_dict() for reason in DISCARD_REASONS],
                "counts": {"proposed": 0, "active": 0, "rejected": 0, "revoked": 0},
                "total": 0,
                "items": [],
            }
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_order_counts_status_filter_and_pagination(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            rejected = await store.create(
                host="app.acme.example",
                path_prefix="/api/users",
                reason="dead_route",
                detail="",
                scope="agent",
            )
            await store.decide(
                discard_id=rejected.item["id"], decision="reject", scope="full"
            )
            withdrawn = await store.create(
                host="app.acme.example",
                path_prefix="/static/a",
                reason="telemetry",
                detail="",
                scope="agent",
            )
            await store.revoke(discard_id=withdrawn.item["id"], scope="agent")
            await store.create(
                host="app.acme.example",
                path_prefix="/api/users",
                reason="dead_route",
                detail="",
                scope="full",
            )
            await store.create(
                host="app.acme.example",
                path_prefix="/static/b",
                reason="telemetry",
                detail="",
                scope="agent",
            )
            await store.create(
                host="other.acme.example",
                path_prefix="",
                reason="third_party_service",
                detail="",
                scope="agent",
            )
            full = await store.list(status=None, limit=200, offset=0, scope="agent")
            proposed = await store.list(
                status="proposed", limit=200, offset=0, scope="agent"
            )
            active = await store.list(status="active", limit=200, offset=0, scope="agent")
            rejected_list = await store.list(
                status="rejected", limit=200, offset=0, scope="agent"
            )
            revoked_list = await store.list(
                status="revoked", limit=200, offset=0, scope="agent"
            )
            page = await store.list(status="proposed", limit=1, offset=1, scope="agent")
            session_counts = {
                "proposed": 3,
                "active": 1,
                "rejected": 1,
                "revoked": 1,
            }
            assert (
                [(i["id"], i["status"]) for i in full["items"]],
                full["counts"],
                full["total"],
                [(i["id"], i["status"]) for i in proposed["items"]],
                proposed["total"],
                proposed["counts"],
                [(i["id"], i["status"]) for i in active["items"]],
                active["total"],
                [(i["id"], i["status"]) for i in rejected_list["items"]],
                rejected_list["total"],
                [(i["id"], i["status"]) for i in revoked_list["items"]],
                revoked_list["total"],
                [(i["id"], i["status"]) for i in page["items"]],
                page["total"],
            ) == (
                [
                    (6, "proposed"),
                    (5, "proposed"),
                    (1, "proposed"),
                    (4, "active"),
                    (3, "revoked"),
                    (2, "rejected"),
                ],
                session_counts,
                6,
                [(6, "proposed"), (5, "proposed"), (1, "proposed")],
                3,
                session_counts,
                [(4, "active")],
                1,
                [(2, "rejected")],
                1,
                [(3, "revoked")],
                1,
                [(5, "proposed")],
                3,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_can_fields_follow_the_scope_of_the_caller(self, tmp_path, frozen_clock):
        store, engine, _ = await _make_store(tmp_path)
        try:
            await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            await store.create(
                host="other.acme.example",
                path_prefix="",
                reason="dead_route",
                detail="",
                scope="full",
            )
            agent_view = await store.list(status=None, limit=200, offset=0, scope="agent")
            full_view = await store.list(status=None, limit=200, offset=0, scope="full")
            unknown_view = await store.list(
                status=None, limit=200, offset=0, scope="director"
            )
            assert (
                [
                    (i["id"], i["status"], i["can_confirm"], i["can_reject"], i["can_revoke"])
                    for i in agent_view["items"]
                ],
                [
                    (i["id"], i["status"], i["can_confirm"], i["can_reject"], i["can_revoke"])
                    for i in full_view["items"]
                ],
                [
                    (i["id"], i["can_confirm"], i["can_reject"], i["can_revoke"])
                    for i in unknown_view["items"]
                ],
            ) == (
                [(1, "proposed", False, False, True), (2, "active", False, False, False)],
                [(1, "proposed", True, True, True), (2, "active", False, False, True)],
                [(1, False, False, True), (2, False, False, False)],
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_session_without_runs_lists_zero_counts_and_null_nodes(self, tmp_path):
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'noruns.db').as_posix()}"
        )
        storage = CartographerStorage(engine)
        await storage.create_table()
        store = DiscardStore(storage, session_id="demo")
        try:
            first, second = await _insert_rows(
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
            listing = await store.list(status=None, limit=200, offset=0, scope="agent")
            assert (
                listing["total"],
                [
                    (
                        i["id"],
                        i["status"],
                        i["endpoint_count"],
                        i["shared_count"],
                        i["risk_counts"],
                        i["new_since_count"],
                        i["node"],
                    )
                    for i in listing["items"]
                ],
            ) == (
                2,
                [
                    (first, "proposed", 0, 0, ZERO_RISK, None, None),
                    (second, "active", 0, 0, ZERO_RISK, 0, None),
                ],
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_active_item_counts_rows_that_appeared_after_the_decided_run(
        self, tmp_path, frozen_clock
    ):
        store, engine, storage = await _make_store(tmp_path)
        try:
            discard = await store.create(
                host="app.acme.example",
                path_prefix="/api",
                reason="dead_route",
                detail="",
                scope="full",
            )
            await storage.save_run(
                CartographerRunSummary(
                    run_id="run-2",
                    session_id="demo",
                    status="completed",
                    started_at="2026-12-27T01:00:00+00:00",
                ),
                endpoints=[_endpoint("/api/new", risk="high")],
            )
            listing = await store.list(status=None, limit=200, offset=0, scope="full")
            item = listing["items"][0]
            assert (
                discard.item["rows_at_decision"],
                discard.item["endpoint_count"],
                discard.item["new_since_count"],
                item["endpoint_count"],
                item["shared_count"],
                item["risk_counts"],
                item["new_since_count"],
                item["rows_at_decision"],
            ) == (
                1,
                1,
                0,
                2,
                0,
                {"high": 1, "medium": 1, "low": 0},
                1,
                1,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_list_counts_all_items_in_one_worker_thread_pass(
        self, tmp_path, frozen_clock, monkeypatch
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            await store.create(
                host="app.acme.example",
                path_prefix="/api",
                reason="dead_route",
                detail="",
                scope="agent",
            )
            await store.create(
                host="other.acme.example",
                path_prefix="",
                reason="telemetry",
                detail="",
                scope="agent",
            )
            calls: list[tuple[int, int]] = []
            real = discard_store_module.count_discard_targets

            def spy(targets, **kwargs):
                calls.append((threading.get_ident(), len(targets)))
                return real(targets, **kwargs)

            monkeypatch.setattr(discard_store_module, "count_discard_targets", spy)
            main_thread = threading.get_ident()
            listing = await store.list(status=None, limit=200, offset=0, scope="agent")
            assert (
                len(calls),
                calls[0][1] if calls else None,
                calls[0][0] != main_thread if calls else None,
                listing["total"],
            ) == (1, 3, True, 3)
        finally:
            await engine.dispose()


# ── Races (real file database, real asyncio.gather) ──────────────────────────


class TestConcurrentTransitions:
    @pytest.mark.asyncio
    async def test_two_concurrent_creates_of_one_key_leave_exactly_one_row(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            results = await asyncio.gather(
                store.create(
                    host="app.acme.example",
                    path_prefix="/static",
                    reason="static_content",
                    detail="",
                    scope="agent",
                ),
                store.create(
                    host="app.acme.example",
                    path_prefix="/static",
                    reason="static_content",
                    detail="",
                    scope="agent",
                ),
                return_exceptions=True,
            )
            created = [r for r in results if isinstance(r, DiscardChange)]
            conflicts = [r for r in results if isinstance(r, DiscardConflict)]
            listing = await store.list(status=None, limit=200, offset=0, scope="agent")
            assert (
                len(created),
                [(c.reason, c.discard_id) for c in conflicts],
                listing["counts"],
                listing["total"],
            ) == (
                1,
                [(CONFLICT_ALREADY_LIVE, created[0].item["id"])],
                {"proposed": 1, "active": 0, "rejected": 0, "revoked": 0},
                1,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_concurrent_confirm_and_reject_leave_exactly_one_decision(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            results = await asyncio.gather(
                store.decide(
                    discard_id=proposal.item["id"], decision="confirm", scope="full"
                ),
                store.decide(
                    discard_id=proposal.item["id"], decision="reject", scope="full"
                ),
                return_exceptions=True,
            )
            winners = [r for r in results if isinstance(r, DiscardChange)]
            conflicts = [r for r in results if isinstance(r, DiscardConflict)]
            winner_status = winners[0].item["status"] if winners else None
            listing = await store.list(status=None, limit=200, offset=0, scope="agent")
            assert (
                len(winners),
                [(c.reason, c.discard_id) for c in conflicts],
                listing["counts"],
            ) == (
                1,
                [(CONFLICT_NOT_PROPOSED, proposal.item["id"])],
                {
                    "proposed": 0,
                    "active": 1 if winner_status == "active" else 0,
                    "rejected": 1 if winner_status == "rejected" else 0,
                    "revoked": 0,
                },
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_concurrent_revokes_leave_one_revocation(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            proposal = await store.create(
                host="app.acme.example",
                path_prefix="/static",
                reason="static_content",
                detail="",
                scope="agent",
            )
            results = await asyncio.gather(
                store.revoke(discard_id=proposal.item["id"], scope="full"),
                store.revoke(discard_id=proposal.item["id"], scope="full"),
                return_exceptions=True,
            )
            winners = [r for r in results if isinstance(r, DiscardChange)]
            conflicts = [r for r in results if isinstance(r, DiscardConflict)]
            assert (
                len(winners),
                winners[0].item["status"] if winners else None,
                [(c.reason, c.discard_id) for c in conflicts],
            ) == (
                1,
                "revoked",
                [(CONFLICT_NOT_LIVE, proposal.item["id"])],
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_concurrent_creates_cannot_both_pass_the_pending_cap(
        self, tmp_path, frozen_clock
    ):
        store, engine, _ = await _make_store(tmp_path)
        try:
            await _insert_rows(
                engine,
                [
                    {
                        "host": "bulk.acme.test",
                        "path_prefix": f"/p{index}",
                        "reason": "telemetry",
                        "status": "proposed",
                        "created_by": "agent",
                    }
                    for index in range(99)
                ],
            )
            results = await asyncio.gather(
                store.create(
                    host="app.acme.example",
                    path_prefix="/static",
                    reason="telemetry",
                    detail="",
                    scope="agent",
                ),
                store.create(
                    host="app.acme.example",
                    path_prefix="/api/users",
                    reason="telemetry",
                    detail="",
                    scope="agent",
                ),
                return_exceptions=True,
            )
            winners = [r for r in results if isinstance(r, DiscardChange)]
            conflicts = [r for r in results if isinstance(r, DiscardConflict)]
            listing = await store.list(status=None, limit=200, offset=0, scope="agent")
            assert (
                len(winners),
                [(c.reason, c.discard_id) for c in conflicts],
                listing["counts"]["proposed"],
                listing["total"],
            ) == (
                1,
                [(CONFLICT_TOO_MANY_PROPOSED, None)],
                100,
                100,
            )
        finally:
            await engine.dispose()
